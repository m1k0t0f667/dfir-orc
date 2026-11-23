-- Finding triage, rule suppressions and IOC library (ADR 0010, 0011).

-- Stable fingerprint of a finding: identical across analysis runs, so that
-- triage survives the replacement of findings by each new run (ADR 0006).
CREATE FUNCTION finding_fingerprint(engine text, rule_id text, rule_title text, ts timestamptz, host text, target text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT md5(concat_ws('|', engine, COALESCE(NULLIF(rule_id, ''), rule_title),
        COALESCE(floor(extract(epoch FROM ts) * 1000)::bigint::text, ''), host, target))
$$;

ALTER TABLE findings ADD COLUMN fingerprint text NOT NULL DEFAULT '';
UPDATE findings SET fingerprint = finding_fingerprint(engine, rule_id, rule_title, ts, host, target);
CREATE INDEX findings_fp ON findings(collection_id, fingerprint);
CREATE INDEX findings_engine_rule ON findings(engine, rule_id);

-- A trigger (not a generated column) so COPY batches get it too.
CREATE FUNCTION findings_set_fingerprint() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.fingerprint := finding_fingerprint(NEW.engine, NEW.rule_id, NEW.rule_title, NEW.ts, NEW.host, NEW.target);
    RETURN NEW;
END $$;
CREATE TRIGGER findings_fingerprint BEFORE INSERT ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_set_fingerprint();

-- Analyst triage, keyed by fingerprint. status NULL = only a note or an
-- assignee, the effective status then comes from suppressions or 'new'.
CREATE TABLE finding_triage (
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    fingerprint   text NOT NULL,
    status        text CHECK (status IN ('new', 'in_progress', 'true_positive', 'false_positive', 'benign')),
    note          text NOT NULL DEFAULT '',
    assignee_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, fingerprint)
);

-- Known false positives: matching findings (present and future) are
-- 'suppressed' unless explicitly triaged. case_id NULL = whole platform.
CREATE TABLE finding_suppressions (
    id              bigserial PRIMARY KEY,
    case_id         bigint REFERENCES cases(id) ON DELETE CASCADE,
    engine          text NOT NULL,
    rule_title      text NOT NULL,
    host            text NOT NULL DEFAULT '',
    target_contains text NOT NULL DEFAULT '',
    reason          text NOT NULL DEFAULT '',
    created_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_suppressions_rule ON finding_suppressions(engine, rule_title);

-- Findings with their case, collection and effective triage status.
CREATE VIEW findings_triaged AS
SELECT f.id, f.collection_id, f.run_id, f.engine, f.ts, f.severity, f.rule_title, f.rule_id, f.host, f.target,
       f.data, f.fingerprint,
       x.case_id, x.name AS collection_name, x.hostname AS collection_host,
       COALESCE(t.status,
           CASE WHEN EXISTS (
               SELECT 1 FROM finding_suppressions s
               WHERE s.engine = f.engine AND s.rule_title = f.rule_title
                 AND (s.case_id IS NULL OR s.case_id = x.case_id)
                 AND (s.host = '' OR s.host = f.host)
                 AND (s.target_contains = '' OR strpos(lower(f.target), lower(s.target_contains)) > 0)
           ) THEN 'suppressed' ELSE 'new' END) AS triage_status,
       COALESCE(t.note, '') AS triage_note,
       t.assignee_id,
       COALESCE(au.username, '') AS assignee,
       t.updated_at AS triage_updated_at,
       COALESCE(uu.username, '') AS triage_updated_by
FROM findings f
JOIN collections x ON x.id = f.collection_id
LEFT JOIN finding_triage t ON t.collection_id = f.collection_id AND t.fingerprint = f.fingerprint
LEFT JOIN users au ON au.id = t.assignee_id
LEFT JOIN users uu ON uu.id = t.updated_by;

-- Indicators of compromise. case_id NULL = hunted in every collection.
CREATE TABLE iocs (
    id          bigserial PRIMARY KEY,
    case_id     bigint REFERENCES cases(id) ON DELETE CASCADE,
    type        text NOT NULL CHECK (type IN ('ip', 'domain', 'url', 'hash', 'filename', 'path', 'user', 'string')),
    value       text NOT NULL CHECK (length(value) >= 3),
    description text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT 'high' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    source      text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX iocs_unique ON iocs (COALESCE(case_id, 0), type, value);
