-- Database of one case (ADR 0021). Everything here belongs to that case: no
-- query needs a filter on it, and nothing in it can reach another case.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- shared_rev: version of the shared rows copied below (shared_state.rev).
CREATE TABLE case_state (
    one        boolean PRIMARY KEY DEFAULT true CHECK (one),
    shared_rev bigint NOT NULL DEFAULT 0
);
INSERT INTO case_state DEFAULT VALUES;

-- Names of the accounts. A deleted account keeps its name here, so that the
-- author of a triage or of an import stays known.
CREATE TABLE people (
    id       bigint PRIMARY KEY,
    username text NOT NULL
);

-- Identifiers of collectors, collections, IOCs and suppressions come from
-- the control database (case_items): they are unique across cases.
CREATE TABLE collectors (
    id            bigint PRIMARY KEY,
    name          text NOT NULL,
    tool          text NOT NULL CHECK (tool IN ('velociraptor', 'orc', 'uac')),
    os            text NOT NULL,
    arch          text NOT NULL,
    options       jsonb NOT NULL DEFAULT '{}',
    status        text NOT NULL DEFAULT 'queued',
    error         text NOT NULL DEFAULT '',
    log           text NOT NULL DEFAULT '',
    file_name     text NOT NULL DEFAULT '',
    file_size     bigint NOT NULL DEFAULT 0,
    sha256        text NOT NULL DEFAULT '',
    tool_versions jsonb NOT NULL DEFAULT '{}',
    created_by    bigint,
    created_at    timestamptz NOT NULL DEFAULT now(),
    built_at      timestamptz,
    deleting_at   timestamptz
);

CREATE TABLE collections (
    id                bigint PRIMARY KEY,
    name              text NOT NULL,
    original_filename text NOT NULL,
    format            text NOT NULL DEFAULT 'unknown',
    hostname          text NOT NULL DEFAULT '',
    os                text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'uploaded',
    error             text NOT NULL DEFAULT '',
    size              bigint NOT NULL DEFAULT 0,
    sha256            text NOT NULL DEFAULT '',
    meta              jsonb NOT NULL DEFAULT '{}',
    uploaded_by       bigint,
    created_at        timestamptz NOT NULL DEFAULT now(),
    deleting_at       timestamptz
);

CREATE TABLE analysis_runs (
    id              bigserial PRIMARY KEY,
    collection_id   bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    engine          text NOT NULL,
    status          text NOT NULL DEFAULT 'queued',
    source_versions jsonb NOT NULL DEFAULT '{}',
    stats           jsonb NOT NULL DEFAULT '{}',
    error           text NOT NULL DEFAULT '',
    log             text NOT NULL DEFAULT '',
    created_by      bigint,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    finished_at     timestamptz
);
CREATE INDEX analysis_runs_coll ON analysis_runs(collection_id, engine, id DESC);

-- FOR SHARE waits for a deletion (or a move) being requested, and makes that
-- request wait for the insertion: one always sees the other.
CREATE FUNCTION refuse_deleting_collection() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d timestamptz; s text;
BEGIN
    SELECT deleting_at, status INTO d, s FROM collections WHERE id = NEW.collection_id FOR SHARE;
    IF d IS NOT NULL THEN
        RAISE EXCEPTION 'collecte en cours de suppression' USING ERRCODE = 'DL001';
    ELSIF s = 'moving' THEN
        RAISE EXCEPTION 'collecte en cours de déplacement' USING ERRCODE = 'DL001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER analysis_runs_collection_open BEFORE INSERT ON analysis_runs
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_collection();

CREATE TABLE events (
    id            bigserial PRIMARY KEY,
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    run_id        bigint NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    ts            timestamptz,
    artifact      text NOT NULL,
    message       text NOT NULL,
    data          jsonb NOT NULL
);
CREATE INDEX events_coll_ts ON events(collection_id, ts);
CREATE INDEX events_coll_artifact ON events(collection_id, artifact);
CREATE INDEX events_run ON events(run_id);
CREATE INDEX events_message_trgm ON events USING gin (message gin_trgm_ops);

CREATE TABLE findings (
    id            bigserial PRIMARY KEY,
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    run_id        bigint NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    engine        text NOT NULL,
    ts            timestamptz,
    severity      text NOT NULL,
    rule_title    text NOT NULL,
    rule_id       text NOT NULL DEFAULT '',
    host          text NOT NULL DEFAULT '',
    target        text NOT NULL DEFAULT '',
    data          jsonb NOT NULL DEFAULT '{}',
    fingerprint   text NOT NULL DEFAULT ''
);
CREATE INDEX findings_coll ON findings(collection_id, severity, ts);
CREATE INDEX findings_run ON findings(run_id);
CREATE INDEX findings_fp ON findings(collection_id, fingerprint);
CREATE INDEX findings_engine_rule ON findings(engine, rule_id);

-- Stable fingerprint of a finding: identical across analysis runs, so that
-- triage survives the replacement of findings by each new run (ADR 0006).
CREATE FUNCTION finding_fingerprint(engine text, rule_id text, rule_title text, ts timestamptz, host text, target text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT md5(concat_ws('|', engine, COALESCE(NULLIF(rule_id, ''), rule_title),
        COALESCE(floor(extract(epoch FROM ts) * 1000)::bigint::text, ''), host, target))
$$;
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
    assignee_id   bigint,
    updated_by    bigint,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, fingerprint)
);

CREATE TRIGGER finding_triage_collection_open BEFORE INSERT OR UPDATE ON finding_triage
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_collection();

-- shared: copy of a platform-wide row, managed in the control database.
CREATE TABLE finding_suppressions (
    id              bigint PRIMARY KEY,
    shared          boolean NOT NULL DEFAULT false,
    engine          text NOT NULL,
    rule_title      text NOT NULL,
    host            text NOT NULL DEFAULT '',
    target_contains text NOT NULL DEFAULT '',
    reason          text NOT NULL DEFAULT '',
    created_by      bigint,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_suppressions_rule ON finding_suppressions(engine, rule_title);

CREATE TABLE iocs (
    id          bigint PRIMARY KEY,
    shared      boolean NOT NULL DEFAULT false,
    type        text NOT NULL CHECK (type IN ('ip', 'domain', 'hostname', 'url', 'hash', 'filename', 'path', 'registry', 'user', 'string')),
    value       text NOT NULL CHECK (length(value) >= 3),
    description text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT 'high' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    source      text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    created_by  bigint,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX iocs_unique ON iocs (shared, type, value);

-- Findings with their collection and effective triage status.
CREATE VIEW findings_triaged AS
SELECT f.id, f.collection_id, f.run_id, f.engine, f.ts, f.severity, f.rule_title, f.rule_id, f.host, f.target,
       f.data, f.fingerprint, x.name AS collection_name, x.hostname AS collection_host,
       COALESCE(t.status,
           CASE WHEN EXISTS (
               SELECT 1 FROM finding_suppressions s
               WHERE s.engine = f.engine AND s.rule_title = f.rule_title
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
LEFT JOIN people au ON au.id = t.assignee_id
LEFT JOIN people uu ON uu.id = t.updated_by
WHERE x.deleting_at IS NULL;

-- Detailed audit of the case. The control database only records identifiers.
CREATE TABLE audit_log (
    id         bigserial PRIMARY KEY,
    user_id    bigint,
    action     text NOT NULL,
    target     text NOT NULL DEFAULT '',
    details    jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
