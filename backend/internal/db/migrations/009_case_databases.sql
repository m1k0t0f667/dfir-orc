-- One database per case (ADR 0021, step 2). This database keeps accounts,
-- sources, shared rules, the job queue and the register of cases. Evidence
-- moves to the database of each case: its tables are set aside in the schema
-- "legacy", out of reach of the application, until internal/transfer has
-- copied them, then they are dropped.
CREATE SCHEMA legacy;

DROP VIEW findings_triaged;
DROP TRIGGER collections_case_open ON collections;
DROP TRIGGER collectors_case_open ON collectors;
DROP TRIGGER analysis_runs_collection_open ON analysis_runs;
DROP TRIGGER findings_fingerprint ON findings;
DROP FUNCTION refuse_deleting_collection();
DROP FUNCTION findings_set_fingerprint();

-- 'legacy': evidence not copied yet. 'creating': database being created.
-- The uuid names the database and the directory of the case.
ALTER TABLE cases ADD COLUMN uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;
ALTER TABLE cases ADD COLUMN state text NOT NULL DEFAULT 'legacy' CHECK (state IN ('legacy', 'creating', 'ready'));
ALTER TABLE cases ADD COLUMN state_error text NOT NULL DEFAULT '';

-- A collection or a collector always belongs to a case.
DO $$
DECLARE unsorted bigint;
BEGIN
    IF EXISTS (SELECT 1 FROM collections WHERE case_id IS NULL) OR EXISTS (SELECT 1 FROM collectors WHERE case_id IS NULL) THEN
        INSERT INTO cases (name, description) VALUES ('À classer',
            'Collectes et collecteurs qui n''étaient rattachés à aucun dossier. Déplacez chaque collecte vers son dossier.')
            RETURNING id INTO unsorted;
        UPDATE collections SET case_id = unsorted WHERE case_id IS NULL;
        UPDATE collectors SET case_id = unsorted WHERE case_id IS NULL;
    END IF;
END $$;
ALTER TABLE cases ALTER COLUMN state SET DEFAULT 'creating';

-- Register: the case of every numbered item, so that an identifier stays
-- unique across cases. It holds numbers only.
CREATE TABLE case_items (
    kind        text NOT NULL CHECK (kind IN ('collection', 'collector', 'ioc', 'suppression')),
    id          bigint NOT NULL,
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    deleting_at timestamptz,
    PRIMARY KEY (kind, id)
);
CREATE INDEX case_items_case ON case_items(case_id);
INSERT INTO case_items (kind, id, case_id, deleting_at) SELECT 'collection', id, case_id, deleting_at FROM collections;
INSERT INTO case_items (kind, id, case_id, deleting_at) SELECT 'collector', id, case_id, deleting_at FROM collectors;
INSERT INTO case_items (kind, id, case_id) SELECT 'ioc', id, case_id FROM iocs WHERE case_id IS NOT NULL;
INSERT INTO case_items (kind, id, case_id) SELECT 'suppression', id, case_id FROM finding_suppressions WHERE case_id IS NOT NULL;
CREATE TRIGGER case_items_case_open BEFORE INSERT OR UPDATE OF case_id ON case_items
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_case();

-- The sequences outlive their tables: a number is never used twice.
ALTER TABLE collections ALTER COLUMN id DROP DEFAULT;
ALTER SEQUENCE collections_id_seq OWNED BY NONE;
ALTER TABLE collectors ALTER COLUMN id DROP DEFAULT;
ALTER SEQUENCE collectors_id_seq OWNED BY NONE;

-- Jobs now name the collection they work on.
UPDATE jobs j SET payload = j.payload || jsonb_build_object('collection_id', r.collection_id)
    FROM analysis_runs r WHERE j.kind = 'analysis.run' AND r.id = (j.payload->>'run_id')::bigint;

-- Deletions say which database and directory they apply to.
ALTER TABLE deletions ADD COLUMN case_id bigint;
ALTER TABLE deletions ADD COLUMN case_uuid uuid;
UPDATE deletions d SET case_id = c.id, case_uuid = c.uuid FROM cases c
    WHERE d.status <> 'done' AND c.id = CASE WHEN d.kind = 'case' THEN d.target_id
        ELSE (SELECT i.case_id FROM case_items i WHERE i.kind = d.kind AND i.id = d.target_id) END;

-- What is left here of IOCs and suppressions applies to every case.
CREATE TABLE legacy.iocs AS SELECT * FROM iocs WHERE case_id IS NOT NULL;
DELETE FROM iocs WHERE case_id IS NOT NULL;
DROP INDEX iocs_unique;
ALTER TABLE iocs DROP COLUMN case_id;
CREATE UNIQUE INDEX iocs_unique ON iocs (type, value);
CREATE TABLE legacy.finding_suppressions AS SELECT * FROM finding_suppressions WHERE case_id IS NOT NULL;
DELETE FROM finding_suppressions WHERE case_id IS NOT NULL;
ALTER TABLE finding_suppressions DROP COLUMN case_id;

ALTER TABLE findings SET SCHEMA legacy;
ALTER TABLE events SET SCHEMA legacy;
ALTER TABLE finding_triage SET SCHEMA legacy;
ALTER TABLE analysis_runs SET SCHEMA legacy;
ALTER TABLE collections SET SCHEMA legacy;
ALTER TABLE collectors SET SCHEMA legacy;
DROP FUNCTION finding_fingerprint(text, text, text, timestamptz, text, text);

-- Shared IOCs, shared suppressions and account names are copied into every
-- case. rev tells a case that its copy is out of date.
CREATE TABLE shared_state (
    one boolean PRIMARY KEY DEFAULT true CHECK (one),
    rev bigint NOT NULL DEFAULT 1
);
INSERT INTO shared_state DEFAULT VALUES;
CREATE FUNCTION bump_shared() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE shared_state SET rev = rev + 1;
    RETURN NULL;
END $$;
CREATE TRIGGER iocs_shared AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON iocs
    FOR EACH STATEMENT EXECUTE FUNCTION bump_shared();
CREATE TRIGGER finding_suppressions_shared AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON finding_suppressions
    FOR EACH STATEMENT EXECUTE FUNCTION bump_shared();
CREATE TRIGGER users_shared AFTER INSERT OR UPDATE OF username ON users
    FOR EACH STATEMENT EXECUTE FUNCTION bump_shared();
