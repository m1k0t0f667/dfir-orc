-- Verified deletions (ADR 0021). deleting_at locks a case, a collection or a
-- collector: nothing can be added to it from then on.
ALTER TABLE cases ADD COLUMN deleting_at timestamptz;
ALTER TABLE collections ADD COLUMN deleting_at timestamptz;
ALTER TABLE collectors ADD COLUMN deleting_at timestamptz;

-- One row per requested deletion: queue, progress and certificate. It never
-- holds the name of what is deleted, only identifiers and digests.
CREATE TABLE deletions (
    id                bigserial PRIMARY KEY,
    kind              text NOT NULL CHECK (kind IN ('case', 'collection', 'collector')),
    target_id         bigint NOT NULL,
    collection_ids    bigint[] NOT NULL DEFAULT '{}',
    collector_ids     bigint[] NOT NULL DEFAULT '{}',
    status            text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    step              text NOT NULL DEFAULT '',
    error             text NOT NULL DEFAULT '',
    report            jsonb NOT NULL DEFAULT '{}',
    requested_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    requested_by_name text NOT NULL DEFAULT '',
    requested_at      timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz
);
CREATE INDEX deletions_status ON deletions(status, id);

-- FOR SHARE waits for a deletion request being committed, and makes that
-- request wait for the insertion: one always sees the other.
CREATE FUNCTION refuse_deleting_case() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d timestamptz;
BEGIN
    IF NEW.case_id IS NOT NULL THEN
        SELECT deleting_at INTO d FROM cases WHERE id = NEW.case_id FOR SHARE;
        IF d IS NOT NULL THEN
            RAISE EXCEPTION 'dossier en cours de suppression' USING ERRCODE = 'DL001';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER collections_case_open BEFORE INSERT OR UPDATE OF case_id ON collections
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_case();
CREATE TRIGGER collectors_case_open BEFORE INSERT OR UPDATE OF case_id ON collectors
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_case();

CREATE FUNCTION refuse_deleting_collection() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d timestamptz;
BEGIN
    SELECT deleting_at INTO d FROM collections WHERE id = NEW.collection_id FOR SHARE;
    IF d IS NOT NULL THEN
        RAISE EXCEPTION 'collecte en cours de suppression' USING ERRCODE = 'DL001';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER analysis_runs_collection_open BEFORE INSERT ON analysis_runs
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_collection();
