-- Files taken out of a memory image at an analyst's request (ADR 0034): the
-- executable of a process, the regions malfind reports in it, or the files
-- it maps. The files themselves are in the directory of the collection,
-- under memory-extracts/<token>, outside what the analysis engines read. The
-- token names the directory because the number changes when the collection
-- moves to another case.
CREATE TABLE memory_extracts (
    id                bigserial PRIMARY KEY,
    collection_id     bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    token             text NOT NULL,
    image             text NOT NULL,   -- memory image, relative to the files of the collection
    os                text NOT NULL,
    kind              text NOT NULL,   -- exe, injected, files
    pid               bigint NOT NULL,
    process           text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'queued',  -- queued, running, done, failed
    error             text NOT NULL DEFAULT '',
    files             jsonb NOT NULL DEFAULT '[]',     -- [{name, size, sha256}]
    requested_by      bigint,
    requested_by_name text NOT NULL DEFAULT '',
    requested_at      timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz
);
CREATE INDEX memory_extracts_collection ON memory_extracts(collection_id, id DESC);

-- No extraction is added to a collection being deleted or moved: its files
-- would be written while the directory is erased or renamed.
CREATE TRIGGER memory_extracts_collection_open BEFORE INSERT ON memory_extracts
    FOR EACH ROW EXECUTE FUNCTION refuse_deleting_collection();
