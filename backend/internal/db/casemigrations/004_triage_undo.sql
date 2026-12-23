-- What the triage was before a change, so that its author can take the change
-- back (ADR 0030). triage_undo has one row per change, triage_undo_rows one
-- per finding fingerprint it touched. created_at is the updated_at the change
-- wrote in finding_triage: a row changed again since is left alone.
CREATE TABLE triage_undo (
    id         bigserial PRIMARY KEY,
    user_id    bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX triage_undo_user ON triage_undo(user_id, id);

-- had_row false: the finding had no triage, undoing removes the row.
CREATE TABLE triage_undo_rows (
    undo_id       bigint NOT NULL REFERENCES triage_undo(id) ON DELETE CASCADE,
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    fingerprint   text NOT NULL,
    had_row       boolean NOT NULL,
    status        text,
    note          text NOT NULL DEFAULT '',
    assignee_id   bigint,
    updated_by    bigint,
    updated_at    timestamptz,
    PRIMARY KEY (undo_id, collection_id, fingerprint)
);
CREATE INDEX triage_undo_rows_collection ON triage_undo_rows(collection_id);
