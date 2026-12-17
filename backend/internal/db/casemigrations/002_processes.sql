-- Process trees rebuilt by the "processes" engine (ADR 0027). node and
-- parent_node number the processes within one run.
CREATE TABLE processes (
    id            bigserial PRIMARY KEY,
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    run_id        bigint NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    node          integer NOT NULL,
    parent_node   integer,
    host          text NOT NULL DEFAULT '',
    pid           bigint NOT NULL DEFAULT 0,
    ppid          bigint NOT NULL DEFAULT 0,
    guid          text NOT NULL DEFAULT '',
    image         text NOT NULL DEFAULT '',
    name          text NOT NULL DEFAULT '',
    command_line  text NOT NULL DEFAULT '',
    user_name     text NOT NULL DEFAULT '',
    logon_id      text NOT NULL DEFAULT '',
    integrity     text NOT NULL DEFAULT '',
    hashes        text NOT NULL DEFAULT '',
    cwd           text NOT NULL DEFAULT '',
    started_at    timestamptz,
    ended_at      timestamptz,
    sources       text[] NOT NULL DEFAULT '{}',
    flags         text[] NOT NULL DEFAULT '{}',
    refs          text[] NOT NULL DEFAULT '{}',
    children      integer NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX processes_run_node ON processes(run_id, node);
CREATE INDEX processes_run_parent ON processes(run_id, parent_node);
CREATE INDEX processes_coll_start ON processes(collection_id, started_at);
CREATE INDEX processes_coll_flagged ON processes(collection_id) WHERE flags <> '{}';
CREATE INDEX processes_search_trgm ON processes USING gin ((image || ' ' || command_line) gin_trgm_ops);
