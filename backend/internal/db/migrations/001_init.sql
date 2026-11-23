CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
    id            bigserial PRIMARY KEY,
    username      text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    disabled      boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz
);

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expires ON sessions(expires_at);

CREATE TABLE cases (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Updatable content: tool binaries, detection rules, collection definitions.
CREATE TABLE sources (
    id              text PRIMARY KEY,
    name            text NOT NULL,
    description     text NOT NULL DEFAULT '',
    category        text NOT NULL,
    role            text NOT NULL,
    spec            jsonb NOT NULL,
    builtin         boolean NOT NULL DEFAULT false,
    enabled         boolean NOT NULL DEFAULT true,
    auto_update     boolean NOT NULL DEFAULT true,
    pinned_version  text NOT NULL DEFAULT '',
    current_version text NOT NULL DEFAULT '',
    latest_version  text NOT NULL DEFAULT '',
    last_checked_at timestamptz,
    last_updated_at timestamptz,
    last_error      text NOT NULL DEFAULT ''
);

CREATE TABLE source_versions (
    source_id    text NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    version      text NOT NULL,
    dir          text NOT NULL,
    size         bigint NOT NULL DEFAULT 0,
    installed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, version)
);

CREATE TABLE collectors (
    id            bigserial PRIMARY KEY,
    case_id       bigint REFERENCES cases(id) ON DELETE SET NULL,
    name          text NOT NULL,
    tool          text NOT NULL CHECK (tool IN ('velociraptor', 'orc')),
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
    created_by    bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    built_at      timestamptz
);

CREATE TABLE collections (
    id                bigserial PRIMARY KEY,
    case_id           bigint REFERENCES cases(id) ON DELETE SET NULL,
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
    uploaded_by       bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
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
    created_by      bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    finished_at     timestamptz
);
CREATE INDEX analysis_runs_coll ON analysis_runs(collection_id, engine, id DESC);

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
    data          jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX findings_coll ON findings(collection_id, severity, ts);
CREATE INDEX findings_run ON findings(run_id);

CREATE TABLE yara_rules (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    content     text NOT NULL,
    enabled     boolean NOT NULL DEFAULT true,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE jobs (
    id          bigserial PRIMARY KEY,
    kind        text NOT NULL,
    payload     jsonb NOT NULL DEFAULT '{}',
    status      text NOT NULL DEFAULT 'queued',
    attempts    int NOT NULL DEFAULT 0,
    error       text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    run_after   timestamptz NOT NULL DEFAULT now(),
    started_at  timestamptz,
    finished_at timestamptz
);
CREATE INDEX jobs_queue ON jobs(status, run_after, id);

CREATE TABLE settings (
    key   text PRIMARY KEY,
    value jsonb NOT NULL
);

CREATE TABLE audit_log (
    id         bigserial PRIMARY KEY,
    user_id    bigint REFERENCES users(id) ON DELETE SET NULL,
    action     text NOT NULL,
    target     text NOT NULL DEFAULT '',
    details    jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
