-- Sigma rules written or imported by analysts (ADR 0020). Each row holds one
-- YAML file, possibly several documents (correlations). They are merged with
-- the platform rules and the Sigma sources by the web log, Linux log and
-- Chainsaw (EVTX) engines.
CREATE TABLE sigma_rules (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    content     text NOT NULL,
    enabled     boolean NOT NULL DEFAULT true,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
