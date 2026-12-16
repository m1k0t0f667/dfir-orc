-- API tokens (ADR 0025): for the MCP client and scripts, which cannot sign
-- in through the identity provider. Only a hash is kept. A token acts as its
-- account, limited to the permissions of role when set; it stops with the
-- account (disabled, deleted) and at expires_at.
CREATE TABLE api_tokens (
    id           bigserial PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         text NOT NULL,
    -- first characters, to recognise the token in lists and logs
    prefix       text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    -- a deleted role revokes the tokens it limits: never more rights
    role         text REFERENCES roles(name) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);
