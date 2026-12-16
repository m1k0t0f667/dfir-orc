-- Roles are sets of permissions (ADR 0023). The permissions are fixed in the
-- code; the built-in roles are rewritten at each startup, and cannot be
-- edited: administrators copy them to make their own.
CREATE TABLE roles (
    name            text PRIMARY KEY,
    label           text NOT NULL UNIQUE,
    description     text NOT NULL DEFAULT '',
    builtin         boolean NOT NULL DEFAULT false,
    all_permissions boolean NOT NULL DEFAULT false,
    permissions     text[] NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

INSERT INTO roles (name, label, builtin) VALUES
    ('viewer', 'Lecteur', true),
    ('analyst', 'Analyste', true),
    ('admin', 'Administrateur', true);

-- A role in use cannot be deleted.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_fkey FOREIGN KEY (role) REFERENCES roles(name) ON DELETE RESTRICT;
