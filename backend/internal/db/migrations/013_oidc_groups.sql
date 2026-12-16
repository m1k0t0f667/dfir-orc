-- Groups of the identity provider decide who signs in and with which role on
-- the platform (ADR 0024). value is what the claim carries: the object id
-- of an Entra ID group, or the value of an application role. The first
-- matching row, by position, gives the role.
CREATE TABLE oidc_group_roles (
    id         bigserial PRIMARY KEY,
    value      text NOT NULL UNIQUE,
    label      text NOT NULL DEFAULT '',
    role       text NOT NULL REFERENCES roles(name) ON DELETE RESTRICT,
    position   int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Groups seen at the last sign-in, to help map them.
ALTER TABLE user_identities ADD COLUMN groups text[] NOT NULL DEFAULT '{}';

-- Account names differ by more than their case: they show in the logs.
-- Existing names that only differ by case are left as they are (logged):
-- the application refuses new ones anyway.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users GROUP BY lower(username) HAVING count(*) > 1) THEN
        RAISE WARNING 'account names differing only by case: unique index on lower(username) not created';
    ELSE
        CREATE UNIQUE INDEX users_username_lower ON users (lower(username));
    END IF;
END $$;
