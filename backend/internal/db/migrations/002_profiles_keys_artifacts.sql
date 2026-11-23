-- Reusable collector configurations ("profiles"), e.g. "APHP triage".
CREATE TABLE collector_profiles (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    tool        text NOT NULL DEFAULT 'velociraptor' CHECK (tool IN ('velociraptor', 'orc')),
    options     jsonb NOT NULL DEFAULT '{}',
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- X.509 certificates used to seal collections. The private key is optional:
-- when present, sealed collections are decrypted automatically on import.
CREATE TABLE encryption_keys (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    certificate text NOT NULL,
    private_key text NOT NULL DEFAULT '',
    fingerprint text NOT NULL,
    subject     text NOT NULL DEFAULT '',
    not_after   timestamptz,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Velociraptor artifact definitions maintained in the platform.
CREATE TABLE custom_artifacts (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    definition  text NOT NULL,
    enabled     boolean NOT NULL DEFAULT true,
    created_by  bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
