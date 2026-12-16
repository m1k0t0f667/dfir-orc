-- Members of a case (ADR 0021, step 3; ADR 0023). In a case, the
-- permissions of a case come from the role of the member; the role on the
-- platform only gives the permissions of the platform.
INSERT INTO roles (name, label, builtin) VALUES ('lead', 'Responsable de dossier', true)
    ON CONFLICT (name) DO NOTHING;

CREATE TABLE case_members (
    case_id  bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id  bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role     text NOT NULL REFERENCES roles(name) ON DELETE RESTRICT,
    added_by bigint REFERENCES users(id) ON DELETE SET NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (case_id, user_id)
);
CREATE INDEX case_members_user ON case_members(user_id);

-- Nobody loses access: every account joins every case with its role.
INSERT INTO case_members (case_id, user_id, role)
    SELECT c.id, u.id, u.role FROM cases c CROSS JOIN users u;

-- The collection passwords now follow library.write (profiles) and
-- collectors.write (collectors): who can export or download them.
UPDATE roles SET permissions = array_remove(permissions, 'secrets.read') WHERE 'secrets.read' = ANY(permissions);
