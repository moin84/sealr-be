CREATE TABLE project_environments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, id),
    CONSTRAINT project_environments_name_key UNIQUE (project_id, name)
);

CREATE TABLE project_environment_members (
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    user_id UUID NOT NULL,
    can_add BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (project_id, environment_id, user_id),
    FOREIGN KEY (project_id, environment_id) REFERENCES project_environments (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, user_id) REFERENCES project_members (project_id, user_id) ON DELETE CASCADE
);

CREATE INDEX project_environment_members_user_idx ON project_environment_members (project_id, user_id);

CREATE TABLE project_secrets (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    key TEXT NOT NULL CHECK (key ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 28 AND 65564),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id, environment_id) REFERENCES project_environments (project_id, id) ON DELETE CASCADE,
    CONSTRAINT project_secrets_key_unique UNIQUE (project_id, environment_id, key)
);
