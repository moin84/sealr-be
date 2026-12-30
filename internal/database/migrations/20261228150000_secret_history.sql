CREATE TABLE project_secret_history (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    actor_id UUID NOT NULL,
    actor_name TEXT NOT NULL,
    actor_email TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    previous_key TEXT,
    previous_ciphertext BYTEA CHECK (octet_length(previous_ciphertext) BETWEEN 28 AND 65564),
    current_key TEXT,
    current_ciphertext BYTEA CHECK (octet_length(current_ciphertext) BETWEEN 28 AND 65564),
    FOREIGN KEY (project_id, environment_id) REFERENCES project_environments (project_id, id) ON DELETE CASCADE,
    CHECK ((previous_key IS NULL) = (action = 'create')),
    CHECK ((previous_ciphertext IS NULL) = (previous_key IS NULL)),
    CHECK ((current_key IS NULL) = (action = 'delete')),
    CHECK ((current_ciphertext IS NULL) = (current_key IS NULL))
);

CREATE INDEX project_secret_history_environment_idx
    ON project_secret_history (project_id, environment_id, id DESC);

CREATE INDEX project_secret_history_secret_idx
    ON project_secret_history (project_id, environment_id, secret_id, id DESC);
