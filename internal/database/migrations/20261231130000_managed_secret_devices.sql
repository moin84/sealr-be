ALTER TABLE project_environments
    ADD COLUMN managed_keys BOOLEAN NOT NULL DEFAULT false,
    ADD CONSTRAINT project_environments_managed_keys_check CHECK (NOT managed_keys OR client_encrypted);

CREATE TABLE project_secret_authorities (
    project_id UUID PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    signing_key BYTEA NOT NULL CHECK (octet_length(signing_key) = 32)
);

CREATE TABLE project_secret_devices (
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    recipient TEXT NOT NULL CHECK (length(recipient) BETWEEN 1 AND 128),
    signing_key BYTEA NOT NULL CHECK (octet_length(signing_key) = 32),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (project_id, id)
);

CREATE INDEX project_secret_devices_owner ON project_secret_devices (project_id, user_id);

CREATE TABLE project_secret_device_packages (
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    device_id UUID NOT NULL,
    delivery JSONB NOT NULL,
    PRIMARY KEY (project_id, environment_id, device_id),
    FOREIGN KEY (project_id, environment_id) REFERENCES project_environments (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, device_id) REFERENCES project_secret_devices (project_id, id) ON DELETE CASCADE
);

ALTER TABLE project_secrets ADD COLUMN revision UUID;
ALTER TABLE project_secret_history
    ADD COLUMN operation_id UUID UNIQUE,
    ADD COLUMN device_proof JSONB,
    ADD CONSTRAINT project_secret_history_proof_check
        CHECK ((operation_id IS NULL) = (device_proof IS NULL));

CREATE TABLE project_secret_read_nonces (
    id UUID PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX project_secret_read_nonces_expires ON project_secret_read_nonces (expires_at);
