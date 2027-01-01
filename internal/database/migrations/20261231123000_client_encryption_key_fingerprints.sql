ALTER TABLE project_environments
    ADD COLUMN client_key_fingerprint BYTEA,
    ADD CONSTRAINT project_environments_client_key_fingerprint_check
        CHECK (client_key_fingerprint IS NULL OR
               (client_encrypted AND octet_length(client_key_fingerprint) = 32));
