ALTER TABLE project_environments
    ADD COLUMN client_encrypted BOOLEAN NOT NULL DEFAULT false;
