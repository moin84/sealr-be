ALTER TABLE users ADD COLUMN invitation_recovery_used_at TIMESTAMPTZ;

CREATE TABLE password_recovery_codes (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
