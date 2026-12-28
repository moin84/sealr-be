-- Consolidated baseline: users (with invitation/bootstrap code tracking),
-- sessions, and the migration ledger. There is no separate super-user code
-- table; every pending/active account carries the SHA-256 hash of the code
-- that created it, plus expiry/used timestamps.

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    name TEXT NOT NULL,
    password TEXT NOT NULL,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CONSTRAINT users_status_check CHECK (status IN ('pending', 'active', 'inactive')),
    role TEXT NOT NULL DEFAULT 'user'
        CONSTRAINT users_role_check CHECK (role IN ('user', 'super_admin')),
    code_expires_at TIMESTAMPTZ,
    code_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Emails are normalized to lowercase by the application. The expression
-- index also protects against duplicate addresses written outside the app.
CREATE UNIQUE INDEX users_email_lower_key ON users (LOWER(email));

-- Codes are high-entropy and stored only as SHA-256 hashes. The unique index
-- prevents the same invitation/bootstrap hash from being used twice.
CREATE UNIQUE INDEX users_code_key ON users (code);

COMMENT ON COLUMN users.code IS 'SHA-256 hash of the invitation or bootstrap code';
COMMENT ON COLUMN users.code_expires_at IS 'Invitation expiry; NULL for the bootstrap code or accounts without an invitation expiry';
COMMENT ON COLUMN users.code_used_at IS 'Set when the code was redeemed/activated; NULL while pending';
COMMENT ON COLUMN users.status IS 'account status; login requires active';
COMMENT ON COLUMN users.role IS 'Account role: user or super_admin.';

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sessions_user_id_idx ON sessions (user_id);
CREATE INDEX sessions_user_expires_idx ON sessions (user_id, expires_at);
CREATE INDEX sessions_created_at_idx ON sessions (created_at);
CREATE INDEX sessions_expires_at_idx ON sessions (expires_at);