-- Project memberships and project-scoped invitations.
--
-- A user can hold a membership in many projects, and multiple users can be
-- project admins of one project. Members always have view; update/add/delete
-- are chosen when the invitation is created. Project admins have all four.
-- Invitation codes are stored only as SHA-256 hashes and are single-use.

CREATE TABLE project_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('project_admin', 'member')),
    can_view BOOLEAN NOT NULL DEFAULT true,
    can_update BOOLEAN NOT NULL DEFAULT false,
    can_add BOOLEAN NOT NULL DEFAULT false,
    can_delete BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT project_members_unique UNIQUE (project_id, user_id),
    CONSTRAINT project_members_permissions_check CHECK (
        (role = 'project_admin' AND can_view AND can_update AND can_add AND can_delete)
        OR (role = 'member' AND can_view)
    )
);

CREATE INDEX project_members_user_idx ON project_members (user_id);
CREATE INDEX project_members_project_role_idx ON project_members (project_id, role);

CREATE TABLE project_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('project_admin', 'member')),
    can_view BOOLEAN NOT NULL DEFAULT true,
    can_update BOOLEAN NOT NULL DEFAULT false,
    can_add BOOLEAN NOT NULL DEFAULT false,
    can_delete BOOLEAN NOT NULL DEFAULT false,
    code TEXT NOT NULL,
    code_expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT project_invitations_code_key UNIQUE (code),
    CONSTRAINT project_invitations_code_hash_check CHECK (code ~ '^[0-9a-f]{64}$'),
    CONSTRAINT project_invitations_permissions_check CHECK (
        (role = 'project_admin' AND can_view AND can_update AND can_add AND can_delete)
        OR (role = 'member' AND can_view)
    )
);

CREATE UNIQUE INDEX project_invitations_pending_key
    ON project_invitations (project_id, email)
    WHERE used_at IS NULL;

CREATE INDEX project_invitations_email_idx ON project_invitations (email);

COMMENT ON TABLE project_members IS 'Project membership roles and per-member permissions (view/update/add/delete).';
COMMENT ON TABLE project_invitations IS 'Single-use project invitation codes (SHA-256 hashes) bound to a project, role, and member permissions.';