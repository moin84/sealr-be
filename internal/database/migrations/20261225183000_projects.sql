-- Projects: super-admin-owned workspaces with a unique URL-safe slug and a
-- simple active/inactive lifecycle. Slugs are immutable once created.

CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CONSTRAINT projects_status_check CHECK (status IN ('active', 'inactive')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT projects_name_length_check CHECK (char_length(name) BETWEEN 1 AND 100),
    CONSTRAINT projects_slug_format_check CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT projects_slug_key UNIQUE (slug)
);

COMMENT ON COLUMN projects.name IS 'Project display name; required and trimmed before storage.';
COMMENT ON COLUMN projects.slug IS 'Immutable URL-safe slug derived from the name (for example project-one).';
COMMENT ON COLUMN projects.status IS 'Project lifecycle: active or inactive.';