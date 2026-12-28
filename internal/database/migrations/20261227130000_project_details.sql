ALTER TABLE projects
    ADD COLUMN description TEXT NOT NULL DEFAULT ''
        CONSTRAINT projects_description_length_check CHECK (char_length(description) <= 500),
    DROP CONSTRAINT projects_status_check,
    ADD CONSTRAINT projects_status_check CHECK (status IN ('active', 'draft', 'archived', 'inactive'));

COMMENT ON COLUMN projects.status IS 'Project lifecycle label. Access is determined by role and membership.';
COMMENT ON COLUMN projects.slug IS 'Unique slug derived from the project name and regenerated on rename.';
