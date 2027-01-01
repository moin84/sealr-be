ALTER TABLE project_environment_members
    ADD COLUMN can_update BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN can_delete BOOLEAN NOT NULL DEFAULT false;

-- Preserve the effective legacy permissions. Previously a write needed
-- both the project and environment Add flags.
UPDATE project_environment_members g
SET can_add = g.can_add AND m.can_add AND m.can_view,
    can_update = g.can_add AND m.can_add AND m.can_view,
    can_delete = g.can_add AND m.can_add AND m.can_view
FROM project_members m
WHERE m.project_id = g.project_id AND m.user_id = g.user_id;
