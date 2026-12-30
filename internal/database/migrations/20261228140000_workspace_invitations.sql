-- Retire project-scoped codes. Keep historical rows for operators and preserve
-- every membership already redeemed into project_members.
ALTER TABLE project_invitations RENAME TO legacy_project_invitations;

COMMENT ON TABLE legacy_project_invitations IS 'Retired project invitation records. The API never redeems these codes.';

COMMENT ON TABLE project_members IS 'Project assignments for invited or active workspace users. Access requires an active account.';
