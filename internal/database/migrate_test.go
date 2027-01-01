package database

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"strings"
	"testing"
)

func TestCheckChecksum(t *testing.T) {
	if err := checkChecksum("20260101000000_test.sql", "same", "same"); err != nil {
		t.Fatalf("matching checksums should pass: %v", err)
	}
	err := checkChecksum("20260101000000_test.sql", "old", "new")
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("mismatched checksums should error, got %v", err)
	}
}

func TestLoadMigrationsChecksChecksumAndOrder(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations: %v", err)
	}

	wantVersions := []string{
		"20261225172000_initial_schema.sql",
		"20261225183000_projects.sql",
		"20261225190000_project_memberships.sql",
		"20261227130000_project_details.sql",
		"20261228120000_project_secrets.sql",
		"20261228130000_secret_encryption_check.sql",
		"20261228140000_workspace_invitations.sql",
		"20261228150000_secret_history.sql",
		"20261229120000_password_recovery.sql",
		"20261231120000_client_encrypted_environments.sql",
		"20261231123000_client_encryption_key_fingerprints.sql",
		"20261231130000_managed_secret_devices.sql",
		"20270101130000_environment_write_permissions.sql",
	}
	if len(migrations) != len(wantVersions) {
		t.Fatalf("loaded %d migrations, want %d", len(migrations), len(wantVersions))
	}
	for i, want := range wantVersions {
		if migrations[i].version != want {
			t.Fatalf("migration %d version = %q, want %q", i, migrations[i].version, want)
		}
		content, err := fs.ReadFile(migrationsFS, "migrations/"+want)
		if err != nil {
			t.Fatalf("read embedded migration %s: %v", want, err)
		}
		sum := sha256.Sum256(content)
		if migrations[i].checksum != hex.EncodeToString(sum[:]) {
			t.Fatalf("migration %s checksum mismatch", want)
		}
	}

	baseline := migrations[0].sql
	for _, want := range []string{
		"CREATE TABLE users",
		"CREATE TABLE sessions",
		"code_expires_at",
		"code_used_at",
		"users_code_key",
		"status IN ('pending', 'active', 'inactive')",
		"role IN ('user', 'super_admin')",
		"users_email_lower_key",
	} {
		if !strings.Contains(baseline, want) {
			t.Fatalf("baseline migration does not contain %q", want)
		}
	}
	if strings.Contains(baseline, "super_user_codes") {
		t.Fatal("baseline migration still contains the removed super_user_codes table")
	}

	projectsMigration := migrations[1].sql
	for _, want := range []string{
		"CREATE TABLE projects",
		"projects_status_check",
		"projects_name_length_check",
		"projects_slug_format_check",
		"projects_slug_key",
		"status IN ('active', 'inactive')",
	} {
		if !strings.Contains(projectsMigration, want) {
			t.Fatalf("projects migration does not contain %q", want)
		}
	}

	memberships := migrations[2].sql
	for _, want := range []string{
		"CREATE TABLE project_members",
		"CREATE TABLE project_invitations",
		"project_members_unique",
		"project_members_permissions_check",
		"project_invitations_code_key",
		"project_invitations_pending_key",
		"role IN ('project_admin', 'member')",
		"used_at IS NULL",
	} {
		if !strings.Contains(memberships, want) {
			t.Fatalf("memberships migration does not contain %q", want)
		}
	}
}
