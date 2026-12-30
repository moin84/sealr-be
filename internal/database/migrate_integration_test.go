package database

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestMigrateIsIdempotent verifies the migration ledger against a real
// PostgreSQL instance. Run it with:
//
//	DATABASE_URL=... SEALR_RUN_INTEGRATION=1 go test ./internal/database -run TestMigrateIsIdempotent
//
// It applies migrations, records the ledger, runs the migration command again,
// and asserts that no already-applied migration is re-executed.
func TestMigrateIsIdempotent(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: skip with -short")
	}
	if os.Getenv("SEALR_RUN_INTEGRATION") != "1" {
		t.Skip("set SEALR_RUN_INTEGRATION=1 and DATABASE_URL to run against PostgreSQL")
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL is not set")
	}

	ctx := context.Background()
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect database: %v", err)
	}
	defer pool.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := Migrate(ctx, pool, logger); err != nil {
		t.Fatalf("first migration run: %v", err)
	}

	var before int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&before); err != nil {
		t.Fatalf("read migration ledger: %v", err)
	}
	if before == 0 {
		t.Fatal("migration ledger is empty after migration")
	}

	if err := Migrate(ctx, pool, logger); err != nil {
		t.Fatalf("second migration run: %v", err)
	}

	var after int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&after); err != nil {
		t.Fatalf("read migration ledger: %v", err)
	}
	if after != before {
		t.Fatalf("ledger changed on re-run: %d -> %d rows; only pending migrations should run", before, after)
	}
}

func TestWorkspaceMigrationPreservesLegacyData(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if testing.Short() || os.Getenv("SEALR_RUN_INTEGRATION") != "1" || dsn == "" {
		t.Skip("requires integration PostgreSQL")
	}
	ctx := context.Background()
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	schema := pgx.Identifier{"sealr_upgrade_" + uuid.NewString()}.Sanitize()
	exec := func(sql string) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	exec("SET LOCAL search_path = " + schema)
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}

	const version = "20261228140000_workspace_invitations.sql"
	var upgrade string
	for _, item := range migrations {
		if item.version == version {
			upgrade = item.sql
			break
		}
		exec(item.sql)
	}
	if upgrade == "" {
		t.Fatal("workspace invitation migration was not embedded")
	}

	exec(`
		INSERT INTO users (email, name, password, code)
		VALUES ('joined@example.com', 'Joined Member', 'fixture', repeat('a', 64));
		INSERT INTO projects (name, slug) VALUES ('Existing project', 'existing-project');
		INSERT INTO project_members (project_id, user_id, role, can_add)
		SELECT p.id, u.id, 'member', true FROM projects p CROSS JOIN users u;
		INSERT INTO project_invitations (project_id, email, role, code, code_expires_at)
		SELECT id, 'invited@example.com', 'member', repeat('b', 64), now() + interval '1 day'
		FROM projects;
	`)
	exec(upgrade)

	var joinedPreserved, invitationArchived, oldTableGone bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM project_members WHERE role = 'member' AND can_add),
		       EXISTS (SELECT 1 FROM legacy_project_invitations WHERE email = 'invited@example.com'),
		       to_regclass('project_invitations') IS NULL
	`).Scan(&joinedPreserved, &invitationArchived, &oldTableGone)
	if err != nil || !joinedPreserved || !invitationArchived || !oldTableGone {
		t.Fatalf("unexpected upgrade state (membership %t, archive %t, retired %t): %v",
			joinedPreserved, invitationArchived, oldTableGone, err)
	}
}
