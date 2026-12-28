package database

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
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
