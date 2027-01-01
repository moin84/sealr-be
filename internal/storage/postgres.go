package storage

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/database"
	authrepo "sealr/internal/modules/auth/repositories"
	projectrepo "sealr/internal/modules/project/repositories"
	secretrepo "sealr/internal/modules/secret/repositories"
	superuserrepo "sealr/internal/modules/superuser/repositories"
	userrepo "sealr/internal/modules/user/repositories"
)

func openPostgres(ctx context.Context, cfg Config) (*Bundle, error) {
	pool, err := database.Connect(ctx, cfg.DataSource)
	if err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	sessions := authrepo.NewSessionRepository(pool)
	users := userrepo.NewUserRepository(pool)
	return &Bundle{
		Users:     users,
		Workspace: users,
		Projects:  projectrepo.NewRepository(pool),
		Secrets:   secretrepo.NewRepository(pool),
		Members:   projectrepo.NewAccessRepository(pool),
		Sessions:  sessions,
		Passwords: sessions,
		SuperUser: superuserrepo.NewStore(pool),
		Ping:      pool.Ping,
		Migrate:   func(ctx context.Context) error { return database.Migrate(ctx, pool, logger) },
		Verify:    func(ctx context.Context) error { return verifyPool(ctx, pool) },
		Schema:    func(ctx context.Context) (SchemaReport, error) { return loadSchema(ctx, pool) },
		Close:     pool.Close,
	}, nil
}

func verifyPool(ctx context.Context, pool *pgxpool.Pool) error {
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}

	var ok bool
	if err := pool.QueryRow(ctx, `
		SELECT to_regclass('public.users') IS NOT NULL
			AND to_regclass('public.sessions') IS NOT NULL
			AND to_regclass('public.password_recovery_codes') IS NOT NULL
			AND to_regclass('public.projects') IS NOT NULL
			AND to_regclass('public.project_members') IS NOT NULL
			AND to_regclass('public.project_invitations') IS NULL
			AND to_regclass('public.legacy_project_invitations') IS NOT NULL
			AND to_regclass('public.project_environments') IS NOT NULL
			AND to_regclass('public.project_environment_members') IS NOT NULL
			AND to_regclass('public.project_secrets') IS NOT NULL
			AND to_regclass('public.project_secret_history') IS NOT NULL
			AND to_regclass('public.project_secret_authorities') IS NOT NULL
			AND to_regclass('public.project_secret_devices') IS NOT NULL
			AND to_regclass('public.project_secret_device_packages') IS NOT NULL
			AND to_regclass('public.project_secret_read_nonces') IS NOT NULL
			AND to_regclass('public.secret_encryption_check') IS NOT NULL
			AND to_regclass('public.schema_migrations') IS NOT NULL`).Scan(&ok); err != nil {
		return fmt.Errorf("inspect database schema: %w", err)
	}
	if !ok {
		return fmt.Errorf("database schema is missing or incomplete; run migrations")
	}

	var migrations int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migrations); err != nil {
		return fmt.Errorf("read migration ledger: %w", err)
	}
	if migrations == 0 {
		return fmt.Errorf("migration ledger is empty; run migrations")
	}
	return nil
}
