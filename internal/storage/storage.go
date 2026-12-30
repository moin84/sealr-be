package storage

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"sealr/internal/modules/auth"
	"sealr/internal/modules/project"
	"sealr/internal/modules/secret"
	"sealr/internal/modules/superuser"
	"sealr/internal/modules/user"
)

// Config identifies the PostgreSQL data source. The backend intentionally
// supports PostgreSQL only for RDBMS; the bundle seam keeps the application
// independent of the connection pool and SQL adapters so a replacement
// connection can be opened and validated on its own.
type Config struct {
	DataSource string
	Logger     *slog.Logger
}

// Bundle is the composed persistence surface for the current modules. It is
// the composition seam between the application and the PostgreSQL repository implementations.
type Bundle struct {
	Users     user.Repository
	Workspace user.WorkspaceRepository
	Projects  project.Repository
	Secrets   secret.Repository
	Members   project.MembershipRepository
	Sessions  auth.SessionRepository
	Passwords auth.PasswordRepository
	SuperUser superuser.Store
	Ping      func(context.Context) error
	Migrate   func(context.Context) error
	Verify    func(context.Context) error
	Schema    func(context.Context) (SchemaReport, error)
	Close     func()
}

// Open connects to PostgreSQL and wires the module repositories.
// Callers own the bundle and should invoke Close when finished.
func Open(ctx context.Context, cfg Config) (*Bundle, error) {
	if strings.TrimSpace(cfg.DataSource) == "" {
		return nil, fmt.Errorf("data source is required")
	}
	bundle, err := openPostgres(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open postgres storage: %w", err)
	}
	return bundle, nil
}
