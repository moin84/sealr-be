package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"sealr/internal/config"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/invite"
	"sealr/internal/modules/project"
	"sealr/internal/modules/signup"
	"sealr/internal/modules/superuser"
	"sealr/internal/storage"
)

// Application is the composition root output: fully wired module use cases
// and their dependencies. It depends on the storage bundle, not on PostgreSQL
// or the concrete adapters, so a replacement connection can be composed
// independently.
type Application struct {
	Auth      *auth.AuthService
	SuperUser *superuser.Service
	Invite    *invite.Service
	Project   *project.Service
	Signup    *signup.Service
	bundle    *storage.Bundle
}

// New builds the auth and super-user services. Wire new capabilities here and
// keep business packages free of transport/composition concerns.
func New(cfg config.Config, bundle *storage.Bundle, logger *slog.Logger) (*Application, error) {
	if bundle == nil || bundle.Users == nil || bundle.Projects == nil || bundle.Members == nil || bundle.Invitations == nil || bundle.Sessions == nil || bundle.SuperUser == nil || bundle.Ping == nil {
		return nil, errors.New("storage bundle with users, projects, memberships, invitations, sessions, super-user, and ping is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	hasher := auth.NewBcryptHasher(cfg.BcryptCost)
	authService, err := auth.NewAuthService(bundle.Users, bundle.Sessions, hasher, cfg.SessionTTL)
	if err != nil {
		return nil, fmt.Errorf("build auth service: %w", err)
	}
	superUserService, err := superuser.NewService(bundle.SuperUser, hasher, cfg.SuperUserCode, logger)
	if err != nil {
		return nil, fmt.Errorf("build super-user service: %w", err)
	}
	inviteService, err := invite.NewService(bundle.Users, hasher, cfg.FrontendURL)
	if err != nil {
		return nil, fmt.Errorf("build invite service: %w", err)
	}
	projectService, err := project.NewService(project.Dependencies{
		Projects:    bundle.Projects,
		Memberships: bundle.Members,
		Invitations: bundle.Invitations,
		Users:       bundle.Users,
		Hasher:      hasher,
		FrontendURL: cfg.FrontendURL,
	})
	if err != nil {
		return nil, fmt.Errorf("build project service: %w", err)
	}
	signupService, err := signup.NewService(superUserService, inviteService, projectService)
	if err != nil {
		return nil, fmt.Errorf("build signup service: %w", err)
	}

	return &Application{
		Auth:      authService,
		SuperUser: superUserService,
		Invite:    inviteService,
		Project:   projectService,
		Signup:    signupService,
		bundle:    bundle,
	}, nil
}

// Ping verifies the database is reachable for readiness probes.
func (a *Application) Ping(ctx context.Context) error {
	return a.bundle.Ping(ctx)
}
