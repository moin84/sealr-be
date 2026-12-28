package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/modules/superuser"
)

func ensureSuperUser(ctx context.Context, cfg config.Config, application *app.Application, logger *slog.Logger) error {
	if err := application.SuperUser.Ensure(ctx); err != nil {
		if errors.Is(err, superuser.ErrNotConfigured) && cfg.Environment != "production" {
			logger.Warn("super user signup unavailable; set SUPER_USER_CODE to create the first super admin", "error", err)
			return nil
		}
		return fmt.Errorf("super user setup: %w", err)
	}
	logger.Info("super user setup ensured")
	return nil
}
