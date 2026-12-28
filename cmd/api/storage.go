package main

import (
	"context"
	"log/slog"

	"sealr/internal/config"
	"sealr/internal/storage"
)

func openStorage(ctx context.Context, cfg config.Config, logger *slog.Logger) (*storage.Bundle, error) {
	bundle, err := storage.Open(ctx, storage.Config{
		DataSource: cfg.DatabaseURL,
		Logger:     logger,
	})
	if err != nil {
		return nil, err
	}
	return bundle, nil
}
