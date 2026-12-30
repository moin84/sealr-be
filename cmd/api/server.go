package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/logging"
	"sealr/internal/transport/httpapi"
)

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	logger := logging.New(cfg.LogLevel, cfg.LogFormat)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bundle, err := openStorage(ctx, cfg, logger)
	if err != nil {
		logger.Error("storage connection failed", "error", err)
		return fmt.Errorf("open storage: %w", err)
	}
	defer bundle.Close()

	if cfg.AutoMigrate {
		if err := bundle.Migrate(ctx); err != nil {
			logger.Error("migrations failed", "error", err)
			return fmt.Errorf("migrate database: %w", err)
		}
		logger.Info("database migrations applied")
	}
	if err := bundle.Verify(ctx); err != nil {
		logger.Error("database verification failed", "error", err)
		return fmt.Errorf("verify database: %w", err)
	}
	logger.Info("database verified")

	application, err := app.New(cfg, bundle, logger)
	if err != nil {
		return fmt.Errorf("build application: %w", err)
	}
	if err := application.Secrets.VerifyEncryptionKey(ctx); err != nil {
		return fmt.Errorf("verify secret encryption key: %w", err)
	}
	if err := ensureSuperUser(ctx, cfg, application, logger); err != nil {
		return err
	}

	return serve(ctx, cfg, newServer(cfg, application, logger), logger, cfg.ShutdownTimeout)
}

func newServer(cfg config.Config, application *app.Application, logger *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           httpapi.NewRouter(application.Auth, application.Passwords, application.Signup, application.Invite, application.Workspace, application.Project, application.Secrets, application, cfg, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func serve(ctx context.Context, cfg config.Config, server *http.Server, logger *slog.Logger, shutdownTimeout time.Duration) error {
	errCh := make(chan error, 1)
	go func() {
		logger.Info("server starting", "env", cfg.Environment, "addr", cfg.Addr, "backend", "postgres")
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("listen: %w", err)
	case <-ctx.Done():
		logger.Info("shutdown requested")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		logger.Info("server stopped")
		return nil
	}
}
