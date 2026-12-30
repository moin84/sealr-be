package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"sealr/internal/config"
	"sealr/internal/logging"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/user"
	"sealr/internal/redact"
	"sealr/internal/storage"
)

func runMigrate(args []string) error {
	cfg, err := config.LoadForCLI()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if err := applyDatabaseFlag(args, &cfg); err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return fmt.Errorf("DATABASE_URL or DATABASE_URL_FILE is required (or pass --database-url)")
	}
	logger := logging.New(cfg.LogLevel, cfg.LogFormat)

	ctx := context.Background()
	bundle, err := openStorage(ctx, cfg, logger)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	defer bundle.Close()

	if err := bundle.Migrate(ctx); err != nil {
		return err
	}
	if err := bundle.Verify(ctx); err != nil {
		return fmt.Errorf("verify database: %w", err)
	}
	logger.Info("database migrations applied and verified")
	return nil
}

func runVerify(args []string) error {
	cfg, err := config.LoadForCLI()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if err := applyDatabaseFlag(args, &cfg); err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return fmt.Errorf("DATABASE_URL or DATABASE_URL_FILE is required (or pass --database-url)")
	}
	logger := logging.New(cfg.LogLevel, cfg.LogFormat)

	ctx := context.Background()
	bundle, err := openStorage(ctx, cfg, logger)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	defer bundle.Close()

	if err := bundle.Verify(ctx); err != nil {
		return fmt.Errorf("verify database: %w", err)
	}
	logger.Info("database verified")
	return nil
}

func runSchema(args []string) error {
	cfg, err := config.LoadForCLI()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if err := applyDatabaseFlag(args, &cfg); err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return fmt.Errorf("DATABASE_URL or DATABASE_URL_FILE is required (or pass --database-url)")
	}
	logger := logging.New(cfg.LogLevel, cfg.LogFormat)

	ctx := context.Background()
	bundle, err := openStorage(ctx, cfg, logger)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	defer bundle.Close()

	if err := bundle.Verify(ctx); err != nil {
		return fmt.Errorf("verify database: %w", err)
	}
	report, err := bundle.Schema(ctx)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	printSchema(report)
	return nil
}

func runConfig() error {
	cfg, err := config.LoadForCLI()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}

	databaseURL := "<unset>"
	if cfg.DatabaseURL != "" {
		databaseURL = redact.DSN(cfg.DatabaseURL)
	}
	fileDSN := "<unset>"
	if path := os.Getenv("DATABASE_URL_FILE"); path != "" {
		fileDSN = path
	}

	fmt.Printf("app_env: %s\n", cfg.Environment)
	fmt.Printf("server_addr: %s\n", cfg.Addr)
	fmt.Printf("database_backend: postgres\n")
	fmt.Printf("database_url: %s\n", databaseURL)
	fmt.Printf("database_url_file: %s\n", fileDSN)
	fmt.Printf("cookie_secure: %t\n", cfg.CookieSecure)
	fmt.Printf("session_ttl: %s\n", cfg.SessionTTL)
	fmt.Printf("allowed_origins: %s\n", strings.Join(cfg.AllowedOrigins, ", "))
	fmt.Printf("bcrypt_cost: %d\n", cfg.BcryptCost)
	fmt.Printf("auto_migrate: %t\n", cfg.AutoMigrate)
	fmt.Printf("log_level: %s\n", cfg.LogLevel)
	fmt.Printf("log_format: %s\n", cfg.LogFormat)
	fmt.Printf("shutdown_timeout: %s\n", cfg.ShutdownTimeout)
	fmt.Printf("super_user_code_set: %t\n", cfg.SuperUserCode != "")
	fmt.Printf("secret_encryption_key_set: %t\n", len(cfg.SecretEncryptionKey) != 0)
	fmt.Printf("frontend_url: %s\n", cfg.FrontendURL)
	fmt.Printf("invitation_ttl: %s\n", cfg.InvitationTTL)
	return nil
}

func applyDatabaseFlag(args []string, cfg *config.Config) error {
	fs := flag.NewFlagSet("database", flag.ContinueOnError)
	dsn := fs.String("database-url", "", "PostgreSQL DSN (overrides DATABASE_URL/DATABASE_URL_FILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*dsn) != "" {
		cfg.DatabaseURL = *dsn
	}
	return nil
}

func printSchema(report storage.SchemaReport) {
	fmt.Printf("database: %s\n\n", report.Database)
	fmt.Printf("TABLE\tCOLUMN\tTYPE\tNULLABLE\tDEFAULT\n")
	current := ""
	for _, column := range report.Columns {
		if column.Table != current {
			if current != "" {
				fmt.Println()
			}
			current = column.Table
			fmt.Printf("[%s]\n", current)
		}
		fmt.Printf("%s\t%s\t%s\t%t\t%s\n", column.Table, column.Name, column.DataType, column.Nullable, column.Default)
	}

	fmt.Println("\nINDEXES")
	writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "TABLE\tINDEX\tDEFINITION")
	for _, index := range report.Indexes {
		fmt.Fprintf(writer, "%s\t%s\t%s\n", index.Table, index.Name, index.Definition)
	}
	_ = writer.Flush()
}

func runPasswordRecoveryCode(args []string) error {
	fs := flag.NewFlagSet("password-recovery-code", flag.ContinueOnError)
	email := fs.String("email", "", "email of the active account")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if user.ValidateEmail(*email) != nil || fs.NArg() != 0 {
		return errors.New("usage: api password-recovery-code --email <account-email>")
	}
	cfg, err := config.LoadForCLI()
	if err != nil {
		return err
	}
	ctx := context.Background()
	logger := logging.New(cfg.LogLevel, cfg.LogFormat)
	bundle, err := openStorage(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer bundle.Close()
	if err := bundle.Verify(ctx); err != nil {
		return err
	}
	service := auth.NewPasswordService(bundle.Users, bundle.Passwords, auth.NewBcryptHasher(cfg.BcryptCost))
	result, err := service.IssueRecoveryCode(ctx, *email)
	if errors.Is(err, user.ErrUserNotFound) || errors.Is(err, auth.ErrInvalidCredentials) {
		return errors.New("an active account is required")
	}
	if err != nil {
		return errors.New("could not issue a recovery code")
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
