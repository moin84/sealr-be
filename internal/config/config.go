package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. Values come from the environment so the
// same binary runs locally, in Docker, and in production without code changes.
type Config struct {
	Environment         string
	Addr                string
	DatabaseURL         string
	CookieSecure        bool
	SessionTTL          time.Duration
	AllowedOrigins      []string
	AutoMigrate         bool
	LogLevel            string
	LogFormat           string
	BcryptCost          int
	ShutdownTimeout     time.Duration
	SuperUserCode       string
	SecretEncryptionKey []byte
	FrontendURL         string
	InvitationTTL       time.Duration
}

// Load reads and validates configuration from environment variables. It
// requires a data source.
func Load() (Config, error) {
	return loadConfig(true)
}

// LoadForCLI reads configuration without requiring a data source so commands
// can apply an explicit --database-url or DATABASE_URL_FILE first.
func LoadForCLI() (Config, error) {
	return loadConfig(false)
}

func loadConfig(requireDatabaseURL bool) (Config, error) {
	environment := getenv("APP_ENV", "development")
	switch environment {
	case "development", "production", "test":
	default:
		return Config{}, fmt.Errorf("APP_ENV must be one of development, production, test (got %q)", environment)
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		if path := os.Getenv("DATABASE_URL_FILE"); path != "" {
			content, err := os.ReadFile(path)
			if err != nil {
				return Config{}, fmt.Errorf("read DATABASE_URL_FILE: %w", err)
			}
			databaseURL = strings.TrimSpace(string(content))
		}
	}

	cfg := Config{
		Environment:     environment,
		Addr:            getenv("SERVER_ADDR", ":8080"),
		DatabaseURL:     databaseURL,
		CookieSecure:    envBool("COOKIE_SECURE", environment == "production"),
		SessionTTL:      envDuration("SESSION_TTL", 168*time.Hour),
		AllowedOrigins:  splitList(getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:8080")),
		AutoMigrate:     envBool("AUTO_MIGRATE", true),
		LogLevel:        getenv("LOG_LEVEL", "info"),
		LogFormat:       strings.ToLower(getenv("LOG_FORMAT", "text")),
		BcryptCost:      envInt("BCRYPT_COST", 12),
		ShutdownTimeout: envDuration("SHUTDOWN_TIMEOUT", 15*time.Second),
		FrontendURL:     strings.TrimSpace(getenv("FRONTEND_URL", "http://localhost:5173")),
		InvitationTTL:   envDuration("INVITATION_TTL", 168*time.Hour),
	}

	if requireDatabaseURL && cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL or DATABASE_URL_FILE is required")
	}
	if cfg.SessionTTL < time.Minute {
		return Config{}, errors.New("SESSION_TTL must be at least one minute")
	}
	if cfg.BcryptCost < 4 || cfg.BcryptCost > 16 {
		return Config{}, errors.New("BCRYPT_COST must be between 4 and 16")
	}
	if cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return Config{}, errors.New("LOG_FORMAT must be text or json")
	}
	if cfg.InvitationTTL <= 0 {
		return Config{}, errors.New("INVITATION_TTL must be positive")
	}
	if len(cfg.AllowedOrigins) == 0 {
		return Config{}, errors.New("ALLOWED_ORIGINS must contain at least one origin")
	}

	cfg.SuperUserCode = strings.TrimSpace(os.Getenv("SUPER_USER_CODE"))

	key, err := loadSecretEncryptionKey()
	if err != nil {
		return Config{}, err
	}
	cfg.SecretEncryptionKey = key

	return cfg, nil
}

func loadSecretEncryptionKey() ([]byte, error) {
	key := strings.TrimSpace(os.Getenv("SECRET_ENCRYPTION_KEY"))
	if key == "" {
		path := os.Getenv("SECRET_ENCRYPTION_KEY_FILE")
		if path == "" {
			return nil, nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("could not read SECRET_ENCRYPTION_KEY_FILE")
		}
		key = strings.TrimSpace(string(content))
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("secret encryption requires a base64-encoded 32-byte key")
	}
	return decoded, nil
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	origins := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	return origins
}
