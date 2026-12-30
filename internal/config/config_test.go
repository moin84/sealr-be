package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://sealr:sealr@localhost:5432/sealr?sslmode=disable")
	t.Setenv("APP_ENV", "development")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("ALLOWED_ORIGINS", "http://localhost:5173, http://localhost:8080")
	t.Setenv("SESSION_TTL", "")
	t.Setenv("BCRYPT_COST", "")
	t.Setenv("SUPER_USER_CODE", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Addr != ":8080" {
		t.Fatalf("Addr = %q, want :8080", cfg.Addr)
	}
	if cfg.CookieSecure {
		t.Fatal("CookieSecure should default to false in development")
	}
	if cfg.SessionTTL != 168*time.Hour {
		t.Fatalf("SessionTTL = %v, want 168h", cfg.SessionTTL)
	}
	if cfg.BcryptCost != 12 {
		t.Fatalf("BcryptCost = %d, want 12", cfg.BcryptCost)
	}
	if len(cfg.AllowedOrigins) != 2 || cfg.AllowedOrigins[1] != "http://localhost:8080" {
		t.Fatalf("AllowedOrigins = %v, want trimmed defaults", cfg.AllowedOrigins)
	}
	if cfg.SuperUserCode != "" {
		t.Fatalf("SuperUserCode = %q, want empty by default", cfg.SuperUserCode)
	}
}

func TestLoadValidation(t *testing.T) {
	tests := map[string]map[string]string{
		"missing database url": {"APP_ENV": "development"},
		"invalid environment":  {"APP_ENV": "staging", "DATABASE_URL": "postgres://example"},
		"short session ttl":    {"APP_ENV": "development", "DATABASE_URL": "postgres://example", "SESSION_TTL": "30s"},
		"bad log format":       {"APP_ENV": "development", "DATABASE_URL": "postgres://example", "LOG_FORMAT": "xml"},
		"bad bcrypt cost":      {"APP_ENV": "development", "DATABASE_URL": "postgres://example", "BCRYPT_COST": "3"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "")
			t.Setenv("APP_ENV", "development")
			t.Setenv("SESSION_TTL", "")
			t.Setenv("BCRYPT_COST", "")
			t.Setenv("LOG_FORMAT", "text")
			t.Setenv("DATABASE_URL_FILE", "")
			for key, value := range tt {
				t.Setenv(key, value)
			}
			if _, err := Load(); err == nil {
				t.Fatal("Load succeeded, want validation error")
			}
		})
	}
}

func TestLoadDatabaseURLLineAndPrecedence(t *testing.T) {
	dsn := "postgres://user:pass@localhost:5432/sealr?sslmode=disable"
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_URL_FILE", "")
	t.Setenv("APP_ENV", "development")

	file := t.TempDir() + "/dsn"
	if err := os.WriteFile(file, []byte("  "+dsn+"\n"), 0o600); err != nil {
		t.Fatalf("write dsn file: %v", err)
	}
	t.Setenv("DATABASE_URL_FILE", file)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DatabaseURL != dsn {
		t.Fatalf("DatabaseURL = %q, want trimmed file contents", cfg.DatabaseURL)
	}

	envDSN := "postgres://env:pass@localhost:5432/other?sslmode=disable"
	t.Setenv("DATABASE_URL", envDSN)
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.DatabaseURL != envDSN {
		t.Fatalf("DatabaseURL = %q, want environment value to win", cfg.DatabaseURL)
	}
}

func TestLoadForCLIAllowsMissingDSN(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_URL_FILE", "")
	t.Setenv("APP_ENV", "development")

	cfg, err := LoadForCLI()
	if err != nil {
		t.Fatalf("LoadForCLI: %v", err)
	}
	if cfg.DatabaseURL != "" {
		t.Fatalf("DatabaseURL = %q, want empty", cfg.DatabaseURL)
	}
}

func TestLoadSuperUserCodeTrimsWhitespace(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("SUPER_USER_CODE", "  super-user-code  ")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SuperUserCode != "super-user-code" {
		t.Fatalf("SuperUserCode = %q, want trimmed value", cfg.SuperUserCode)
	}
}

func TestLoadProductionSecureCookieDefault(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("APP_ENV", "production")
	t.Setenv("COOKIE_SECURE", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.CookieSecure {
		t.Fatal("CookieSecure should default to true in production")
	}
}

func TestAllowedOriginsRejectsEmptyList(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("APP_ENV", "development")
	t.Setenv("ALLOWED_ORIGINS", " , ")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "ALLOWED_ORIGINS") {
		t.Fatalf("Load error = %v, want ALLOWED_ORIGINS error", err)
	}
}

func TestSecretEncryptionKeyConfiguration(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("SECRET_ENCRYPTION_KEY", "")
	t.Setenv("SECRET_ENCRYPTION_KEY_FILE", "")
	cfg, err := Load()
	if err != nil || len(cfg.SecretEncryptionKey) != 0 {
		t.Fatalf("expected an optional encryption key, got error %v", err)
	}

	const testKey = "Zml4dHVyZSBrZXkgZm9yIGNvbmZpZyB0ZXN0IG9ubHk="
	path := t.TempDir() + "/key"
	if err := os.WriteFile(path, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET_ENCRYPTION_KEY_FILE", path)
	cfg, err = Load()
	if err != nil || len(cfg.SecretEncryptionKey) != 32 {
		t.Fatalf("expected a valid key from the file, got error %v", err)
	}

	t.Setenv("SECRET_ENCRYPTION_KEY", "invalid-test-key")
	if _, err := Load(); err == nil || strings.Contains(err.Error(), "invalid-test-key") {
		t.Fatal("expected a redacted validation error for the environment key")
	}
	t.Setenv("SECRET_ENCRYPTION_KEY", testKey)
	t.Setenv("SECRET_ENCRYPTION_KEY_FILE", path+".missing")
	if _, err := Load(); err != nil {
		t.Fatalf("valid environment key should take precedence: %v", err)
	}
	t.Setenv("SECRET_ENCRYPTION_KEY", "")
	if _, err := Load(); err == nil || strings.Contains(err.Error(), path) {
		t.Fatal("expected a redacted error for an unreadable key file")
	}
}
