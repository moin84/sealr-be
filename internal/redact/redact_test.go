package redact

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorRedactsPassword(t *testing.T) {
	const dsn = "postgres://app:s3cr3t@db.example.com:5432/sealr?sslmode=require"
	err := errors.New("connect postgres://app:s3cr3t@db.example.com:5432/sealr: denied")
	got := Error(err, dsn).Error()
	if strings.Contains(got, "s3cr3t") {
		t.Fatalf("password leaked: %q", got)
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("expected redaction in %q", got)
	}
}

func TestDSNRedactsPassword(t *testing.T) {
	got := DSN("postgres://app:s3cr3t@db:5432/sealr?sslmode=require")
	if strings.Contains(got, "s3cr3t") {
		t.Fatalf("password leaked in DSN: %q", got)
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("expected redaction in %q", got)
	}
}

func TestErrorWithoutPassword(t *testing.T) {
	err := errors.New("connection refused")
	got := Error(err, "postgres://@db:5432/sealr").Error()
	if got != err.Error() {
		t.Fatalf("unexpected mutation: %q", got)
	}
}
