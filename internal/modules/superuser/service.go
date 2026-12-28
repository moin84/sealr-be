package superuser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"

	"sealr/internal/modules/user"
)

// PasswordHasher hashes the password before the pending account is activated.
type PasswordHasher interface {
	Hash(password string) (string, error)
}

// Service owns super-user policy. It does not depend on PostgreSQL or HTTP.
type Service struct {
	store    Store
	hasher   PasswordHasher
	codeHash string
	logger   *slog.Logger
}

// NewService hashes the deployment code once. An empty code means super-user
// signup is not configured.
func NewService(store Store, hasher PasswordHasher, code string, logger *slog.Logger) (*Service, error) {
	if store == nil {
		return nil, errors.New("super-user store is required")
	}
	if hasher == nil {
		return nil, errors.New("super-user password hasher is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	code = strings.TrimSpace(code)
	codeHash := ""
	if code != "" {
		codeHash = hashCode(code)
	}
	return &Service{store: store, hasher: hasher, codeHash: codeHash, logger: logger}, nil
}

// Ensure reconciles the pending account with the configured code at startup.
// It closes stale super user codes and leaves the gate closed when a super admin
// already exists or the current code was already used.
func (s *Service) Ensure(ctx context.Context) error {
	hasSuperAdmin, err := s.store.HasSuperAdmin(ctx)
	if err != nil {
		return err
	}
	if hasSuperAdmin {
		if err := s.store.Close(ctx); err != nil {
			return err
		}
		s.logger.Info("super user code closed; super admin exists")
		return nil
	}

	if s.codeHash == "" {
		if err := s.store.Close(ctx); err != nil {
			return err
		}
		return ErrNotConfigured
	}

	open, err := s.store.Ensure(ctx, s.codeHash)
	if err != nil {
		return err
	}
	if open {
		s.logger.Info("super user signup ready")
	} else {
		s.logger.Info("super user signup closed")
	}
	return nil
}

// HasSuperAdmin reports whether an active super-admin account exists.
func (s *Service) HasSuperAdmin(ctx context.Context) (bool, error) {
	return s.store.HasSuperAdmin(ctx)
}

// Signup activates the pending account with the supplied code and credentials.
func (s *Service) Signup(ctx context.Context, code, email, name, password string) (user.User, error) {
	code = strings.TrimSpace(code)
	email = user.NormalizeEmail(email)
	if err := user.ValidateEmail(email); err != nil {
		return user.User{}, err
	}
	name, err := user.ValidateName(name)
	if err != nil {
		return user.User{}, err
	}
	if err := user.ValidatePassword(password); err != nil {
		return user.User{}, err
	}
	if s.codeHash == "" {
		return user.User{}, ErrNotConfigured
	}

	passwordHash, err := s.hasher.Hash(password)
	if err != nil {
		return user.User{}, err
	}
	account, err := s.store.Redeem(ctx, hashCode(code), email, name, passwordHash)
	if err != nil {
		return user.User{}, err
	}
	s.logger.Info("super admin created", "user_id", account.ID)
	return account, nil
}

func hashCode(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
