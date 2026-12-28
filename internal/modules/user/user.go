package user

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
)

// User is the domain representation of an account. It contains no transport
// or persistence details.
type User struct {
	ID            uuid.UUID
	Email         string
	Name          string
	PasswordHash  string
	Code          string
	CodeExpiresAt *time.Time
	CodeUsedAt    *time.Time
	Status        string
	Role          string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

const (
	// RoleUser is a regular account.
	RoleUser = "user"
	// RoleSuperAdmin is the first account created through super user signup.
	RoleSuperAdmin = "super_admin"

	// StatusActive is the only status allowed to authenticate.
	StatusActive = "active"
	// StatusPending marks a super-user account created but not yet signed up.
	StatusPending = "pending"
	// StatusInactive is for general accounts that are not active; only active
	// accounts authenticate.
	StatusInactive = "inactive"
)

var (
	// ErrEmailExists is returned when an account with the normalized email
	// already exists.
	ErrEmailExists = errors.New("email already registered")
	// ErrUserNotFound is returned when no account matches a lookup.
	ErrUserNotFound = errors.New("user not found")
)

// Repository is the port implemented by the persistence adapter. The auth
// module depends on this interface rather than on PostgreSQL.
type Repository interface {
	Create(ctx context.Context, user User) (User, error)
	FindByEmail(ctx context.Context, email string) (User, error)
	FindByID(ctx context.Context, id uuid.UUID) (User, error)
	FindByCodeHash(ctx context.Context, codeHash string) (User, error)
	ActivatePending(ctx context.Context, id uuid.UUID, email, name, passwordHash string, role string, codeUsedAt time.Time) (User, error)
	UpdatePendingInvitation(ctx context.Context, id uuid.UUID, codeHash string, codeExpiresAt time.Time) (User, error)
}

// NormalizeEmail trims surrounding whitespace and lowercases the address so
// that the unique index and lookups treat Demo@Example.com the same as
// demo@example.com.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ValidateEmail checks a normalized email address. mail.ParseAddress accepts
// a display name, so the parsed address must equal the input exactly.
func ValidateEmail(email string) error {
	email = NormalizeEmail(email)
	if email == "" {
		return errors.New("email is required")
	}
	if len(email) > 254 {
		return errors.New("email must be at most 254 characters")
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return errors.New("email is invalid")
	}
	return nil
}

// ValidateName returns a trimmed display name.
func ValidateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("name is required")
	}
	if len(name) > 100 {
		return "", errors.New("name must be at most 100 characters")
	}
	return name, nil
}

// ValidatePassword enforces the password policy. The 72-byte limit is the
// bcrypt input limit; keeping it explicit avoids silently truncated hashes.
func ValidatePassword(password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(password) > 72 {
		return errors.New("password must be at most 72 bytes")
	}
	return nil
}

// NewPending builds a pending invitation or bootstrap account. Code is the
// SHA-256 hash of the one-time code; expiry may be nil for the bootstrap code.
// The account has no name/password until it is activated.
func NewPending(email, codeHash string, codeExpiresAt *time.Time, role string) (User, error) {
	if err := ValidateEmail(email); err != nil {
		return User{}, err
	}
	if strings.TrimSpace(codeHash) == "" {
		return User{}, errors.New("code hash is required")
	}
	if role != RoleUser && role != RoleSuperAdmin {
		return User{}, errors.New("invalid role")
	}
	return User{
		ID:            uuid.New(),
		Email:         NormalizeEmail(email),
		Code:          codeHash,
		CodeExpiresAt: codeExpiresAt,
		Status:        StatusPending,
		Role:          role,
		CreatedAt:     time.Time{},
		UpdatedAt:     time.Time{},
	}, nil
}
