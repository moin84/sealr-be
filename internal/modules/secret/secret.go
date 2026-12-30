// Package secret owns project environments, access grants and encrypted values.
package secret

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/project"
)

var (
	ErrForbidden             = errors.New("environment access denied")
	ErrInvalidName           = errors.New("environment name must be 1–63 letters, digits, underscores or hyphens and start with a letter or digit")
	ErrInvalidKey            = errors.New("secret key must be 1–128 letters, digits or underscores and start with a letter or underscore")
	ErrInvalidValue          = errors.New("secret value must be a string of at most 65536 bytes")
	ErrNotFound              = errors.New("environment, project member or secret not found")
	ErrEnvironmentExists     = errors.New("an environment with this name already exists")
	ErrSecretExists          = errors.New("a secret with this key already exists in this environment")
	ErrNoChanges             = errors.New("an update requires a key or value")
	ErrEncryptionKeyMismatch = errors.New("configured secret encryption key does not match the database")
	ErrEncryptionDisabled    = errors.New("secret encryption is not configured")
)

type Environment struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	Name      string
	CreatedAt time.Time
	CanAdd    bool
}

type EnvironmentGrant struct {
	UserID uuid.UUID
	CanAdd bool
}

type Metadata struct {
	ID        uuid.UUID
	Key       string
	CreatedAt time.Time
}

type Scope struct {
	ProjectID     uuid.UUID
	EnvironmentID uuid.UUID
}

type EncryptedSecret struct {
	Metadata
	Ciphertext []byte
}

type HistoryEntry struct {
	ID          int64
	SecretID    uuid.UUID
	Action      string
	ActorID     uuid.UUID
	ActorName   string
	ActorEmail  string
	ChangedAt   time.Time
	PreviousKey *string
	CurrentKey  *string
}

type HistoryValues struct {
	Previous *string
	Current  *string
}

// Repository opens a transaction with a stable view of the actor's project access.
type Repository interface {
	CheckEncryptionKey(ctx context.Context, check []byte, verify func(Scope, EncryptedSecret) error) error
	WithMembership(ctx context.Context, projectID, userID uuid.UUID, run func(Operations, project.Membership) error) error
}

// Operations uses the same transaction as the membership and grant checks.
type ListSecretsInput struct {
	Limit, Offset int
	Query         string
	Sort          string
}

type Operations interface {
	CreateEnvironment(ctx context.Context, projectID uuid.UUID, name string) (Environment, error)
	RenameEnvironment(ctx context.Context, scope Scope, name string) (Environment, error)
	ListEnvironments(ctx context.Context, projectID, userID uuid.UUID, projectAdmin, projectCanAdd bool) ([]Environment, error)
	EnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID) (canAdd *bool, err error)
	ListEnvironmentGrants(ctx context.Context, scope Scope) ([]EnvironmentGrant, error)
	SetEnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID, canAdd bool) error
	DeleteEnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID) error
	CreateSecret(ctx context.Context, scope Scope, entry EncryptedSecret) (Metadata, error)
	UpdateSecret(ctx context.Context, scope Scope, id uuid.UUID, update func(EncryptedSecret) (EncryptedSecret, error)) (Metadata, error)
	DeleteSecret(ctx context.Context, scope Scope, id uuid.UUID) error
	ListSecrets(ctx context.Context, scope Scope) ([]Metadata, error)
	ListSecretsPage(ctx context.Context, scope Scope, input ListSecretsInput) ([]Metadata, int, error)
	GetSecret(ctx context.Context, scope Scope, id uuid.UUID) (EncryptedSecret, error)
	ListSecretHistory(ctx context.Context, scope Scope, secretID *uuid.UUID, before int64, limit int) ([]HistoryEntry, error)
	GetSecretHistorySnapshots(ctx context.Context, scope Scope, eventID int64) (previous, current *EncryptedSecret, err error)
}
