// Package secret owns project environments, access grants and encrypted values.
package secret

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/project"
	"sealr/internal/secretwire"
)

var (
	ErrForbidden             = errors.New("environment access denied")
	ErrInvalidName           = errors.New("environment name must be 1–63 letters, digits, underscores or hyphens and start with a letter or digit")
	ErrInvalidKey            = errors.New("secret key must be 1–128 letters, digits or underscores and start with a letter or underscore")
	ErrClientKeyMismatch     = errors.New("the environment key does not match or a project admin must initialize it")
	ErrEncryptionMode        = errors.New("use the Sealr CLI with an environment key for protected secret values")
	ErrDeviceProof           = errors.New("a valid approved device and signature are required")
	ErrRevision              = errors.New("the secret revision changed or the operation was already used")
	ErrInvalidValue          = errors.New("secret value must be a string of at most 65536 bytes")
	ErrNotFound              = errors.New("environment, project member or secret not found")
	ErrEnvironmentExists     = errors.New("an environment with this name already exists")
	ErrSecretExists          = errors.New("a secret with this key already exists in this environment")
	ErrNoChanges             = errors.New("an update requires a key or value")
	ErrEncryptionKeyMismatch = errors.New("configured secret encryption key does not match the database")
	ErrEncryptionDisabled    = errors.New("secret encryption is not configured")
)

type Environment struct {
	ID              uuid.UUID
	ProjectID       uuid.UUID
	Name            string
	CreatedAt       time.Time
	CanAdd          bool
	CanUpdate       bool
	CanDelete       bool
	ClientEncrypted bool
	ManagedKeys     bool
}

type EnvironmentGrant struct {
	UserID    uuid.UUID
	CanAdd    bool
	CanUpdate bool
	CanDelete bool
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

type SecretInput struct {
	Value          *string
	Ciphertext     []byte
	KeyFingerprint []byte
	Operation      *secretwire.Operation
	Proof          *secretwire.Proof
}

type EncryptedSecret struct {
	Metadata
	Ciphertext []byte
	Revision   uuid.UUID
	Proof      *secretwire.Proof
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
	Proof       *secretwire.Proof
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
	CreateEnvironment(ctx context.Context, projectID uuid.UUID, name string, clientEncrypted, managedKeys bool) (Environment, error)
	RenameEnvironment(ctx context.Context, scope Scope, name string) (Environment, error)
	ListEnvironments(ctx context.Context, projectID, userID uuid.UUID, projectAdmin bool) ([]Environment, error)
	EnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID) (grant *EnvironmentGrant, clientEncrypted bool, err error)
	CheckClientKey(ctx context.Context, scope Scope, fingerprint []byte) error
	ManagedKeys(ctx context.Context, scope Scope) (bool, error)
	EnrollDevice(ctx context.Context, projectID uuid.UUID, device secretwire.Device) error
	ListEnvironmentDevices(ctx context.Context, scope Scope) ([]secretwire.DeviceStatus, error)
	FindDevice(ctx context.Context, projectID, deviceID uuid.UUID) (secretwire.Device, error)
	RevokeDevice(ctx context.Context, projectID, deviceID uuid.UUID, admin bool) error
	SaveDevicePackage(ctx context.Context, scope Scope, delivery secretwire.Delivery) error
	DevicePackage(ctx context.Context, scope Scope, deviceID uuid.UUID) (secretwire.Delivery, error)
	ConsumeReadNonce(ctx context.Context, id uuid.UUID) error
	ListEnvironmentGrants(ctx context.Context, scope Scope) ([]EnvironmentGrant, error)
	SetEnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID, grant EnvironmentGrant) error
	DeleteEnvironmentGrant(ctx context.Context, scope Scope, userID uuid.UUID) error
	CreateSecret(ctx context.Context, scope Scope, entry EncryptedSecret) (Metadata, error)
	UpdateSecret(ctx context.Context, scope Scope, id uuid.UUID, update func(EncryptedSecret) (EncryptedSecret, error)) (Metadata, error)
	DeleteSecret(ctx context.Context, scope Scope, id uuid.UUID, validate func(EncryptedSecret) (*secretwire.Proof, error)) error
	ListSecrets(ctx context.Context, scope Scope) ([]Metadata, error)
	ListSecretsPage(ctx context.Context, scope Scope, input ListSecretsInput) ([]Metadata, int, error)
	GetSecret(ctx context.Context, scope Scope, id uuid.UUID) (EncryptedSecret, error)
	ListSecretHistory(ctx context.Context, scope Scope, secretID *uuid.UUID, before int64, limit int) ([]HistoryEntry, error)
	GetSecretHistorySnapshots(ctx context.Context, scope Scope, eventID int64) (previous, current *EncryptedSecret, err error)
}
