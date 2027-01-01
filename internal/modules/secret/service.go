package secret

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
	"sealr/internal/secretwire"
)

var (
	environmentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	secretKeyPattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

const maxValueBytes = 64 << 10

type Service struct {
	repo       Repository
	encryption encryption
}

func NewService(repo Repository, rootKey []byte) (*Service, error) {
	if repo == nil {
		return nil, errors.New("secret service requires a repository")
	}
	if len(rootKey) != 0 && len(rootKey) != 32 {
		return nil, errors.New("secret encryption key must be 32 bytes")
	}
	return &Service{repo: repo, encryption: encryption{rootKey: bytes.Clone(rootKey)}}, nil
}

// VerifyEncryptionKey checks the configured deployment key before serving requests.
func (s *Service) VerifyEncryptionKey(ctx context.Context) error {
	if len(s.encryption.rootKey) == 0 {
		return nil
	}
	check := hmac.New(sha256.New, s.encryption.rootKey)
	check.Write([]byte("sealr/secret-encryption-check/v1"))
	return s.repo.CheckEncryptionKey(ctx, check.Sum(nil), s.encryption.verify)
}

func (s *Service) CreateEnvironment(ctx context.Context, actor user.User, projectID uuid.UUID, name string, clientEncrypted, managedKeys bool) (Environment, error) {
	var environment Environment
	err := s.withProjectAdmin(ctx, actor, projectID, func(ops Operations) error {
		normalized, err := normalizeEnvironmentName(name)
		if err != nil {
			return err
		}
		if managedKeys && !clientEncrypted {
			return ErrEncryptionMode
		}
		environment, err = ops.CreateEnvironment(ctx, projectID, normalized, clientEncrypted, managedKeys)
		return err
	})
	return environment, err
}

func (s *Service) RenameEnvironment(ctx context.Context, actor user.User, scope Scope, name string) (Environment, error) {
	var environment Environment
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		normalized, err := normalizeEnvironmentName(name)
		if err != nil {
			return err
		}
		environment, err = ops.RenameEnvironment(ctx, scope, normalized)
		return err
	})
	return environment, err
}

func normalizeEnvironmentName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !environmentNamePattern.MatchString(name) {
		return "", ErrInvalidName
	}
	return name, nil
}

func (s *Service) ListEnvironments(ctx context.Context, actor user.User, projectID uuid.UUID) ([]Environment, error) {
	var environments []Environment
	err := s.withMembership(ctx, actor, projectID, func(ops Operations, member project.Membership) error {
		var err error
		environments, err = ops.ListEnvironments(ctx, projectID, actor.ID, member.Role == project.RoleProjectAdmin)
		return err
	})
	return environments, err
}

func (s *Service) ListEnvironmentGrants(ctx context.Context, actor user.User, scope Scope) ([]EnvironmentGrant, error) {
	var grants []EnvironmentGrant
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		if _, _, err := ops.EnvironmentGrant(ctx, scope, actor.ID); err != nil {
			return err
		}
		var err error
		grants, err = ops.ListEnvironmentGrants(ctx, scope)
		return err
	})
	return grants, err
}

func (s *Service) SetEnvironmentGrant(ctx context.Context, actor user.User, scope Scope, userID uuid.UUID, grant EnvironmentGrant) error {
	return s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		return ops.SetEnvironmentGrant(ctx, scope, userID, grant)
	})
}

func (s *Service) DeleteEnvironmentGrant(ctx context.Context, actor user.User, scope Scope, userID uuid.UUID) error {
	return s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		return ops.DeleteEnvironmentGrant(ctx, scope, userID)
	})
}

func (s *Service) CreateSecret(ctx context.Context, actor user.User, scope Scope, key string, input SecretInput) (Metadata, error) {
	var metadata Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, accessAdd, func(ops Operations, clientEncrypted bool) error {
		if !secretKeyPattern.MatchString(key) {
			return ErrInvalidKey
		}
		entry := Metadata{ID: uuid.New(), Key: key}
		var proof *secretwire.Proof
		if clientEncrypted {
			managed, err := ops.ManagedKeys(ctx, scope)
			if err != nil {
				return err
			}
			if managed {
				if input.Operation == nil || input.Operation.Previous != uuid.Nil {
					return ErrDeviceProof
				}
				entry.ID = input.Operation.Secret
				proof, err = verifyOperation(ctx, ops, scope, actor.ID, input.Operation, "create", entry.ID, key, input.Ciphertext, input.KeyFingerprint)
				if err != nil {
					return err
				}
			} else if input.Operation != nil {
				return ErrEncryptionMode
			}
		} else if input.Operation != nil {
			return ErrEncryptionMode
		}
		ciphertext, err := s.sealInput(ctx, ops, scope, entry, input, clientEncrypted)
		if err != nil {
			return err
		}
		metadata, err = ops.CreateSecret(ctx, scope, EncryptedSecret{Metadata: entry, Ciphertext: ciphertext, Proof: proof})
		return err
	})
	return metadata, err
}

func (s *Service) sealInput(ctx context.Context, ops Operations, scope Scope, entry Metadata, input SecretInput, clientEncrypted bool) ([]byte, error) {
	if clientEncrypted {
		if input.Value != nil || len(input.KeyFingerprint) != sha256.Size ||
			len(input.Ciphertext) < 28 || len(input.Ciphertext) > maxValueBytes+28 {
			return nil, ErrEncryptionMode
		}
		if err := ops.CheckClientKey(ctx, scope, input.KeyFingerprint); err != nil {
			return nil, err
		}
		return input.Ciphertext, nil
	}
	if input.Ciphertext != nil || input.KeyFingerprint != nil {
		return nil, ErrEncryptionMode
	}
	if input.Value == nil || len(*input.Value) > maxValueBytes || !utf8.ValidString(*input.Value) {
		return nil, ErrInvalidValue
	}
	return s.encryption.seal(scope, entry, *input.Value)
}

func (s *Service) ListSecrets(ctx context.Context, actor user.User, scope Scope) ([]Metadata, error) {
	var metadata []Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, _ bool) error {
		var err error
		metadata, err = ops.ListSecrets(ctx, scope)
		return err
	})
	return metadata, err
}

func (s *Service) ListSecretsPage(ctx context.Context, actor user.User, scope Scope, input ListSecretsInput) ([]Metadata, int, error) {
	var metadata []Metadata
	total := 0
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, _ bool) error {
		var err error
		metadata, total, err = ops.ListSecretsPage(ctx, scope, input)
		return err
	})
	return metadata, total, err
}

func (s *Service) GetSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID, wantCiphertext bool) (Metadata, SecretInput, error) {
	var metadata Metadata
	var value SecretInput
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, clientEncrypted bool) error {
		if clientEncrypted != wantCiphertext {
			return ErrEncryptionMode
		}
		if clientEncrypted {
			managed, err := ops.ManagedKeys(ctx, scope)
			if err != nil {
				return err
			}
			if managed {
				return ErrDeviceProof
			}
		}
		entry, err := ops.GetSecret(ctx, scope, id)
		if err != nil {
			return err
		}
		metadata = entry.Metadata
		if clientEncrypted {
			value.Ciphertext = entry.Ciphertext
			return nil
		}
		plain, err := s.encryption.open(scope, entry)
		if err != nil {
			return err
		}
		value.Value = &plain
		return nil
	})
	if err != nil {
		return Metadata{}, SecretInput{}, err
	}
	return metadata, value, nil
}

// UpdateSecret changes a secret key, value, or both. The row is locked and
// re-encrypted inside the same transaction so a concurrent update cannot be
// lost and ciphertext stays bound to the current key.
func (s *Service) UpdateSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID, key *string, input SecretInput) (Metadata, error) {
	var metadata Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, accessUpdate, func(ops Operations, clientEncrypted bool) error {
		if key == nil && input.Value == nil && input.Ciphertext == nil {
			return ErrNoChanges
		}
		var protectedCiphertext []byte
		var proof *secretwire.Proof
		if clientEncrypted {
			managed, err := ops.ManagedKeys(ctx, scope)
			if err != nil {
				return err
			}
			if managed {
				if input.Operation == nil {
					return ErrDeviceProof
				}
				proof, err = verifyOperation(ctx, ops, scope, actor.ID, input.Operation, "update", id, input.Operation.Key, input.Ciphertext, input.KeyFingerprint)
				if err != nil {
					return err
				}
			} else if input.Operation != nil {
				return ErrEncryptionMode
			}
			protectedCiphertext, err = s.sealInput(ctx, ops, scope, Metadata{}, input, true)
			if err != nil {
				return err
			}
		}
		var err error
		metadata, err = ops.UpdateSecret(ctx, scope, id, func(entry EncryptedSecret) (EncryptedSecret, error) {
			if clientEncrypted {
				if key != nil && *key != entry.Key {
					return entry, ErrEncryptionMode
				}
				if proof != nil && (entry.Revision != proof.Operation.Previous || entry.Key != proof.Operation.Key) {
					return entry, ErrRevision
				}
				entry.Ciphertext = protectedCiphertext
				entry.Proof = proof
				return entry, nil
			}
			if input.Ciphertext != nil || input.KeyFingerprint != nil || input.Operation != nil {
				return entry, ErrEncryptionMode
			}
			currentValue, err := s.encryption.open(scope, entry)
			if err != nil {
				return entry, err
			}
			newKey := entry.Key
			if key != nil {
				if !secretKeyPattern.MatchString(*key) {
					return entry, ErrInvalidKey
				}
				newKey = *key
			}
			newValue := currentValue
			if input.Value != nil {
				if len(*input.Value) > maxValueBytes || !utf8.ValidString(*input.Value) {
					return entry, ErrInvalidValue
				}
				newValue = *input.Value
			}
			if newKey == entry.Key && newValue == currentValue {
				return entry, nil
			}
			updated := EncryptedSecret{Metadata: Metadata{ID: entry.ID, Key: newKey, CreatedAt: entry.CreatedAt}}
			ciphertext, err := s.encryption.seal(scope, updated.Metadata, newValue)
			if err != nil {
				return entry, err
			}
			updated.Ciphertext = ciphertext
			return updated, nil
		})
		return err
	})
	return metadata, err
}

func (s *Service) DeleteSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID, operation *secretwire.Operation) error {
	return s.withEnvironmentAccess(ctx, actor, scope, accessDelete, func(ops Operations, clientEncrypted bool) error {
		var proof *secretwire.Proof
		if clientEncrypted {
			managed, err := ops.ManagedKeys(ctx, scope)
			if err != nil {
				return err
			}
			if managed {
				if operation == nil {
					return ErrDeviceProof
				}
				proof, err = verifyOperation(ctx, ops, scope, actor.ID, operation, "delete", id, operation.Key, nil, nil)
				if err != nil {
					return err
				}
			}
		}
		if proof == nil && operation != nil {
			return ErrEncryptionMode
		}
		return ops.DeleteSecret(ctx, scope, id, func(entry EncryptedSecret) (*secretwire.Proof, error) {
			if proof != nil && (proof.Operation.Previous != entry.Revision || proof.Operation.Key != entry.Key) {
				return nil, ErrRevision
			}
			return proof, nil
		})
	})
}

func (s *Service) ListSecretHistory(ctx context.Context, actor user.User, scope Scope, secretID *uuid.UUID, before int64, limit int) ([]HistoryEntry, error) {
	var entries []HistoryEntry
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, _ bool) error {
		var err error
		entries, err = ops.ListSecretHistory(ctx, scope, secretID, before, limit)
		return err
	})
	return entries, err
}

func (s *Service) GetSecretHistoryValues(ctx context.Context, actor user.User, scope Scope, eventID int64) (HistoryValues, error) {
	var values HistoryValues
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		_, clientEncrypted, err := ops.EnvironmentGrant(ctx, scope, actor.ID)
		if err != nil {
			return err
		}
		if clientEncrypted {
			return ErrEncryptionMode
		}
		previous, current, err := ops.GetSecretHistorySnapshots(ctx, scope, eventID)
		if err != nil {
			return err
		}
		if previous != nil {
			value, err := s.encryption.open(scope, *previous)
			if err != nil {
				return err
			}
			values.Previous = &value
		}
		if current != nil {
			value, err := s.encryption.open(scope, *current)
			if err != nil {
				return err
			}
			values.Current = &value
		}
		return nil
	})
	return values, err
}

func (s *Service) withMembership(ctx context.Context, actor user.User, projectID uuid.UUID, run func(Operations, project.Membership) error) error {
	if actor.Status != user.StatusActive || actor.Role != user.RoleUser {
		return ErrForbidden
	}
	return s.repo.WithMembership(ctx, projectID, actor.ID, run)
}

func (s *Service) withProjectAdmin(ctx context.Context, actor user.User, projectID uuid.UUID, run func(Operations) error) error {
	return s.withMembership(ctx, actor, projectID, func(ops Operations, member project.Membership) error {
		if member.Role != project.RoleProjectAdmin {
			return ErrForbidden
		}
		return run(ops)
	})
}

func (s *Service) withEnvironmentAccess(ctx context.Context, actor user.User, scope Scope, permission environmentPermission, run func(Operations, bool) error) error {
	return s.withMembership(ctx, actor, scope.ProjectID, func(ops Operations, member project.Membership) error {
		admin := member.Role == project.RoleProjectAdmin
		grant, clientEncrypted, err := ops.EnvironmentGrant(ctx, scope, actor.ID)
		if !admin && errors.Is(err, ErrNotFound) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if !admin && !permission.allowed(grant) {
			return ErrForbidden
		}
		return run(ops, clientEncrypted)
	})
}

type environmentPermission int

const (
	accessView environmentPermission = iota
	accessAdd
	accessUpdate
	accessDelete
)

func (p environmentPermission) allowed(grant *EnvironmentGrant) bool {
	if grant == nil {
		return false
	}
	switch p {
	case accessView:
		return true
	case accessAdd:
		return grant.CanAdd
	case accessUpdate:
		return grant.CanUpdate
	case accessDelete:
		return grant.CanDelete
	default:
		return false
	}
}
