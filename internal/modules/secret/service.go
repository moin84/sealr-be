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

func (s *Service) CreateEnvironment(ctx context.Context, actor user.User, projectID uuid.UUID, name string) (Environment, error) {
	var environment Environment
	err := s.withProjectAdmin(ctx, actor, projectID, func(ops Operations) error {
		normalized, err := normalizeEnvironmentName(name)
		if err != nil {
			return err
		}
		environment, err = ops.CreateEnvironment(ctx, projectID, normalized)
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
		environments, err = ops.ListEnvironments(ctx, projectID, actor.ID, member.Role == project.RoleProjectAdmin, member.Permissions.Add)
		return err
	})
	return environments, err
}

func (s *Service) ListEnvironmentGrants(ctx context.Context, actor user.User, scope Scope) ([]EnvironmentGrant, error) {
	var grants []EnvironmentGrant
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		if _, err := ops.EnvironmentGrant(ctx, scope, actor.ID); err != nil {
			return err
		}
		var err error
		grants, err = ops.ListEnvironmentGrants(ctx, scope)
		return err
	})
	return grants, err
}

func (s *Service) SetEnvironmentGrant(ctx context.Context, actor user.User, scope Scope, userID uuid.UUID, canAdd bool) error {
	return s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		return ops.SetEnvironmentGrant(ctx, scope, userID, canAdd)
	})
}

func (s *Service) DeleteEnvironmentGrant(ctx context.Context, actor user.User, scope Scope, userID uuid.UUID) error {
	return s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		return ops.DeleteEnvironmentGrant(ctx, scope, userID)
	})
}

func (s *Service) CreateSecret(ctx context.Context, actor user.User, scope Scope, key string, value *string) (Metadata, error) {
	var metadata Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, true, func(ops Operations) error {
		if !secretKeyPattern.MatchString(key) {
			return ErrInvalidKey
		}
		if value == nil || len(*value) > maxValueBytes || !utf8.ValidString(*value) {
			return ErrInvalidValue
		}
		entry := Metadata{ID: uuid.New(), Key: key}
		ciphertext, err := s.encryption.seal(scope, entry, *value)
		if err != nil {
			return err
		}
		metadata, err = ops.CreateSecret(ctx, scope, EncryptedSecret{Metadata: entry, Ciphertext: ciphertext})
		return err
	})
	return metadata, err
}

func (s *Service) ListSecrets(ctx context.Context, actor user.User, scope Scope) ([]Metadata, error) {
	var metadata []Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, false, func(ops Operations) error {
		var err error
		metadata, err = ops.ListSecrets(ctx, scope)
		return err
	})
	return metadata, err
}

func (s *Service) ListSecretsPage(ctx context.Context, actor user.User, scope Scope, input ListSecretsInput) ([]Metadata, int, error) {
	var metadata []Metadata
	total := 0
	err := s.withEnvironmentAccess(ctx, actor, scope, false, func(ops Operations) error {
		var err error
		metadata, total, err = ops.ListSecretsPage(ctx, scope, input)
		return err
	})
	return metadata, total, err
}

func (s *Service) GetSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID) (Metadata, string, error) {
	var entry EncryptedSecret
	err := s.withEnvironmentAccess(ctx, actor, scope, false, func(ops Operations) error {
		var err error
		entry, err = ops.GetSecret(ctx, scope, id)
		return err
	})
	if err != nil {
		return Metadata{}, "", err
	}
	value, err := s.encryption.open(scope, entry)
	return entry.Metadata, value, err
}

// UpdateSecret changes a secret key, value, or both. The row is locked and
// re-encrypted inside the same transaction so a concurrent update cannot be
// lost and ciphertext stays bound to the current key.
func (s *Service) UpdateSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID, key *string, value *string) (Metadata, error) {
	var metadata Metadata
	err := s.withEnvironmentAccess(ctx, actor, scope, true, func(ops Operations) error {
		if key == nil && value == nil {
			return ErrNoChanges
		}
		var err error
		metadata, err = ops.UpdateSecret(ctx, scope, id, func(entry EncryptedSecret) (EncryptedSecret, error) {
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
			if value != nil {
				if len(*value) > maxValueBytes || !utf8.ValidString(*value) {
					return entry, ErrInvalidValue
				}
				newValue = *value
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

func (s *Service) DeleteSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID) error {
	return s.withEnvironmentAccess(ctx, actor, scope, true, func(ops Operations) error {
		return ops.DeleteSecret(ctx, scope, id)
	})
}

func (s *Service) ListSecretHistory(ctx context.Context, actor user.User, scope Scope, secretID *uuid.UUID, before int64, limit int) ([]HistoryEntry, error) {
	var entries []HistoryEntry
	err := s.withEnvironmentAccess(ctx, actor, scope, false, func(ops Operations) error {
		var err error
		entries, err = ops.ListSecretHistory(ctx, scope, secretID, before, limit)
		return err
	})
	return entries, err
}

func (s *Service) GetSecretHistoryValues(ctx context.Context, actor user.User, scope Scope, eventID int64) (HistoryValues, error) {
	var values HistoryValues
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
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

func (s *Service) withEnvironmentAccess(ctx context.Context, actor user.User, scope Scope, add bool, run func(Operations) error) error {
	return s.withMembership(ctx, actor, scope.ProjectID, func(ops Operations, member project.Membership) error {
		admin := member.Role == project.RoleProjectAdmin
		if !admin && (!member.Permissions.View || (add && !member.Permissions.Add)) {
			return ErrForbidden
		}
		grant, err := ops.EnvironmentGrant(ctx, scope, actor.ID)
		if !admin && errors.Is(err, ErrNotFound) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if !admin && (grant == nil || (add && !*grant)) {
			return ErrForbidden
		}
		return run(ops)
	})
}
