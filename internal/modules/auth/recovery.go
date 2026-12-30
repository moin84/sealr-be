package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

var ErrInvalidRecoveryCode = errors.New("invalid or expired recovery code")

type PasswordInputError struct {
	Message string
}

func (e *PasswordInputError) Error() string { return e.Message }

type PasswordRepository interface {
	SaveRecoveryCode(ctx context.Context, account user.User, codeHash string, expiresAt time.Time) error
	FindRecoveryAccount(ctx context.Context, email, codeHash string) (uuid.UUID, error)
	ResetPassword(ctx context.Context, id uuid.UUID, codeHash, passwordHash string) error
	ChangePassword(ctx context.Context, id uuid.UUID, currentHash, passwordHash, sessionHash string) error
}

type PasswordService struct {
	users  user.Repository
	store  PasswordRepository
	hasher PasswordHasher
}

func NewPasswordService(users user.Repository, store PasswordRepository, hasher PasswordHasher) *PasswordService {
	return &PasswordService{users: users, store: store, hasher: hasher}
}

type RecoveryCode struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IssueRecoveryCode is used by the deployment operator after verifying the account owner's identity.
func (s *PasswordService) IssueRecoveryCode(ctx context.Context, email string) (RecoveryCode, error) {
	email = user.NormalizeEmail(email)
	if err := user.ValidateEmail(email); err != nil {
		return RecoveryCode{}, &PasswordInputError{Message: err.Error()}
	}
	account, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		return RecoveryCode{}, err
	}
	if account.Status != user.StatusActive {
		return RecoveryCode{}, user.ErrUserNotFound
	}
	code, digest, err := newSessionToken()
	if err != nil {
		return RecoveryCode{}, err
	}
	expiresAt := time.Now().UTC().Add(30 * time.Minute)
	if err := s.store.SaveRecoveryCode(ctx, account, digest, expiresAt); err != nil {
		return RecoveryCode{}, err
	}
	return RecoveryCode{Code: code, ExpiresAt: expiresAt}, nil
}

func (s *PasswordService) ResetPassword(ctx context.Context, email, code, newPassword string) error {
	email = user.NormalizeEmail(email)
	code = strings.TrimSpace(code)
	if user.ValidateEmail(email) != nil || code == "" {
		return &PasswordInputError{Message: "valid email and recovery code are required"}
	}
	if err := user.ValidatePassword(newPassword); err != nil {
		return &PasswordInputError{Message: err.Error()}
	}
	if len(code) != 43 {
		return ErrInvalidRecoveryCode
	}
	digest := hashToken(code)
	id, err := s.store.FindRecoveryAccount(ctx, email, digest)
	if err != nil {
		return err
	}
	passwordHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	return s.store.ResetPassword(ctx, id, digest, passwordHash)
}

func (s *PasswordService) ChangePassword(ctx context.Context, id uuid.UUID, token, currentPassword, newPassword string) error {
	if err := user.ValidatePassword(newPassword); err != nil {
		return &PasswordInputError{Message: err.Error()}
	}
	account, err := s.verifyCurrentPassword(ctx, id, currentPassword)
	if err != nil {
		return err
	}
	passwordHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	return s.store.ChangePassword(ctx, id, account.PasswordHash, passwordHash, hashToken(token))
}

func (s *PasswordService) verifyCurrentPassword(ctx context.Context, id uuid.UUID, password string) (user.User, error) {
	if password == "" || len(password) > 72 {
		return user.User{}, &PasswordInputError{Message: "a valid current password is required"}
	}
	account, err := s.users.FindByID(ctx, id)
	if errors.Is(err, user.ErrUserNotFound) {
		return user.User{}, ErrInvalidCredentials
	}
	if err != nil {
		return user.User{}, err
	}
	if account.Status != user.StatusActive || !s.hasher.Verify(account.PasswordHash, password) {
		return user.User{}, ErrInvalidCredentials
	}
	return account, nil
}
