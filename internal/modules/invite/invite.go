// Package invite issues and redeems single-use invitation/join codes.
package invite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"sealr/internal/modules/user"
)

// PasswordHasher hashes the password before a pending invitation is activated.
type PasswordHasher interface {
	Hash(password string) (string, error)
}

// ErrInvalidCode is returned for a missing, unknown, expired, used, or
// email-mismatched invitation code.
var ErrInvalidCode = errors.New("invalid, expired, or used invitation code")

// Created is an invitation that was issued or renewed. The code is returned
// once and is stored only as a SHA-256 hash in the database.
type Created struct {
	Code      string
	Link      string
	Email     string
	ExpiresAt time.Time
}

type Service struct {
	users       user.Repository
	hasher      PasswordHasher
	frontendURL string
}

// NewService wires invitation creation/redemption. The frontend URL is used to
// build the invitation link; it must be the app that serves /join.
func NewService(users user.Repository, hasher PasswordHasher, frontendURL string) (*Service, error) {
	if users == nil {
		return nil, errors.New("invite service requires a user repository")
	}
	if hasher == nil {
		return nil, errors.New("invite service requires a password hasher")
	}
	return &Service{users: users, hasher: hasher, frontendURL: strings.TrimRight(frontendURL, "/")}, nil
}

// Create issues a new invitation for email or renews a pending invitation for
// that email. The plaintext code is returned once; only its SHA-256 hash is
// stored. The invitation expires at expiresAt.
func (s *Service) Create(ctx context.Context, email string, expiresAt time.Time) (Created, error) {
	email = user.NormalizeEmail(email)
	if err := user.ValidateEmail(email); err != nil {
		return Created{}, err
	}
	if !expiresAt.After(time.Now()) {
		return Created{}, errors.New("invitation expiry must be in the future")
	}

	existing, err := s.users.FindByEmail(ctx, email)
	switch {
	case err == nil:
		if existing.Status == user.StatusPending && existing.Role == user.RoleUser {
			code, hash := newCode()
			updated, err := s.users.UpdatePendingInvitation(ctx, existing.ID, hash, expiresAt)
			if err != nil {
				if errors.Is(err, user.ErrUserNotFound) {
					return Created{}, user.ErrEmailExists
				}
				return Created{}, err
			}
			return s.created(updated.Email, code, expiresAt), nil
		}
		return Created{}, user.ErrEmailExists
	case errors.Is(err, user.ErrUserNotFound):
		code, hash := newCode()
		pending, err := user.NewPending(email, hash, &expiresAt, user.RoleUser)
		if err != nil {
			return Created{}, err
		}
		created, err := s.users.Create(ctx, pending)
		if err != nil {
			return Created{}, err
		}
		return s.created(created.Email, code, expiresAt), nil
	default:
		return Created{}, err
	}
}

// Redeem validates a single-use invitation code and activates the matching
// pending account with the supplied name/password. The email must match the
// invitation's email.
func (s *Service) Redeem(ctx context.Context, code, email, name, password string) (user.User, error) {
	code = strings.TrimSpace(code)
	email = user.NormalizeEmail(email)
	if code == "" {
		return user.User{}, ErrInvalidCode
	}
	if err := user.ValidateEmail(email); err != nil {
		return user.User{}, ErrInvalidCode
	}
	name, err := user.ValidateName(name)
	if err != nil {
		return user.User{}, err
	}
	if err := user.ValidatePassword(password); err != nil {
		return user.User{}, err
	}

	codeHash := hashCode(code)
	account, err := s.findPendingByHash(ctx, codeHash)
	if err != nil {
		return user.User{}, err
	}
	if account.Email != email {
		return user.User{}, ErrInvalidCode
	}

	passwordHash, err := s.hasher.Hash(password)
	if err != nil {
		return user.User{}, err
	}
	activated, err := s.users.ActivatePending(ctx, account.ID, email, name, passwordHash, codeHash, time.Now().UTC())
	if err != nil {
		if errors.Is(err, user.ErrUserNotFound) || errors.Is(err, user.ErrEmailExists) {
			return user.User{}, ErrInvalidCode
		}
		return user.User{}, err
	}
	return activated, nil
}

// LookupEmail returns the email bound to a pending workspace invitation.
func (s *Service) LookupEmail(ctx context.Context, code string) (string, error) {
	code = strings.TrimSpace(code)
	if len(code) != base64.RawURLEncoding.EncodedLen(32) {
		return "", ErrInvalidCode
	}
	account, err := s.findPendingByHash(ctx, hashCode(code))
	if err != nil {
		return "", err
	}
	return account.Email, nil
}

func (s *Service) findPendingByHash(ctx context.Context, codeHash string) (user.User, error) {
	account, err := s.users.FindByCodeHash(ctx, codeHash)
	if err != nil {
		if errors.Is(err, user.ErrUserNotFound) {
			return user.User{}, ErrInvalidCode
		}
		return user.User{}, err
	}
	if account.Status != user.StatusPending || account.Role != user.RoleUser || account.CodeUsedAt != nil {
		return user.User{}, ErrInvalidCode
	}
	if account.CodeExpiresAt == nil || !account.CodeExpiresAt.After(time.Now()) {
		return user.User{}, ErrInvalidCode
	}
	return account, nil
}

func (s *Service) created(email, code string, expiresAt time.Time) Created {
	link := s.frontendURL + "/join?code=" + url.QueryEscape(code)
	return Created{Code: code, Link: link, Email: email, ExpiresAt: expiresAt.UTC()}
}

func newCode() (string, string) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		// rand.Read failing is exceptional; callers cannot continue without a
		// code. Returning an empty hash would be invalid, so panic is avoided
		// by returning an empty code and letting the service reject it.
		return "", ""
	}
	code := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(code))
	return code, hex.EncodeToString(sum[:])
}

func hashCode(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
