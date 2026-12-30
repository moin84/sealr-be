package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

var (
	// ErrInvalidCredentials is intentionally generic so login responses do not
	// reveal whether an email exists.
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrInvalidSession is returned when a session token is missing, unknown
	// or expired.
	ErrInvalidSession = errors.New("invalid or expired session")
	// ErrSessionNotFound is an internal repository error for a missing row.
	ErrSessionNotFound = errors.New("session not found")
)

// SessionRepository is the port for session persistence. Only SHA-256 hashes
// of tokens are stored.
type SessionRepository interface {
	Create(ctx context.Context, tokenHash, userID, passwordHash string, expiresAt time.Time) error
	Load(ctx context.Context, tokenHash string) (userID string, expiresAt time.Time, err error)
	Delete(ctx context.Context, tokenHash string) error
}

// LoginResult is a successful authentication. Token is the raw bearer value
// and is returned once; the store keeps only its hash.
type LoginResult struct {
	User      user.User
	Token     string
	ExpiresAt time.Time
}

// AuthService owns credential verification and session lifecycle.
type AuthService struct {
	users     user.Repository
	sessions  SessionRepository
	hasher    PasswordHasher
	ttl       time.Duration
	dummyHash string
}

// NewAuthService wires the auth use cases. A dummy hash is verified when an
// email is unknown so response timing is closer to a wrong-password attempt.
func NewAuthService(users user.Repository, sessions SessionRepository, hasher PasswordHasher, ttl time.Duration) (*AuthService, error) {
	if users == nil {
		return nil, errors.New("user repository is required")
	}
	if sessions == nil {
		return nil, errors.New("session repository is required")
	}
	if hasher == nil {
		return nil, errors.New("password hasher is required")
	}
	if ttl <= 0 {
		return nil, errors.New("session TTL must be positive")
	}
	dummyHash, err := hasher.Hash("timing-equalizer-not-a-real-password")
	if err != nil {
		return nil, err
	}
	return &AuthService{
		users:     users,
		sessions:  sessions,
		hasher:    hasher,
		ttl:       ttl,
		dummyHash: dummyHash,
	}, nil
}

// Login verifies credentials and returns a new session token. Unknown emails
// and wrong passwords both return ErrInvalidCredentials.
func (s *AuthService) Login(ctx context.Context, email, password string) (LoginResult, error) {
	email = user.NormalizeEmail(email)
	if email == "" || password == "" {
		return LoginResult{}, ErrInvalidCredentials
	}

	found, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, user.ErrUserNotFound) {
			_ = s.hasher.Verify(s.dummyHash, password)
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, err
	}

	if !s.hasher.Verify(found.PasswordHash, password) {
		return LoginResult{}, ErrInvalidCredentials
	}
	if found.Status != user.StatusActive {
		return LoginResult{}, ErrInvalidCredentials
	}
	return s.startSession(ctx, found)
}

// Logout deletes the session for token. It is idempotent.
func (s *AuthService) Logout(ctx context.Context, token string) error {
	if token == "" {
		return ErrInvalidSession
	}
	if err := s.sessions.Delete(ctx, hashToken(token)); err != nil {
		return err
	}
	return nil
}

// UserFromToken resolves a raw session token to its user and expiry.
func (s *AuthService) UserFromToken(ctx context.Context, token string) (user.User, time.Time, error) {
	if token == "" {
		return user.User{}, time.Time{}, ErrInvalidSession
	}
	userID, expiresAt, err := s.sessions.Load(ctx, hashToken(token))
	if err != nil {
		return user.User{}, time.Time{}, ErrInvalidSession
	}
	if time.Now().UTC().After(expiresAt) {
		return user.User{}, time.Time{}, ErrInvalidSession
	}
	userUUID, err := uuid.Parse(userID)
	if err != nil {
		return user.User{}, time.Time{}, ErrInvalidSession
	}
	found, err := s.users.FindByID(ctx, userUUID)
	if err != nil {
		if errors.Is(err, user.ErrUserNotFound) {
			return user.User{}, time.Time{}, ErrInvalidSession
		}
		return user.User{}, time.Time{}, err
	}
	if found.Status != user.StatusActive {
		// A deactivated user must not keep an existing session. Revoke it so
		// reactivation cannot resurrect a previously stolen token.
		_ = s.sessions.Delete(ctx, hashToken(token))
		return user.User{}, time.Time{}, ErrInvalidSession
	}
	return found, expiresAt, nil
}

func (s *AuthService) startSession(ctx context.Context, found user.User) (LoginResult, error) {
	token, tokenHash, err := newSessionToken()
	if err != nil {
		return LoginResult{}, err
	}
	expiresAt := time.Now().UTC().Add(s.ttl)
	if err := s.sessions.Create(ctx, tokenHash, found.ID.String(), found.PasswordHash, expiresAt); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{User: found, Token: token, ExpiresAt: expiresAt}, nil
}

func newSessionToken() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
