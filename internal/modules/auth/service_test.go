package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

type fakeUserRepository struct {
	byEmail map[string]user.User
	byID    map[uuid.UUID]user.User
}

func newFakeUserRepository() *fakeUserRepository {
	return &fakeUserRepository{
		byEmail: make(map[string]user.User),
		byID:    make(map[uuid.UUID]user.User),
	}
}

func (f *fakeUserRepository) Create(_ context.Context, newUser user.User) (user.User, error) {
	if _, exists := f.byEmail[newUser.Email]; exists {
		return user.User{}, user.ErrEmailExists
	}
	f.byEmail[newUser.Email] = newUser
	f.byID[newUser.ID] = newUser
	return newUser, nil
}

func (f *fakeUserRepository) FindByEmail(_ context.Context, email string) (user.User, error) {
	found, ok := f.byEmail[user.NormalizeEmail(email)]
	if !ok {
		return user.User{}, user.ErrUserNotFound
	}
	return found, nil
}

func (f *fakeUserRepository) FindByID(_ context.Context, id uuid.UUID) (user.User, error) {
	found, ok := f.byID[id]
	if !ok {
		return user.User{}, user.ErrUserNotFound
	}
	return found, nil
}

func (f *fakeUserRepository) FindByCodeHash(_ context.Context, codeHash string) (user.User, error) {
	for _, found := range f.byID {
		if found.Code == codeHash {
			return found, nil
		}
	}
	return user.User{}, user.ErrUserNotFound
}

func (f *fakeUserRepository) ActivatePending(_ context.Context, id uuid.UUID, email, name, passwordHash, codeHash string, codeUsedAt time.Time) (user.User, error) {
	found, ok := f.byID[id]
	if !ok || found.Status != user.StatusPending || found.Role != user.RoleUser || found.Code != codeHash {
		return user.User{}, user.ErrUserNotFound
	}
	found.Email = user.NormalizeEmail(email)
	found.Name = name
	found.PasswordHash = passwordHash
	found.Status = user.StatusActive
	found.CodeUsedAt = &codeUsedAt
	f.byID[id] = found
	f.byEmail[found.Email] = found
	return found, nil
}

func (f *fakeUserRepository) UpdatePendingInvitation(_ context.Context, id uuid.UUID, codeHash string, codeExpiresAt time.Time) (user.User, error) {
	found, ok := f.byID[id]
	if !ok || found.Status != user.StatusPending || found.Role != user.RoleUser {
		return user.User{}, user.ErrUserNotFound
	}
	found.Code = codeHash
	found.CodeExpiresAt = &codeExpiresAt
	found.CodeUsedAt = nil
	f.byID[id] = found
	f.byEmail[found.Email] = found
	return found, nil
}

type sessionEntry struct {
	userID    string
	expiresAt time.Time
}

type fakeSessionRepository struct {
	sessions map[string]sessionEntry
}

func newFakeSessionRepository() *fakeSessionRepository {
	return &fakeSessionRepository{sessions: make(map[string]sessionEntry)}
}

func (f *fakeSessionRepository) Create(_ context.Context, tokenHash, userID, _ string, expiresAt time.Time) error {
	if len(f.sessions) > 10_000 {
		return errors.New("session store full")
	}
	f.sessions[tokenHash] = sessionEntry{userID: userID, expiresAt: expiresAt}
	return nil
}

func (f *fakeSessionRepository) Load(_ context.Context, tokenHash string) (string, time.Time, error) {
	entry, ok := f.sessions[tokenHash]
	if !ok || time.Now().UTC().After(entry.expiresAt) {
		return "", time.Time{}, ErrSessionNotFound
	}
	return entry.userID, entry.expiresAt, nil
}

func (f *fakeSessionRepository) Delete(_ context.Context, tokenHash string) error {
	delete(f.sessions, tokenHash)
	return nil
}

func newTestService(t *testing.T) (*AuthService, *fakeUserRepository, *fakeSessionRepository) {
	t.Helper()
	users := newFakeUserRepository()
	sessions := newFakeSessionRepository()
	hasher := NewBcryptHasher(4)
	service, err := NewAuthService(users, sessions, hasher, time.Hour)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	return service, users, sessions
}

func seedUser(t *testing.T, users *fakeUserRepository, email, name, password string) user.User {
	t.Helper()
	hash, err := NewBcryptHasher(4).Hash(password)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	created, err := users.Create(context.Background(), mustUser(t, email, name, hash))
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return created
}

func mustUser(t *testing.T, email, name, passwordHash string) user.User {
	t.Helper()
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	used := now
	return user.User{
		ID:            uuid.New(),
		Email:         user.NormalizeEmail(email),
		Name:          name,
		PasswordHash:  passwordHash,
		Code:          strings.Repeat("a", 64),
		CodeExpiresAt: &expires,
		CodeUsedAt:    &used,
		Status:        user.StatusActive,
		Role:          user.RoleUser,
	}
}

func TestLoginSuccessCreatesSession(t *testing.T) {
	service, users, sessions := newTestService(t)
	seedUser(t, users, "demo@example.com", "Demo User", "password123")

	result, err := service.Login(context.Background(), "  Demo@Example.com ", "password123")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if result.User.Email != "demo@example.com" {
		t.Fatalf("email = %q, want normalized email", result.User.Email)
	}
	if len(result.Token) < 40 {
		t.Fatalf("token length = %d, want at least 40", len(result.Token))
	}
	if !result.ExpiresAt.After(time.Now()) {
		t.Fatalf("session expires at %v, want future", result.ExpiresAt)
	}
	if len(sessions.sessions) != 1 {
		t.Fatalf("stored sessions = %d, want 1", len(sessions.sessions))
	}
}

func TestLoginWrongPasswordAndUnknownEmailAreGeneric(t *testing.T) {
	service, users, _ := newTestService(t)
	seedUser(t, users, "demo@example.com", "Demo User", "password123")

	if _, err := service.Login(context.Background(), "demo@example.com", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := service.Login(context.Background(), "nobody@example.com", "password123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown email error = %v, want ErrInvalidCredentials", err)
	}
}

func TestUserFromTokenRejectsDeactivatedUser(t *testing.T) {
	service, users, sessions := newTestService(t)
	email := "inactive-session@example.com"
	created := seedUser(t, users, email, "Deactivated User", "password123")
	login, err := service.Login(context.Background(), email, "password123")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	deactivated := created
	deactivated.Status = user.StatusInactive
	users.byID[created.ID] = deactivated
	users.byEmail[email] = deactivated

	if _, _, err := service.UserFromToken(context.Background(), login.Token); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("UserFromToken error = %v, want ErrInvalidSession", err)
	}
	if len(sessions.sessions) != 0 {
		t.Fatalf("stored sessions = %d, want 0 after deactivation", len(sessions.sessions))
	}
	if _, err := service.Login(context.Background(), email, "password123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login error = %v, want ErrInvalidCredentials", err)
	}
}

func TestUserFromTokenAndLogout(t *testing.T) {
	service, users, _ := newTestService(t)
	seedUser(t, users, "demo@example.com", "Demo User", "password123")

	login, err := service.Login(context.Background(), "demo@example.com", "password123")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	found, expiresAt, err := service.UserFromToken(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("UserFromToken: %v", err)
	}
	if found.Email != "demo@example.com" {
		t.Fatalf("email = %q, want demo@example.com", found.Email)
	}
	if !expiresAt.Equal(login.ExpiresAt) {
		t.Fatalf("expiresAt = %v, want %v", expiresAt, login.ExpiresAt)
	}

	if err := service.Logout(context.Background(), login.Token); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, _, err := service.UserFromToken(context.Background(), login.Token); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("UserFromToken after logout = %v, want ErrInvalidSession", err)
	}
	if err := service.Logout(context.Background(), login.Token); err != nil {
		t.Fatalf("second Logout should be idempotent: %v", err)
	}
}

func TestExpiredSessionIsRejected(t *testing.T) {
	service, users, sessions := newTestService(t)
	seedUser(t, users, "demo@example.com", "Demo User", "password123")

	token, tokenHash, err := newSessionToken()
	if err != nil {
		t.Fatalf("newSessionToken: %v", err)
	}
	if err := sessions.Create(context.Background(), tokenHash, users.byEmail["demo@example.com"].ID.String(), users.byEmail["demo@example.com"].PasswordHash, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatalf("Create expired session: %v", err)
	}
	if _, _, err := service.UserFromToken(context.Background(), token); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expired session error = %v, want ErrInvalidSession", err)
	}
}

func TestLogoutEmptyToken(t *testing.T) {
	service, _, _ := newTestService(t)
	if err := service.Logout(context.Background(), ""); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("Logout(empty) error = %v, want ErrInvalidSession", err)
	}
}
