package app_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/transport/httpapi"
)

func TestPasswordRecoveryAndChange(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := strings.Repeat("b", 43)
	cfg := config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: bootstrapCode}
	application, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	admin := bootstrapSuperAdmin(t, ctx, application, bootstrapCode, uuid.NewString()+"@example.com")
	router := httpapi.NewRouter(application.Auth, application.Passwords, application.Signup, application.Invite, application.Workspace, application.Project, application.Secrets, application, cfg, logger)
	request := func(method, path, token, body string, status int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "sealr_session", Value: token})
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s %s returned %d, want %d, body %s", method, path, res.Code, status, res.Body)
		}
	}
	reset := func(email, code, password string, status int) {
		t.Helper()
		request("POST", "/api/password/reset", "", fmt.Sprintf(`{"email":%q,"code":%q,"new_password":%q}`, email, code, password), status)
	}
	login := func(email, password string) string {
		t.Helper()
		result, err := application.Auth.Login(ctx, email, password)
		if err != nil {
			t.Fatal(err)
		}
		return result.Token
	}
	issueInvite := func(email string) string {
		t.Helper()
		invitation, err := application.Invite.Create(ctx, email, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return invitation.Code
	}
	register := func(email, code string) {
		t.Helper()
		if _, err := application.Signup.Register(ctx, email, "Password Test", "password123", code); err != nil {
			t.Fatal(err)
		}
	}

	email := uuid.NewString() + "@example.com"
	code := issueInvite(email)
	reset(email, code, "new-password123", http.StatusForbidden)
	register(email, code)
	reset("wrong@example.com", code, "new-password123", http.StatusForbidden)
	reset(email, code, "short", http.StatusBadRequest)
	reset(admin.Email, bootstrapCode, "new-password123", http.StatusForbidden)

	expiredEmail := uuid.NewString() + "@example.com"
	expiredCode := issueInvite(expiredEmail)
	register(expiredEmail, expiredCode)
	if _, err := pool.Exec(ctx, `UPDATE users SET code_expires_at = NOW() - INTERVAL '1 minute' WHERE email = $1`, expiredEmail); err != nil {
		t.Fatal(err)
	}
	reset(expiredEmail, expiredCode, "new-password123", http.StatusForbidden)

	oldToken := login(email, "password123")
	reset(strings.ToUpper(email), code, "new-password123", http.StatusNoContent)
	reset(email, code, "different-password", http.StatusForbidden)
	request("GET", "/api/session/me", oldToken, "", http.StatusUnauthorized)
	request("POST", "/api/session", "", fmt.Sprintf(`{"email":%q,"password":"password123"}`, email), http.StatusUnauthorized)

	currentToken := login(email, "new-password123")
	otherToken := login(email, "new-password123")
	const changeBody = `{"current_password":"new-password123","new_password":"profile-password123"}`
	request("POST", "/api/me/password", "", changeBody, http.StatusUnauthorized)
	request("POST", "/api/me/password", currentToken, `{"current_password":"wrong","new_password":"profile-password123"}`, http.StatusForbidden)
	request("POST", "/api/me/password", currentToken, changeBody, http.StatusNoContent)
	request("GET", "/api/session/me", currentToken, "", http.StatusOK)
	request("GET", "/api/session/me", otherToken, "", http.StatusUnauthorized)
	request("POST", "/api/session/logout", currentToken, "", http.StatusOK)
	request("GET", "/api/session/me", currentToken, "", http.StatusUnauthorized)
	login(email, "profile-password123")

	firstRecovery, err := application.Passwords.IssueRecoveryCode(ctx, admin.Email)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := application.Passwords.IssueRecoveryCode(ctx, admin.Email)
	if err != nil {
		t.Fatal(err)
	}
	reset(admin.Email, firstRecovery.Code, "admin-password123", http.StatusForbidden)
	reset(admin.Email, recovery.Code, "admin-password123", http.StatusNoContent)
	reset(admin.Email, recovery.Code, "different-password", http.StatusForbidden)
	login(admin.Email, "admin-password123")

	report, err := bundle.Schema(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantColumns := map[string]bool{
		"users.invitation_recovery_used_at":  false,
		"password_recovery_codes.user_id":    false,
		"password_recovery_codes.code_hash":  false,
		"password_recovery_codes.expires_at": false,
	}
	for _, column := range report.Columns {
		key := column.Table + "." + column.Name
		if _, ok := wantColumns[key]; ok {
			wantColumns[key] = true
		}
	}
	for name, found := range wantColumns {
		if !found {
			t.Errorf("schema report missing %s", name)
		}
	}
	foundIndex := false
	for _, index := range report.Indexes {
		if index.Table == "password_recovery_codes" && index.Name == "password_recovery_codes_pkey" {
			foundIndex = true
		}
	}
	if !foundIndex {
		t.Error("schema report missing password recovery primary key")
	}
}
