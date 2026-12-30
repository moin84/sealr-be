package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/config"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/invite"
	"sealr/internal/modules/signup"
	"sealr/internal/modules/superuser"
	"sealr/internal/modules/user"
)

type fakeAuthService struct {
	loginResult auth.LoginResult
	loginErr    error
	logoutErr   error
	user        user.User
	userErr     error

	lastLoginEmail    string
	lastLoginPassword string
	lastRegisterEmail string
	lastRegisterName  string
	lastLogoutToken   string
}

func (f *fakeAuthService) Login(_ context.Context, email, password string) (auth.LoginResult, error) {
	f.lastLoginEmail = email
	f.lastLoginPassword = password
	return f.loginResult, f.loginErr
}

func (f *fakeAuthService) Logout(_ context.Context, token string) error {
	f.lastLogoutToken = token
	return f.logoutErr
}

func (f *fakeAuthService) UserFromToken(_ context.Context, token string) (user.User, time.Time, error) {
	if token != "valid-token" {
		return user.User{}, time.Time{}, auth.ErrInvalidSession
	}
	return f.user, time.Now().Add(time.Hour), f.userErr
}

type fakeReadiness struct {
	err error
}

func (f fakeReadiness) Ping(context.Context) error { return f.err }

func testConfig() config.Config {
	return config.Config{
		CookieSecure:   false,
		AllowedOrigins: []string{"http://localhost:5173", "http://localhost:8080"},
		InvitationTTL:  time.Hour,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type fakeSignupService struct {
	result signup.Result
	err    error
	calls  int

	lastCode     string
	lastEmail    string
	lastName     string
	lastPassword string
}

func (f *fakeSignupService) Register(_ context.Context, email, name, password, code string) (signup.Result, error) {
	f.calls++
	f.lastCode = code
	f.lastEmail = email
	f.lastName = name
	f.lastPassword = password
	if f.err != nil {
		return signup.Result{}, f.err
	}
	return f.result, nil
}

func newTestRouter(authService *fakeAuthService, readiness Readiness) http.Handler {
	return NewRouter(authService, nil, &fakeSignupService{}, nil, nil, &fakeProjectService{}, nil, readiness, testConfig(), discardLogger())
}

func newRegisterRouter(authService *fakeAuthService, signup SignupService, readiness Readiness) http.Handler {
	return NewRouter(authService, nil, signup, nil, nil, &fakeProjectService{}, nil, readiness, testConfig(), discardLogger())
}

type fakeInviteService struct {
	created     invite.Created
	err         error
	lastEmail   string
	lastExpires time.Time
}

func (f *fakeInviteService) Create(_ context.Context, email string, expiresAt time.Time) (invite.Created, error) {
	f.lastEmail = email
	f.lastExpires = expiresAt
	if f.err != nil {
		return invite.Created{}, f.err
	}
	return f.created, nil
}

func (f *fakeInviteService) LookupEmail(_ context.Context, _ string) (string, error) {
	return f.created.Email, f.err
}

func newInvitationRouter(authService *fakeAuthService, inviteService InviteService, readiness Readiness) http.Handler {
	return NewRouter(authService, nil, &fakeSignupService{}, inviteService, nil, &fakeProjectService{}, nil, readiness, testConfig(), discardLogger())
}

func newProjectRouter(authService *fakeAuthService, projectService ProjectService, readiness Readiness) http.Handler {
	return NewRouter(authService, nil, &fakeSignupService{}, nil, nil, projectService, nil, readiness, testConfig(), discardLogger())
}

func testSuperAdmin(t *testing.T, email, name string) user.User {
	t.Helper()
	account := testUserWith(t, email, name)
	account.Role = user.RoleSuperAdmin
	account.Status = user.StatusActive
	return account
}

func testUserWith(t *testing.T, email, name string) user.User {
	t.Helper()
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	used := now
	return user.User{
		ID:            uuid.New(),
		Email:         user.NormalizeEmail(email),
		Name:          name,
		PasswordHash:  "$2a$04not-a-real-hash",
		Code:          strings.Repeat("a", 64),
		CodeExpiresAt: &expires,
		CodeUsedAt:    &used,
		Status:        user.StatusActive,
		Role:          user.RoleUser,
	}
}

func testUser(t *testing.T) user.User {
	t.Helper()
	return testUserWith(t, "demo@example.com", "Demo User")
}

func doRequest(router http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

func decodeSessionResponse(t *testing.T, recorder *httptest.ResponseRecorder) sessionResponse {
	t.Helper()
	var response sessionResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return response
}

func TestLoginSuccessSetsSessionCookie(t *testing.T) {
	fake := &fakeAuthService{
		loginResult: auth.LoginResult{
			User:      testUser(t),
			Token:     "session-token",
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	router := newTestRouter(fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/session", `{"email":" Demo@Example.com ","password":"password123"}`, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}

	response := decodeSessionResponse(t, recorder)
	if response.User.Name != "Demo User" || response.User.Email != "demo@example.com" {
		t.Fatalf("unexpected user: %+v", response.User)
	}
	if fake.lastLoginEmail != "demo@example.com" {
		t.Fatalf("email passed to auth = %q, want normalized email", fake.lastLoginEmail)
	}
	if fake.lastLoginPassword != "password123" {
		t.Fatalf("password passed to auth = %q", fake.lastLoginPassword)
	}

	var sessionCookie *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil {
		t.Fatal("session cookie was not set")
	}
	if sessionCookie.Value != "session-token" {
		t.Fatalf("session token = %q, want session-token", sessionCookie.Value)
	}
	if !sessionCookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v, want Lax", sessionCookie.SameSite)
	}
	if sessionCookie.Secure {
		t.Fatal("Secure flag should be false in the test configuration")
	}
}

func TestLoginWrongPasswordReturns401(t *testing.T) {
	fake := &fakeAuthService{loginErr: auth.ErrInvalidCredentials}
	router := newTestRouter(fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/session", `{"email":"demo@example.com","password":"wrong"}`, nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	var response errorResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if response.Error != "invalid_credentials" {
		t.Fatalf("error code = %q, want invalid_credentials", response.Error)
	}
}

func TestLoginMalformedAndOversizedRequests(t *testing.T) {
	router := newTestRouter(&fakeAuthService{}, fakeReadiness{})

	if recorder := doRequest(router, http.MethodPost, "/api/session", `{invalid json`, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", recorder.Code)
	}
	body := `{"email":"demo@example.com","password":"` + strings.Repeat("a", 73) + `"}`
	if recorder := doRequest(router, http.MethodPost, "/api/session", body, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("oversized password status = %d, want 400", recorder.Code)
	}
	if recorder := doRequest(router, http.MethodPost, "/api/session", `{"email":"","password":"x"}`, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("empty fields status = %d, want 400", recorder.Code)
	}
}

func TestRegisterDoesNotStartSession(t *testing.T) {
	account := testUserWith(t, "new@example.com", "New User")
	signupFake := &fakeSignupService{result: signup.Result{User: account}}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register", `{"name":"  New User  ","email":"New@Example.com","password":"long-enough-password","code":"test-code"}`, nil)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	response := decodeSessionResponse(t, recorder)
	if response.User.Name != "New User" || response.User.Email != "new@example.com" {
		t.Fatalf("unexpected user: %+v", response.User)
	}
	if signupFake.lastName != "New User" || signupFake.lastEmail != "new@example.com" ||
		signupFake.lastPassword != "long-enough-password" || signupFake.lastCode != "test-code" {
		t.Fatalf("signup input = %+v", signupFake)
	}

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			t.Fatal("registration started a session")
		}
	}
}

func TestRegisterDuplicateReturns409(t *testing.T) {
	signupFake := &fakeSignupService{err: user.ErrEmailExists}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})
	recorder := doRequest(router, http.MethodPost, "/api/register", `{"name":"User","email":"dup@example.com","password":"password123","code":"test-code"}`, nil)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", recorder.Code)
	}
	var response errorResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if response.Error != "email_exists" {
		t.Fatalf("error code = %q, want email_exists", response.Error)
	}
}

func TestRegisterValidationReturns400(t *testing.T) {
	signupFake := &fakeSignupService{}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	tests := map[string]string{
		"short password": `{"name":"User","email":"user@example.com","password":"short"}`,
		"invalid email":  `{"name":"User","email":"not-an-email","password":"password123"}`,
		"empty name":     `{"name":"   ","email":"user@example.com","password":"password123"}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			if recorder := doRequest(router, http.MethodPost, "/api/register", body, nil); recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", recorder.Code)
			}
		})
	}
	if signupFake.calls != 0 {
		t.Fatalf("signup was called for invalid registration: %d", signupFake.calls)
	}
}

func TestRegisterMissingCodeReturns400(t *testing.T) {
	signupFake := &fakeSignupService{}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register", `{"name":"User","email":"user@example.com","password":"password123"}`, nil)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body)
	}
	if signupFake.calls != 0 {
		t.Fatalf("signup was called without a code: %d", signupFake.calls)
	}
}

func TestMeRequiresSession(t *testing.T) {
	router := newTestRouter(&fakeAuthService{user: testUser(t)}, fakeReadiness{})

	if recorder := doRequest(router, http.MethodGet, "/api/session/me", "", nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	recorder := doRequest(router, http.MethodGet, "/api/session/me", "", map[string]string{"Cookie": sessionCookieName + "=bad-token"})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 for invalid token", recorder.Code)
	}
	recorder = doRequest(router, http.MethodGet, "/api/session/me", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	response := decodeSessionResponse(t, recorder)
	if response.User.Email != "demo@example.com" {
		t.Fatalf("email = %q, want demo@example.com", response.User.Email)
	}
}

func TestMePermissions(t *testing.T) {
	t.Run("regular user", func(t *testing.T) {
		router := newTestRouter(&fakeAuthService{user: testUser(t)}, fakeReadiness{})
		recorder := doRequest(router, http.MethodGet, "/api/me/permissions", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
		}
		var body mePermissionsResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.CanCreateProjects || body.CanUpdateProjects || body.CanManageMembers {
			t.Fatalf("regular user permissions = %+v, want all false", body)
		}
	})

	t.Run("super admin", func(t *testing.T) {
		router := newTestRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Super Admin")}, fakeReadiness{})
		recorder := doRequest(router, http.MethodGet, "/api/me/permissions", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
		}
		var body mePermissionsResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !body.CanCreateProjects || !body.CanUpdateProjects || !body.CanManageMembers {
			t.Fatalf("super admin permissions = %+v, want all true", body)
		}
	})

	t.Run("no session", func(t *testing.T) {
		router := newTestRouter(&fakeAuthService{user: testUser(t)}, fakeReadiness{})
		recorder := doRequest(router, http.MethodGet, "/api/me/permissions", "", nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", recorder.Code)
		}
	})
}

func TestLogoutClearsCookieAndRevokesSession(t *testing.T) {
	fake := &fakeAuthService{}
	router := newTestRouter(fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/session/logout", "", map[string]string{"Cookie": sessionCookieName + "=session-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if fake.lastLogoutToken != "session-token" {
		t.Fatalf("logout token = %q, want session-token", fake.lastLogoutToken)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || sessionCookie.MaxAge >= 0 || sessionCookie.Value != "" {
		t.Fatalf("session cookie was not cleared: %+v", sessionCookie)
	}
}

func TestCrossOriginWriteIsForbidden(t *testing.T) {
	fake := &fakeAuthService{}
	router := newTestRouter(fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/session", `{"email":"a@example.com","password":"password123"}`, map[string]string{"Origin": "https://evil.example"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	if fake.lastLoginEmail != "" {
		t.Fatal("auth should not be called for a cross-origin request")
	}
}

func TestAllowedOriginGetsCorsHeaders(t *testing.T) {
	router := newTestRouter(&fakeAuthService{loginErr: auth.ErrInvalidCredentials}, fakeReadiness{})
	recorder := doRequest(router, http.MethodPost, "/api/session", `{"email":"a@example.com","password":"password123"}`, map[string]string{"Origin": "http://localhost:5173"})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if recorder.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("ACAO = %q, want allowed origin", recorder.Header().Get("Access-Control-Allow-Origin"))
	}
	if recorder.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("Allow-Credentials header was not set")
	}
}

func TestPreflightIsAllowed(t *testing.T) {
	router := newTestRouter(&fakeAuthService{}, fakeReadiness{})
	recorder := doRequest(router, http.MethodOptions, "/api/session", "", map[string]string{"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", recorder.Code)
	}
	if recorder.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("ACAO = %q, want allowed origin", recorder.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestHealthAndReadiness(t *testing.T) {
	router := newTestRouter(&fakeAuthService{}, fakeReadiness{})
	if recorder := doRequest(router, http.MethodGet, "/healthz", "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", recorder.Code)
	}
	router = newTestRouter(&fakeAuthService{}, fakeReadiness{err: context.DeadlineExceeded})
	if recorder := doRequest(router, http.MethodGet, "/readyz", "", nil); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz status = %d, want 503", recorder.Code)
	}
	router = newTestRouter(&fakeAuthService{}, fakeReadiness{})
	if recorder := doRequest(router, http.MethodGet, "/readyz", "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("readyz status = %d, want 200", recorder.Code)
	}
}

func TestRequestIDIsReturned(t *testing.T) {
	router := newTestRouter(&fakeAuthService{}, fakeReadiness{})
	recorder := doRequest(router, http.MethodGet, "/healthz", "", nil)
	if recorder.Header().Get("X-Request-ID") == "" {
		t.Fatal("X-Request-ID header was not set")
	}
	recorder = doRequest(router, http.MethodGet, "/healthz", "", map[string]string{"X-Request-ID": "client-id"})
	if recorder.Header().Get("X-Request-ID") != "client-id" {
		t.Fatalf("X-Request-ID = %q, want client-id", recorder.Header().Get("X-Request-ID"))
	}
}

func TestRegisterSuperUserInvalidCodeReturns403(t *testing.T) {
	signupFake := &fakeSignupService{err: superuser.ErrInvalidCode}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register", `{"name":"Admin","email":"admin@example.com","password":"password123","code":"bad-code"}`, nil)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
	var response errorResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if response.Error != "setup_required" {
		t.Fatalf("error code = %q, want setup_required", response.Error)
	}
	if signupFake.calls != 1 {
		t.Fatalf("signup calls = %d, want 1", signupFake.calls)
	}
}

func TestRegisterSuperUserCodeActivatesSuperAdminWithoutSession(t *testing.T) {
	account := testSuperAdmin(t, "admin@example.com", "Super Admin")
	signupFake := &fakeSignupService{result: signup.Result{User: account}}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register",
		`{"name":"  Super Admin  ","email":"Admin@Example.com","password":"password123","code":"super-user-code"}`, nil)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	response := decodeSessionResponse(t, recorder)
	if response.User.Name != "Super Admin" || response.User.Email != "admin@example.com" {
		t.Fatalf("unexpected user: %+v", response.User)
	}
	if signupFake.lastCode != "super-user-code" || signupFake.lastEmail != "admin@example.com" ||
		signupFake.lastName != "Super Admin" || signupFake.lastPassword != "password123" {
		t.Fatalf("unexpected signup input: %+v", signupFake)
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			t.Fatal("super user signup started a session")
		}
	}
}

func TestRegisterSuperUserWrongCodeReturns403(t *testing.T) {
	signupFake := &fakeSignupService{err: superuser.ErrInvalidCode}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register",
		`{"name":"Admin","email":"admin@example.com","password":"password123","code":"wrong-code"}`, nil)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	var response errorResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if response.Error != "setup_required" {
		t.Fatalf("error code = %q, want setup_required", response.Error)
	}
}

func TestRegisterSuperUserEmailExistsReturns409(t *testing.T) {
	signupFake := &fakeSignupService{err: user.ErrEmailExists}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register",
		`{"name":"Admin","email":"admin@example.com","password":"password123","code":"super-user-code"}`, nil)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", recorder.Code)
	}
}

func TestRegisterDelegatesToSignupUseCase(t *testing.T) {
	account := testUserWith(t, "regular@example.com", "Regular User")
	signupFake := &fakeSignupService{result: signup.Result{User: account}}
	router := newRegisterRouter(&fakeAuthService{}, signupFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/register",
		`{"name":"Regular User","email":"regular@example.com","password":"password123","code":"stale-code"}`, nil)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	if signupFake.calls != 1 || signupFake.lastCode != "stale-code" || signupFake.lastEmail != "regular@example.com" {
		t.Fatalf("unexpected signup delegation: %+v", signupFake)
	}
}

func TestCreateInvitationRequiresSuperAdmin(t *testing.T) {
	fake := &fakeAuthService{user: testUser(t)}
	inviteFake := &fakeInviteService{created: invite.Created{Code: "invite-code", Link: "http://localhost:5173/join?code=invite-code", Email: "new@example.com"}}
	router := newInvitationRouter(fake, inviteFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/invitations", `{"email":"new@example.com"}`, map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
	if inviteFake.lastEmail != "" {
		t.Fatalf("invitation created for non-super-admin: %q", inviteFake.lastEmail)
	}
}

func TestCreateInvitationReturnsCodeAndLink(t *testing.T) {
	fake := &fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Super Admin")}
	expires := time.Now().Add(time.Hour).UTC()
	inviteFake := &fakeInviteService{created: invite.Created{
		Code:      "invite-code",
		Link:      "http://localhost:5173/join?code=invite-code",
		Email:     "new@example.com",
		ExpiresAt: expires,
	}}
	router := newInvitationRouter(fake, inviteFake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/invitations", `{"email":"new@example.com"}`, map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	var response invitationResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if response.Code != "invite-code" || response.Link != "http://localhost:5173/join?code=invite-code" || response.Email != "new@example.com" {
		t.Fatalf("unexpected invitation response: %+v", response)
	}
	if response.ExpiresAt.IsZero() || !response.ExpiresAt.Equal(expires) {
		t.Fatalf("expiresAt = %v, want %v", response.ExpiresAt, expires)
	}
	if inviteFake.lastEmail != "new@example.com" {
		t.Fatalf("lastEmail = %q", inviteFake.lastEmail)
	}
}

func TestUserGroupMe(t *testing.T) {
	router := newTestRouter(&fakeAuthService{user: testUser(t)}, fakeReadiness{})

	if recorder := doRequest(router, http.MethodGet, "/user/me", "", nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status without cookie = %d, want 401", recorder.Code)
	}
	if recorder := doRequest(router, http.MethodGet, "/user/me", "", map[string]string{"Cookie": sessionCookieName + "=bad-token"}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status with invalid token = %d, want 401", recorder.Code)
	}
	recorder := doRequest(router, http.MethodGet, "/user/me", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status with valid token = %d, want 200", recorder.Code)
	}
	response := decodeSessionResponse(t, recorder)
	if response.User.Email != "demo@example.com" {
		t.Fatalf("email = %q, want demo@example.com", response.User.Email)
	}
}

func TestInvitationLookup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		err    error
		status int
	}{
		{name: "valid", body: `{"code":"invite-code"}`, status: http.StatusOK},
		{name: "missing", body: `{}`, status: http.StatusBadRequest},
		{name: "invalid", body: `{"code":"unknown"}`, err: invite.ErrInvalidCode, status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invites := &fakeInviteService{created: invite.Created{Email: "invited@example.com", Code: "invite-code"}, err: tc.err}
			router := newInvitationRouter(&fakeAuthService{}, invites, fakeReadiness{})
			request := httptest.NewRequest(http.MethodPost, "/api/invitations/lookup", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d, cache = %q, want %d and no-store", response.Code, response.Header().Get("Cache-Control"), tc.status)
			}
			if tc.status == http.StatusOK {
				if response.Body.String() != "{\"email\":\"invited@example.com\"}\n" {
					t.Fatalf("unexpected invitation lookup payload %s", response.Body)
				}
			} else if strings.Contains(response.Body.String(), "invited@example.com") {
				t.Fatal("invited email disclosed on failure")
			}
		})
	}
}
