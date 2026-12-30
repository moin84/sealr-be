package app_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/invite"
	"sealr/internal/modules/project"
	"sealr/internal/transport/httpapi"
)

func TestWorkspaceInvitationsAndMemberships(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: uuid.NewString(), InvitationTTL: time.Hour}
	application, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	admin := bootstrapSuperAdmin(t, ctx, application, cfg.SuperUserCode, uuid.NewString()+"@example.com")
	login := func(email string) string {
		t.Helper()
		result, err := application.Auth.Login(ctx, email, "password123")
		if err != nil {
			t.Fatal(err)
		}
		return result.Token
	}
	adminToken := login(admin.Email)
	router := httpapi.NewRouter(application.Auth, application.Passwords, application.Signup, application.Invite, application.Workspace, application.Project, application.Secrets, application, cfg, logger)
	request := func(method, path, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "sealr_session", Value: token})
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s returned %d, want %d, body %s", method, path, res.Code, want, res.Body)
		}
		return res
	}
	createProject := func(name string) uuid.UUID {
		t.Helper()
		created, err := application.Project.Create(ctx, project.CreateInput{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	alpha, beta, gamma := createProject("Workspace Alpha"), createProject("Workspace Beta"), createProject("Workspace Gamma")
	path := func(id uuid.UUID) string { return fmt.Sprintf("/api/projects/%s/members", id) }
	email := uuid.NewString() + "@example.com"
	memberBody := fmt.Sprintf(`{"email":%q,"role":"member","permissions":{"add":true}}`, email)
	adminBody := fmt.Sprintf(`{"email":%q,"role":"project_admin"}`, email)
	request("POST", path(alpha), adminToken, memberBody, http.StatusNotFound)

	issueInvitation := func() string {
		t.Helper()
		response := request("POST", "/api/invitations", adminToken, fmt.Sprintf(`{"email":%q}`, email), http.StatusCreated)
		var result struct{ Code string }
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Code == "" {
			t.Fatalf("invalid invitation response: %v", err)
		}
		return result.Code
	}
	lookup := func(code string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return request("POST", "/api/invitations/lookup", "", fmt.Sprintf(`{"code":%q}`, code), status)
	}
	oldCode := issueInvitation()
	request("GET", "/api/members", "", "", http.StatusUnauthorized)
	workspace := request("GET", "/api/members", adminToken, "", http.StatusOK)
	var rosterResponse struct {
		Members []map[string]string `json:"members"`
	}
	if err := json.Unmarshal(workspace.Body.Bytes(), &rosterResponse); err != nil {
		t.Fatal(err)
	}
	var foundPending, foundAdmin bool
	for _, member := range rosterResponse.Members {
		if len(member) != 5 || strings.HasSuffix(member["email"], "@sealr.invalid") {
			t.Fatal("workspace roster exposed unexpected fields or a bootstrap placeholder")
		}
		foundPending = foundPending || (member["email"] == email && member["status"] == "pending")
		foundAdmin = foundAdmin || (member["email"] == admin.Email && member["role"] == "super_admin")
	}
	if !foundPending || !foundAdmin {
		t.Fatal("workspace roster is missing a pending invitation or the super admin")
	}
	lookup(cfg.SuperUserCode, http.StatusForbidden)
	if body := lookup(oldCode, http.StatusOK).Body.String(); body != fmt.Sprintf("{\"email\":%q}\n", email) {
		t.Fatal("pending invitation lookup did not return the matching email")
	}
	request("POST", path(alpha), adminToken, memberBody, http.StatusCreated)
	request("POST", path(beta), adminToken, adminBody, http.StatusCreated)
	request("POST", path(beta), adminToken, memberBody, http.StatusConflict)
	projectBefore, err := application.Project.GetForActor(ctx, admin, alpha)
	if err != nil || projectBefore.MemberCount != 0 {
		t.Fatalf("pending assignment counted as active: %+v, %v", projectBefore, err)
	}
	roster := request("GET", path(alpha), adminToken, "", http.StatusOK)
	if !strings.Contains(roster.Body.String(), `"status":"invited"`) {
		t.Fatal("pending assignment missing on admin roster")
	}
	if _, err := application.Auth.Login(ctx, email, "password123"); err == nil {
		t.Fatal("pending account could sign in")
	}

	code := issueInvitation()
	lookup(oldCode, http.StatusForbidden)
	lookup(code, http.StatusOK)
	register := func(email, code string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return request("POST", "/api/register", "", fmt.Sprintf(`{"email":%q,"code":%q,"name":"New Member","password":"password123"}`, email, code), status)
	}
	register(email, oldCode, http.StatusForbidden)
	register("wrong@example.com", code, http.StatusForbidden)
	if len(register(email, code, http.StatusCreated).Result().Cookies()) != 0 {
		t.Fatal("registration unexpectedly started a session")
	}
	register(email, code, http.StatusForbidden)
	lookup(code, http.StatusForbidden)

	expired, err := application.Invite.Create(ctx, uuid.NewString()+"@example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Store an expired replacement through the repository, as an existing invitation can age out.
	expiredUser, err := bundle.Users.FindByEmail(ctx, expired.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Users.UpdatePendingInvitation(ctx, expiredUser.ID, expiredUser.Code, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	lookup(expired.Code, http.StatusForbidden)

	memberToken := login(email)
	request("GET", "/api/members", memberToken, "", http.StatusForbidden)
	workspace = request("GET", "/api/members", adminToken, "", http.StatusOK)
	if err := json.Unmarshal(workspace.Body.Bytes(), &rosterResponse); err != nil {
		t.Fatal(err)
	}
	foundActive := false
	for _, member := range rosterResponse.Members {
		foundActive = foundActive || (member["email"] == email && member["status"] == "active" && member["name"] == "New Member")
	}
	if !foundActive {
		t.Fatal("workspace roster did not reflect signup")
	}
	checkProjects := func(want []uuid.UUID) {
		t.Helper()
		result := request("GET", "/api/projects", memberToken, "", http.StatusOK)
		var projects []project.Project
		if err := json.Unmarshal(result.Body.Bytes(), &projects); err != nil || len(projects) != len(want) {
			t.Fatalf("projects did not match expected assignments: %s, %v", result.Body, err)
		}
		for _, id := range want {
			if !containsProjectID(projects, id) {
				t.Fatalf("missing project %s", id)
			}
		}
	}
	checkProjects([]uuid.UUID{alpha, beta})
	request("GET", path(gamma), memberToken, "", http.StatusForbidden)
	request("POST", path(beta), memberToken, memberBody, http.StatusForbidden)
	roster = request("GET", path(alpha), memberToken, "", http.StatusOK)
	if !strings.Contains(roster.Body.String(), `"status":"joined"`) || !strings.Contains(roster.Body.String(), `"add":true`) {
		t.Fatal("active assignment or role permissions missing")
	}
	roster = request("GET", path(beta), memberToken, "", http.StatusOK)
	if !strings.Contains(roster.Body.String(), `"role":"project_admin"`) || !strings.Contains(roster.Body.String(), `"delete":true`) {
		t.Fatal("assigned project admin permissions missing")
	}
	request("POST", path(gamma), adminToken, memberBody, http.StatusCreated)
	checkProjects([]uuid.UUID{alpha, beta, gamma})

	pendingEmail := uuid.NewString() + "@example.com"
	newInvitation, err := application.Invite.Create(ctx, pendingEmail, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	request("POST", path(alpha), adminToken, fmt.Sprintf(`{"email":%q,"role":"member"}`, pendingEmail), http.StatusCreated)
	if roster := request("GET", path(alpha), memberToken, "", http.StatusOK); strings.Contains(roster.Body.String(), pendingEmail) {
		t.Fatal("regular roster disclosed a pending workspace invitation")
	}

	// Pause redemption after the old code has passed its initial lookup,
	// then renew the invitation before activation touches the database.
	hasher := pausedHasher{started: make(chan struct{}), resume: make(chan struct{})}
	pausedInvite, err := invite.NewService(bundle.Users, hasher, cfg.FrontendURL)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		_, err := pausedInvite.Redeem(ctx, newInvitation.Code, pendingEmail, "Pending Member", "password123")
		finished <- err
	}()
	select {
	case <-hasher.started:
	case err := <-finished:
		t.Fatalf("redemption failed before hashing: %v", err)
	case <-time.After(5 * time.Second):
		close(hasher.resume)
		t.Fatal("redemption did not reach the password hasher")
	}
	renewed, renewalErr := application.Invite.Create(ctx, pendingEmail, time.Now().Add(time.Hour))
	close(hasher.resume)
	if renewalErr != nil {
		t.Fatal(renewalErr)
	}
	if err := <-finished; !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("redemption with a concurrently replaced code = %v", err)
	}
	register(pendingEmail, renewed.Code, http.StatusCreated)
}

type pausedHasher struct {
	started chan struct{}
	resume  chan struct{}
}

func (h pausedHasher) Hash(password string) (string, error) {
	close(h.started)
	<-h.resume
	return auth.NewBcryptHasher(4).Hash(password)
}
