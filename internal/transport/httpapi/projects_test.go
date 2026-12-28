package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/auth"
	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
)

type fakeProjectService struct {
	created     project.Project
	createErr   error
	createCall  int
	lastName    string
	createInput project.CreateInput

	updateResult    project.Project
	updateErr       error
	updateCall      int
	lastID          uuid.UUID
	lastNamePointer *string
	lastStatusPtr   *string

	list     []project.Project
	listErr  error
	listCall int

	listForActor     []project.Project
	listForActorErr  error
	listForActorCall int
	lastListActor    user.User

	getForActor      project.Project
	getForActorErr   error
	getForActorCall  int
	lastGetActor     user.User
	lastGetProjectID uuid.UUID

	inviteResult          project.CreatedInvitation
	inviteErr             error
	inviteCall            int
	lastInviteActor       user.User
	lastInviteProjectID   uuid.UUID
	lastInviteEmail       string
	lastInviteRole        string
	lastInvitePermissions project.Permissions
	lastInviteExpiresAt   time.Time

	redeemResult       project.RedemptionResult
	redeemErr          error
	redeemCall         int
	lastRedeemCode     string
	lastRedeemEmail    string
	lastRedeemName     string
	lastRedeemPassword string

	members                 []project.Membership
	membersErr              error
	membersCall             int
	lastMembershipProjectID uuid.UUID
	lastMembershipUserID    uuid.UUID
}

func (f *fakeProjectService) Create(_ context.Context, input project.CreateInput) (project.Project, error) {
	f.createCall++
	f.lastName = input.Name
	f.createInput = input
	if f.createErr != nil {
		return project.Project{}, f.createErr
	}
	return f.created, nil
}

func (f *fakeProjectService) Update(_ context.Context, id uuid.UUID, input project.UpdateInput) (project.Project, error) {
	f.updateCall++
	f.lastID = id
	f.lastNamePointer = input.Name
	f.lastStatusPtr = input.Status
	if f.updateErr != nil {
		return project.Project{}, f.updateErr
	}
	return f.updateResult, nil
}

func (f *fakeProjectService) List(_ context.Context) ([]project.Project, error) {
	f.listCall++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.list, nil
}

func (f *fakeProjectService) ListForActor(_ context.Context, actor user.User) ([]project.Project, error) {
	f.listForActorCall++
	f.lastListActor = actor
	if f.listForActorErr != nil {
		return nil, f.listForActorErr
	}
	if f.listForActor != nil {
		return f.listForActor, nil
	}
	return f.List(context.Background())
}

func (f *fakeProjectService) GetForActor(_ context.Context, actor user.User, id uuid.UUID) (project.Project, error) {
	f.getForActorCall++
	f.lastGetActor = actor
	f.lastGetProjectID = id
	if f.getForActorErr != nil {
		return project.Project{}, f.getForActorErr
	}
	return f.getForActor, nil
}

func (f *fakeProjectService) Invite(_ context.Context, actor user.User, projectID uuid.UUID, email, role string, permissions project.Permissions, expiresAt time.Time) (project.CreatedInvitation, error) {
	f.inviteCall++
	f.lastInviteActor = actor
	f.lastInviteProjectID = projectID
	f.lastInviteEmail = email
	f.lastInviteRole = role
	f.lastInvitePermissions = permissions
	f.lastInviteExpiresAt = expiresAt
	if f.inviteErr != nil {
		return project.CreatedInvitation{}, f.inviteErr
	}
	return f.inviteResult, nil
}

func (f *fakeProjectService) RedeemInvitation(_ context.Context, code, email, name, password string) (project.RedemptionResult, error) {
	f.redeemCall++
	f.lastRedeemCode = code
	f.lastRedeemEmail = email
	f.lastRedeemName = name
	f.lastRedeemPassword = password
	if f.redeemErr != nil {
		return project.RedemptionResult{}, f.redeemErr
	}
	return f.redeemResult, nil
}

func (f *fakeProjectService) GetMembership(_ context.Context, projectID, userID uuid.UUID) (project.Membership, error) {
	f.lastMembershipProjectID = projectID
	f.lastMembershipUserID = userID
	for _, membership := range f.members {
		if membership.ProjectID == projectID && membership.UserID == userID {
			return membership, nil
		}
	}
	return project.Membership{}, project.ErrMembershipNotFound
}

func (f *fakeProjectService) ListMembers(_ context.Context, projectID uuid.UUID) ([]project.Membership, error) {
	f.membersCall++
	f.lastMembershipProjectID = projectID
	if f.membersErr != nil {
		return nil, f.membersErr
	}
	return f.members, nil
}

func TestCreateProjectRequiresSuperAdmin(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects", `{"name":"Project One"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.createCall != 0 {
		t.Fatalf("create called for non-super-admin: %d", fake.createCall)
	}
}

func TestCreateProjectRequiresSession(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects", `{"name":"Project One"}`, nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.createCall != 0 {
		t.Fatalf("create called without a session: %d", fake.createCall)
	}
}

func TestCreateProjectReturnsCreated(t *testing.T) {
	created := project.Project{
		ID:   uuid.MustParse("11111111-1111-4111-8111-111111111111"),
		Name: "Project One", Description: "A sample",
		Slug:      "project-one",
		Status:    project.StatusDraft,
		CreatedAt: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC),
	}
	fake := &fakeProjectService{created: created}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects", `{"name":"Project One","description":"A sample","status":"draft"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.createInput.Description != "A sample" || fake.createInput.Status == nil || *fake.createInput.Status != "draft" {
		t.Fatal("missing project details")
	}
	if fake.lastName != "Project One" {
		t.Fatalf("lastName = %q, want %q", fake.lastName, "Project One")
	}

	var response projectResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Description != "A sample" || response.ID != created.ID.String() || response.Name != "Project One" || response.Slug != "project-one" || response.Status != project.StatusDraft {
		t.Fatalf("unexpected project response: %+v", response)
	}
	if !response.CreatedAt.Equal(created.CreatedAt) || !response.UpdatedAt.Equal(created.UpdatedAt) {
		t.Fatalf("unexpected timestamps: created=%v updated=%v", response.CreatedAt, response.UpdatedAt)
	}
}

func TestCreateProjectReturnsValidationError(t *testing.T) {
	fake := &fakeProjectService{createErr: project.ErrNameRequired}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects", `{"name":"   "}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestUpdateProjectRequiresSuperAdmin(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+id.String(),
		`{"name":"Renamed"}`, map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.updateCall != 0 {
		t.Fatalf("update called for non-super-admin: %d", fake.updateCall)
	}
}

func TestUpdateProjectRequiresSession(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+id.String(), `{"name":"Renamed"}`, nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.updateCall != 0 {
		t.Fatalf("update called without a session: %d", fake.updateCall)
	}
}

func TestUpdateProjectUpdatesNameAndStatus(t *testing.T) {
	name := "Renamed Project"
	status := project.StatusInactive
	updated := project.Project{
		ID:        uuid.MustParse("22222222-2222-4222-8222-222222222222"),
		Name:      name,
		Slug:      "project-one",
		Status:    status,
		CreatedAt: time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 12, 25, 18, 30, 0, 0, time.UTC),
	}
	fake := &fakeProjectService{updateResult: updated}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+updated.ID.String(),
		`{"name":"Renamed Project","status":"inactive"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastID != updated.ID {
		t.Fatalf("lastID = %s, want %s", fake.lastID, updated.ID)
	}
	if fake.lastNamePointer == nil || *fake.lastNamePointer != name {
		t.Fatalf("name pointer = %v, want %q", fake.lastNamePointer, name)
	}
	if fake.lastStatusPtr == nil || *fake.lastStatusPtr != status {
		t.Fatalf("status pointer = %v, want %q", fake.lastStatusPtr, status)
	}

	var response projectResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.ID != updated.ID.String() || response.Name != name || response.Slug != "project-one" || response.Status != status {
		t.Fatalf("unexpected update response: %+v", response)
	}
}

func TestUpdateProjectPartialNameOnlyLeavesStatusUnset(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+id.String(),
		`{"name":"Only Name"}`, map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastNamePointer == nil || *fake.lastNamePointer != "Only Name" {
		t.Fatalf("name pointer = %v, want %q", fake.lastNamePointer, "Only Name")
	}
	if fake.lastStatusPtr != nil {
		t.Fatalf("status pointer = %v, want nil", *fake.lastStatusPtr)
	}
}

func TestUpdateProjectAcceptsPutAlias(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPut, "/api/projects/"+id.String(),
		`{"status":"inactive"}`, map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastStatusPtr == nil || *fake.lastStatusPtr != project.StatusInactive {
		t.Fatalf("status pointer = %v, want %q", fake.lastStatusPtr, project.StatusInactive)
	}
}

func TestUpdateProjectNotFound(t *testing.T) {
	fake := &fakeProjectService{updateErr: project.ErrProjectNotFound}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+id.String(), `{"status":"inactive"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestUpdateProjectInvalidStatus(t *testing.T) {
	fake := &fakeProjectService{updateErr: project.ErrInvalidStatus}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})
	id := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	recorder := doRequest(router, http.MethodPatch, "/api/projects/"+id.String(), `{"status":"invalid"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestUpdateProjectInvalidID(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPatch, "/api/projects/not-a-uuid", `{"name":"Renamed"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.updateCall != 0 {
		t.Fatalf("update called with invalid id: %d", fake.updateCall)
	}
}

func TestListProjectsRequiresSession(t *testing.T) {
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: testSuperAdmin(t, "admin@example.com", "Admin")}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.listCall != 0 {
		t.Fatalf("list called without a session: %d", fake.listCall)
	}
}

func TestListProjectsReturnsProjectsWithZeroMemberCount(t *testing.T) {
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	fake := &fakeProjectService{list: []project.Project{
		{ID: uuid.MustParse("33333333-3333-4333-8333-333333333333"), Name: "First", Slug: "first", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now},
		{ID: uuid.MustParse("44444444-4444-4444-8444-444444444444"), Name: "Second", Slug: "second", Status: project.StatusInactive, CreatedAt: now, UpdatedAt: now},
	}}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.listCall != 1 {
		t.Fatalf("list calls = %d, want 1", fake.listCall)
	}

	var response []struct {
		ID          string    `json:"id"`
		Name        string    `json:"name"`
		Slug        string    `json:"slug"`
		Status      string    `json:"status"`
		CreatedAt   time.Time `json:"created_at"`
		UpdatedAt   time.Time `json:"updated_at"`
		MemberCount int       `json:"member_count"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response) != 2 {
		t.Fatalf("projects length = %d, want 2", len(response))
	}
	first := response[0]
	if first.ID != "33333333-3333-4333-8333-333333333333" || first.Name != "First" || first.Slug != "first" || first.Status != project.StatusActive || first.MemberCount != 0 {
		t.Fatalf("unexpected first project: %+v", first)
	}
	if !first.CreatedAt.Equal(now) || !first.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected timestamps: %+v", first)
	}
	if response[1].Slug != "second" || response[1].Status != project.StatusInactive || response[1].MemberCount != 0 {
		t.Fatalf("unexpected second project: %+v", response[1])
	}
}

func TestListProjectsForActorUsesActorScopedList(t *testing.T) {
	actor := testUser(t)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	fake := &fakeProjectService{listForActor: []project.Project{
		{ID: uuid.MustParse("77777777-7777-4777-8777-777777777777"), Name: "Mine", Slug: "mine", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now, MemberCount: 1},
	}}
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastListActor.ID != actor.ID {
		t.Fatalf("actor = %s, want %s", fake.lastListActor.ID, actor.ID)
	}

	var response []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		MemberCount int    `json:"member_count"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response) != 1 || response[0].Name != "Mine" || response[0].MemberCount != 1 {
		t.Fatalf("unexpected response: %+v", response)
	}
}

func TestGetProjectReturnsProject(t *testing.T) {
	actor := testUser(t)
	projectID := uuid.MustParse("88888888-8888-4888-8888-888888888888")
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	fake := &fakeProjectService{getForActor: project.Project{
		ID: projectID, Name: "Alpha", Slug: "alpha", Status: project.StatusActive,
		MemberCount: 3, CreatedAt: now, UpdatedAt: now,
	}}
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+projectID.String(), "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastGetActor.ID != actor.ID || fake.lastGetProjectID != projectID {
		t.Fatalf("service call = actor %s project %s", fake.lastGetActor.ID, fake.lastGetProjectID)
	}

	var response struct {
		ID          string    `json:"id"`
		Name        string    `json:"name"`
		Slug        string    `json:"slug"`
		Status      string    `json:"status"`
		MemberCount int       `json:"member_count"`
		CreatedAt   time.Time `json:"created_at"`
		UpdatedAt   time.Time `json:"updated_at"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.ID != projectID.String() || response.Name != "Alpha" || response.Slug != "alpha" ||
		response.Status != project.StatusActive || response.MemberCount != 3 {
		t.Fatalf("unexpected project: %+v", response)
	}
	if !response.CreatedAt.Equal(now) || !response.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected timestamps: %+v", response)
	}
}

func TestGetProjectForbidden(t *testing.T) {
	fake := &fakeProjectService{getForActorErr: project.ErrForbidden}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String(), "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestListProjectsInternalError(t *testing.T) {
	fake := &fakeProjectService{listErr: errors.New("database unavailable")}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestProjectStatusConstants(t *testing.T) {
	if project.StatusActive != "active" || project.StatusInactive != "inactive" {
		t.Fatalf("unexpected statuses: %q/%q", project.StatusActive, project.StatusInactive)
	}
	if user.RoleSuperAdmin != "super_admin" {
		t.Fatalf("unexpected super admin role: %q", user.RoleSuperAdmin)
	}
}

var testProjectID = uuid.MustParse("55555555-5555-4555-8555-555555555555")

func TestInviteProjectAsSuperAdmin(t *testing.T) {
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	result := project.CreatedInvitation{
		ID:            uuid.MustParse("66666666-6666-4666-8666-666666666666"),
		ProjectID:     testProjectID,
		Email:         "new@example.com",
		Role:          project.RoleProjectAdmin,
		Permissions:   project.AllPermissions(),
		Code:          "super-admin-code",
		Link:          "http://localhost:5173/join?code=super-admin-code",
		CodeExpiresAt: time.Now().Add(time.Hour),
		CreatedAt:     time.Now(),
	}
	fake := &fakeProjectService{inviteResult: result}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects/"+testProjectID.String()+"/invitations",
		`{"email":"new@example.com","role":"project_admin"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastInviteProjectID != testProjectID || fake.lastInviteEmail != "new@example.com" || fake.lastInviteRole != "project_admin" {
		t.Fatalf("unexpected invite input: project=%s email=%s role=%s", fake.lastInviteProjectID, fake.lastInviteEmail, fake.lastInviteRole)
	}
	if fake.lastInviteActor.ID != admin.ID {
		t.Fatalf("actor id = %s, want %s", fake.lastInviteActor.ID, admin.ID)
	}

	var response inviteProjectResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Code != "super-admin-code" || response.Link != result.Link || response.ProjectID != testProjectID || response.Role != string(project.RoleProjectAdmin) {
		t.Fatalf("unexpected invite response: %+v", response)
	}
	if !response.Permissions.View || !response.Permissions.Update || !response.Permissions.Add || !response.Permissions.Delete {
		t.Fatalf("project admin permissions = %+v, want all true", response.Permissions)
	}
}

func TestInviteMemberAsProjectAdmin(t *testing.T) {
	adminID := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	admin := user.User{ID: adminID, Email: "admin@example.com", Name: "Admin", Status: user.StatusActive, Role: user.RoleUser}
	result := project.CreatedInvitation{
		ID:            uuid.MustParse("88888888-8888-4888-8888-888888888888"),
		ProjectID:     testProjectID,
		Email:         "member@example.com",
		Role:          project.RoleMember,
		Permissions:   project.MemberPermissions(true, false, true),
		Code:          "member-code",
		Link:          "http://localhost:5173/join?code=member-code",
		CodeExpiresAt: time.Now().Add(time.Hour),
		CreatedAt:     time.Now(),
	}
	fake := &fakeProjectService{inviteResult: result}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects/"+testProjectID.String()+"/invitations",
		`{"email":"member@example.com","role":"member","permissions":{"view":false,"update":true,"add":false,"delete":true}}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastInviteRole != "member" {
		t.Fatalf("role = %q, want member", fake.lastInviteRole)
	}
	if fake.lastInvitePermissions.Update != true || fake.lastInvitePermissions.Add != false || fake.lastInvitePermissions.Delete != true || fake.lastInvitePermissions.View != false {
		t.Fatalf("permissions input = %+v, want update/delete true and view/add false", fake.lastInvitePermissions)
	}

	var response inviteProjectResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Role != string(project.RoleMember) || !response.Permissions.View || !response.Permissions.Update || response.Permissions.Add || !response.Permissions.Delete {
		t.Fatalf("unexpected member permissions response: %+v", response.Permissions)
	}
}

func TestInviteForbidden(t *testing.T) {
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	fake := &fakeProjectService{inviteErr: project.ErrForbidden}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects/"+testProjectID.String()+"/invitations",
		`{"email":"new@example.com","role":"project_admin"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.inviteCall != 1 {
		t.Fatalf("invite calls = %d, want 1", fake.inviteCall)
	}
}

func TestInviteInvalidProjectID(t *testing.T) {
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/projects/not-a-uuid/invitations",
		`{"email":"new@example.com","role":"project_admin"}`,
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.inviteCall != 0 {
		t.Fatalf("invite called with invalid id: %d", fake.inviteCall)
	}
}

func TestRedeemProjectInvitationSuccess(t *testing.T) {
	userID := uuid.MustParse("99999999-9999-4999-8999-999999999999")
	membershipID := uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	result := project.RedemptionResult{
		User: user.User{
			ID:     userID,
			Email:  "new@example.com",
			Name:   "New User",
			Status: user.StatusActive,
			Role:   user.RoleUser,
		},
		Membership: project.Membership{
			ID:          membershipID,
			ProjectID:   testProjectID,
			UserID:      userID,
			Role:        project.RoleMember,
			Permissions: project.MemberPermissions(true, false, true),
			CreatedAt:   time.Now().UTC().Truncate(time.Second),
			UpdatedAt:   time.Now().UTC().Truncate(time.Second),
		},
	}
	fake := &fakeProjectService{redeemResult: result}
	auth := &fakeAuthService{loginResult: auth.LoginResult{Token: "redeem-token", ExpiresAt: time.Now().Add(time.Hour)}}
	router := newProjectRouter(auth, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodPost, "/api/project-invitations/redeem",
		`{"code":"member-code","email":"new@example.com","name":"New User","password":"password123"}`, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastRedeemCode != "member-code" || fake.lastRedeemEmail != "new@example.com" || fake.lastRedeemName != "New User" || fake.lastRedeemPassword != "password123" {
		t.Fatalf("unexpected redeem input: %+v", fake)
	}
	if cookie := recorder.Header().Get("Set-Cookie"); !strings.Contains(cookie, "sealr_session=redeem-token") {
		t.Fatalf("session cookie not set: %q", cookie)
	}

	var response redeemProjectInvitationResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.User.Name != "New User" || response.User.Email != "new@example.com" {
		t.Fatalf("unexpected user response: %+v", response.User)
	}
	if response.Membership.ProjectID != testProjectID || response.Membership.Role != string(project.RoleMember) ||
		!response.Membership.Permissions.View || !response.Membership.Permissions.Update || response.Membership.Permissions.Add || !response.Membership.Permissions.Delete {
		t.Fatalf("unexpected membership response: %+v", response.Membership)
	}
}

func TestRedeemProjectInvitationErrors(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
	}{
		{name: "invalid invitation", err: project.ErrInvalidInvitation, status: http.StatusBadRequest},
		{name: "already member", err: project.ErrAlreadyMember, status: http.StatusConflict},
		{name: "invalid credentials", err: project.ErrInvalidCredentials, status: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeProjectService{redeemErr: tt.err}
			auth := &fakeAuthService{loginResult: auth.LoginResult{Token: "token", ExpiresAt: time.Now().Add(time.Hour)}}
			router := newProjectRouter(auth, fake, fakeReadiness{})

			recorder := doRequest(router, http.MethodPost, "/api/project-invitations/redeem",
				`{"code":"code","email":"user@example.com","name":"User","password":"password123"}`, nil)
			if recorder.Code != tt.status {
				t.Fatalf("status = %d, want %d (body: %s)", recorder.Code, tt.status, recorder.Body)
			}
			if strings.Contains(recorder.Header().Get("Set-Cookie"), "sealr_session=") {
				t.Fatalf("session cookie set on error: %q", recorder.Header().Get("Set-Cookie"))
			}
		})
	}
}

func TestListProjectMembers(t *testing.T) {
	adminID := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	memberID := uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	admin := user.User{ID: adminID, Email: "admin@example.com", Name: "Admin", Status: user.StatusActive, Role: user.RoleUser}
	fake := &fakeProjectService{members: []project.Membership{
		{
			ID:          uuid.MustParse("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
			ProjectID:   testProjectID,
			UserID:      adminID,
			UserEmail:   "admin@example.com",
			UserName:    "Admin",
			Role:        project.RoleProjectAdmin,
			Permissions: project.AllPermissions(),
			CreatedAt:   time.Now().UTC().Truncate(time.Second),
			UpdatedAt:   time.Now().UTC().Truncate(time.Second),
		},
		{
			ID:          uuid.MustParse("dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
			ProjectID:   testProjectID,
			UserID:      memberID,
			UserEmail:   "member@example.com",
			UserName:    "Member",
			Role:        project.RoleMember,
			Permissions: project.MemberPermissions(true, false, false),
			CreatedAt:   time.Now().UTC().Truncate(time.Second),
			UpdatedAt:   time.Now().UTC().Truncate(time.Second),
		},
	}}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	var response listMembersResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.ProjectID != testProjectID || len(response.Members) != 2 {
		t.Fatalf("unexpected members response: %+v", response)
	}
	if response.Members[0].Email != "admin@example.com" || response.Members[0].Role != string(project.RoleProjectAdmin) || !response.Members[0].Permissions.Delete {
		t.Fatalf("unexpected admin member: %+v", response.Members[0])
	}
	if response.Members[1].Email != "member@example.com" || response.Members[1].Role != string(project.RoleMember) ||
		!response.Members[1].Permissions.View || !response.Members[1].Permissions.Update || response.Members[1].Permissions.Add || response.Members[1].Permissions.Delete {
		t.Fatalf("unexpected member permissions: %+v", response.Members[1])
	}
	if fake.lastMembershipProjectID != testProjectID || fake.lastMembershipUserID != adminID {
		t.Fatalf("unexpected membership lookup: %s/%s", fake.lastMembershipProjectID, fake.lastMembershipUserID)
	}
}

func TestListProjectMembersForbidden(t *testing.T) {
	actor := user.User{ID: uuid.MustParse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), Email: "outsider@example.com", Name: "Outsider", Status: user.StatusActive, Role: user.RoleUser}
	fake := &fakeProjectService{}
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestListProjectMembersNotFound(t *testing.T) {
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	fake := &fakeProjectService{membersErr: project.ErrProjectNotFound}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestListProjectsReturnsMemberCount(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := &fakeProjectService{list: []project.Project{
		{ID: uuid.MustParse("12121212-1212-4212-8212-121212121212"), Name: "With Members", Slug: "with-members", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now, MemberCount: 3},
	}}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	var response []struct {
		MemberCount int `json:"member_count"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response) != 1 || response[0].MemberCount != 3 {
		t.Fatalf("unexpected member count response: %+v", response)
	}
}
