package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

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

	listPage          []project.Project
	listPageTotal     int
	listPageErr       error
	listPageCall      int
	lastListPageActor user.User
	lastListPageInput project.ListInput

	getForActor      project.Project
	getForActorErr   error
	getForActorCall  int
	lastGetActor     user.User
	lastGetProjectID uuid.UUID

	assignmentResult project.Membership
	assignmentErr    error
	assignmentCalls  int
	lastAssignment   project.Assignment

	members                 []project.Membership
	membersErr              error
	membersCall             int
	lastMembershipProjectID uuid.UUID
	lastMembershipUserID    uuid.UUID

	membersPage              []project.Membership
	membersPageTotal         int
	membersPageErr           error
	membersPageCall          int
	lastMembersPageActor     user.User
	lastMembersPageProjectID uuid.UUID
	lastMembersPageInput     project.ListInput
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

func (f *fakeProjectService) AssignMember(_ context.Context, _ user.User, input project.Assignment) (project.Membership, error) {
	f.assignmentCalls++
	f.lastAssignment = input
	return f.assignmentResult, f.assignmentErr
}

func (f *fakeProjectService) ListMembers(_ context.Context, actor user.User, projectID uuid.UUID) ([]project.Membership, error) {
	f.membersCall++
	f.lastMembershipProjectID = projectID
	f.lastMembershipUserID = actor.ID
	return f.members, f.membersErr
}

func (f *fakeProjectService) ListPage(_ context.Context, actor user.User, input project.ListInput) ([]project.Project, int, error) {
	f.listPageCall++
	f.lastListPageActor = actor
	f.lastListPageInput = input
	if f.listPageErr != nil {
		return nil, 0, f.listPageErr
	}
	return f.listPage, f.listPageTotal, nil
}

func (f *fakeProjectService) ListMembersPage(_ context.Context, actor user.User, projectID uuid.UUID, input project.ListInput) ([]project.Membership, int, error) {
	f.membersPageCall++
	f.lastMembersPageActor = actor
	f.lastMembersPageProjectID = projectID
	f.lastMembersPageInput = input
	if f.membersPageErr != nil {
		return nil, 0, f.membersPageErr
	}
	return f.membersPage, f.membersPageTotal, nil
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
	if fake.listPageCall != 0 {
		t.Fatalf("list called without a session: %d", fake.listPageCall)
	}
}

func TestListProjectsReturnsProjectsWithZeroMemberCount(t *testing.T) {
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	fake := &fakeProjectService{listPage: []project.Project{
		{ID: uuid.MustParse("33333333-3333-4333-8333-333333333333"), Name: "First", Slug: "first", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now},
		{ID: uuid.MustParse("44444444-4444-4444-8444-444444444444"), Name: "Second", Slug: "second", Status: project.StatusInactive, CreatedAt: now, UpdatedAt: now},
	}, listPageTotal: 2}
	actor := testUser(t)
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.listPageCall != 1 {
		t.Fatalf("list calls = %d, want 1", fake.listPageCall)
	}
	if fake.lastListPageActor.ID != actor.ID {
		t.Fatalf("actor = %s, want %s", fake.lastListPageActor.ID, actor.ID)
	}

	var response struct {
		Items []struct {
			ID          string    `json:"id"`
			Name        string    `json:"name"`
			Slug        string    `json:"slug"`
			Status      string    `json:"status"`
			CreatedAt   time.Time `json:"created_at"`
			UpdatedAt   time.Time `json:"updated_at"`
			MemberCount int       `json:"member_count"`
		} `json:"items"`
		Total   int  `json:"total"`
		Limit   int  `json:"limit"`
		Offset  int  `json:"offset"`
		HasMore bool `json:"has_more"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Total != 2 || response.Limit != 20 || response.Offset != 0 || response.HasMore {
		t.Fatalf("unexpected pagination envelope: %+v", response)
	}
	if len(response.Items) != 2 {
		t.Fatalf("projects length = %d, want 2", len(response.Items))
	}
	first := response.Items[0]
	if first.ID != "33333333-3333-4333-8333-333333333333" || first.Name != "First" || first.Slug != "first" || first.Status != project.StatusActive || first.MemberCount != 0 {
		t.Fatalf("unexpected first project: %+v", first)
	}
	if !first.CreatedAt.Equal(now) || !first.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected timestamps: %+v", first)
	}
	if response.Items[1].Slug != "second" || response.Items[1].Status != project.StatusInactive || response.Items[1].MemberCount != 0 {
		t.Fatalf("unexpected second project: %+v", response.Items[1])
	}
}

func TestListProjectsForActorUsesActorScopedList(t *testing.T) {
	actor := testUser(t)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	fake := &fakeProjectService{listPage: []project.Project{
		{ID: uuid.MustParse("77777777-7777-4777-8777-777777777777"), Name: "Mine", Slug: "mine", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now, MemberCount: 1},
	}, listPageTotal: 1}
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	if fake.lastListPageActor.ID != actor.ID {
		t.Fatalf("actor = %s, want %s", fake.lastListPageActor.ID, actor.ID)
	}

	var response struct {
		Items []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			MemberCount int    `json:"member_count"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].Name != "Mine" || response.Items[0].MemberCount != 1 {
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
	fake := &fakeProjectService{listPageErr: errors.New("database unavailable")}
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

func TestAssignProjectMember(t *testing.T) {
	path := "/api/projects/" + testProjectID.String() + "/members"
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	headers := map[string]string{"Cookie": sessionCookieName + "=valid-token", "Content-Type": "application/json"}
	const body = `{"email":"member@example.com","role":"member","permissions":{"add":true}}`
	fake := &fakeProjectService{assignmentResult: project.Membership{
		ID: uuid.New(), ProjectID: testProjectID, UserID: uuid.New(),
		UserEmail: "member@example.com", UserStatus: user.StatusPending, Role: project.RoleMember,
		Permissions: project.MemberPermissions(false, true, false),
	}}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})
	response := doRequest(router, http.MethodPost, path, body, headers)
	if response.Code != http.StatusCreated || fake.lastAssignment.ProjectID != testProjectID || !fake.lastAssignment.Permissions.Add {
		t.Fatalf("unexpected assignment: %d %+v", response.Code, fake.lastAssignment)
	}
	var member memberResponse
	if err := json.NewDecoder(response.Body).Decode(&member); err != nil || member.Status != "invited" || member.UserID != nil {
		t.Fatalf("unexpected pending member response: %+v, %v", member, err)
	}

	fake.assignmentErr = project.ErrAlreadyMember
	response = doRequest(router, http.MethodPost, path, body, headers)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate assignment returned %d", response.Code)
	}

	router = newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})
	fake.assignmentErr = project.ErrForbidden
	response = doRequest(router, http.MethodPost, path, body, headers)
	if response.Code != http.StatusForbidden || fake.assignmentCalls != 3 {
		t.Fatalf("non-super-admin assignment returned %d and call count %d", response.Code, fake.assignmentCalls)
	}
	for _, retired := range []string{"/api/projects/" + testProjectID.String() + "/invitations", "/api/project-invitations/redeem"} {
		if response := doRequest(router, http.MethodPost, retired, body, headers); response.Code != http.StatusNotFound {
			t.Fatalf("retired route %s returned %d", retired, response.Code)
		}
	}
}

func TestAssignProjectMemberRejectsSuperAdminTarget(t *testing.T) {
	path := "/api/projects/" + testProjectID.String() + "/members"
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	headers := map[string]string{"Cookie": sessionCookieName + "=valid-token", "Content-Type": "application/json"}
	const body = `{"email":"root@example.com","role":"project_admin","permissions":{}}`
	fake := &fakeProjectService{assignmentErr: project.ErrSuperAdminCannotBeAssigned}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})
	response := doRequest(router, http.MethodPost, path, body, headers)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", response.Code, response.Body)
	}
}

func TestListProjectMembers(t *testing.T) {
	adminID := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	memberID := uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	admin := user.User{ID: adminID, Email: "admin@example.com", Name: "Admin", Status: user.StatusActive, Role: user.RoleUser}
	fake := &fakeProjectService{membersPage: []project.Membership{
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
	}, membersPageTotal: 2}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	var response struct {
		Items []memberResponse `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Total != 2 || len(response.Items) != 2 {
		t.Fatalf("unexpected members response: %+v", response)
	}
	if response.Items[0].Email != "admin@example.com" || response.Items[0].Role != string(project.RoleProjectAdmin) || !response.Items[0].Permissions.Delete {
		t.Fatalf("unexpected admin member: %+v", response.Items[0])
	}
	if response.Items[1].Email != "member@example.com" || response.Items[1].Role != string(project.RoleMember) ||
		!response.Items[1].Permissions.View || !response.Items[1].Permissions.Update || response.Items[1].Permissions.Add || response.Items[1].Permissions.Delete {
		t.Fatalf("unexpected member permissions: %+v", response.Items[1])
	}
	if fake.lastMembersPageProjectID != testProjectID || fake.lastMembersPageActor.ID != admin.ID {
		t.Fatalf("unexpected membership lookup: %s/%s", fake.lastMembersPageProjectID, fake.lastMembersPageActor.ID)
	}
}

func TestListProjectMembersForbidden(t *testing.T) {
	actor := user.User{ID: uuid.MustParse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), Email: "outsider@example.com", Name: "Outsider", Status: user.StatusActive, Role: user.RoleUser}
	fake := &fakeProjectService{membersPageErr: project.ErrForbidden}
	router := newProjectRouter(&fakeAuthService{user: actor}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestListProjectMembersNotFound(t *testing.T) {
	admin := testSuperAdmin(t, "admin@example.com", "Admin")
	fake := &fakeProjectService{membersPageErr: project.ErrProjectNotFound}
	router := newProjectRouter(&fakeAuthService{user: admin}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects/"+testProjectID.String()+"/members", "",
		map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", recorder.Code, recorder.Body)
	}
}

func TestListProjectsReturnsMemberCount(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := &fakeProjectService{listPage: []project.Project{
		{ID: uuid.MustParse("12121212-1212-4212-8212-121212121212"), Name: "With Members", Slug: "with-members", Status: project.StatusActive, CreatedAt: now, UpdatedAt: now, MemberCount: 3},
	}, listPageTotal: 1}
	router := newProjectRouter(&fakeAuthService{user: testUser(t)}, fake, fakeReadiness{})

	recorder := doRequest(router, http.MethodGet, "/api/projects", "", map[string]string{"Cookie": sessionCookieName + "=valid-token"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body)
	}
	var response struct {
		Items []struct {
			MemberCount int `json:"member_count"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].MemberCount != 3 {
		t.Fatalf("unexpected member count response: %+v", response)
	}
}
