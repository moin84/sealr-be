package project

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

type updateCall struct {
	id     uuid.UUID
	update UpdateInput
}

type fakeRepository struct {
	creates   []Project
	conflicts int
	createErr error
	updates   []updateCall
	updateErr error
	// updateSlugConflicts makes the next Update attempts that include a slug
	// fail with ErrSlugConflict, exercising the service's suffix retry.
	updateSlugConflicts int
	projects            map[uuid.UUID]Project
	list                []Project
	listErr             error
	listByMember        []Project
	listByMemberErr     error
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{}
}

func (f *fakeRepository) Create(_ context.Context, input Project) (Project, error) {
	if f.conflicts > 0 {
		f.conflicts--
		return Project{}, ErrSlugConflict
	}
	if f.createErr != nil {
		return Project{}, f.createErr
	}
	now := time.Now().UTC().Truncate(time.Second)
	input.ID = uuid.New()
	input.CreatedAt = now
	input.UpdatedAt = now
	f.creates = append(f.creates, input)
	if f.projects == nil {
		f.projects = map[uuid.UUID]Project{}
	}
	f.projects[input.ID] = input
	return input, nil
}

func (f *fakeRepository) Get(_ context.Context, id uuid.UUID) (Project, error) {
	if f.projects == nil {
		return Project{}, ErrProjectNotFound
	}
	found, ok := f.projects[id]
	if !ok {
		return Project{}, ErrProjectNotFound
	}
	return found, nil
}

func (f *fakeRepository) Update(_ context.Context, id uuid.UUID, update UpdateInput) (Project, error) {
	if f.updateErr != nil {
		return Project{}, f.updateErr
	}
	if update.Slug != nil && f.updateSlugConflicts > 0 {
		f.updateSlugConflicts--
		return Project{}, ErrSlugConflict
	}
	f.updates = append(f.updates, updateCall{id: id, update: update})
	updated := Project{
		ID:        id,
		Name:      derefString(update.Name),
		Slug:      derefString(update.Slug),
		Status:    derefString(update.Status),
		UpdatedAt: time.Now().UTC(),
	}
	if f.projects == nil {
		f.projects = map[uuid.UUID]Project{}
	}
	f.projects[id] = updated
	return updated, nil
}

func (f *fakeRepository) List(_ context.Context) ([]Project, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.list, nil
}

func (f *fakeRepository) ListByMember(_ context.Context, userID uuid.UUID) ([]Project, error) {
	if f.listByMemberErr != nil {
		return nil, f.listByMemberErr
	}
	return f.listByMember, nil
}

func (f *fakeRepository) ListPage(context.Context, uuid.UUID, ListInput, bool) ([]Project, int, error) {
	return []Project{}, 0, nil
}

func TestSlugify(t *testing.T) {
	tests := map[string]string{
		"Project One":           "project-one",
		"  Multiple   Spaces  ": "multiple-spaces",
		"Already-A-Slug":        "already-a-slug",
		"under_score/name":      "under-score-name",
		"Café!":                 "caf",
		"!!!":                   "project",
		"ÉÉÉ":                   "project",
		"":                      "project",
	}
	for input, want := range tests {
		if got := Slugify(input); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCreateDerivesSlugAndActiveStatus(t *testing.T) {
	repo := &fakeRepository{}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	created, err := service.Create(context.Background(), CreateInput{Name: "  Project One  "})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Name != "Project One" || created.Slug != "project-one" || created.Status != StatusActive {
		t.Fatalf("unexpected project: %+v", created)
	}
	if len(repo.creates) != 1 {
		t.Fatalf("creates = %d, want 1", len(repo.creates))
	}
	if repo.creates[0].Name != "Project One" || repo.creates[0].Slug != "project-one" || repo.creates[0].Status != StatusActive {
		t.Fatalf("unexpected repository input: %+v", repo.creates[0])
	}
}

func TestCreateRetriesSlugWithNumericSuffix(t *testing.T) {
	repo := &fakeRepository{conflicts: 2}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	created, err := service.Create(context.Background(), CreateInput{Name: "Project One"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Slug != "project-one-3" {
		t.Fatalf("slug = %q, want project-one-3", created.Slug)
	}
	if len(repo.creates) != 1 {
		t.Fatalf("creates = %d, want 1", len(repo.creates))
	}
}

func TestCreateValidationErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  error
	}{
		{name: "empty", input: "", want: ErrNameRequired},
		{name: "blank", input: "   ", want: ErrNameRequired},
		{name: "too long", input: string(make([]byte, 101)), want: ErrNameTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeRepository{}
			service, err := newTestService(repo)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if _, err := service.Create(context.Background(), CreateInput{Name: tt.input}); !errors.Is(err, tt.want) {
				t.Fatalf("Create error = %v, want %v", err, tt.want)
			}
			if len(repo.creates) != 0 {
				t.Fatalf("creates = %d, want 0", len(repo.creates))
			}
		})
	}
}

func TestUpdateAppliesProvidedFields(t *testing.T) {
	repo := &fakeRepository{}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	id := uuid.New()
	name := "Updated Name"
	status := StatusInactive

	updated, err := service.Update(context.Background(), id, UpdateInput{Name: &name, Status: &status})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.ID != id {
		t.Fatalf("updated.ID = %s, want %s", updated.ID, id)
	}
	if len(repo.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(repo.updates))
	}
	call := repo.updates[0]
	if call.id != id || call.update.Name == nil || *call.update.Name != name || call.update.Slug == nil || *call.update.Slug != "updated-name" || call.update.Status == nil || *call.update.Status != status {
		t.Fatalf("unexpected update input: %+v", call)
	}
}

func TestUpdatePartialFieldsAndNormalization(t *testing.T) {
	tests := []struct {
		name       string
		newName    *string
		newStatus  *string
		wantName   *string
		wantStatus *string
		wantSlug   *string
	}{
		{name: "name only", newName: ptr("  Renamed  "), wantName: ptr("Renamed"), wantSlug: ptr("renamed")},
		{name: "status only", newStatus: ptr(" INACTIVE "), wantStatus: ptr(StatusInactive)},
		{name: "status uppercase", newStatus: ptr("ACTIVE"), wantStatus: ptr(StatusActive)},
		{name: "both", newName: ptr("Both"), newStatus: ptr("inactive"), wantName: ptr("Both"), wantStatus: ptr(StatusInactive), wantSlug: ptr("both")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeRepository{}
			service, err := newTestService(repo)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if _, err := service.Update(context.Background(), uuid.New(), UpdateInput{Name: tt.newName, Status: tt.newStatus}); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if len(repo.updates) != 1 {
				t.Fatalf("updates = %d, want 1", len(repo.updates))
			}
			call := repo.updates[0].update
			if !equalOptionalString(call.Name, tt.wantName) || !equalOptionalString(call.Status, tt.wantStatus) || !equalOptionalString(call.Slug, tt.wantSlug) {
				t.Fatalf("update = %+v, want name=%v status=%v slug=%v", call, tt.wantName, tt.wantStatus, tt.wantSlug)
			}
		})
	}
}

func TestUpdateValidationErrors(t *testing.T) {
	tests := []struct {
		name      string
		newName   *string
		newStatus *string
		want      error
	}{
		{name: "no changes", want: ErrNoChanges},
		{name: "blank name", newName: ptr("   "), want: ErrNameRequired},
		{name: "name too long", newName: ptr(string(make([]byte, 101))), want: ErrNameTooLong},
		{name: "invalid status", newStatus: ptr("invalid"), want: ErrInvalidStatus},
		{name: "blank status", newStatus: ptr("   "), want: ErrInvalidStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeRepository{}
			service, err := newTestService(repo)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if _, err := service.Update(context.Background(), uuid.New(), UpdateInput{Name: tt.newName, Status: tt.newStatus}); !errors.Is(err, tt.want) {
				t.Fatalf("Update error = %v, want %v", err, tt.want)
			}
			if len(repo.updates) != 0 {
				t.Fatalf("updates = %d, want 0", len(repo.updates))
			}
		})
	}
}

func TestUpdateNameSlugCollisionUsesSuffix(t *testing.T) {
	repo := &fakeRepository{updateSlugConflicts: 1}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	name := "Project One"
	if _, err := service.Update(context.Background(), uuid.New(), UpdateInput{Name: &name, Status: nil}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(repo.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(repo.updates))
	}
	call := repo.updates[0].update
	if call.Name == nil || *call.Name != "Project One" {
		t.Fatalf("name = %v, want %q", call.Name, "Project One")
	}
	if call.Slug == nil || *call.Slug != "project-one-2" {
		t.Fatalf("slug = %v, want project-one-2", call.Slug)
	}
	if call.Status != nil {
		t.Fatalf("status = %v, want nil", call.Status)
	}
}

func TestUpdateStatusOnlyDoesNotChangeSlug(t *testing.T) {
	repo := &fakeRepository{}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	status := StatusInactive
	if _, err := service.Update(context.Background(), uuid.New(), UpdateInput{Name: nil, Status: &status}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(repo.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(repo.updates))
	}
	call := repo.updates[0].update
	if call.Name != nil || call.Slug != nil || call.Status == nil || *call.Status != StatusInactive {
		t.Fatalf("unexpected update input: %+v", call)
	}
}

func TestUpdateNotFoundPropagates(t *testing.T) {
	repo := &fakeRepository{updateErr: ErrProjectNotFound}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := service.Update(context.Background(), uuid.New(), UpdateInput{Name: nil, Status: ptr(StatusInactive)}); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("Update error = %v, want ErrProjectNotFound", err)
	}
}

func TestListReturnsRepositoryProjects(t *testing.T) {
	repo := &fakeRepository{list: []Project{{Slug: "one"}, {Slug: "two"}}}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	projects, err := service.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(projects) != 2 || projects[0].Slug != "one" || projects[1].Slug != "two" {
		t.Fatalf("unexpected projects: %+v", projects)
	}
}

func TestListForActorSuperAdminReturnsAll(t *testing.T) {
	repo := &fakeRepository{
		list:         []Project{{Slug: "all"}},
		listByMember: []Project{{Slug: "member"}},
	}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	projects, err := service.ListForActor(context.Background(), user.User{Role: user.RoleSuperAdmin})
	if err != nil {
		t.Fatalf("ListForActor: %v", err)
	}
	if len(projects) != 1 || projects[0].Slug != "all" {
		t.Fatalf("unexpected projects: %+v", projects)
	}
}

func TestListForActorRegularUserReturnsMemberProjects(t *testing.T) {
	repo := &fakeRepository{
		list:         []Project{{Slug: "all"}},
		listByMember: []Project{{Slug: "member"}},
	}
	service, err := newTestService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	projects, err := service.ListForActor(context.Background(), user.User{Role: user.RoleUser})
	if err != nil {
		t.Fatalf("ListForActor: %v", err)
	}
	if len(projects) != 1 || projects[0].Slug != "member" {
		t.Fatalf("unexpected projects: %+v", projects)
	}
}

func TestGetForActor(t *testing.T) {
	ctx := context.Background()
	repo := &fakeRepository{}
	memberships := newFakeMembershipRepository()
	service, err := NewService(Dependencies{Projects: repo, Memberships: memberships})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	created, err := repo.Create(ctx, Project{Name: "Alpha", Slug: "alpha", Status: StatusActive})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	memberID := uuid.New()
	if _, err := memberships.Create(ctx, Membership{
		ProjectID:   created.ID,
		UserID:      memberID,
		Role:        RoleMember,
		Permissions: Permissions{View: true},
	}); err != nil {
		t.Fatalf("membership create: %v", err)
	}

	superAdmin, err := service.GetForActor(ctx, user.User{ID: uuid.New(), Role: user.RoleSuperAdmin}, created.ID)
	if err != nil {
		t.Fatalf("super admin GetForActor: %v", err)
	}
	if superAdmin.ID != created.ID {
		t.Fatalf("unexpected super admin project: %+v", superAdmin)
	}

	member, err := service.GetForActor(ctx, user.User{ID: memberID, Role: user.RoleUser}, created.ID)
	if err != nil {
		t.Fatalf("member GetForActor: %v", err)
	}
	if member.ID != created.ID {
		t.Fatalf("unexpected member project: %+v", member)
	}

	if _, err := service.GetForActor(ctx, user.User{ID: uuid.New(), Role: user.RoleUser}, created.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-member error = %v, want ErrForbidden", err)
	}
	if _, err := service.GetForActor(ctx, user.User{ID: uuid.New(), Role: user.RoleSuperAdmin}, uuid.New()); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("missing project error = %v, want ErrProjectNotFound", err)
	}
}

func newTestService(repo *fakeRepository) (*Service, error) {
	return NewService(Dependencies{Projects: repo})
}

func ptr(value string) *string {
	return &value
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func equalOptionalString(got, want *string) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

func TestProjectDetails(t *testing.T) {
	service, err := newTestService(newFakeRepository())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, status := range []string{"draft", "archived", "active", "inactive"} {
		created, err := service.Create(ctx, CreateInput{Name: "Test", Description: "  Notes  ", Status: &status})
		if err != nil || created.Description != "Notes" || created.Status != status {
			t.Fatalf("create %s: %+v %v", status, created, err)
		}
	}
	if _, err := service.Create(ctx, CreateInput{Name: "Test", Status: ptr("unknown")}); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("invalid status: %v", err)
	}
	long := strings.Repeat("界", 501)
	if _, err := service.Create(ctx, CreateInput{Name: "Test", Description: long}); !errors.Is(err, ErrDescriptionTooLong) {
		t.Fatalf("long description: %v", err)
	}
	if _, err := service.Update(ctx, uuid.New(), UpdateInput{Description: &long}); !errors.Is(err, ErrDescriptionTooLong) {
		t.Fatalf("long update: %v", err)
	}
}
