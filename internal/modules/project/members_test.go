package project

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

type fakeMembershipRepository struct {
	memberships map[string]Membership
	createErr   error
	listErr     error
	assignment  Assignment
}

func newFakeMembershipRepository() *fakeMembershipRepository {
	return &fakeMembershipRepository{memberships: map[string]Membership{}}
}

func membershipKey(projectID, userID uuid.UUID) string {
	return projectID.String() + "/" + userID.String()
}

func (f *fakeMembershipRepository) Create(_ context.Context, input Membership) (Membership, error) {
	if f.createErr != nil {
		return Membership{}, f.createErr
	}
	if _, exists := f.memberships[membershipKey(input.ProjectID, input.UserID)]; exists {
		return Membership{}, ErrAlreadyMember
	}
	now := time.Now().UTC().Truncate(time.Second)
	input.ID = uuid.New()
	input.CreatedAt = now
	input.UpdatedAt = now
	f.memberships[membershipKey(input.ProjectID, input.UserID)] = input
	return input, nil
}

func (f *fakeMembershipRepository) Get(_ context.Context, projectID, userID uuid.UUID) (Membership, error) {
	found, ok := f.memberships[membershipKey(projectID, userID)]
	if !ok {
		return Membership{}, ErrMembershipNotFound
	}
	return found, nil
}

func (f *fakeMembershipRepository) List(_ context.Context, projectID uuid.UUID, includePending bool) ([]Membership, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	result := make([]Membership, 0, len(f.memberships))
	for _, membership := range f.memberships {
		if membership.ProjectID == projectID && (includePending || membership.UserStatus != "pending") {
			result = append(result, membership)
		}
	}
	return result, nil
}

func (f *fakeMembershipRepository) ListPage(context.Context, uuid.UUID, bool, ListInput) ([]Membership, int, error) {
	return []Membership{}, 0, nil
}

func (f *fakeMembershipRepository) Assign(_ context.Context, input Assignment, _ uuid.UUID) (Membership, error) {
	f.assignment = input
	return Membership{ProjectID: input.ProjectID, UserEmail: input.Email, Role: input.Role, Permissions: input.Permissions}, f.createErr
}

func TestAssignMemberNormalizesRolePermissions(t *testing.T) {
	repo := newFakeMembershipRepository()
	service, err := NewService(Dependencies{Projects: &fakeRepository{}, Memberships: repo})
	if err != nil {
		t.Fatal(err)
	}
	admin := user.User{Role: user.RoleSuperAdmin, Status: user.StatusActive}
	input := Assignment{ProjectID: uuid.New(), Email: " Member@example.com ", Role: RoleMember}
	if _, err := service.AssignMember(context.Background(), admin, input); err != nil {
		t.Fatal(err)
	}
	if repo.assignment.Email != "member@example.com" || repo.assignment.Permissions != MemberPermissions(false, false, false) {
		t.Fatalf("unexpected assignment: %+v", repo.assignment)
	}
	input.Role = RoleProjectAdmin
	if _, err := service.AssignMember(context.Background(), admin, input); err != nil || repo.assignment.Permissions != AllPermissions() {
		t.Fatalf("project admin permissions = %+v, error = %v", repo.assignment.Permissions, err)
	}
	input.Role = "owner"
	if _, err := service.AssignMember(context.Background(), admin, input); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("invalid role error = %v", err)
	}
	if _, err := service.AssignMember(context.Background(), user.User{Role: user.RoleUser, Status: user.StatusActive}, input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-super-admin error = %v", err)
	}
}
