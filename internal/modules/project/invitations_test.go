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

func (f *fakeMembershipRepository) List(_ context.Context, projectID uuid.UUID) ([]Membership, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	result := make([]Membership, 0, len(f.memberships))
	for _, membership := range f.memberships {
		if membership.ProjectID == projectID {
			result = append(result, membership)
		}
	}
	return result, nil
}

type fakeInvitationRepository struct {
	memberships *fakeMembershipRepository
	byID        map[string]ProjectInvitation
	byCode      map[string]ProjectInvitation
	pending     map[string]ProjectInvitation
	createErr   error
	redeemErr   error
}

func newFakeInvitationRepository(memberships *fakeMembershipRepository) *fakeInvitationRepository {
	return &fakeInvitationRepository{
		memberships: memberships,
		byID:        map[string]ProjectInvitation{},
		byCode:      map[string]ProjectInvitation{},
		pending:     map[string]ProjectInvitation{},
	}
}

func invitationKey(projectID uuid.UUID, email string) string {
	return projectID.String() + "/" + email
}

func (f *fakeInvitationRepository) CreateOrUpdate(_ context.Context, input ProjectInvitation) (ProjectInvitation, error) {
	if f.createErr != nil {
		return ProjectInvitation{}, f.createErr
	}
	key := invitationKey(input.ProjectID, input.Email)
	if existing, ok := f.pending[key]; ok {
		delete(f.byCode, existing.CodeHash)
		input.ID = existing.ID
		input.CreatedAt = existing.CreatedAt
		input.UsedAt = nil
		input.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	} else {
		input.ID = uuid.New()
		input.CreatedAt = time.Now().UTC().Truncate(time.Second)
		input.UpdatedAt = input.CreatedAt
		input.UsedAt = nil
		f.pending[key] = input
	}
	f.byID[input.ID.String()] = input
	f.byCode[input.CodeHash] = input
	return input, nil
}

func (f *fakeInvitationRepository) FindByCodeHash(_ context.Context, codeHash string) (ProjectInvitation, error) {
	found, ok := f.byCode[codeHash]
	if !ok {
		return ProjectInvitation{}, ErrInvitationNotFound
	}
	return found, nil
}

func (f *fakeInvitationRepository) Redeem(_ context.Context, invitationID uuid.UUID, membership Membership) (Membership, error) {
	if f.redeemErr != nil {
		return Membership{}, f.redeemErr
	}
	invitation, ok := f.byID[invitationID.String()]
	if !ok || invitation.UsedAt != nil {
		return Membership{}, ErrInvitationNotFound
	}
	if _, exists := f.memberships.memberships[membershipKey(membership.ProjectID, membership.UserID)]; exists {
		return Membership{}, ErrAlreadyMember
	}
	now := time.Now().UTC().Truncate(time.Second)
	invitation.UsedAt = &now
	invitation.UpdatedAt = now
	f.byID[invitationID.String()] = invitation
	f.byCode[invitation.CodeHash] = invitation
	delete(f.pending, invitationKey(invitation.ProjectID, invitation.Email))

	membership.ID = uuid.New()
	membership.CreatedAt = now
	membership.UpdatedAt = now
	f.memberships.memberships[membershipKey(membership.ProjectID, membership.UserID)] = membership
	return membership, nil
}

type fakeUserRepository struct {
	user.Repository
	users     map[string]user.User
	createErr error
}

func newFakeUserRepository() *fakeUserRepository {
	return &fakeUserRepository{users: map[string]user.User{}}
}

func (f *fakeUserRepository) FindByEmail(_ context.Context, email string) (user.User, error) {
	found, ok := f.users[user.NormalizeEmail(email)]
	if !ok {
		return user.User{}, user.ErrUserNotFound
	}
	return found, nil
}

func (f *fakeUserRepository) Create(_ context.Context, input user.User) (user.User, error) {
	if f.createErr != nil {
		return user.User{}, f.createErr
	}
	input.Email = user.NormalizeEmail(input.Email)
	if _, exists := f.users[input.Email]; exists {
		return user.User{}, user.ErrEmailExists
	}
	f.users[input.Email] = input
	return input, nil
}

type fakeHasher struct{}

func (fakeHasher) Hash(password string) (string, error) { return "hashed:" + password, nil }
func (fakeHasher) Verify(hash, password string) bool    { return hash == "hashed:"+password }

type inviteTestEnv struct {
	projects    *fakeRepository
	memberships *fakeMembershipRepository
	invitations *fakeInvitationRepository
	users       *fakeUserRepository
	service     *Service
}

func newInviteTestEnv(t *testing.T) *inviteTestEnv {
	t.Helper()
	projects := newFakeRepository()
	memberships := newFakeMembershipRepository()
	invitations := newFakeInvitationRepository(memberships)
	users := newFakeUserRepository()
	service, err := NewService(Dependencies{
		Projects:    projects,
		Memberships: memberships,
		Invitations: invitations,
		Users:       users,
		Hasher:      fakeHasher{},
		FrontendURL: "http://localhost:5173",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return &inviteTestEnv{
		projects:    projects,
		memberships: memberships,
		invitations: invitations,
		users:       users,
		service:     service,
	}
}

func (env *inviteTestEnv) createProject(t *testing.T) Project {
	t.Helper()
	created, err := env.projects.Create(context.Background(), Project{
		Name:   "Test Project",
		Slug:   "test-project",
		Status: StatusActive,
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	return created
}

func (env *inviteTestEnv) addMember(t *testing.T, projectID, userID uuid.UUID, role Role, permissions Permissions) Membership {
	t.Helper()
	membership, err := env.memberships.Create(context.Background(), Membership{
		ProjectID:   projectID,
		UserID:      userID,
		Role:        role,
		Permissions: permissions,
	})
	if err != nil {
		t.Fatalf("add member: %v", err)
	}
	return membership
}

func superAdminActor(id uuid.UUID) user.User {
	return user.User{ID: id, Email: "admin@example.com", Name: "Admin", Status: user.StatusActive, Role: user.RoleSuperAdmin}
}

func projectAdminActor(id uuid.UUID) user.User {
	return user.User{ID: id, Email: "project-admin@example.com", Name: "Project Admin", Status: user.StatusActive, Role: user.RoleUser}
}

func activeUser(id uuid.UUID, email, password string) user.User {
	return user.User{
		ID:           id,
		Email:        email,
		Name:         "Existing",
		PasswordHash: "hashed:" + password,
		Status:       user.StatusActive,
		Role:         user.RoleUser,
	}
}

func TestInviteSuperAdminCreatesProjectAdmin(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	admin := superAdminActor(uuid.New())

	created, err := env.service.Invite(context.Background(), admin, project.ID, " new@example.com ", string(RoleProjectAdmin), Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if created.Email != "new@example.com" || created.Role != RoleProjectAdmin {
		t.Fatalf("unexpected invitation: %+v", created)
	}
	if !created.Permissions.View || !created.Permissions.Update || !created.Permissions.Add || !created.Permissions.Delete {
		t.Fatalf("project admin permissions = %+v, want all true", created.Permissions)
	}
	if created.Code == "" || created.Link == "" || created.Link != "http://localhost:5173/join?code="+created.Code {
		t.Fatalf("unexpected code/link: %q / %q", created.Code, created.Link)
	}
	stored, err := env.invitations.FindByCodeHash(context.Background(), hashCode(created.Code))
	if err != nil {
		t.Fatalf("stored invitation: %v", err)
	}
	if stored.CodeHash == created.Code {
		t.Fatal("plaintext code was stored")
	}
	if stored.Role != RoleProjectAdmin || !stored.Permissions.View || !stored.Permissions.Delete {
		t.Fatalf("unexpected stored invitation: %+v", stored)
	}
}

func TestInviteProjectAdminCreatesMemberWithPermissions(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	adminID := uuid.New()
	env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
	actor := projectAdminActor(adminID)

	created, err := env.service.Invite(context.Background(), actor, project.ID, "member@example.com", string(RoleMember),
		Permissions{View: false, Update: true, Add: false, Delete: true},
		time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if created.Role != RoleMember {
		t.Fatalf("role = %s, want member", created.Role)
	}
	want := MemberPermissions(true, false, true)
	if created.Permissions != want {
		t.Fatalf("permissions = %+v, want %+v (view forced true)", created.Permissions, want)
	}
	if created.Code == "" || created.Link == "" {
		t.Fatalf("missing code/link: %+v", created)
	}
}

func TestInviteAuthorizationRules(t *testing.T) {
	t.Run("super admin cannot invite member", func(t *testing.T) {
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		_, err := env.service.Invite(context.Background(), superAdminActor(uuid.New()), project.ID, "new@example.com", string(RoleMember), Permissions{}, time.Now().Add(time.Hour))
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("Invite error = %v, want ErrForbidden", err)
		}
	})
	t.Run("project admin cannot invite project admin", func(t *testing.T) {
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		adminID := uuid.New()
		env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
		_, err := env.service.Invite(context.Background(), projectAdminActor(adminID), project.ID, "new@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(time.Hour))
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("Invite error = %v, want ErrForbidden", err)
		}
	})
	t.Run("regular user cannot invite", func(t *testing.T) {
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		actor := user.User{ID: uuid.New(), Email: "regular@example.com", Status: user.StatusActive, Role: user.RoleUser}
		_, err := env.service.Invite(context.Background(), actor, project.ID, "new@example.com", string(RoleMember), Permissions{}, time.Now().Add(time.Hour))
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("Invite error = %v, want ErrForbidden", err)
		}
	})
}

func TestInviteNonexistentProject(t *testing.T) {
	env := newInviteTestEnv(t)
	_, err := env.service.Invite(context.Background(), superAdminActor(uuid.New()), uuid.New(), "new@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(time.Hour))
	if !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("Invite error = %v, want ErrProjectNotFound", err)
	}
}

func TestInviteInvalidRoleAndExpiry(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	admin := superAdminActor(uuid.New())

	if _, err := env.service.Invite(context.Background(), admin, project.ID, "new@example.com", "owner", Permissions{}, time.Now().Add(time.Hour)); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("invalid role error = %v, want ErrInvalidRole", err)
	}
	if _, err := env.service.Invite(context.Background(), admin, project.ID, "new@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(-time.Hour)); !errors.Is(err, ErrInvalidExpiration) {
		t.Fatalf("expired invitation error = %v, want ErrInvalidExpiration", err)
	}
}

func TestInviteAlreadyMemberAndExistingActiveUser(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	adminID := uuid.New()
	env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
	actor := projectAdminActor(adminID)

	memberID := uuid.New()
	env.users.users["member@example.com"] = activeUser(memberID, "member@example.com", "password123")
	env.addMember(t, project.ID, memberID, RoleMember, MemberPermissions(false, false, false))

	if _, err := env.service.Invite(context.Background(), actor, project.ID, "member@example.com", string(RoleMember), Permissions{}, time.Now().Add(time.Hour)); !errors.Is(err, ErrAlreadyMember) {
		t.Fatalf("already member error = %v, want ErrAlreadyMember", err)
	}
}

func TestInviteRenewalReplacesCode(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	admin := superAdminActor(uuid.New())

	first, err := env.service.Invite(context.Background(), admin, project.ID, "renew@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("first invite: %v", err)
	}
	second, err := env.service.Invite(context.Background(), admin, project.ID, "renew@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("second invite: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("renewal id = %s, want %s", second.ID, first.ID)
	}
	if second.Code == first.Code {
		t.Fatal("renewal returned the same code")
	}
	if _, err := env.invitations.FindByCodeHash(context.Background(), hashCode(first.Code)); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatalf("old code still resolves: %v", err)
	}
	if _, err := env.invitations.FindByCodeHash(context.Background(), hashCode(second.Code)); err != nil {
		t.Fatalf("new code does not resolve: %v", err)
	}
}

func TestRedeemInvitationCreatesUserAndProjectAdminMembership(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	admin := superAdminActor(uuid.New())
	created, err := env.service.Invite(context.Background(), admin, project.ID, "new@example.com", string(RoleProjectAdmin), Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	result, err := env.service.RedeemInvitation(context.Background(), created.Code, "new@example.com", "New User", "password123")
	if err != nil {
		t.Fatalf("RedeemInvitation: %v", err)
	}
	if result.User.ID == (uuid.UUID{}) || result.User.Email != "new@example.com" || result.User.Name != "New User" || result.User.Status != user.StatusActive {
		t.Fatalf("unexpected user: %+v", result.User)
	}
	if result.Membership.ProjectID != project.ID || result.Membership.UserID != result.User.ID || result.Membership.Role != RoleProjectAdmin {
		t.Fatalf("unexpected membership: %+v", result.Membership)
	}
	if !result.Membership.Permissions.View || !result.Membership.Permissions.Update || !result.Membership.Permissions.Add || !result.Membership.Permissions.Delete {
		t.Fatalf("project admin permissions = %+v, want all true", result.Membership.Permissions)
	}
	if stored, err := env.invitations.FindByCodeHash(context.Background(), hashCode(created.Code)); err != nil || stored.UsedAt == nil {
		t.Fatalf("invitation not marked used after redemption: %+v (err=%v)", stored, err)
	}
	if _, err := env.service.RedeemInvitation(context.Background(), created.Code, "new@example.com", "New User", "password123"); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("second redemption error = %v, want ErrInvalidInvitation", err)
	}
	members, err := env.service.ListMembers(context.Background(), project.ID)
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	if len(members) != 1 || members[0].UserID != result.User.ID || members[0].Role != RoleProjectAdmin {
		t.Fatalf("unexpected members: %+v", members)
	}
}

func TestRedeemInvitationExistingUserAndMemberPermissions(t *testing.T) {
	env := newInviteTestEnv(t)
	project := env.createProject(t)
	existing := activeUser(uuid.New(), "existing@example.com", "password123")
	env.users.users[existing.Email] = existing

	adminID := uuid.New()
	env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
	actor := projectAdminActor(adminID)
	created, err := env.service.Invite(context.Background(), actor, project.ID, "existing@example.com", string(RoleMember),
		MemberPermissions(true, false, true), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	result, err := env.service.RedeemInvitation(context.Background(), created.Code, "existing@example.com", "", "password123")
	if err != nil {
		t.Fatalf("RedeemInvitation: %v", err)
	}
	if result.User.ID != existing.ID {
		t.Fatalf("user id = %s, want existing %s", result.User.ID, existing.ID)
	}
	if result.Membership.Role != RoleMember {
		t.Fatalf("role = %s, want member", result.Membership.Role)
	}
	want := MemberPermissions(true, false, true)
	if result.Membership.Permissions != want {
		t.Fatalf("permissions = %+v, want %+v", result.Membership.Permissions, want)
	}
}

func TestRedeemInvitationErrors(t *testing.T) {
	newEnvWithInvitation := func(t *testing.T, mutate func(*ProjectInvitation)) (inviteTestEnv, CreatedInvitation) {
		t.Helper()
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		adminID := uuid.New()
		env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
		actor := projectAdminActor(adminID)
		created, err := env.service.Invite(context.Background(), actor, project.ID, "expire@example.com", string(RoleMember), MemberPermissions(false, false, false), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatalf("Invite: %v", err)
		}
		if mutate != nil {
			stored, err := env.invitations.FindByCodeHash(context.Background(), hashCode(created.Code))
			if err != nil {
				t.Fatalf("find invitation: %v", err)
			}
			mutate(&stored)
			if _, err := env.invitations.CreateOrUpdate(context.Background(), stored); err != nil {
				t.Fatalf("update invitation: %v", err)
			}
		}
		return *env, created
	}

	t.Run("unknown code", func(t *testing.T) {
		env := newInviteTestEnv(t)
		if _, err := env.service.RedeemInvitation(context.Background(), "unknown", "x@example.com", "Name", "password123"); !errors.Is(err, ErrInvalidInvitation) {
			t.Fatalf("error = %v, want ErrInvalidInvitation", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		env, created := newEnvWithInvitation(t, func(invitation *ProjectInvitation) {
			past := time.Now().Add(-time.Hour)
			invitation.CodeExpiresAt = past
		})
		if _, err := env.service.RedeemInvitation(context.Background(), created.Code, "expire@example.com", "Name", "password123"); !errors.Is(err, ErrInvalidInvitation) {
			t.Fatalf("error = %v, want ErrInvalidInvitation", err)
		}
	})
	t.Run("email mismatch", func(t *testing.T) {
		env, created := newEnvWithInvitation(t, nil)
		if _, err := env.service.RedeemInvitation(context.Background(), created.Code, "other@example.com", "Name", "password123"); !errors.Is(err, ErrInvalidInvitation) {
			t.Fatalf("error = %v, want ErrInvalidInvitation", err)
		}
	})
	t.Run("wrong password for existing user", func(t *testing.T) {
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		adminID := uuid.New()
		env.addMember(t, project.ID, adminID, RoleProjectAdmin, AllPermissions())
		actor := projectAdminActor(adminID)
		env.users.users["existing@example.com"] = activeUser(uuid.New(), "existing@example.com", "correct-password")
		created, err := env.service.Invite(context.Background(), actor, project.ID, "existing@example.com", string(RoleMember), Permissions{}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatalf("Invite: %v", err)
		}
		if _, err := env.service.RedeemInvitation(context.Background(), created.Code, "existing@example.com", "", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("error = %v, want ErrInvalidCredentials", err)
		}
		members, err := env.service.ListMembers(context.Background(), project.ID)
		if err != nil {
			t.Fatalf("ListMembers: %v", err)
		}
		if len(members) != 1 || members[0].UserID != adminID {
			t.Fatalf("members = %+v, want only the inviting project admin", members)
		}
	})
	t.Run("already member", func(t *testing.T) {
		env := newInviteTestEnv(t)
		project := env.createProject(t)
		existing := activeUser(uuid.New(), "existing@example.com", "password123")
		env.users.users[existing.Email] = existing
		env.addMember(t, project.ID, existing.ID, RoleMember, MemberPermissions(false, false, false))
		if _, err := env.invitations.CreateOrUpdate(context.Background(), ProjectInvitation{
			ProjectID:     project.ID,
			Email:         existing.Email,
			Role:          RoleMember,
			Permissions:   MemberPermissions(false, false, false),
			CodeHash:      hashCode("second-code"),
			CodeExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("create second invitation: %v", err)
		}
		if _, err := env.service.RedeemInvitation(context.Background(), "second-code", existing.Email, "", "password123"); !errors.Is(err, ErrAlreadyMember) {
			t.Fatalf("error = %v, want ErrAlreadyMember", err)
		}
	})
}
