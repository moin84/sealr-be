package app_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/invite"
	"sealr/internal/modules/project"
	"sealr/internal/modules/superuser"
	"sealr/internal/modules/user"
	"sealr/internal/storage"
)

func integrationContext(t *testing.T) context.Context {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: skip with -short")
	}
	if os.Getenv("SEALR_RUN_INTEGRATION") != "1" {
		t.Skip("set SEALR_RUN_INTEGRATION=1 and DATABASE_URL to run against PostgreSQL")
	}
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL is not set")
	}
	return context.Background()
}

func openTestBundle(t *testing.T, ctx context.Context) *storage.Bundle {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bundle, err := storage.Open(ctx, storage.Config{DataSource: os.Getenv("DATABASE_URL"), Logger: logger})
	if err != nil {
		t.Fatalf("open storage: %v", err)
	}
	t.Cleanup(bundle.Close)
	if err := bundle.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := bundle.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	return bundle
}

func bootstrapSuperAdmin(t *testing.T, ctx context.Context, application *app.Application, bootstrapCode, email string) user.User {
	t.Helper()
	if err := application.SuperUser.Ensure(ctx); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	result, err := application.Signup.Register(ctx, email, "Super Admin", "password123", bootstrapCode)
	if err != nil {
		t.Fatalf("bootstrap signup: %v", err)
	}
	return result.User
}

func TestStorageAppPostgres(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)

	appLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := "integration-super-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	application, err := app.New(config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: bootstrapCode}, bundle, appLogger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	bootstrapSuperAdmin(t, ctx, application, bootstrapCode, fmt.Sprintf("bootstrap-%d@example.com", time.Now().UnixNano()))

	email := fmt.Sprintf("integration-%d@example.com", time.Now().UnixNano())
	created, err := application.Invite.Create(ctx, email, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if _, err := application.Signup.Register(ctx, email, "Integration User", "password123", created.Code); err != nil {
		t.Fatalf("register: %v", err)
	}
	login, err := application.Auth.Login(ctx, email, "password123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, _, err := application.Auth.UserFromToken(ctx, login.Token); err != nil {
		t.Fatalf("UserFromToken: %v", err)
	}
	if err := application.Auth.Logout(ctx, login.Token); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, _, err := application.Auth.UserFromToken(ctx, login.Token); err == nil {
		t.Fatal("session still valid after logout")
	}
}

func TestSessionRejectsDeactivatedUser(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := "integration-deactivate-super-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	application, err := app.New(config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: bootstrapCode}, bundle, logger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	bootstrapSuperAdmin(t, ctx, application, bootstrapCode, fmt.Sprintf("bootstrap-%d@example.com", time.Now().UnixNano()))

	email := fmt.Sprintf("deactivate-%d@example.com", time.Now().UnixNano())
	created, err := application.Invite.Create(ctx, email, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if _, err := application.Signup.Register(ctx, email, "Deactivate User", "password123", created.Code); err != nil {
		t.Fatalf("register: %v", err)
	}
	login, err := application.Auth.Login(ctx, email, "password123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, _, err := application.Auth.UserFromToken(ctx, login.Token); err != nil {
		t.Fatalf("active session: %v", err)
	}

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("open update pool: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'inactive' WHERE email = $1`, email); err != nil {
		t.Fatalf("deactivate user: %v", err)
	}
	if _, _, err := application.Auth.UserFromToken(ctx, login.Token); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatalf("UserFromToken after deactivation = %v, want ErrInvalidSession", err)
	}

	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'active' WHERE email = $1`, email); err != nil {
		t.Fatalf("reactivate user: %v", err)
	}
	if _, _, err := application.Auth.UserFromToken(ctx, login.Token); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatalf("old session valid after reactivation: %v", err)
	}
}

func TestProjectCreateAndUpdate(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := "integration-project-super-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	application, err := app.New(config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: bootstrapCode}, bundle, logger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	bootstrapSuperAdmin(t, ctx, application, bootstrapCode, fmt.Sprintf("bootstrap-%d@example.com", time.Now().UnixNano()))

	t.Cleanup(func() {
		pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
		if err != nil {
			return
		}
		defer pool.Close()
		_, _ = pool.Exec(ctx, `DELETE FROM projects`)
	})

	created, err := application.Project.Create(ctx, project.CreateInput{Name: "Integration Project"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	if created.Name != "Integration Project" || created.Slug != "integration-project" || created.Status != project.StatusActive {
		t.Fatalf("unexpected created project: %+v", created)
	}

	duplicate, err := application.Project.Create(ctx, project.CreateInput{Name: "Integration Project"})
	if err != nil {
		t.Fatalf("create duplicate project: %v", err)
	}
	if duplicate.Slug != "integration-project-2" {
		t.Fatalf("duplicate slug = %q, want integration-project-2", duplicate.Slug)
	}

	occupant, err := application.Project.Create(ctx, project.CreateInput{Name: "Renamed Project", Description: "Original", Status: stringPtr("draft")})
	if err != nil {
		t.Fatalf("create rename occupant: %v", err)
	}
	if occupant.Status != "draft" || occupant.Description != "Original" {
		t.Fatal("project details were not saved")
	}
	if _, err := application.Project.Update(ctx, occupant.ID, project.UpdateInput{Description: stringPtr("Updated"), Status: stringPtr("archived")}); err != nil {
		t.Fatal(err)
	}
	if occupant.Slug != "renamed-project" {
		t.Fatalf("occupant slug = %q, want renamed-project", occupant.Slug)
	}

	// Renaming regenerates the slug; the target slug is occupied, so it gets a
	// numeric suffix instead of failing.
	updated, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: stringPtr("Renamed Project"), Status: stringPtr(project.StatusInactive)})
	if err != nil {
		t.Fatalf("update project: %v", err)
	}
	if updated.ID != created.ID || updated.Name != "Renamed Project" || updated.Slug != "renamed-project-2" || updated.Status != project.StatusInactive {
		t.Fatalf("unexpected updated project: %+v", updated)
	}

	nameOnly, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: stringPtr("Renamed Again"), Status: nil})
	if err != nil {
		t.Fatalf("update name only: %v", err)
	}
	if nameOnly.ID != created.ID || nameOnly.Name != "Renamed Again" || nameOnly.Slug != "renamed-again" || nameOnly.Status != project.StatusInactive {
		t.Fatalf("unexpected name-only update: %+v", nameOnly)
	}

	statusOnly, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: nil, Status: stringPtr(project.StatusActive)})
	if err != nil {
		t.Fatalf("update status only: %v", err)
	}
	if statusOnly.ID != created.ID || statusOnly.Name != "Renamed Again" || statusOnly.Slug != "renamed-again" || statusOnly.Status != project.StatusActive {
		t.Fatalf("unexpected status-only update: %+v", statusOnly)
	}

	sameName, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: stringPtr("Renamed Again"), Status: nil})
	if err != nil {
		t.Fatalf("update to same name: %v", err)
	}
	if sameName.ID != created.ID || sameName.Name != "Renamed Again" || sameName.Slug != "renamed-again" || sameName.Status != project.StatusActive {
		t.Fatalf("unexpected same-name update: %+v", sameName)
	}

	if _, err := application.Project.Update(ctx, uuid.New(), project.UpdateInput{Name: stringPtr("X"), Status: nil}); !errors.Is(err, project.ErrProjectNotFound) {
		t.Fatalf("update missing project error = %v, want ErrProjectNotFound", err)
	}
	if _, err := application.Project.Create(ctx, project.CreateInput{Name: "   "}); !errors.Is(err, project.ErrNameRequired) {
		t.Fatalf("create blank name error = %v, want ErrNameRequired", err)
	}
	if _, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: nil, Status: nil}); !errors.Is(err, project.ErrNoChanges) {
		t.Fatalf("update with no changes error = %v, want ErrNoChanges", err)
	}
	if _, err := application.Project.Update(ctx, created.ID, project.UpdateInput{Name: nil, Status: stringPtr("invalid")}); !errors.Is(err, project.ErrInvalidStatus) {
		t.Fatalf("update invalid status error = %v, want ErrInvalidStatus", err)
	}

	projects, err := application.Project.List(ctx)
	if err != nil {
		t.Fatalf("list projects: %v", err)
	}
	bySlug := make(map[string]project.Project, len(projects))
	for _, item := range projects {
		bySlug[item.Slug] = item
	}
	updatedProject, ok := bySlug["renamed-again"]
	if !ok || updatedProject.ID != created.ID || updatedProject.Name != "Renamed Again" || updatedProject.Status != project.StatusActive {
		t.Fatalf("list missing updated project: %+v (all: %v)", bySlug["renamed-again"], bySlug)
	}
	if bySlug["integration-project-2"].Name != "Integration Project" {
		t.Fatalf("list missing duplicate project: %+v", bySlug["integration-project-2"])
	}
	if occupantProject, ok := bySlug["renamed-project"]; !ok || occupantProject.ID != occupant.ID || occupantProject.Name != "Renamed Project" || occupantProject.Description != "Updated" || occupantProject.Status != "archived" {
		t.Fatalf("list missing rename occupant: %+v", bySlug["renamed-project"])
	}
	for _, stale := range []string{"integration-project", "renamed-project-2"} {
		if _, ok := bySlug[stale]; ok {
			t.Fatalf("list still contains stale slug %q: %+v", stale, bySlug[stale])
		}
	}
}

func TestProjectListFilteringAndSingleProject(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := "integration-filter-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	application, err := app.New(config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: bootstrapCode}, bundle, logger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	admin := bootstrapSuperAdmin(t, ctx, application, bootstrapCode, fmt.Sprintf("filter-admin-%d@example.com", time.Now().UnixNano()))

	alpha, err := application.Project.Create(ctx, project.CreateInput{Name: "Filter Alpha"})
	if err != nil {
		t.Fatalf("create Alpha: %v", err)
	}
	beta, err := application.Project.Create(ctx, project.CreateInput{Name: "Filter Beta"})
	if err != nil {
		t.Fatalf("create Beta: %v", err)
	}

	secondAdminEmail := fmt.Sprintf("filter-admin-%d@example.com", time.Now().UnixNano())
	invite, err := application.Project.Invite(ctx, admin, alpha.ID, secondAdminEmail, string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite project admin: %v", err)
	}
	redemption, err := application.Project.RedeemInvitation(ctx, invite.Code, secondAdminEmail, "Filter Admin Two", "password123")
	if err != nil {
		t.Fatalf("redeem project admin: %v", err)
	}
	secondAdmin := redemption.User

	all, err := application.Project.ListForActor(ctx, admin)
	if err != nil {
		t.Fatalf("admin list: %v", err)
	}
	if !containsProjectID(all, alpha.ID) || !containsProjectID(all, beta.ID) {
		t.Fatalf("super admin list = %+v, want both new projects", all)
	}

	mine, err := application.Project.ListForActor(ctx, secondAdmin)
	if err != nil {
		t.Fatalf("member list: %v", err)
	}
	if len(mine) != 1 || mine[0].ID != alpha.ID || mine[0].MemberCount != 1 {
		t.Fatalf("member list = %+v, want Alpha with one member", mine)
	}

	alphaSingle, err := application.Project.GetForActor(ctx, secondAdmin, alpha.ID)
	if err != nil {
		t.Fatalf("member single: %v", err)
	}
	if alphaSingle.ID != alpha.ID || alphaSingle.MemberCount != 1 {
		t.Fatalf("member single = %+v, want Alpha with one member", alphaSingle)
	}
	if _, err := application.Project.GetForActor(ctx, secondAdmin, beta.ID); !errors.Is(err, project.ErrForbidden) {
		t.Fatalf("non-member single error = %v, want ErrForbidden", err)
	}
	betaSingle, err := application.Project.GetForActor(ctx, admin, beta.ID)
	if err != nil {
		t.Fatalf("super admin single: %v", err)
	}
	if betaSingle.ID != beta.ID || betaSingle.MemberCount != 0 {
		t.Fatalf("super admin single = %+v, want Beta with zero members", betaSingle)
	}
}

func containsProjectID(projects []project.Project, id uuid.UUID) bool {
	for _, project := range projects {
		if project.ID == id {
			return true
		}
	}
	return false
}

func TestProjectInvitationsAndMemberships(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrapCode := "integration-membership-super-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	application, err := app.New(config.Config{
		BcryptCost:    4,
		SessionTTL:    time.Hour,
		SuperUserCode: bootstrapCode,
		FrontendURL:   "http://localhost:5173",
		InvitationTTL: time.Hour,
	}, bundle, logger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	admin := bootstrapSuperAdmin(t, ctx, application, bootstrapCode, fmt.Sprintf("bootstrap-%d@example.com", time.Now().UnixNano()))

	t.Cleanup(func() {
		pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
		if err != nil {
			return
		}
		defer pool.Close()
		_, _ = pool.Exec(ctx, `DELETE FROM project_invitations`)
		_, _ = pool.Exec(ctx, `DELETE FROM project_members`)
		_, _ = pool.Exec(ctx, `DELETE FROM projects`)
	})

	project1, err := application.Project.Create(ctx, project.CreateInput{Name: "Project One"})
	if err != nil {
		t.Fatalf("create project 1: %v", err)
	}
	project2, err := application.Project.Create(ctx, project.CreateInput{Name: "Project Two"})
	if err != nil {
		t.Fatalf("create project 2: %v", err)
	}

	adminInvite, err := application.Project.Invite(ctx, admin, project1.ID, "admin@example.com", string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite project admin: %v", err)
	}
	if !strings.Contains(adminInvite.Link, "/join?code=") || adminInvite.Link == "" {
		t.Fatalf("unexpected invitation link: %q", adminInvite.Link)
	}
	renewedAdminInvite, err := application.Project.Invite(ctx, admin, project1.ID, "admin@example.com", string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("renew project admin invitation: %v", err)
	}
	if renewedAdminInvite.ID != adminInvite.ID || renewedAdminInvite.Code == adminInvite.Code {
		t.Fatal("invitation renewal did not replace the code on the existing invitation")
	}
	if _, err := application.Project.RedeemInvitation(ctx, adminInvite.Code, "admin@example.com", "Old Admin", "password123"); !errors.Is(err, project.ErrInvalidInvitation) {
		t.Fatalf("old invitation code still works: %v", err)
	}
	checkPending := func(invite project.CreatedInvitation, joinedCount int) {
		t.Helper()
		roster, err := application.Project.ListMembers(ctx, project1.ID)
		if err != nil || len(roster) != joinedCount+1 {
			t.Fatalf("expected one pending invitation and %d joined members, got %d entries: %v", joinedCount, len(roster), err)
		}
		for _, entry := range roster {
			if entry.ID == invite.ID && entry.UserEmail == invite.Email &&
				entry.Role == invite.Role && entry.Permissions == invite.Permissions &&
				entry.UserID == uuid.Nil && entry.InvitationExpiresAt != nil &&
				entry.InvitationExpiresAt.Equal(invite.CodeExpiresAt) {
				return
			}
		}
		t.Fatal("pending invitation missing from roster")
	}
	checkPending(renewedAdminInvite, 0)

	adminInvite = renewedAdminInvite
	adminResult, err := application.Project.RedeemInvitation(ctx, adminInvite.Code, "admin@example.com", "Project Admin", "password123")
	if err != nil {
		t.Fatalf("redeem project admin: %v", err)
	}
	if adminResult.Membership.Role != project.RoleProjectAdmin || !adminResult.Membership.Permissions.View ||
		!adminResult.Membership.Permissions.Update || !adminResult.Membership.Permissions.Add || !adminResult.Membership.Permissions.Delete {
		t.Fatalf("project admin membership = %+v, want all permissions", adminResult.Membership)
	}

	memberInvite, err := application.Project.Invite(ctx, adminResult.User, project1.ID, "member@example.com", string(project.RoleMember),
		project.MemberPermissions(true, false, true), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite member: %v", err)
	}
	checkPending(memberInvite, 1)
	memberResult, err := application.Project.RedeemInvitation(ctx, memberInvite.Code, "member@example.com", "Member", "password123")
	if err != nil {
		t.Fatalf("redeem member: %v", err)
	}
	if memberResult.Membership.Role != project.RoleMember || !memberResult.Membership.Permissions.View ||
		!memberResult.Membership.Permissions.Update || memberResult.Membership.Permissions.Add ||
		!memberResult.Membership.Permissions.Delete {
		t.Fatalf("member permissions = %+v, want view/update/delete", memberResult.Membership.Permissions)
	}

	if _, err := application.Project.Invite(ctx, adminResult.User, project1.ID, "x@example.com", string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(time.Hour)); !errors.Is(err, project.ErrForbidden) {
		t.Fatalf("project admin inviting project admin error = %v, want ErrForbidden", err)
	}
	if _, err := application.Project.Invite(ctx, admin, project1.ID, "y@example.com", string(project.RoleMember), project.Permissions{}, time.Now().Add(time.Hour)); !errors.Is(err, project.ErrForbidden) {
		t.Fatalf("super admin inviting member error = %v, want ErrForbidden", err)
	}
	if _, err := application.Project.Invite(ctx, memberResult.User, project1.ID, "z@example.com", string(project.RoleMember), project.Permissions{}, time.Now().Add(time.Hour)); !errors.Is(err, project.ErrForbidden) {
		t.Fatalf("member inviting error = %v, want ErrForbidden", err)
	}

	admin2Invite, err := application.Project.Invite(ctx, admin, project1.ID, "admin2@example.com", string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite second project admin: %v", err)
	}
	if _, err := application.Project.RedeemInvitation(ctx, admin2Invite.Code, "admin2@example.com", "Admin Two", "password123"); err != nil {
		t.Fatalf("redeem second project admin: %v", err)
	}

	// The same user can be a project admin for multiple projects.
	adminProject2Invite, err := application.Project.Invite(ctx, admin, project2.ID, "admin@example.com", string(project.RoleProjectAdmin), project.Permissions{}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite admin to project 2: %v", err)
	}
	adminProject2, err := application.Project.RedeemInvitation(ctx, adminProject2Invite.Code, "admin@example.com", "Project Admin", "password123")
	if err != nil {
		t.Fatalf("redeem admin in project 2: %v", err)
	}
	if adminProject2.User.ID != adminResult.User.ID || adminProject2.Membership.ProjectID != project2.ID || adminProject2.Membership.Role != project.RoleProjectAdmin {
		t.Fatalf("unexpected multi-project admin membership: user=%s membership=%+v", adminProject2.User.ID, adminProject2.Membership)
	}

	// An existing user can be invited to a different project without a new account.
	existingMemberInvite, err := application.Project.Invite(ctx, adminResult.User, project2.ID, "member@example.com", string(project.RoleMember),
		project.MemberPermissions(true, false, false), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite existing user to project 2: %v", err)
	}
	existingMember, err := application.Project.RedeemInvitation(ctx, existingMemberInvite.Code, "member@example.com", "", "password123")
	if err != nil {
		t.Fatalf("redeem existing user: %v", err)
	}
	if existingMember.User.ID != memberResult.User.ID || existingMember.Membership.ProjectID != project2.ID ||
		!existingMember.Membership.Permissions.View || !existingMember.Membership.Permissions.Update ||
		existingMember.Membership.Permissions.Add || existingMember.Membership.Permissions.Delete {
		t.Fatalf("unexpected existing-user membership: %+v", existingMember.Membership)
	}

	// The register/join path also redeems project invitations and creates the membership.
	signupInvite, err := application.Project.Invite(ctx, adminResult.User, project1.ID, "signup@example.com", string(project.RoleMember),
		project.MemberPermissions(false, false, true), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("invite signup user: %v", err)
	}
	if _, err := application.Signup.Register(ctx, "signup@example.com", "Signup User", "password123", signupInvite.Code); err != nil {
		t.Fatalf("register with project invitation: %v", err)
	}

	members1, err := application.Project.ListMembers(ctx, project1.ID)
	if err != nil {
		t.Fatalf("list members project 1: %v", err)
	}
	for _, entry := range members1 {
		if entry.InvitationExpiresAt != nil {
			t.Fatal("a redeemed invitation remains in the roster")
		}
	}
	findMember := func(email string) project.Membership {
		for _, membership := range members1 {
			if membership.UserEmail == email {
				return membership
			}
		}
		t.Fatalf("member %q not found in %+v", email, members1)
		return project.Membership{}
	}
	if membership := findMember("signup@example.com"); membership.Role != project.RoleMember ||
		!membership.Permissions.View || membership.Permissions.Update || membership.Permissions.Add || !membership.Permissions.Delete {
		t.Fatalf("signup membership = %+v, want member with delete only", membership)
	}
	if membership := findMember("admin@example.com"); membership.Role != project.RoleProjectAdmin || !membership.Permissions.Delete {
		t.Fatalf("admin membership = %+v, want project admin with all permissions", membership)
	}
	if membership := findMember("admin2@example.com"); membership.Role != project.RoleProjectAdmin {
		t.Fatalf("admin2 membership = %+v, want project admin", membership)
	}
	if membership := findMember("member@example.com"); membership.Role != project.RoleMember ||
		!membership.Permissions.View || !membership.Permissions.Update || membership.Permissions.Add || !membership.Permissions.Delete {
		t.Fatalf("member membership = %+v, want view/update/delete", membership)
	}

	projects, err := application.Project.List(ctx)
	if err != nil {
		t.Fatalf("list projects: %v", err)
	}
	findProject := func(slug string) project.Project {
		for _, item := range projects {
			if item.Slug == slug {
				return item
			}
		}
		t.Fatalf("project %q not found in %+v", slug, projects)
		return project.Project{}
	}
	if got := findProject("project-one").MemberCount; got != 4 {
		t.Fatalf("project-one member count = %d, want 4", got)
	}
	if got := findProject("project-two").MemberCount; got != 2 {
		t.Fatalf("project-two member count = %d, want 2", got)
	}
}

func stringPtr(value string) *string {
	return &value
}

func TestSchemaReportIncludesUserColumns(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)

	report, err := bundle.Schema(ctx)
	if err != nil {
		t.Fatalf("schema: %v", err)
	}

	columns := make(map[string]string)
	for _, column := range report.Columns {
		if column.Table == "users" {
			columns[column.Name] = column.DataType
		}
	}
	for _, want := range []string{"password", "code", "code_expires_at", "code_used_at", "status", "role", "email", "name"} {
		if _, ok := columns[want]; !ok {
			t.Fatalf("users column %q missing from schema report: %v", want, columns)
		}
	}

	uniqueEmail := false
	for _, index := range report.Indexes {
		if index.Table == "users" && strings.Contains(index.Definition, "UNIQUE") && strings.Contains(index.Definition, "email") {
			uniqueEmail = true
			break
		}
	}
	if !uniqueEmail {
		t.Fatalf("users email unique index not found: %+v", report.Indexes)
	}
	for _, table := range []string{"users", "sessions", "schema_migrations"} {
		foundTable := false
		for _, column := range report.Columns {
			if column.Table == table {
				foundTable = true
				break
			}
		}
		if !foundTable {
			t.Fatalf("table %s missing from schema report", table)
		}
	}
	for _, column := range report.Columns {
		if column.Table == "super_user_codes" {
			t.Fatal("super_user_codes table should be removed from the schema")
		}
		if column.Table == "invitations" {
			t.Fatal("invitations table should be removed from the schema")
		}
	}
}

func TestProjectSchemaReport(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)

	report, err := bundle.Schema(ctx)
	if err != nil {
		t.Fatalf("schema: %v", err)
	}

	columns := make(map[string]string)
	for _, column := range report.Columns {
		if column.Table == "projects" {
			columns[column.Name] = column.DataType
		}
	}
	for _, want := range []string{"id", "name", "description", "slug", "status", "created_at", "updated_at"} {
		if _, ok := columns[want]; !ok {
			t.Fatalf("projects column %q missing from schema report: %v", want, columns)
		}
	}

	uniqueSlug := false
	for _, index := range report.Indexes {
		if index.Table == "projects" && strings.Contains(index.Definition, "UNIQUE") && strings.Contains(index.Definition, "slug") {
			uniqueSlug = true
			break
		}
	}
	if !uniqueSlug {
		t.Fatalf("projects slug unique index not found: %+v", report.Indexes)
	}
}

func TestProjectMembershipSchemaReport(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)

	report, err := bundle.Schema(ctx)
	if err != nil {
		t.Fatalf("schema: %v", err)
	}

	required := map[string][]string{
		"project_members": {
			"id", "project_id", "user_id", "role",
			"can_view", "can_update", "can_add", "can_delete",
			"created_at", "updated_at",
		},
		"project_invitations": {
			"id", "project_id", "email", "role",
			"can_view", "can_update", "can_add", "can_delete",
			"code", "code_expires_at", "used_at", "created_at", "updated_at",
		},
	}
	columns := make(map[string]map[string]string)
	for _, column := range report.Columns {
		if columns[column.Table] == nil {
			columns[column.Table] = map[string]string{}
		}
		columns[column.Table][column.Name] = column.DataType
	}
	for table, names := range required {
		for _, name := range names {
			if _, ok := columns[table][name]; !ok {
				t.Fatalf("%s.%s missing from schema report: %v", table, name, columns[table])
			}
		}
	}

	uniqueMemberships := false
	pendingInvitations := false
	for _, index := range report.Indexes {
		if index.Table == "project_members" &&
			strings.Contains(index.Definition, "UNIQUE") &&
			strings.Contains(index.Definition, "project_id") &&
			strings.Contains(index.Definition, "user_id") {
			uniqueMemberships = true
		}
		if index.Table == "project_invitations" &&
			strings.Contains(index.Definition, "UNIQUE") &&
			strings.Contains(index.Definition, "project_id") &&
			strings.Contains(index.Definition, "email") &&
			strings.Contains(index.Definition, "used_at") {
			pendingInvitations = true
		}
	}
	if !uniqueMemberships {
		t.Fatalf("project_members unique (project_id,user_id) not found: %+v", report.Indexes)
	}
	if !pendingInvitations {
		t.Fatalf("project_invitations pending unique index not found: %+v", report.Indexes)
	}
}

func resetSuperUserState(t *testing.T, ctx context.Context) {
	t.Helper()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("open reset pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE role = 'super_admin'`); err != nil {
		t.Fatalf("reset super admins: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE status = 'pending'`); err != nil {
		t.Fatalf("reset pending invitations/bootstrap accounts: %v", err)
	}
}

func TestSuperUserProvisioningFlow(t *testing.T) {
	ctx := integrationContext(t)
	resetSuperUserState(t, ctx)
	bundle := openTestBundle(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	code := "super-user-integration-" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	defer pool.Close()

	application, err := app.New(config.Config{BcryptCost: 4, SessionTTL: time.Hour, SuperUserCode: code}, bundle, logger)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	if err := application.SuperUser.Ensure(ctx); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	var pendingStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM users WHERE status = 'pending' AND email LIKE 'superuser+%@sealr.invalid' LIMIT 1`).Scan(&pendingStatus); err != nil {
		t.Fatalf("query pending bootstrap status: %v", err)
	}
	if pendingStatus != user.StatusPending {
		t.Fatalf("pending status = %q, want pending", pendingStatus)
	}
	email := fmt.Sprintf("super-user-%d@example.com", time.Now().UnixNano())

	if _, err := application.Signup.Register(ctx, email, "Admin", "password123", "wrong-code"); !errors.Is(err, superuser.ErrInvalidCode) {
		t.Fatalf("wrong code error = %v, want ErrInvalidCode", err)
	}

	signupResult, err := application.Signup.Register(ctx, email, "Super Admin", "password123", code)
	if err != nil {
		t.Fatalf("super user signup: %v", err)
	}
	account := signupResult.User
	if account.Email != email || account.Name != "Super Admin" || account.Status != user.StatusActive || account.Role != user.RoleSuperAdmin {
		t.Fatalf("unexpected super admin: %+v", account)
	}

	login, err := application.Auth.Login(ctx, email, "password123")
	if err != nil {
		t.Fatalf("login super admin: %v", err)
	}
	if login.User.Role != user.RoleSuperAdmin {
		t.Fatalf("logged-in role = %q, want super_admin", login.User.Role)
	}

	regularEmail := fmt.Sprintf("regular-%d@example.com", time.Now().UnixNano())
	regularCreated, err := application.Invite.Create(ctx, regularEmail, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	regularResult, err := application.Signup.Register(ctx, regularEmail, "Regular User", "password123", regularCreated.Code)
	if err != nil {
		t.Fatalf("register with invitation: %v", err)
	}
	if regularResult.User.Email != regularEmail || regularResult.User.Status != user.StatusActive || regularResult.User.Role != user.RoleUser {
		t.Fatalf("unexpected regular user: %+v", regularResult.User)
	}
	regularLogin, err := application.Auth.Login(ctx, regularEmail, "password123")
	if err != nil {
		t.Fatalf("login regular user: %v", err)
	}
	if regularLogin.User.Role != user.RoleUser {
		t.Fatalf("registered role = %q, want user", regularLogin.User.Role)
	}

	missingEmail := fmt.Sprintf("missing-%d@example.com", time.Now().UnixNano())
	if _, err := application.Signup.Register(ctx, missingEmail, "Missing", "password123", ""); !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("missing code error = %v, want invite.ErrInvalidCode", err)
	}

	reusedEmail := fmt.Sprintf("reused-%d@example.com", time.Now().UnixNano())
	if _, err := application.Signup.Register(ctx, reusedEmail, "Reused", "password123", regularCreated.Code); !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("reused invitation error = %v, want invite.ErrInvalidCode", err)
	}

	expiredEmail := fmt.Sprintf("expired-%d@example.com", time.Now().UnixNano())
	expiredCreated, err := application.Invite.Create(ctx, expiredEmail, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create expired invitation: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET code_expires_at = NOW() - INTERVAL '1 hour' WHERE email = $1 AND status = 'pending'`, expiredEmail); err != nil {
		t.Fatalf("expire invitation: %v", err)
	}
	if _, err := application.Signup.Register(ctx, expiredEmail, "Expired", "password123", expiredCreated.Code); !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("expired invitation error = %v, want invite.ErrInvalidCode", err)
	}

	mismatchTarget := fmt.Sprintf("mismatch-target-%d@example.com", time.Now().UnixNano())
	mismatchCreated, err := application.Invite.Create(ctx, mismatchTarget, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create mismatch invitation: %v", err)
	}
	mismatchEmail := fmt.Sprintf("mismatch-%d@example.com", time.Now().UnixNano())
	if _, err := application.Signup.Register(ctx, mismatchEmail, "Mismatch", "password123", mismatchCreated.Code); !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("email-mismatched invitation error = %v, want invite.ErrInvalidCode", err)
	}

	staleEmail := fmt.Sprintf("another-%d@example.com", time.Now().UnixNano())
	if _, err := application.Signup.Register(ctx, staleEmail, "Another", "password123", code); !errors.Is(err, invite.ErrInvalidCode) {
		t.Fatalf("bootstrap code after super admin error = %v, want invite.ErrInvalidCode", err)
	}
	if err := application.SuperUser.Ensure(ctx); err != nil {
		t.Fatalf("Ensure after super admin: %v", err)
	}

	// Deactivating the super admin must not reopen an already-used bootstrap code.
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'inactive' WHERE id = $1`, account.ID); err != nil {
		t.Fatalf("deactivate super admin: %v", err)
	}
	if err := application.SuperUser.Ensure(ctx); err != nil {
		t.Fatalf("Ensure after super admin deactivation: %v", err)
	}
	reopenEmail := fmt.Sprintf("reopen-%d@example.com", time.Now().UnixNano())
	if _, err := application.Signup.Register(ctx, reopenEmail, "Reopen", "password123", code); !errors.Is(err, superuser.ErrInvalidCode) {
		t.Fatalf("signup after used code/deactivation = %v, want ErrInvalidCode", err)
	}
}
