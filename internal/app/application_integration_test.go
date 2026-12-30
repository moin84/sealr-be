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
	invited, err := application.Invite.Create(ctx, secondAdminEmail, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.Project.AssignMember(ctx, admin, project.Assignment{ProjectID: alpha.ID, Email: secondAdminEmail, Role: project.RoleProjectAdmin}); err != nil {
		t.Fatal(err)
	}
	registration, err := application.Signup.Register(ctx, secondAdminEmail, "Filter Admin Two", "password123", invited.Code)
	if err != nil {
		t.Fatal(err)
	}
	secondAdmin := registration.User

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
	for _, index := range report.Indexes {
		if index.Table == "project_members" &&
			strings.Contains(index.Definition, "UNIQUE") &&
			strings.Contains(index.Definition, "project_id") &&
			strings.Contains(index.Definition, "user_id") {
			uniqueMemberships = true
		}
	}
	if !uniqueMemberships {
		t.Fatalf("project_members unique (project_id,user_id) not found: %+v", report.Indexes)
	}
	if _, exists := columns["project_invitations"]; exists {
		t.Fatal("retired project invitations must be absent from the active schema report")
	}
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var retired bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.project_invitations') IS NULL AND to_regclass('public.legacy_project_invitations') IS NOT NULL`).Scan(&retired); err != nil || !retired {
		t.Fatalf("legacy project invitation table was not archived: %v", err)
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
