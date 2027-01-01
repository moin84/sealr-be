package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
)

type createProjectRequest struct {
	Description string  `json:"description"`
	Status      *string `json:"status"`
	Name        string  `json:"name"`
}

type updateProjectRequest struct {
	Description *string `json:"description"`
	Name        *string `json:"name"`
	Status      *string `json:"status"`
}

type projectResponse struct {
	Description string    `json:"description"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type projectListItem struct {
	Description string    `json:"description"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	MemberCount int       `json:"member_count"`
}

type ProjectService interface {
	Create(ctx context.Context, input project.CreateInput) (project.Project, error)
	Update(ctx context.Context, id uuid.UUID, input project.UpdateInput) (project.Project, error)
	List(ctx context.Context) ([]project.Project, error)
	ListForActor(ctx context.Context, actor user.User) ([]project.Project, error)
	ListPage(ctx context.Context, actor user.User, input project.ListInput) ([]project.Project, int, error)
	GetForActor(ctx context.Context, actor user.User, id uuid.UUID) (project.Project, error)
	ListMembers(ctx context.Context, actor user.User, projectID uuid.UUID) ([]project.Membership, error)
	ListMembersPage(ctx context.Context, actor user.User, projectID uuid.UUID, input project.ListInput) ([]project.Membership, int, error)
	AssignMember(ctx context.Context, actor user.User, input project.Assignment) (project.Membership, error)
}

type createProjectHandler struct {
	project ProjectService
}

type updateProjectHandler struct {
	project ProjectService
}

// POST /api/projects creates a project with a generated slug. It requires an
// active super-admin session. The name is required and the status defaults to
// active; the slug is derived from the name and regenerated on rename.
func (h *createProjectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request createProjectRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	if !requireSuperAdmin(w, r) {
		return
	}

	created, err := h.project.Create(r.Context(), project.CreateInput{Name: request.Name, Description: request.Description, Status: request.Status})
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, newProjectResponse(created))
}

// PATCH /api/projects/{id} lets super admins change a project name,
// description or status. A rename regenerates the slug.
func (h *updateProjectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request updateProjectRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	if !requireSuperAdmin(w, r) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "project id is invalid")
		return
	}

	updated, err := h.project.Update(r.Context(), id, project.UpdateInput{Name: request.Name, Description: request.Description, Status: request.Status})
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, newProjectResponse(updated))
}

type listProjectsHandler struct {
	project ProjectService
}

// GET /api/projects returns all projects with their slug, status, creation time,
// and active member count.
// Any active authenticated session may read the list; create/update require a
// super-admin session.
func (h *listProjectsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !requireAuthenticated(w, r) {
		return
	}
	actor, ok := userFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}

	query := r.URL.Query()
	limit, offset := parsePage(r)
	input := project.ListInput{
		Limit:  limit,
		Offset: offset,
		Query:  query.Get("q"),
		Status: query.Get("status"),
		Sort:   query.Get("sort"),
	}
	projects, total, err := h.project.ListPage(r.Context(), actor, input)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	items := make([]projectListItem, 0, len(projects))
	for _, project := range projects {
		items = append(items, projectListItem{
			ID:          project.ID.String(),
			Name:        project.Name,
			Description: project.Description,
			Slug:        project.Slug,
			Status:      project.Status,
			CreatedAt:   project.CreatedAt,
			UpdatedAt:   project.UpdatedAt,
			MemberCount: project.MemberCount,
		})
	}
	writePage(w, items, total, limit, offset)
}

type permissionsResponse struct {
	View   bool `json:"view"`
	Update bool `json:"update"`
	Add    bool `json:"add"`
	Delete bool `json:"delete"`
}

type getProjectHandler struct {
	project ProjectService
}

// GET /api/projects/{id} returns a single project with its member count. It is
// available to super admins and members of the project.
func (h *getProjectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "project id is invalid")
		return
	}
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	found, err := h.project.GetForActor(r.Context(), actor, id)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		projectListItem
		ActorRole project.Role `json:"my_role,omitempty"`
	}{ActorRole: found.ActorRole, projectListItem: projectListItem{
		ID:          found.ID.String(),
		Name:        found.Name,
		Description: found.Description,
		Slug:        found.Slug,
		Status:      found.Status,
		CreatedAt:   found.CreatedAt,
		UpdatedAt:   found.UpdatedAt,
		MemberCount: found.MemberCount,
	}})
}

type assignProjectMemberRequest struct {
	Email       string              `json:"email"`
	Role        project.Role        `json:"role"`
	Permissions permissionsResponse `json:"permissions"`
}

type assignProjectMemberHandler struct {
	project ProjectService
}

// POST /api/projects/{projectID}/members assigns a workspace account to the project.
func (h *assignProjectMemberHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !requireAuthenticated(w, r) {
		return
	}
	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil || projectID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "project id is invalid")
		return
	}
	var request assignProjectMemberRequest
	if !decodeStrictJSON(w, r, &request) {
		return
	}
	if err := user.ValidateEmail(request.Email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	actor, _ := userFromContext(r.Context())
	membership, err := h.project.AssignMember(r.Context(), actor, project.Assignment{
		ProjectID: projectID, Email: request.Email, Role: request.Role, Permissions: project.Permissions(request.Permissions),
	})
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, newMemberResponse(membership))
}

type memberResponse struct {
	Status              string              `json:"status"`
	InvitationExpiresAt *time.Time          `json:"invitation_expires_at,omitempty"`
	ID                  uuid.UUID           `json:"id"`
	UserID              *uuid.UUID          `json:"user_id"`
	Email               string              `json:"email"`
	Name                string              `json:"name"`
	Role                string              `json:"role"`
	Permissions         permissionsResponse `json:"permissions"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
}

type listMembersResponse struct {
	ProjectID uuid.UUID        `json:"project_id"`
	Members   []memberResponse `json:"members"`
}

type listProjectMembersHandler struct {
	project ProjectService
}

// GET /api/projects/{projectID}/members lists active members.
// Super admins and project admins also see assignments pending workspace signup.
func (h *listProjectMembersHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "project id is invalid")
		return
	}
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	query := r.URL.Query()
	limit, offset := parsePage(r)
	input := project.ListInput{
		Limit:  limit,
		Offset: offset,
		Query:  query.Get("q"),
		Role:   query.Get("role"),
		Status: query.Get("status"),
		Sort:   query.Get("sort"),
	}
	members, total, err := h.project.ListMembersPage(r.Context(), actor, projectID, input)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	items := make([]memberResponse, 0, len(members))
	for _, membership := range members {
		items = append(items, newMemberResponse(membership))
	}
	writePage(w, items, total, limit, offset)
}

func newMemberResponse(membership project.Membership) memberResponse {
	status := "joined"
	userID := &membership.UserID
	if membership.UserStatus == user.StatusPending {
		status = "invited"
		userID = nil
	}
	return memberResponse{
		ID:                  membership.ID,
		Status:              status,
		UserID:              userID,
		InvitationExpiresAt: membership.InvitationExpiresAt,
		Email:               membership.UserEmail,
		Name:                membership.UserName,
		Role:                string(membership.Role),
		Permissions:         permissionsResponse(membership.Permissions),
		CreatedAt:           membership.CreatedAt,
		UpdatedAt:           membership.UpdatedAt,
	}
}

func requireSuperAdmin(w http.ResponseWriter, r *http.Request) bool {
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive || actor.Role != user.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "A super-admin session is required.")
		return false
	}
	return true
}

func requireAuthenticated(w http.ResponseWriter, r *http.Request) bool {
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return false
	}
	return true
}

func newProjectResponse(project project.Project) projectResponse {
	return projectResponse{
		ID:          project.ID.String(),
		Name:        project.Name,
		Description: project.Description,
		Slug:        project.Slug,
		Status:      project.Status,
		CreatedAt:   project.CreatedAt,
		UpdatedAt:   project.UpdatedAt,
	}
}

func writeProjectError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, project.ErrProjectNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Project not found.")
	case errors.Is(err, project.ErrForbidden),
		errors.Is(err, project.ErrMembershipNotFound):
		writeError(w, http.StatusForbidden, "forbidden", "You are not authorized for this project action.")
	case errors.Is(err, project.ErrAlreadyMember):
		writeError(w, http.StatusConflict, "already_member", "This user is already a member of the project.")
	case errors.Is(err, project.ErrAccountUnavailable):
		writeError(w, http.StatusNotFound, "account_unavailable", "Invite this email to Sealr before assigning it to a project.")
	case errors.Is(err, project.ErrSuperAdminCannotBeAssigned):
		writeError(w, http.StatusForbidden, "forbidden", "Super admins cannot be assigned to projects.")
	case errors.Is(err, project.ErrInvalidRole):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, project.ErrNameRequired),
		errors.Is(err, project.ErrNameTooLong),
		errors.Is(err, project.ErrDescriptionTooLong),
		errors.Is(err, project.ErrInvalidStatus),
		errors.Is(err, project.ErrNoChanges):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
