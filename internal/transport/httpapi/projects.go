package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"sealr/internal/config"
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
	GetForActor(ctx context.Context, actor user.User, id uuid.UUID) (project.Project, error)
	GetMembership(ctx context.Context, projectID, userID uuid.UUID) (project.Membership, error)
	ListMembers(ctx context.Context, projectID uuid.UUID) ([]project.Membership, error)
	Invite(ctx context.Context, actor user.User, projectID uuid.UUID, email, role string, permissions project.Permissions, expiresAt time.Time) (project.CreatedInvitation, error)
	RedeemInvitation(ctx context.Context, code, email, name, password string) (project.RedemptionResult, error)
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
// and current member count. Member counts are 0 until membership is modeled.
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

	projects, err := h.project.ListForActor(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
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
	writeJSON(w, http.StatusOK, items)
}

type permissionsInput struct {
	View   *bool `json:"view"`
	Update *bool `json:"update"`
	Add    *bool `json:"add"`
	Delete *bool `json:"delete"`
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
	project, err := h.project.GetForActor(r.Context(), actor, id)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, projectListItem{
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

type inviteProjectRequest struct {
	Email       string            `json:"email"`
	Role        string            `json:"role"`
	Permissions *permissionsInput `json:"permissions"`
}

type inviteProjectResponse struct {
	ID          uuid.UUID           `json:"id"`
	ProjectID   uuid.UUID           `json:"project_id"`
	Email       string              `json:"email"`
	Role        string              `json:"role"`
	Permissions permissionsResponse `json:"permissions"`
	Code        string              `json:"code"`
	Link        string              `json:"link"`
	ExpiresAt   time.Time           `json:"expires_at"`
	CreatedAt   time.Time           `json:"created_at"`
}

type inviteProjectHandler struct {
	project ProjectService
	ttl     time.Duration
}

// POST /api/projects/{projectID}/invitations creates or renews a project
// invitation. Super admins may invite only project admins; project admins may
// invite only members. Members always have view; the inviter chooses update,
// add, and delete. The plaintext code/link is returned once.
func (h *inviteProjectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "project id is invalid")
		return
	}
	var request inviteProjectRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}

	permissions := project.Permissions{}
	if request.Permissions != nil {
		if request.Permissions.View != nil {
			permissions.View = *request.Permissions.View
		}
		if request.Permissions.Update != nil {
			permissions.Update = *request.Permissions.Update
		}
		if request.Permissions.Add != nil {
			permissions.Add = *request.Permissions.Add
		}
		if request.Permissions.Delete != nil {
			permissions.Delete = *request.Permissions.Delete
		}
	}

	ttl := h.ttl
	if ttl <= 0 {
		ttl = 168 * time.Hour
	}
	created, err := h.project.Invite(r.Context(), actor, projectID, request.Email, request.Role, permissions, time.Now().UTC().Add(ttl))
	if err != nil {
		writeProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, inviteProjectResponse{
		ID:          created.ID,
		ProjectID:   created.ProjectID,
		Email:       created.Email,
		Role:        string(created.Role),
		Permissions: permissionsResponse(created.Permissions),
		Code:        created.Code,
		Link:        created.Link,
		ExpiresAt:   created.CodeExpiresAt,
		CreatedAt:   created.CreatedAt,
	})
}

type redeemProjectInvitationRequest struct {
	Code     string `json:"code"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

type membershipResponse struct {
	ID          uuid.UUID           `json:"id"`
	ProjectID   uuid.UUID           `json:"project_id"`
	Role        string              `json:"role"`
	Permissions permissionsResponse `json:"permissions"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

type redeemProjectInvitationResponse struct {
	User       userResponse       `json:"user"`
	Membership membershipResponse `json:"membership"`
}

type redeemProjectInvitationHandler struct {
	project ProjectService
	auth    AuthService
	cfg     config.Config
}

// POST /api/project-invitations/redeem accepts a project invitation code. If
// the email has no account it creates one with name/password; if it has an
// active account it verifies the password. On success it starts a session and
// returns the project membership. This route is intentionally unauthenticated
// because the invitee may be creating an account for the first time.
func (h *redeemProjectInvitationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request redeemProjectInvitationRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	result, err := h.project.RedeemInvitation(r.Context(), request.Code, request.Email, request.Name, request.Password)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	login, err := h.auth.Login(r.Context(), user.NormalizeEmail(request.Email), request.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
		return
	}
	setSessionCookie(w, login.Token, login.ExpiresAt, h.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, redeemProjectInvitationResponse{
		User: userResponse{Name: result.User.Name, Email: result.User.Email},
		Membership: membershipResponse{
			ID:          result.Membership.ID,
			ProjectID:   result.Membership.ProjectID,
			Role:        string(result.Membership.Role),
			Permissions: permissionsResponse(result.Membership.Permissions),
			CreatedAt:   result.Membership.CreatedAt,
			UpdatedAt:   result.Membership.UpdatedAt,
		},
	})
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

// GET /api/projects/{projectID}/members lists joined members and pending invitations.
// Super admins and any project member may read the list.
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
	if actor.Role != user.RoleSuperAdmin {
		if _, err := h.project.GetMembership(r.Context(), projectID, actor.ID); err != nil {
			writeProjectError(w, err)
			return
		}
	}
	members, err := h.project.ListMembers(r.Context(), projectID)
	if err != nil {
		writeProjectError(w, err)
		return
	}
	items := make([]memberResponse, 0, len(members))
	for _, membership := range members {
		status := "joined"
		userID := &membership.UserID
		if membership.InvitationExpiresAt != nil {
			status = "invited"
			userID = nil
		}
		items = append(items, memberResponse{
			ID:                  membership.ID,
			UserID:              userID,
			Status:              status,
			InvitationExpiresAt: membership.InvitationExpiresAt,
			Email:               membership.UserEmail,
			Name:                membership.UserName,
			Role:                string(membership.Role),
			Permissions:         permissionsResponse(membership.Permissions),
			CreatedAt:           membership.CreatedAt,
			UpdatedAt:           membership.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, listMembersResponse{ProjectID: projectID, Members: items})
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
	case errors.Is(err, user.ErrEmailExists):
		writeError(w, http.StatusConflict, "email_exists", "An account with this email already exists.")
	case errors.Is(err, project.ErrInvalidInvitation),
		errors.Is(err, project.ErrInvalidRole),
		errors.Is(err, project.ErrInvalidExpiration):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, project.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Email or password is incorrect.")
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
