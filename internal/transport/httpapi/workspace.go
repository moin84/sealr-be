package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

type WorkspaceService interface {
	ListMembers(ctx context.Context, actor user.User) ([]user.WorkspaceMember, error)
	ListMembersPage(ctx context.Context, actor user.User, input user.WorkspaceListInput) (user.WorkspacePage, error)
}

type workspaceMemberResponse struct {
	ID     uuid.UUID `json:"id"`
	Name   string    `json:"name"`
	Email  string    `json:"email"`
	Role   string    `json:"role"`
	Status string    `json:"status"`
}

type workspaceMembersPageResponse struct {
	Items        []workspaceMemberResponse `json:"items"`
	Total        int                       `json:"total"`
	OverallTotal int                       `json:"overall_total"`
	PendingCount int                       `json:"pending_count"`
	Limit        int                       `json:"limit"`
	Offset       int                       `json:"offset"`
	HasMore      bool                      `json:"has_more"`
	SuperAdmin   *workspaceMemberResponse  `json:"super_admin"`
}

type workspaceMembersHandler struct {
	service WorkspaceService
}

func (h *workspaceMembersHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	query := r.URL.Query()
	limit, offset := parsePage(r)
	page, err := h.service.ListMembersPage(r.Context(), actor, user.WorkspaceListInput{
		Limit:  limit,
		Offset: offset,
		Query:  query.Get("q"),
		Status: query.Get("status"),
		Sort:   query.Get("sort"),
	})
	if errors.Is(err, user.ErrWorkspaceForbidden) {
		writeError(w, http.StatusForbidden, "forbidden", "A super-admin session is required.")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
		return
	}
	response := workspaceMembersPageResponse{
		Total:        page.Total,
		OverallTotal: page.OverallTotal,
		PendingCount: page.PendingCount,
		Limit:        page.Limit,
		Offset:       page.Offset,
		HasMore:      page.HasMore,
		Items:        make([]workspaceMemberResponse, 0, len(page.Items)),
	}
	for _, member := range page.Items {
		response.Items = append(response.Items, workspaceMemberResponse(member))
	}
	if page.SuperAdmin != nil {
		superAdmin := workspaceMemberResponse(*page.SuperAdmin)
		response.SuperAdmin = &superAdmin
	}
	writeJSON(w, http.StatusOK, response)
}
