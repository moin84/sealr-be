package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"sealr/internal/config"
	"sealr/internal/modules/invite"
	"sealr/internal/modules/user"
)

type createInvitationRequest struct {
	Email string `json:"email"`
}

type invitationResponse struct {
	Code      string    `json:"code"`
	Link      string    `json:"link"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expires_at"`
}

type InviteService interface {
	LookupEmail(ctx context.Context, code string) (string, error)
	Create(ctx context.Context, email string, expiresAt time.Time) (invite.Created, error)
}

type invitationHandler struct {
	invite InviteService
	cfg    config.Config
}

// POST /api/invitations creates or renews a pending invitation for an email.
// It requires an active super-admin session. The plaintext code/link is
// returned once; the database stores only the code hash.
func (h *invitationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request createInvitationRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	email := user.NormalizeEmail(request.Email)
	if err := user.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive || actor.Role != user.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "A super-admin session is required.")
		return
	}

	expiresAt := time.Now().UTC().Add(h.cfg.InvitationTTL)
	created, err := h.invite.Create(r.Context(), email, expiresAt)
	if err != nil {
		switch {
		case errors.Is(err, user.ErrEmailExists):
			writeError(w, http.StatusConflict, "email_exists", "An account with this email already exists.")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
		}
		return
	}

	writeJSON(w, http.StatusCreated, invitationResponse{
		Code:      created.Code,
		Link:      created.Link,
		Email:     created.Email,
		ExpiresAt: created.ExpiresAt,
	})
}

type invitationLookupHandler struct {
	invite InviteService
}

func (h *invitationLookupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var request struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	if strings.TrimSpace(request.Code) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Code is required.")
		return
	}
	email, err := h.invite.LookupEmail(r.Context(), request.Code)
	switch {
	case errors.Is(err, invite.ErrInvalidCode):
		writeError(w, http.StatusForbidden, "setup_required", "This invitation is invalid, expired, or already used.")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	default:
		writeJSON(w, http.StatusOK, struct {
			Email string `json:"email"`
		}{Email: email})
	}
}
