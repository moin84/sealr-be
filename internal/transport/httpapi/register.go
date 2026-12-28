package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"sealr/internal/modules/invite"
	"sealr/internal/modules/superuser"
	"sealr/internal/modules/user"
)

type registerRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

type registerHandler struct {
	signup SignupService
}

func (h *registerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request registerRequest
	if !decodeJSON(w, r, &request) {
		return
	}

	name, err := user.ValidateName(request.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	email := user.NormalizeEmail(request.Email)
	if err := user.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := user.ValidatePassword(request.Password); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if strings.TrimSpace(request.Code) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "code is required")
		return
	}

	result, err := h.signup.Register(r.Context(), email, name, request.Password, request.Code)
	if err != nil {
		switch {
		case errors.Is(err, user.ErrEmailExists):
			writeError(w, http.StatusConflict, "email_exists", "An account with this email already exists.")
		case errors.Is(err, superuser.ErrInvalidCode), errors.Is(err, superuser.ErrNotConfigured),
			errors.Is(err, superuser.ErrClosed), errors.Is(err, invite.ErrInvalidCode):
			writeError(w, http.StatusForbidden, "setup_required", "Signup is invalid, expired, or requires a valid invitation code.")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
		}
		return
	}

	writeJSON(w, http.StatusCreated, sessionResponse{User: publicUser(result.User)})
}
