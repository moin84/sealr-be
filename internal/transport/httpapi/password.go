package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"sealr/internal/modules/auth"
)

type PasswordService interface {
	ResetPassword(context.Context, string, string, string) error
	ChangePassword(context.Context, uuid.UUID, string, string, string) error
}

type passwordHandlers struct {
	service      PasswordService
	cookieSecure bool
}

func (h passwordHandlers) reset(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email       string `json:"email"`
		Code        string `json:"code"`
		NewPassword string `json:"new_password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if err := h.service.ResetPassword(r.Context(), input.Email, input.Code, input.NewPassword); err != nil {
		writePasswordError(w, err)
		return
	}
	clearSessionCookie(w, h.cookieSecure)
	w.WriteHeader(http.StatusNoContent)
}

func (h passwordHandlers) change(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	account, _ := userFromContext(r.Context())
	cookie, _ := r.Cookie(sessionCookieName)
	if err := h.service.ChangePassword(r.Context(), account.ID, cookie.Value, input.CurrentPassword, input.NewPassword); err != nil {
		writePasswordError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writePasswordError(w http.ResponseWriter, err error) {
	var inputError *auth.PasswordInputError
	switch {
	case errors.As(err, &inputError):
		writeError(w, http.StatusBadRequest, "invalid_request", inputError.Message+".")
	case errors.Is(err, auth.ErrInvalidRecoveryCode):
		writeError(w, http.StatusForbidden, "invalid_recovery_code", "Email or recovery code is incorrect, expired, or already used.")
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusForbidden, "invalid_credentials", "Current password is incorrect.")
	case errors.Is(err, auth.ErrInvalidSession):
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
