package httpapi

import (
	"context"
	"errors"
	"net/http"

	"sealr/internal/config"
	"sealr/internal/modules/auth"
	"sealr/internal/modules/user"
)

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginHandler struct {
	auth AuthService
	cfg  config.Config
}

func (h *loginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	if !decodeJSON(w, r, &request) {
		return
	}

	email := user.NormalizeEmail(request.Email)
	if email == "" || request.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Email and password are required.")
		return
	}
	if len(request.Password) > 72 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Password is too long.")
		return
	}

	result, err := h.auth.Login(r.Context(), email, request.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "Email or password is incorrect.")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
		return
	}

	setSessionCookie(w, result.Token, result.ExpiresAt, h.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, sessionResponse{User: publicUser(result.User)})
}

type logoutHandler struct {
	auth AuthService
	cfg  config.Config
}

func (h *logoutHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		token = cookie.Value
	}
	// Logout is idempotent: clearing the cookie is the client-visible result
	// even when the session was already expired or removed.
	_ = h.auth.Logout(r.Context(), token)
	clearSessionCookie(w, h.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

type meHandler struct {
	auth AuthService
}

func (h *meHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	found, ok := userFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{User: publicUser(found)})
}

func sessionMiddleware(authService AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return requireSession(authService, next)
	}
}

func requireSession(authService AuthService, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
			return
		}
		found, _, err := authService.UserFromToken(r.Context(), cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey, found)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
