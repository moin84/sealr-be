package httpapi

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"log/slog"
	"mime"
	"net/http"

	"sealr/internal/modules/user"
)

const maxBodyBytes = 1 << 20 // 1 MiB

type userResponse struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type sessionResponse struct {
	User userResponse `json:"user"`
}

type mePermissionsResponse struct {
	CanCreateProjects bool `json:"can_create_projects"`
	CanUpdateProjects bool `json:"can_update_projects"`
	CanManageMembers  bool `json:"can_manage_members"`
}

type permissionsHandler struct{}

func (h *permissionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := userFromContext(r.Context())
	if !ok || actor.Status != user.StatusActive {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	isSuperAdmin := actor.Role == user.RoleSuperAdmin
	writeJSON(w, http.StatusOK, mePermissionsResponse{
		CanCreateProjects: isSuperAdmin,
		CanUpdateProjects: isSuperAdmin,
		CanManageMembers:  isSuperAdmin,
	})
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error: code, Message: message})
}

func publicUser(found user.User) userResponse {
	return userResponse{Name: found.Name, Email: found.Email}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON.")
		return false
	}
	return true
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := jsonv2.UnmarshalRead(r.Body, destination, jsonv2.RejectUnknownMembers(true)); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Request body must be a single valid JSON object with known fields.")
		return false
	}
	return true
}

func logRequest(logger *slog.Logger, requestID, route string, status int, elapsed int64) {
	logger.Info("http_request",
		"request_id", requestID,
		"route", route,
		"status", status,
		"duration_ms", elapsed,
	)
}
