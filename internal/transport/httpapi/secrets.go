package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/secret"
	"sealr/internal/modules/user"
	"sealr/internal/secretwire"
)

type SecretService interface {
	EnrollDevice(context.Context, user.User, uuid.UUID, secretwire.Enrollment) (secretwire.Device, error)
	ListEnvironmentDevices(context.Context, user.User, secret.Scope) ([]secretwire.DeviceStatus, error)
	GetDevice(context.Context, user.User, uuid.UUID, uuid.UUID) (secretwire.Device, error)
	RevokeDevice(context.Context, user.User, uuid.UUID, uuid.UUID) error
	PublishDevicePackage(context.Context, user.User, secret.Scope, secretwire.Delivery) error
	GetDevicePackage(context.Context, user.User, secret.Scope, uuid.UUID) (secretwire.Delivery, error)
	ReadManagedSecret(context.Context, user.User, secret.Scope, uuid.UUID, secretwire.Operation) (secret.Metadata, secret.SecretInput, error)
	CreateEnvironment(context.Context, user.User, uuid.UUID, string, bool, bool) (secret.Environment, error)
	RenameEnvironment(context.Context, user.User, secret.Scope, string) (secret.Environment, error)
	ListEnvironments(context.Context, user.User, uuid.UUID) ([]secret.Environment, error)
	ListEnvironmentGrants(context.Context, user.User, secret.Scope) ([]secret.EnvironmentGrant, error)
	SetEnvironmentGrant(context.Context, user.User, secret.Scope, uuid.UUID, secret.EnvironmentGrant) error
	DeleteEnvironmentGrant(context.Context, user.User, secret.Scope, uuid.UUID) error
	CreateSecret(context.Context, user.User, secret.Scope, string, secret.SecretInput) (secret.Metadata, error)
	UpdateSecret(context.Context, user.User, secret.Scope, uuid.UUID, *string, secret.SecretInput) (secret.Metadata, error)
	DeleteSecret(context.Context, user.User, secret.Scope, uuid.UUID, *secretwire.Operation) error
	ListSecrets(context.Context, user.User, secret.Scope) ([]secret.Metadata, error)
	ListSecretsPage(context.Context, user.User, secret.Scope, secret.ListSecretsInput) ([]secret.Metadata, int, error)
	ListSecretHistory(context.Context, user.User, secret.Scope, *uuid.UUID, int64, int) ([]secret.HistoryEntry, error)
	GetSecretHistoryValues(context.Context, user.User, secret.Scope, int64) (secret.HistoryValues, error)
	GetSecret(context.Context, user.User, secret.Scope, uuid.UUID, bool) (secret.Metadata, secret.SecretInput, error)
}

type environmentResponse struct {
	ID              uuid.UUID `json:"id"`
	ProjectID       uuid.UUID `json:"project_id"`
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"created_at"`
	CanAdd          bool      `json:"can_add"`
	CanUpdate       bool      `json:"can_update"`
	CanDelete       bool      `json:"can_delete"`
	ClientEncrypted bool      `json:"client_encrypted"`
	ManagedKeys     bool      `json:"managed_keys"`
}

type environmentGrantResponse struct {
	UserID    uuid.UUID `json:"user_id"`
	CanAdd    bool      `json:"add"`
	CanUpdate bool      `json:"update"`
	CanDelete bool      `json:"delete"`
}

type environmentRequest struct {
	Name string `json:"name"`
}

type secretResponse struct {
	ID        uuid.UUID `json:"id"`
	Key       string    `json:"key"`
	CreatedAt time.Time `json:"created_at"`
}

type secretValueResponse struct {
	secretResponse
	Value      *string           `json:"value,omitempty"`
	Ciphertext []byte            `json:"ciphertext,omitempty"`
	Proof      *secretwire.Proof `json:"proof,omitempty"`
}

type secretHistoryResponse struct {
	ID          int64             `json:"id,string"`
	SecretID    uuid.UUID         `json:"secret_id"`
	Action      string            `json:"action"`
	ActorID     uuid.UUID         `json:"actor_id"`
	ActorName   string            `json:"actor_name"`
	ActorEmail  string            `json:"actor_email"`
	ChangedAt   time.Time         `json:"changed_at"`
	PreviousKey *string           `json:"previous_key"`
	CurrentKey  *string           `json:"current_key"`
	Proof       *secretwire.Proof `json:"device_proof,omitempty"`
}

func registerSecretRoutes(group *routerGroup, service SecretService) {
	h := &secretsHandler{service: service}
	const environments = "/projects/{projectID}/environments"
	const environment = environments + "/{environmentID}"
	const grants = environment + "/members/{userID}"
	const secrets = environment + "/secrets"
	const devices = "/projects/{projectID}/secret-devices"
	group.handle("POST", devices, secretRoute(h.enrollDevice))
	group.handle("GET", devices+"/{deviceID}", secretRoute(h.getDevice))
	group.handle("DELETE", devices+"/{deviceID}", secretRoute(h.revokeDevice))
	group.handle("GET", environment+"/devices", secretRoute(h.listEnvironmentDevices))
	group.handle("PUT", environment+"/device-packages", secretRoute(h.publishDevicePackage))
	group.handle("GET", environment+"/device-packages/{deviceID}", secretRoute(h.getDevicePackage))
	group.handle("POST", secrets+"/{secretID}/ciphertext", secretRoute(h.readManagedSecret))
	const history = environment + "/secret-history"
	group.handle("GET", history, secretRoute(h.listSecretHistory))
	group.handle("GET", history+"/{eventID}/values", secretRoute(h.getSecretHistoryValues))
	group.handle("POST", environments, secretRoute(h.createEnvironment))
	group.handle("GET", environments, secretRoute(h.listEnvironments))
	group.handle("PATCH", environment, secretRoute(h.renameEnvironment))
	group.handle("GET", environment+"/members", secretRoute(h.listGrants))
	group.handle("PUT", grants, secretRoute(h.setGrant))
	group.handle("DELETE", grants, secretRoute(h.deleteGrant))
	group.handle("POST", secrets, secretRoute(h.createSecret))
	group.handle("GET", secrets, secretRoute(h.listSecrets))
	group.handle("PUT", secrets+"/{secretID}", secretRoute(h.updateSecret))
	group.handle("PATCH", secrets+"/{secretID}", secretRoute(h.updateSecret))
	group.handle("DELETE", secrets+"/{secretID}", secretRoute(h.deleteSecret))
	group.handle("GET", secrets+"/{secretID}", secretRoute(h.getSecret))
}

type secretsHandler struct {
	service SecretService
}

func secretRoute(handler func(http.ResponseWriter, *http.Request, user.User, secret.Scope) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requireAuthenticated(w, r) {
			return
		}
		actor, _ := userFromContext(r.Context())
		scope := secret.Scope{}
		var ok bool
		scope.ProjectID, ok = secretPathID(w, r, "projectID")
		if !ok {
			return
		}
		if r.PathValue("environmentID") != "" {
			scope.EnvironmentID, ok = secretPathID(w, r, "environmentID")
			if !ok {
				return
			}
		}
		if err := handler(w, r, actor, scope); err != nil {
			writeSecretError(w, err)
		}
	})
}

func (h *secretsHandler) createEnvironment(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	var request struct {
		environmentRequest
		ClientEncrypted bool `json:"client_encrypted"`
		ManagedKeys     bool `json:"managed_keys"`
	}
	if !decodeStrictJSON(w, r, &request) {
		return nil
	}
	env, err := h.service.CreateEnvironment(r.Context(), actor, scope.ProjectID, request.Name, request.ClientEncrypted, request.ManagedKeys)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, environmentResponse(env))
	return nil
}

func (h *secretsHandler) renameEnvironment(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	var request environmentRequest
	if !decodeStrictJSON(w, r, &request) {
		return nil
	}
	env, err := h.service.RenameEnvironment(r.Context(), actor, scope, request.Name)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, environmentResponse(env))
	return nil
}

func (h *secretsHandler) listEnvironments(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	environments, err := h.service.ListEnvironments(r.Context(), actor, scope.ProjectID)
	if err != nil {
		return err
	}
	items := make([]environmentResponse, 0, len(environments))
	for _, env := range environments {
		items = append(items, environmentResponse(env))
	}
	writeJSON(w, http.StatusOK, items)
	return nil
}

func (h *secretsHandler) listGrants(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	grants, err := h.service.ListEnvironmentGrants(r.Context(), actor, scope)
	if err != nil {
		return err
	}
	items := make([]environmentGrantResponse, 0, len(grants))
	for _, grant := range grants {
		items = append(items, environmentGrantResponse(grant))
	}
	writeJSON(w, http.StatusOK, items)
	return nil
}

func (h *secretsHandler) setGrant(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "userID")
	if !ok {
		return nil
	}
	var request struct {
		Add    *bool `json:"add"`
		Update *bool `json:"update"`
		Delete *bool `json:"delete"`
	}
	if !decodeStrictJSON(w, r, &request) {
		return nil
	}
	if request.Add == nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "The add field must be a boolean.")
		return nil
	}
	grant := secret.EnvironmentGrant{CanAdd: *request.Add}
	if request.Update == nil && request.Delete == nil {
		// Older clients used Add for all write operations.
		grant.CanUpdate, grant.CanDelete = grant.CanAdd, grant.CanAdd
	} else {
		grant.CanUpdate = request.Update != nil && *request.Update
		grant.CanDelete = request.Delete != nil && *request.Delete
	}
	if err := h.service.SetEnvironmentGrant(r.Context(), actor, scope, id, grant); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *secretsHandler) deleteGrant(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "userID")
	if !ok {
		return nil
	}
	if err := h.service.DeleteEnvironmentGrant(r.Context(), actor, scope, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *secretsHandler) createSecret(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	var request struct {
		Key            string                `json:"key"`
		Value          *string               `json:"value"`
		Ciphertext     []byte                `json:"ciphertext"`
		KeyFingerprint []byte                `json:"key_fingerprint"`
		Operation      *secretwire.Operation `json:"operation"`
	}
	if !decodeStrictJSON(w, r, &request) {
		return nil
	}
	entry, err := h.service.CreateSecret(r.Context(), actor, scope, request.Key, secret.SecretInput{Value: request.Value, Ciphertext: request.Ciphertext, KeyFingerprint: request.KeyFingerprint, Operation: request.Operation})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, secretResponse(entry))
	return nil
}

func (h *secretsHandler) updateSecret(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "secretID")
	if !ok {
		return nil
	}
	var request struct {
		Key            *string               `json:"key"`
		Value          *string               `json:"value"`
		Ciphertext     []byte                `json:"ciphertext"`
		KeyFingerprint []byte                `json:"key_fingerprint"`
		Operation      *secretwire.Operation `json:"operation"`
	}
	if !decodeStrictJSON(w, r, &request) {
		return nil
	}
	entry, err := h.service.UpdateSecret(r.Context(), actor, scope, id, request.Key, secret.SecretInput{Value: request.Value, Ciphertext: request.Ciphertext, KeyFingerprint: request.KeyFingerprint, Operation: request.Operation})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, secretResponse(entry))
	return nil
}

func (h *secretsHandler) deleteSecret(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "secretID")
	if !ok {
		return nil
	}
	var op *secretwire.Operation
	if r.ContentLength != 0 {
		op = &secretwire.Operation{}
		if !decodeStrictJSON(w, r, op) {
			return nil
		}
	}
	if err := h.service.DeleteSecret(r.Context(), actor, scope, id, op); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *secretsHandler) listSecrets(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	query := r.URL.Query()
	limit, offset := parsePage(r)
	secrets, total, err := h.service.ListSecretsPage(r.Context(), actor, scope, secret.ListSecretsInput{
		Limit:  limit,
		Offset: offset,
		Query:  query.Get("q"),
		Sort:   query.Get("sort"),
	})
	if err != nil {
		return err
	}
	items := make([]secretResponse, 0, len(secrets))
	for _, entry := range secrets {
		items = append(items, secretResponse(entry))
	}
	writePage(w, items, total, limit, offset)
	return nil
}

func (h *secretsHandler) getSecret(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "secretID")
	if !ok {
		return nil
	}
	entry, value, err := h.service.GetSecret(r.Context(), actor, scope, id, r.URL.Query().Get("ciphertext") == "1")
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, secretValueResponse{secretResponse: secretResponse(entry), Value: value.Value, Ciphertext: value.Ciphertext})
	return nil
}

func (h *secretsHandler) listSecretHistory(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	const pageSize = 20
	query := r.URL.Query()
	var secretID *uuid.UUID
	if query.Has("secret_id") {
		id, err := uuid.Parse(query.Get("secret_id"))
		if err != nil || id == uuid.Nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "The secret_id filter must be a valid UUID.")
			return nil
		}
		secretID = &id
	}
	var before int64
	if query.Has("before") {
		var err error
		before, err = strconv.ParseInt(query.Get("before"), 10, 64)
		if err != nil || before <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "The before cursor must be a positive event ID.")
			return nil
		}
	}
	entries, err := h.service.ListSecretHistory(r.Context(), actor, scope, secretID, before, pageSize+1)
	if err != nil {
		return err
	}
	var nextBefore string
	if len(entries) > pageSize {
		entries = entries[:pageSize]
		nextBefore = strconv.FormatInt(entries[pageSize-1].ID, 10)
	}
	items := make([]secretHistoryResponse, 0, len(entries))
	for _, entry := range entries {
		items = append(items, secretHistoryResponse(entry))
	}
	writeJSON(w, http.StatusOK, struct {
		Entries    []secretHistoryResponse `json:"entries"`
		NextBefore string                  `json:"next_before,omitempty"`
	}{Entries: items, NextBefore: nextBefore})
	return nil
}

func (h *secretsHandler) getSecretHistoryValues(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, err := strconv.ParseInt(r.PathValue("eventID"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "The event ID must be a positive integer.")
		return nil
	}
	values, err := h.service.GetSecretHistoryValues(r.Context(), actor, scope, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct {
		Previous *string `json:"previous_value"`
		Current  *string `json:"current_value"`
	}{Previous: values.Previous, Current: values.Current})
	return nil
}

func secretPathID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil || id == uuid.Nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Path IDs must be valid UUIDs.")
		return uuid.Nil, false
	}
	return id, true
}

func writeSecretError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, secret.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "You are not authorized for this environment action.")
	case errors.Is(err, secret.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Environment, project member or secret not found.")
	case errors.Is(err, secret.ErrEnvironmentExists), errors.Is(err, secret.ErrSecretExists):
		writeError(w, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, secret.ErrDeviceProof):
		writeError(w, http.StatusForbidden, "device_proof", err.Error())
	case errors.Is(err, secret.ErrRevision):
		writeError(w, http.StatusConflict, "revision_conflict", err.Error())
	case errors.Is(err, secret.ErrClientKeyMismatch):
		writeError(w, http.StatusConflict, "client_key_mismatch", err.Error())
	case errors.Is(err, secret.ErrEncryptionMode):
		writeError(w, http.StatusConflict, "encryption_mode", err.Error())
	case errors.Is(err, secret.ErrInvalidName), errors.Is(err, secret.ErrInvalidKey), errors.Is(err, secret.ErrInvalidValue):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, secret.ErrNoChanges):
		writeError(w, http.StatusBadRequest, "invalid_request", "An update requires a key or value.")
	case errors.Is(err, secret.ErrEncryptionDisabled):
		writeError(w, http.StatusServiceUnavailable, "encryption_unavailable", "Secret encryption is not configured.")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
