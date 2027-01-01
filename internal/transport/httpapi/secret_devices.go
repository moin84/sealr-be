package httpapi

import (
	"net/http"

	"sealr/internal/modules/secret"
	"sealr/internal/modules/user"
	"sealr/internal/secretwire"
)

func (h *secretsHandler) enrollDevice(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	var enrollment secretwire.Enrollment
	if !decodeStrictJSON(w, r, &enrollment) {
		return nil
	}
	device, err := h.service.EnrollDevice(r.Context(), actor, scope.ProjectID, enrollment)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, device)
	return nil
}

func (h *secretsHandler) listEnvironmentDevices(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	devices, err := h.service.ListEnvironmentDevices(r.Context(), actor, scope)
	if err != nil {
		return err
	}
	if devices == nil {
		devices = []secretwire.DeviceStatus{}
	}
	writeJSON(w, http.StatusOK, devices)
	return nil
}

func (h *secretsHandler) getDevice(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "deviceID")
	if !ok {
		return nil
	}
	device, err := h.service.GetDevice(r.Context(), actor, scope.ProjectID, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, device)
	return nil
}

func (h *secretsHandler) revokeDevice(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "deviceID")
	if !ok {
		return nil
	}
	if err := h.service.RevokeDevice(r.Context(), actor, scope.ProjectID, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *secretsHandler) publishDevicePackage(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	var delivery secretwire.Delivery
	if !decodeStrictJSON(w, r, &delivery) {
		return nil
	}
	if err := h.service.PublishDevicePackage(r.Context(), actor, scope, delivery); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *secretsHandler) getDevicePackage(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "deviceID")
	if !ok {
		return nil
	}
	delivery, err := h.service.GetDevicePackage(r.Context(), actor, scope, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, delivery)
	return nil
}

func (h *secretsHandler) readManagedSecret(w http.ResponseWriter, r *http.Request, actor user.User, scope secret.Scope) error {
	id, ok := secretPathID(w, r, "secretID")
	if !ok {
		return nil
	}
	var op secretwire.Operation
	if !decodeStrictJSON(w, r, &op) {
		return nil
	}
	entry, value, err := h.service.ReadManagedSecret(r.Context(), actor, scope, id, op)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, secretValueResponse{
		secretResponse: secretResponse(entry), Ciphertext: value.Ciphertext, Proof: value.Proof,
	})
	return nil
}
