// Package secretwire defines the signed records shared by the CLI and API.
package secretwire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/google/uuid"
)

type Device struct {
	ID         uuid.UUID `json:"id"`
	User       uuid.UUID `json:"user_id"`
	Recipient  string    `json:"recipient"`
	SigningKey []byte    `json:"signing_key"`
}

func (d Device) Fingerprint() string {
	data, _ := json.Marshal([]any{"sealr/device/v1", d.ID, d.User, d.Recipient, d.SigningKey})
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

type Enrollment struct {
	Device    Device `json:"device"`
	Signature []byte `json:"signature"`
}

func (e Enrollment) message(project uuid.UUID) []byte {
	data, _ := json.Marshal([]any{"sealr/device-enrollment/v1", project, e.Device.ID, e.Device.Recipient, e.Device.SigningKey})
	return data
}

func (e *Enrollment) Sign(project uuid.UUID, key ed25519.PrivateKey) {
	e.Signature = ed25519.Sign(key, e.message(project))
}

func (e Enrollment) Verify(project uuid.UUID) bool {
	return len(e.Device.SigningKey) == ed25519.PublicKeySize &&
		ed25519.Verify(e.Device.SigningKey, e.message(project), e.Signature)
}

type DeviceStatus struct {
	Device
	Fingerprint string `json:"fingerprint"`
	Approved    bool   `json:"approved"`
}

type Grant struct {
	Project     uuid.UUID `json:"project_id"`
	Environment uuid.UUID `json:"environment_id"`
	Device      Device    `json:"device"`
	Authority   []byte    `json:"authority"`
	PackageHash []byte    `json:"package_hash"`
	Signature   []byte    `json:"signature"`
}

type Delivery struct {
	Grant   Grant  `json:"grant"`
	Package []byte `json:"package"`
}

func (g Grant) message() []byte {
	payload, _ := json.Marshal([]any{"sealr/device-grant/v1", g.Project, g.Environment, g.Device, g.Authority, g.PackageHash})
	return payload
}

func (g *Grant) Sign(key ed25519.PrivateKey) {
	g.Signature = ed25519.Sign(key, g.message())
}

func (g Grant) Verify() bool {
	return len(g.PackageHash) == sha256.Size && len(g.Authority) == ed25519.PublicKeySize && len(g.Device.SigningKey) == ed25519.PublicKeySize &&
		ed25519.Verify(g.Authority, g.message(), g.Signature)
}

func Digest(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func AuthorityFingerprint(key []byte) string {
	digest := sha256.Sum256(key)
	return hex.EncodeToString(digest[:])
}

type Operation struct {
	ID          uuid.UUID `json:"id"`
	Device      uuid.UUID `json:"device_id"`
	Project     uuid.UUID `json:"project_id"`
	Environment uuid.UUID `json:"environment_id"`
	Secret      uuid.UUID `json:"secret_id"`
	Previous    uuid.UUID `json:"previous_revision"`
	Action      string    `json:"action"`
	Key         string    `json:"key"`
	Data        []byte    `json:"data_hash"`
	Fingerprint []byte    `json:"key_fingerprint"`
	Expires     int64     `json:"expires"`
	Signature   []byte    `json:"signature"`
}

func (o Operation) message() []byte {
	payload, _ := json.Marshal([]any{"sealr/secret-operation/v1", o.ID, o.Device, o.Project, o.Environment,
		o.Secret, o.Previous, o.Action, o.Key, o.Data, o.Fingerprint, o.Expires})
	return payload
}

func (o *Operation) Sign(key ed25519.PrivateKey) {
	o.Signature = ed25519.Sign(key, o.message())
}

func (o Operation) Verify(key []byte) bool {
	return len(o.Data) == sha256.Size && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, o.message(), o.Signature)
}

type Proof struct {
	Grant     Grant     `json:"grant"`
	Operation Operation `json:"operation"`
}

func (p Proof) Verify() bool {
	return p.Grant.Project == p.Operation.Project && p.Grant.Environment == p.Operation.Environment &&
		p.Grant.Device.ID == p.Operation.Device && p.Grant.Verify() && p.Operation.Verify(p.Grant.Device.SigningKey)
}
