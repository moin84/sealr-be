package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"sealr/internal/secretwire"
)

type deviceFile struct {
	ID          uuid.UUID `json:"id"`
	Identity    string    `json:"identity"`
	SigningSeed []byte    `json:"signing_seed"`
}

type localDevice struct {
	id       uuid.UUID
	identity *age.X25519Identity
	signing  ed25519.PrivateKey
}

func readDevice(filename string) (localDevice, error) {
	data, err := readKeyFile(filename, true)
	if err != nil {
		return localDevice{}, err
	}
	defer clear(data)
	var stored deviceFile
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		err := json.Unmarshal(data, &stored)
		defer clear(stored.SigningSeed)
		if err != nil || stored.ID == uuid.Nil || len(stored.SigningSeed) != ed25519.SeedSize {
			return localDevice{}, errors.New("invalid device key file")
		}
		identity, err := age.ParseX25519Identity(stored.Identity)
		if err != nil {
			return localDevice{}, errors.New("invalid device encryption key")
		}
		return localDevice{id: stored.ID, identity: identity, signing: ed25519.NewKeyFromSeed(stored.SigningSeed)}, nil
	}
	identity, err := age.ParseX25519Identity(strings.TrimSpace(string(data)))
	if err != nil {
		return localDevice{}, errors.New("invalid device identity file")
	}
	return localDevice{identity: identity}, nil
}

func (d localDevice) public() secretwire.Device {
	return secretwire.Device{ID: d.id, Recipient: d.identity.Recipient().String(), SigningKey: d.signing.Public().(ed25519.PublicKey)}
}

func projectAuthority(root scopedKey) (ed25519.PrivateKey, error) {
	if len(root.AuthoritySeed) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(root.AuthoritySeed), nil
	}
	// Project keys created before signed delivery keep a stable authority on upgrade.
	seed, err := hkdf.Key(sha256.New, root.Key, root.Project[:], "sealr/project-authority/v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func reportProjectFingerprint(filename string, out io.Writer) error {
	root, err := loadScopedKey(filename, "")
	if err != nil {
		return err
	}
	defer clear(root.Key)
	defer clear(root.AuthoritySeed)
	authority, err := projectAuthority(root)
	if err != nil {
		return err
	}
	defer clear(authority)
	_, err = fmt.Fprintln(out, secretwire.AuthorityFingerprint(authority.Public().(ed25519.PublicKey)))
	return err
}

func (c *client) enroll(ctx context.Context, project, identity string, out io.Writer) error {
	id, err := c.projectID(ctx, project)
	if err != nil {
		return err
	}
	device, err := readDevice(identity)
	if err != nil {
		return err
	}
	defer clear(device.signing)
	if device.id == uuid.Nil {
		return errors.New("generate a signing-capable device identity with device-keygen")
	}
	public := device.public()
	enrollment := secretwire.Enrollment{Device: public}
	enrollment.Sign(id, device.signing)
	var enrolled secretwire.Device
	if _, err := c.request(ctx, http.MethodPost, "/api/projects/"+id.String()+"/secret-devices", enrollment, &enrolled); err != nil {
		return err
	}
	if enrolled.User == uuid.Nil || enrolled.ID != public.ID || enrolled.Recipient != public.Recipient ||
		!bytes.Equal(enrolled.SigningKey, public.SigningKey) {
		return errors.New("the server returned a different device enrollment")
	}
	_, err = fmt.Fprintf(out, "%s\t%s\n", enrolled.ID, enrolled.Fingerprint())
	return err
}

func (c *client) revoke(ctx context.Context, project, device string) error {
	id, err := c.projectID(ctx, project)
	if err != nil {
		return err
	}
	deviceID, err := uuid.Parse(device)
	if err != nil {
		return errors.New("use a device UUID")
	}
	_, err = c.request(ctx, http.MethodDelete, "/api/projects/"+id.String()+"/secret-devices/"+deviceID.String(), nil, nil)
	return err
}

func (s secretScope) approve(ctx context.Context, keyFile, device, fingerprint string) error {
	if !s.managedKeys {
		return errors.New("create a protected environment with managed device delivery")
	}
	root, err := loadScopedKey(keyFile, "")
	if err != nil {
		return err
	}
	defer clear(root.Key)
	defer clear(root.AuthoritySeed)
	key, err := s.environmentKey(root)
	if err != nil {
		return err
	}
	defer clear(key)
	id, err := uuid.Parse(device)
	if err != nil {
		return errors.New("use the enrolled device UUID")
	}
	var public secretwire.Device
	if _, err := s.api.request(ctx, http.MethodGet, "/api/projects/"+s.projectID.String()+"/secret-devices/"+id.String(), nil, &public); err != nil {
		return err
	}
	if public.ID != id || public.Fingerprint() != strings.ToLower(fingerprint) {
		return errors.New("device fingerprint does not match. Confirm it directly with the recipient")
	}
	recipient, err := age.ParseX25519Recipient(public.Recipient)
	if err != nil {
		return errors.New("invalid enrolled device recipient")
	}
	var packet bytes.Buffer
	writer, err := age.Encrypt(&packet, recipient)
	if err != nil {
		return err
	}
	if err := encodeJSON(writer, scopedKey{
		Kind: environmentKeyKind, Origin: root.Origin, Project: s.projectID,
		Environment: s.environmentID, Key: key,
	}); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	authority, err := projectAuthority(root)
	if err != nil {
		return err
	}
	defer clear(authority)
	delivery := secretwire.Delivery{Package: packet.Bytes(), Grant: secretwire.Grant{
		Project: s.projectID, Environment: s.environmentID, Device: public,
		Authority: authority.Public().(ed25519.PublicKey), PackageHash: secretwire.Digest(packet.Bytes()),
	}}
	delivery.Grant.Sign(authority)
	_, err = s.api.request(ctx, http.MethodPut, s.environmentPath()+"/device-packages", delivery, nil)
	return err
}

func (s secretScope) environmentPath() string {
	return strings.TrimSuffix(s.path, "/secrets")
}

type approvedDevice struct {
	localDevice
	authority string
}

func (s *secretScope) useDevice(ctx context.Context, identity, fingerprint string) error {
	if !s.managedKeys || !s.clientEncrypted {
		return errors.New("the target does not support managed client-side encryption")
	}
	device, err := readDevice(identity)
	if err != nil {
		return err
	}
	if device.id == uuid.Nil || len(fingerprint) != 64 {
		clear(device.signing)
		return errors.New("use an enrolled device identity and the independently verified project fingerprint")
	}
	fingerprint = strings.ToLower(fingerprint)
	var delivery secretwire.Delivery
	if _, err := s.api.request(ctx, http.MethodGet, s.environmentPath()+"/device-packages/"+device.id.String(), nil, &delivery); err != nil {
		clear(device.signing)
		return err
	}
	g := delivery.Grant
	localPublic := device.public()
	localPublic.User = g.Device.User
	if g.Project != s.projectID || g.Environment != s.environmentID || g.Device.User == uuid.Nil || g.Device.Fingerprint() != localPublic.Fingerprint() ||
		secretwire.AuthorityFingerprint(g.Authority) != fingerprint || !g.Verify() ||
		!bytes.Equal(g.PackageHash, secretwire.Digest(delivery.Package)) {
		clear(device.signing)
		return errors.New("the access package failed project or device verification")
	}
	plain, err := age.Decrypt(bytes.NewReader(delivery.Package), device.identity)
	if err != nil {
		clear(device.signing)
		return errors.New("cannot open the issued device package")
	}
	key, err := decodeScopedKey(io.LimitReader(plain, 65537))
	defer clear(key.Key)
	if err != nil || key.Kind != environmentKeyKind || key.Environment != s.environmentID {
		clear(device.signing)
		return errors.New("invalid environment key in device package")
	}
	if err := s.installCipher(key); err != nil {
		clear(device.signing)
		return err
	}
	s.device = &approvedDevice{localDevice: device, authority: fingerprint}
	return nil
}

func (s secretScope) signedOperation(action string, id, previous uuid.UUID, key string, data, fingerprint []byte) secretwire.Operation {
	op := secretwire.Operation{
		ID: uuid.New(), Device: s.device.id, Project: s.projectID, Environment: s.environmentID,
		Secret: id, Previous: previous, Action: action, Key: key, Data: secretwire.Digest(data),
		Fingerprint: fingerprint, Expires: time.Now().Add(2 * time.Minute).Unix(),
	}
	op.Sign(s.device.signing)
	return op
}

func (s secretScope) readSignedValue(ctx context.Context, key string, id uuid.UUID) (valueResponse, error) {
	op := s.signedOperation("read", id, uuid.Nil, "", nil, nil)
	var response valueResponse
	if _, err := s.api.request(ctx, http.MethodPost, s.path+"/"+id.String()+"/ciphertext", op, &response); err != nil {
		return response, err
	}
	proof := response.Proof
	if response.Value != nil || response.Key != key || proof == nil || !proof.Verify() ||
		secretwire.AuthorityFingerprint(proof.Grant.Authority) != s.device.authority ||
		proof.Operation.Project != s.projectID || proof.Operation.Environment != s.environmentID ||
		proof.Operation.Secret != id || proof.Operation.Key != key ||
		(proof.Operation.Action != "create" && proof.Operation.Action != "update") ||
		!bytes.Equal(proof.Operation.Data, secretwire.Digest(response.Ciphertext)) ||
		!bytes.Equal(proof.Operation.Fingerprint, s.cipher.fingerprint) {
		return response, errors.New("the secret's device signature or encryption key did not verify")
	}
	return response, nil
}
