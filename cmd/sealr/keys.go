package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/google/uuid"
)

const (
	projectKeyKind     = "sealr-project-key-v1"
	environmentKeyKind = "sealr-environment-key-v1"
	environmentContext = "sealr/environment-key/v1"
	valueContext       = "sealr/client-secret/v1"
)

type scopedKey struct {
	Kind          string    `json:"kind"`
	Origin        string    `json:"origin"`
	Project       uuid.UUID `json:"project_id"`
	Environment   uuid.UUID `json:"environment_id"`
	Key           []byte    `json:"key"`
	AuthoritySeed []byte    `json:"authority_seed,omitempty"`
}

func (c *client) origin() string {
	return c.base.Scheme + "://" + c.base.Host
}

func generateDeviceIdentity(filename string, out io.Writer) error {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return errors.New("cannot generate a device identity")
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(signingKey)
	err = writePrivateJSON(filename, deviceFile{
		ID: uuid.New(), Identity: identity.String(), SigningSeed: signingKey.Seed(),
	}, false)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, identity.Recipient().String())
	return err
}

func (c *client) generateProjectKey(ctx context.Context, project, filename string) error {
	id, err := c.projectID(ctx, project)
	if err != nil {
		return err
	}
	key := scopedKey{Kind: projectKeyKind, Origin: c.origin(), Project: id, Key: make([]byte, 32), AuthoritySeed: make([]byte, ed25519.SeedSize)}
	defer clear(key.Key)
	defer clear(key.AuthoritySeed)
	rand.Read(key.Key)
	rand.Read(key.AuthoritySeed)
	return writePrivateJSON(filename, key, false)
}

func readKeyFile(filename string, private bool) ([]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, errors.New("cannot open the key file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, errors.New("expected a regular Sealr key file of at most 64 KiB")
	}
	if private && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("restrict private key files to your account, for example with chmod 600")
	}
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(data) > 65536 {
		return nil, errors.New("cannot read the key file")
	}
	return data, nil
}

func decodeScopedKey(r io.Reader) (scopedKey, error) {
	var key scopedKey
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&key); err != nil {
		clear(key.Key)
		return scopedKey{}, errors.New("invalid Sealr key file")
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF || len(key.Key) != 32 || (len(key.AuthoritySeed) != 0 && len(key.AuthoritySeed) != ed25519.SeedSize) || key.Origin == "" || key.Project == uuid.Nil {
		clear(key.Key)
		return scopedKey{}, errors.New("invalid Sealr key file")
	}
	return key, nil
}

func loadScopedKey(filename, identityFile string) (scopedKey, error) {
	if identityFile == "" {
		data, err := readKeyFile(filename, true)
		if err != nil {
			return scopedKey{}, err
		}
		defer clear(data)
		key, err := decodeScopedKey(bytes.NewReader(data))
		if err != nil || key.Kind != projectKeyKind || key.Environment != uuid.Nil {
			clear(key.Key)
			return scopedKey{}, errors.New("expected a private project key. Use --identity with a device access package")
		}
		return key, nil
	}
	device, err := readDevice(identityFile)
	if err != nil {
		return scopedKey{}, err
	}
	defer clear(device.signing)
	identity := device.identity
	packageData, err := readKeyFile(filename, false)
	if err != nil {
		return scopedKey{}, err
	}
	plain, err := age.Decrypt(bytes.NewReader(packageData), identity)
	if err != nil {
		return scopedKey{}, errors.New("cannot open the access package with this device identity")
	}
	key, err := decodeScopedKey(io.LimitReader(plain, 65537))
	if err != nil || key.Kind != environmentKeyKind || key.Environment == uuid.Nil {
		clear(key.Key)
		return scopedKey{}, errors.New("invalid environment access package")
	}
	return key, nil
}

func (s secretScope) environmentKey(key scopedKey) ([]byte, error) {
	if !s.clientEncrypted {
		return nil, errors.New("the target does not report client-side encryption")
	}
	if key.Origin != s.api.origin() || key.Project != s.projectID {
		return nil, errors.New("key file belongs to a different Sealr origin or project")
	}
	if key.Kind == environmentKeyKind {
		if key.Environment != s.environmentID {
			return nil, errors.New("access package belongs to a different environment")
		}
		return key.Key, nil
	}
	return hkdf.Key(sha256.New, key.Key, s.environmentID[:], environmentContext, 32)
}

func (s secretScope) shareKey(ctx context.Context, projectKeyFile, recipientKey, outFile string) error {
	recipient, err := age.ParseX25519Recipient(recipientKey)
	if err != nil {
		return errors.New("expected the verified age public key from the recipient device")
	}
	root, err := loadScopedKey(projectKeyFile, "")
	if err != nil {
		return err
	}
	defer clear(root.Key)
	key, err := s.environmentKey(root)
	if err != nil {
		return err
	}
	defer clear(key)
	// Only a project admin can read the environment's grant roster.
	path := strings.TrimSuffix(s.path, "/secrets") + "/members"
	if _, err := s.api.request(ctx, http.MethodGet, path, nil, nil); err != nil {
		return err
	}
	return writePrivateFile(outFile, false, func(out io.Writer) error {
		encrypted, err := age.Encrypt(out, recipient)
		if err != nil {
			return err
		}
		if err := encodeJSON(encrypted, scopedKey{
			Kind: environmentKeyKind, Origin: root.Origin, Project: root.Project,
			Environment: s.environmentID, Key: key,
		}); err != nil {
			return err
		}
		return encrypted.Close()
	})
}

func (s *secretScope) enableClientEncryption(filename, identity string) error {
	if s.managedKeys {
		return errors.New("this environment requires an enrolled device and a pinned project fingerprint")
	}
	key, err := loadScopedKey(filename, identity)
	if err != nil {
		return err
	}
	defer clear(key.Key)
	defer clear(key.AuthoritySeed)
	return s.installCipher(key)
}

func (s *secretScope) installCipher(key scopedKey) error {
	derived, err := s.environmentKey(key)
	if err != nil {
		return err
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	fingerprint := sha256.New()
	fingerprint.Write([]byte("sealr/client-key-fingerprint/v1"))
	fingerprint.Write(derived)
	s.cipher = &clientCipher{
		aead: aead, project: s.projectID, environment: s.environmentID, fingerprint: fingerprint.Sum(nil),
	}
	return nil
}

type clientCipher struct {
	aead        cipher.AEAD
	project     uuid.UUID
	environment uuid.UUID
	fingerprint []byte
}

func (c clientCipher) aad(name string) []byte {
	aad := make([]byte, 0, len(valueContext)+32+len(name))
	aad = append(aad, valueContext...)
	aad = append(aad, c.project[:]...)
	aad = append(aad, c.environment[:]...)
	return append(aad, name...)
}

func (c clientCipher) seal(name, value string) []byte {
	return c.aead.Seal(nil, nil, []byte(value), c.aad(name))
}

func (c clientCipher) open(name string, data []byte) (string, error) {
	if len(data) < c.aead.Overhead() || len(data) > maxValueBytes+c.aead.Overhead() {
		return "", errors.New("invalid protected secret")
	}
	plain, err := c.aead.Open(nil, nil, data, c.aad(name))
	defer clear(plain)
	if err != nil || !utf8.Valid(plain) {
		return "", errors.New("cannot authenticate the secret with this environment key")
	}
	return string(plain), nil
}
