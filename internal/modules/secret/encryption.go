package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
)

const projectKeyContext = "sealr/project-secrets/v1"

type encryption struct {
	rootKey []byte
}

func (e encryption) aead(projectID uuid.UUID) (cipher.AEAD, error) {
	if len(e.rootKey) == 0 {
		return nil, ErrEncryptionDisabled
	}
	key, err := hkdf.Key(sha256.New, e.rootKey, projectID[:], projectKeyContext, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (e encryption) seal(scope Scope, entry Metadata, value string) ([]byte, error) {
	aead, err := e.aead(scope.ProjectID)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, []byte(value), associatedData(scope, entry)), nil
}

func (e encryption) open(scope Scope, entry EncryptedSecret) (string, error) {
	value, err := e.decrypt(scope, entry)
	if err != nil {
		return "", err
	}
	defer clear(value)
	return string(value), nil
}

func (e encryption) verify(scope Scope, entry EncryptedSecret) error {
	value, err := e.decrypt(scope, entry)
	clear(value)
	if err != nil {
		return ErrEncryptionKeyMismatch
	}
	return nil
}

func (e encryption) decrypt(scope Scope, entry EncryptedSecret) ([]byte, error) {
	aead, err := e.aead(scope.ProjectID)
	if err != nil {
		return nil, err
	}
	value, err := aead.Open(nil, nil, entry.Ciphertext, associatedData(scope, entry.Metadata))
	if err != nil {
		return nil, errors.New("could not authenticate stored secret")
	}
	return value, nil
}

func associatedData(scope Scope, entry Metadata) []byte {
	data := make([]byte, 0, 3*16+len(entry.Key))
	data = append(data, scope.ProjectID[:]...)
	data = append(data, scope.EnvironmentID[:]...)
	data = append(data, entry.ID[:]...)
	return append(data, entry.Key...)
}
