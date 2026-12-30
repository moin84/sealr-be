package secret

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestEncryptionBindsValueToItsRecord(t *testing.T) {
	crypto := encryption{rootKey: bytes.Repeat([]byte{0x1f}, 32)}
	scope := Scope{ProjectID: uuid.New(), EnvironmentID: uuid.New()}
	entry := EncryptedSecret{Metadata: Metadata{ID: uuid.New(), Key: "API_TOKEN"}}
	const value = "test-only value"

	var err error
	entry.Ciphertext, err = crypto.seal(scope, entry.Metadata, value)
	if err != nil {
		t.Fatal(err)
	}
	again, err := crypto.seal(scope, entry.Metadata, value)
	if err != nil || bytes.Equal(again, entry.Ciphertext) {
		t.Fatalf("expected fresh ciphertext, got error %v", err)
	}
	if got, err := crypto.open(scope, entry); err != nil || got != value {
		t.Fatalf("round trip failed: %v", err)
	}

	for _, changed := range []Scope{
		{ProjectID: uuid.New(), EnvironmentID: scope.EnvironmentID},
		{ProjectID: scope.ProjectID, EnvironmentID: uuid.New()},
	} {
		if _, err := crypto.open(changed, entry); err == nil {
			t.Fatal("accepted ciphertext from another project or environment")
		}
	}
	changedEntry := entry
	changedEntry.Key = "ANOTHER_TOKEN"
	if _, err := crypto.open(scope, changedEntry); err == nil {
		t.Fatal("accepted ciphertext for another key name")
	}
	changedEntry = entry
	changedEntry.ID = uuid.New()
	if _, err := crypto.open(scope, changedEntry); err == nil {
		t.Fatal("accepted ciphertext from another record")
	}

	wrongKey := encryption{rootKey: bytes.Repeat([]byte{0xaf}, 32)}
	if _, err := wrongKey.open(scope, entry); err == nil {
		t.Fatal("accepted ciphertext with the wrong deployment key")
	}
	entry.Ciphertext[len(entry.Ciphertext)-1] ^= 1
	if _, err := crypto.open(scope, entry); err == nil {
		t.Fatal("accepted altered ciphertext")
	}
	if _, err := (encryption{}).seal(scope, entry.Metadata, value); !errors.Is(err, ErrEncryptionDisabled) {
		t.Fatalf("expected disabled encryption, got %v", err)
	}
}
