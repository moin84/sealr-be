package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestProtectedSecretWithDevicePackage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "project.key")
	deviceFile := filepath.Join(dir, "device.key")
	packageFile := filepath.Join(dir, "access.age")
	otherDeviceFile := filepath.Join(dir, "other.key")

	var publicKey bytes.Buffer
	if err := generateDeviceIdentity(deviceFile, &publicKey); err != nil {
		t.Fatal(err)
	}
	if err := generateDeviceIdentity(otherDeviceFile, io.Discard); err != nil {
		t.Fatal(err)
	}

	api, err := newClient("https://sealr.example.com", "fake-session")
	if err != nil {
		t.Fatal(err)
	}
	projectID, environmentID := uuid.New(), uuid.New()
	admin := secretScope{api: api, projectID: projectID, environmentID: environmentID, clientEncrypted: true, path: "/test/secrets"}
	id := uuid.New()
	var stored []byte
	const plaintext = "test-only value"
	api.http.Transport = handlerTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/projects":
			json.NewEncoder(w).Encode(map[string]any{"items": []projectItem{{ID: projectID, Slug: "example"}}})
		case "GET /test/members":
			io.WriteString(w, "[]")
		case "POST /test/secrets":
			body, err := io.ReadAll(r.Body)
			if err != nil || bytes.Contains(body, []byte(plaintext)) {
				t.Error("client transmitted plaintext")
			}
			var secret struct {
				Key        string
				Ciphertext []byte
				Value      *string
			}
			if err := json.Unmarshal(body, &secret); err != nil || secret.Key != "API_KEY" ||
				secret.Value != nil || len(secret.Ciphertext) == 0 {
				t.Error("expected a ciphertext-only request")
			}
			stored = secret.Ciphertext
			w.WriteHeader(http.StatusCreated)
		case "GET /test/secrets/" + id.String():
			if r.URL.Query().Get("ciphertext") != "1" {
				t.Error("client must request only ciphertext")
			}
			json.NewEncoder(w).Encode(valueResponse{Key: "API_KEY", Ciphertext: stored})
		default:
			http.NotFound(w, r)
		}
	})}

	if err := api.generateProjectKey(ctx, "example", rootFile); err != nil {
		t.Fatal(err)
	}
	if err := admin.shareKey(ctx, rootFile, strings.TrimSpace(publicKey.String()), packageFile); err != nil {
		t.Fatal(err)
	}
	if err := admin.enableClientEncryption(rootFile, ""); err != nil {
		t.Fatal(err)
	}
	if err := admin.putValue(ctx, uuid.Nil, "API_KEY", plaintext); err != nil {
		t.Fatal(err)
	}
	bob := admin
	if err := bob.enableClientEncryption(packageFile, deviceFile); err != nil {
		t.Fatal(err)
	}
	if got, err := bob.value(ctx, "API_KEY", id); err != nil || got != plaintext {
		t.Fatalf("approved device could not decrypt: %v", err)
	}
	if err := bob.enableClientEncryption(packageFile, otherDeviceFile); err == nil {
		t.Fatal("package opened on the wrong device")
	}
	for _, altered := range []secretScope{
		{api: api, projectID: uuid.New(), environmentID: environmentID, clientEncrypted: true},
		{api: api, projectID: projectID, environmentID: uuid.New(), clientEncrypted: true},
		{api: api, projectID: projectID, environmentID: environmentID},
	} {
		if err := altered.enableClientEncryption(packageFile, deviceFile); err == nil {
			t.Fatal("package accepted for the wrong target")
		}
	}
	if _, err := bob.cipher.open("ANOTHER_KEY", stored); err == nil {
		t.Fatal("ciphertext accepted under a different secret name")
	}
	stored[len(stored)-1] ^= 1
	if _, err := bob.value(ctx, "API_KEY", id); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}
