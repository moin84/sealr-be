package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSecretWorkflow(t *testing.T) {
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("HOME", config)
	t.Setenv("AppData", config)
	t.Setenv("SEALR_PROJECT", "my-app")
	t.Setenv("SEALR_ENV", "dev")

	projectID := uuid.New()
	envID := uuid.New()
	envPath := "/api/projects/" + projectID.String() + "/environments"
	secretPath := envPath + "/" + envID.String() + "/secrets"
	type storedSecret struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	secrets := make(map[uuid.UUID]storedSecret)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" && r.Method == http.MethodPost {
			var credentials map[string]string
			if json.NewDecoder(r.Body).Decode(&credentials) != nil || credentials["email"] != "member@example.com" || credentials["password"] != "fake-password" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "fake-session", Path: "/", HttpOnly: true})
			io.WriteString(w, `{"user":{"name":"Member","email":"member@example.com"}}`)
			return
		}
		if cookie, err := r.Cookie(sessionCookie); err != nil || cookie.Value != "fake-session" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch r.Method + " " + r.URL.Path {
		case "POST /api/session/logout":
			w.WriteHeader(http.StatusOK)
		case "GET /api/projects":
			// Force a second page so target resolution must follow has_more.
			if r.URL.Query().Get("offset") == "0" {
				json.NewEncoder(w).Encode(map[string]any{
					"items": []projectItem{{ID: uuid.New(), Slug: "other"}}, "has_more": true,
				})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"items": []projectItem{{ID: projectID, Slug: "my-app"}}})
			}
		case "GET " + envPath:
			json.NewEncoder(w).Encode([]environmentItem{{ID: envID, Name: "dev"}})
		case "GET " + secretPath:
			items := make([]secretItem, 0, len(secrets))
			for id, value := range secrets {
				items = append(items, secretItem{ID: id, Key: value.Key})
			}
			json.NewEncoder(w).Encode(map[string]any{"items": items})
		case "POST " + secretPath:
			var value storedSecret
			if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, existing := range secrets {
				if value.Key == existing.Key {
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			secrets[uuid.New()] = value
			w.WriteHeader(http.StatusCreated)
		default:
			id, err := uuid.Parse(strings.TrimPrefix(r.URL.Path, secretPath+"/"))
			value, exists := secrets[id]
			if err != nil || !exists {
				http.NotFound(w, r)
				return
			}
			switch r.Method {
			case http.MethodGet:
				json.NewEncoder(w).Encode(value)
			case http.MethodPatch:
				var fields map[string]string
				if json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != 1 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var ok bool
				value.Value, ok = fields["value"]
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				secrets[id] = value
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				delete(secrets, id)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}
	})
	originalTransport := http.DefaultTransport
	http.DefaultTransport = handlerTransport{handler: handler}
	t.Cleanup(func() { http.DefaultTransport = originalTransport })

	call := func(input, want string, args ...string) {
		t.Helper()
		switch args[0] {
		case "pull", "push", "get", "add", "update":
			args = append([]string{args[0], "--server-encryption"}, args[1:]...)
		}
		var out bytes.Buffer
		if err := run(context.Background(), args, strings.NewReader(input), &out, io.Discard); err != nil {
			t.Fatalf("%s failed: %v", args[0], err)
		}
		if out.String() != want {
			t.Errorf("%s returned %q, want %q", args[0], out.String(), want)
		}
	}
	call("fake-password\n", "", "login", "--url", "https://sealr.example.com", "--email", "member@example.com")
	call("", "dev\t"+envID.String()+"\n", "environments")
	call("original", "", "add", "API_KEY")
	call("", "", "add", "EMPTY")
	call("", "API_KEY\nEMPTY\n", "list")

	multiline := "  first\nsecond=\u2603\n"
	call(multiline, "", "update", "API_KEY")
	call("", multiline, "get", "API_KEY")

	file := filepath.Join(t.TempDir(), "secrets.json")
	call("", "", "pull", "--out", file)
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("export mode is %o", info.Mode().Perm())
	}
	call("", "", "delete", "API_KEY")
	call("changed", "", "update", "EMPTY")
	call("preserve", "", "add", "EXTRA")
	call("", "", "push", "--file", file)
	call("", multiline, "get", "API_KEY")
	call("", "", "get", "EMPTY")
	call("", "preserve", "get", "EXTRA")

	envFile := filepath.Join(filepath.Dir(file), ".env")
	call("", "", "pull", "--out", envFile)
	call("", "", "delete", "API_KEY")
	call("", "", "push", "--file", envFile)
	call("", multiline, "get", "API_KEY")

	call("", "", "logout")
	if err := run(context.Background(), []string{"projects"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("projects succeeded after logout")
	}
}

type handlerTransport struct {
	handler http.Handler
}

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, r)
	if r.Body != nil {
		r.Body.Close()
	}
	return recorder.Result(), nil
}

func TestImportValidation(t *testing.T) {
	for _, input := range []string{
		`null`, `[]`, `{"KEY":null}`, `{"KEY":42}`, `{"KEY":"ok","KEY":"duplicate"}`,
		`{"not-valid":"value"}`, `{"KEY":"ok"} {}`, `{"KEY":"` + strings.Repeat("x", maxValueBytes+1) + `"}`,
	} {
		if _, err := decodeSecrets(strings.NewReader(input)); err == nil {
			t.Error("invalid import was accepted")
		}
	}
}

func TestPushStopsOnDeniedWrite(t *testing.T) {
	api, err := newClient("https://sealr.example.com", "fake-session")
	if err != nil {
		t.Fatal(err)
	}
	var attempts []string
	api.http.Transport = handlerTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"items":[]}`)
			return
		}
		var fields map[string]string
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key := fields["key"]
		attempts = append(attempts, key)
		if key == "B" {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, fields["value"])
			return
		}
		w.WriteHeader(http.StatusCreated)
	})}
	scope := secretScope{api: api, path: "/secrets"}
	err = scope.push(context.Background(), "-", "json", strings.NewReader(`{"C":"third","B":"private-value","A":"first"}`), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "B after 1 acknowledged writes") || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("unexpected push result: %v", err)
	}
	if strings.Join(attempts, ",") != "A,B" {
		t.Fatalf("attempted writes = %v, want [A B]", attempts)
	}
}

func TestDeniedPullLeavesNoPartialExport(t *testing.T) {
	api, err := newClient("https://sealr.example.com", "fake-session")
	if err != nil {
		t.Fatal(err)
	}
	firstID, deniedID := uuid.New(), uuid.New()
	api.http.Transport = handlerTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/secrets":
			json.NewEncoder(w).Encode(map[string]any{
				"items": []secretItem{{ID: firstID, Key: "FIRST"}, {ID: deniedID, Key: "SECOND"}},
			})
		case "/secrets/" + firstID.String():
			io.WriteString(w, `{"key":"FIRST","value":"test-only value"}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})}
	scope := secretScope{api: api, path: "/secrets"}
	filename := filepath.Join(t.TempDir(), ".env")
	var out bytes.Buffer
	for _, target := range []string{"", filename} {
		if err := scope.pull(context.Background(), target, "env", false, &out); err == nil {
			t.Fatal("pull unexpectedly succeeded")
		}
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) || out.Len() != 0 {
		t.Fatal("denied pull left a partial export")
	}
}

func TestPrivateExportRequiresForce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(file, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateJSON(file, "updated", false); err == nil {
		t.Fatal("existing file was accepted without force")
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "original" {
		t.Fatalf("existing output was altered: %v", err)
	}
	if err := writePrivateJSON(file, "updated", true); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(file)
	if err != nil || string(data) != "\"updated\"\n" {
		t.Fatalf("forced export failed: %v", err)
	}
}
