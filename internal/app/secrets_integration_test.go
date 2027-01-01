package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/app"
	"sealr/internal/config"
	"sealr/internal/modules/project"
	"sealr/internal/modules/secret"
	"sealr/internal/modules/user"
	"sealr/internal/secretwire"
	"sealr/internal/transport/httpapi"
)

func TestProjectSecrets(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		BcryptCost: 4, SessionTTL: time.Hour,
		SuperUserCode: uuid.NewString(), SecretEncryptionKey: bytes.Repeat([]byte{0x8f}, 32),
	}
	application, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	super := bootstrapSuperAdmin(t, ctx, application, cfg.SuperUserCode, uuid.NewString()+"@example.com")
	makeProject := func(name string) uuid.UUID {
		t.Helper()
		created, err := application.Project.Create(ctx, project.CreateInput{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	projectID := makeProject("Secret integration project")
	otherID := makeProject("Other secret integration project")

	inviteMember := func(id uuid.UUID, role project.Role, add bool) user.User {
		t.Helper()
		email := uuid.NewString() + "@example.com"
		invite, err := application.Invite.Create(ctx, email, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := application.Project.AssignMember(ctx, super, project.Assignment{
			ProjectID: id, Email: email, Role: role, Permissions: project.MemberPermissions(false, add, false),
		}); err != nil {
			t.Fatal(err)
		}
		result, err := application.Signup.Register(ctx, email, "Secret Test", "password123", invite.Code)
		if err != nil {
			t.Fatal(err)
		}
		return result.User
	}
	admin := inviteMember(projectID, project.RoleProjectAdmin, true)
	otherAdmin := inviteMember(otherID, project.RoleProjectAdmin, true)
	writer := inviteMember(projectID, project.RoleMember, true)
	reader := inviteMember(projectID, project.RoleMember, false)

	login := func(account user.User) string {
		t.Helper()
		session, err := application.Auth.Login(ctx, account.Email, "password123")
		if err != nil {
			t.Fatal(err)
		}
		return session.Token
	}
	adminToken, otherToken, superToken := login(admin), login(otherAdmin), login(super)
	writerToken, readerToken := login(writer), login(reader)

	router := httpapi.NewRouter(application.Auth, application.Passwords, application.Signup, application.Invite, application.Workspace, application.Project, application.Secrets, application, cfg, logger)
	request := func(method, path, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "sealr_session", Value: token})
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, res.Code, want)
		}
		return res
	}

	environments := fmt.Sprintf("/api/projects/%s/environments", projectID)
	request("GET", environments, "", "", http.StatusUnauthorized)
	request("GET", environments, otherToken, "", http.StatusForbidden)
	request("GET", environments, superToken, "", http.StatusForbidden)
	request("GET", fmt.Sprintf("/api/projects/%s/members", projectID), superToken, "", http.StatusOK)
	request("POST", environments, writerToken, `{"name":"prod"}`, http.StatusForbidden)
	request("POST", environments, adminToken, `{"name":"bad name"}`, http.StatusBadRequest)
	makeEnvironment := func(name string) uuid.UUID {
		t.Helper()
		created := request("POST", environments, adminToken, fmt.Sprintf(`{"name":%q}`, name), http.StatusCreated)
		var env struct{ ID uuid.UUID }
		if err := json.Unmarshal(created.Body.Bytes(), &env); err != nil || env.ID == uuid.Nil {
			t.Fatalf("invalid environment response: %v", err)
		}
		return env.ID
	}
	prodID := makeEnvironment(" PROD ")
	devID := makeEnvironment("dev")
	request("POST", environments, adminToken, `{"name":"prod"}`, http.StatusConflict)

	prod := environments + "/" + prodID.String()
	dev := environments + "/" + devID.String()
	secrets := prod + "/secrets"
	writerGrant := prod + "/members/" + writer.ID.String()
	request("PUT", writerGrant, superToken, `{"add":true}`, http.StatusForbidden)
	request("PUT", writerGrant, writerToken, `{"add":true}`, http.StatusForbidden)
	request("PUT", prod+"/members/"+otherAdmin.ID.String(), adminToken, `{"add":true}`, http.StatusNotFound)
	request("GET", secrets, writerToken, "", http.StatusForbidden)
	request("PUT", writerGrant, adminToken, `{"add":false}`, http.StatusNoContent)
	const body = `{"key":"API_TOKEN","value":"integration test secret"}`
	request("POST", secrets, writerToken, body, http.StatusForbidden)
	request("PUT", writerGrant, adminToken, `{"add":true}`, http.StatusNoContent)
	request("PUT", prod+"/members/"+reader.ID.String(), adminToken, `{"add":true}`, http.StatusNoContent)
	request("POST", secrets, readerToken, body, http.StatusForbidden)
	request("GET", dev+"/secrets", writerToken, "", http.StatusForbidden)
	visible := request("GET", environments, writerToken, "", http.StatusOK)
	if !strings.Contains(visible.Body.String(), prodID.String()) || strings.Contains(visible.Body.String(), devID.String()) {
		t.Fatal("environment list did not honor the member's grant")
	}
	var writable []struct {
		ID     uuid.UUID
		CanAdd bool `json:"can_add"`
	}
	if err := json.Unmarshal(visible.Body.Bytes(), &writable); err != nil || len(writable) != 1 || !writable[0].CanAdd {
		t.Fatalf("writer's environment must advertise Add: %v", err)
	}
	readerEnvironments := request("GET", environments, readerToken, "", http.StatusOK)
	if strings.Contains(readerEnvironments.Body.String(), `"can_add":true`) {
		t.Fatal("environment grant must not override project-level Add")
	}
	grants := request("GET", prod+"/members", adminToken, "", http.StatusOK)
	if !strings.Contains(grants.Body.String(), writer.ID.String()) || !strings.Contains(grants.Body.String(), reader.ID.String()) {
		t.Fatal("administrator did not receive the environment's grants")
	}
	request("GET", prod+"/members", writerToken, "", http.StatusForbidden)
	request("GET", prod+"/members", superToken, "", http.StatusForbidden)
	request("GET", dev+"/members", adminToken, "", http.StatusOK)

	form := httptest.NewRequest("POST", secrets, strings.NewReader(body))
	form.AddCookie(&http.Cookie{Name: "sealr_session", Value: writerToken})
	form.Header.Set("Content-Type", "text/plain")
	formResponse := httptest.NewRecorder()
	router.ServeHTTP(formResponse, form)
	if formResponse.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("secret creation accepted a simple browser request, status %d", formResponse.Code)
	}
	for _, invalid := range []string{
		`{"key":"API_TOKEN"}`,
		`{"key":"API_TOKEN","value":"one","value":"two"}`,
		`{"key":"API_TOKEN","value":"one","extra":true}`,
		`{"key":"API_TOKEN","value":"one"} {}`,
		`{"key":"API_TOKEN","value":"\ud800"}`,
	} {
		request("POST", secrets, writerToken, invalid, http.StatusBadRequest)
	}
	request("GET", environments+"/"+uuid.NewString()+"/secrets", writerToken, "", http.StatusForbidden)
	created := request("POST", secrets, writerToken, body, http.StatusCreated)
	var entry struct{ ID uuid.UUID }
	if err := json.Unmarshal(created.Body.Bytes(), &entry); err != nil || entry.ID == uuid.Nil {
		t.Fatalf("invalid secret metadata response: %v", err)
	}
	const value = "integration test secret"
	if strings.Contains(created.Body.String(), value) {
		t.Fatal("create response exposed the secret value")
	}
	request("POST", secrets, writerToken, body, http.StatusConflict)
	request("POST", dev+"/secrets", adminToken, body, http.StatusCreated)
	list := request("GET", secrets, readerToken, "", http.StatusOK)
	if !strings.Contains(list.Body.String(), entry.ID.String()) || strings.Contains(list.Body.String(), value) {
		t.Fatal("secret list must contain metadata only")
	}
	resource := secrets + "/" + entry.ID.String()
	request("PATCH", prod, writerToken, `{"name":"production"}`, http.StatusForbidden)
	request("PATCH", prod, superToken, `{"name":"production"}`, http.StatusForbidden)
	request("PATCH", prod, otherToken, `{"name":"production"}`, http.StatusForbidden)
	request("PATCH", fmt.Sprintf("/api/projects/%s/environments/%s", otherID, prodID), otherToken,
		`{"name":"production"}`, http.StatusNotFound)
	request("PATCH", prod, adminToken, `{"name":"dev"}`, http.StatusConflict)
	request("PATCH", prod, adminToken, `{"name":"bad name"}`, http.StatusBadRequest)
	renamed := request("PATCH", prod, adminToken, `{"name":" Production "}`, http.StatusOK)
	var renamedEnv struct {
		ID   uuid.UUID
		Name string
	}
	if err := json.Unmarshal(renamed.Body.Bytes(), &renamedEnv); err != nil || renamedEnv.ID != prodID || renamedEnv.Name != "production" {
		t.Fatalf("rename changed the environment identity or did not normalize the name: %v", err)
	}
	revealed := request("GET", resource, readerToken, "", http.StatusOK)
	var decoded struct{ Value string }
	if err := json.Unmarshal(revealed.Body.Bytes(), &decoded); err != nil || decoded.Value != value || revealed.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read did not return the expected value and cache policy: %v", err)
	}

	request("GET", resource, superToken, "", http.StatusForbidden)
	request("GET", resource, otherToken, "", http.StatusForbidden)
	request("GET", dev+"/secrets/"+entry.ID.String(), adminToken, "", http.StatusNotFound)
	wrongProject := fmt.Sprintf("/api/projects/%s/environments/%s/secrets", otherID, prodID)
	request("GET", wrongProject, otherToken, "", http.StatusNotFound)
	// Hold the grant deletion open until the write is waiting on its row lock.
	// Once the deletion commits, the waiting operation must see the revoked grant.
	revoke, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer revoke.Rollback(ctx)
	if _, err := revoke.Exec(ctx, `
		DELETE FROM project_environment_members
		WHERE project_id = $1 AND environment_id = $2 AND user_id = $3`, projectID, prodID, writer.ID); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("POST", secrets, strings.NewReader(`{"key":"REVOKED_WRITE","value":"fixture"}`)).WithContext(waitCtx)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "sealr_session", Value: writerToken})
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		done <- res.Code
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	waiting := false
	for !waiting {
		if err := pool.QueryRow(waitCtx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE $1 = ANY(pg_blocking_pids(pid))
			)`, revoke.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatalf("wait for grant row lock: %v", err)
		}
		if !waiting {
			select {
			case code := <-done:
				t.Fatalf("write finished before grant revocation committed with status %d", code)
			case <-waitCtx.Done():
				t.Fatal("write did not wait on the grant row lock")
			case <-tick.C:
			}
		}
	}
	if err := revoke.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if status := <-done; status != http.StatusForbidden {
		t.Fatalf("write after concurrent grant revocation returned %d", status)
	}
	request("DELETE", writerGrant, adminToken, "", http.StatusNoContent)
	request("GET", resource, writerToken, "", http.StatusForbidden)

	var ciphertext []byte
	if err := pool.QueryRow(ctx, "SELECT ciphertext FROM project_secrets WHERE id = $1", entry.ID).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != len(value)+28 || bytes.Contains(ciphertext, []byte(value)) {
		t.Fatal("database must contain authenticated ciphertext")
	}

	protected := request("POST", environments, adminToken, `{"name":"protected","client_encrypted":true}`, http.StatusCreated)
	var mode struct {
		ID              uuid.UUID
		ClientEncrypted bool `json:"client_encrypted"`
	}
	if err := json.Unmarshal(protected.Body.Bytes(), &mode); err != nil || !mode.ClientEncrypted || mode.ID == uuid.Nil {
		t.Fatalf("invalid protected environment: %v", err)
	}
	protectedPath := environments + "/" + mode.ID.String()
	protectedSecrets := protectedPath + "/secrets"
	data := bytes.Repeat([]byte{1}, 32)
	fingerprint := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	protectedBody := fmt.Sprintf(`{"key":"API_TOKEN","ciphertext":%q,"key_fingerprint":%q}`, base64.StdEncoding.EncodeToString(data), fingerprint)
	request("POST", protectedSecrets, superToken, protectedBody, http.StatusForbidden)
	request("POST", protectedSecrets, adminToken, body, http.StatusConflict)
	request("POST", secrets, adminToken, protectedBody, http.StatusConflict)
	request("PUT", protectedPath+"/members/"+writer.ID.String(), adminToken, `{"add":true}`, http.StatusNoContent)
	request("POST", protectedSecrets, writerToken, protectedBody, http.StatusConflict)
	saved := request("POST", protectedSecrets, adminToken, protectedBody, http.StatusCreated)
	var savedSecret struct{ ID uuid.UUID }
	if err := json.Unmarshal(saved.Body.Bytes(), &savedSecret); err != nil || savedSecret.ID == uuid.Nil {
		t.Fatalf("invalid protected secret metadata: %v", err)
	}
	protectedValue := protectedSecrets + "/" + savedSecret.ID.String()
	request("GET", protectedValue, adminToken, "", http.StatusConflict)
	request("GET", protectedPath+"/secret-history/1/values", adminToken, "", http.StatusConflict)
	request("GET", protectedValue+"?ciphertext=1", superToken, "", http.StatusForbidden)
	request("GET", protectedValue+"?ciphertext=1", readerToken, "", http.StatusForbidden)
	request("PUT", protectedPath+"/members/"+reader.ID.String(), adminToken, `{"add":false}`, http.StatusNoContent)
	protectedRead := request("GET", protectedValue+"?ciphertext=1", readerToken, "", http.StatusOK)
	var protectedResponse struct {
		Value      *string
		Ciphertext []byte
	}
	if err := json.Unmarshal(protectedRead.Body.Bytes(), &protectedResponse); err != nil ||
		protectedResponse.Value != nil || !bytes.Equal(protectedResponse.Ciphertext, data) {
		t.Fatal("protected read must return exactly the uploaded ciphertext")
	}
	request("PATCH", protectedValue, readerToken, protectedBody, http.StatusForbidden)
	request("PATCH", protectedValue, adminToken, `{"value":"plaintext"}`, http.StatusConflict)
	replacement := bytes.Repeat([]byte{2}, 32)
	wrongFingerprint := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	badUpdate := fmt.Sprintf(`{"ciphertext":%q,"key_fingerprint":%q}`, base64.StdEncoding.EncodeToString(replacement), wrongFingerprint)
	request("PATCH", protectedValue, writerToken, badUpdate, http.StatusConflict)
	update := fmt.Sprintf(`{"ciphertext":%q,"key_fingerprint":%q}`, base64.StdEncoding.EncodeToString(replacement), fingerprint)
	request("PATCH", protectedValue, writerToken, update, http.StatusOK)
	if err := pool.QueryRow(ctx, "SELECT ciphertext FROM project_secrets WHERE id = $1", savedSecret.ID).Scan(&ciphertext); err != nil ||
		!bytes.Equal(ciphertext, replacement) {
		t.Fatal("protected ciphertext must be stored as received")
	}

	wrongKey := cfg
	wrongKey.SecretEncryptionKey = bytes.Repeat([]byte{0x42}, 32)
	misconfigured, err := app.New(wrongKey, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Reject a wrong key even when adopting ciphertext created before the check existed.
	if err := misconfigured.Secrets.VerifyEncryptionKey(ctx); !errors.Is(err, secret.ErrEncryptionKeyMismatch) {
		t.Fatalf("wrong key accepted for existing ciphertext: %v", err)
	}
	if err := application.Secrets.VerifyEncryptionKey(ctx); err != nil {
		t.Fatalf("register the key for valid ciphertext: %v", err)
	}
	if err := misconfigured.Secrets.VerifyEncryptionKey(ctx); !errors.Is(err, secret.ErrEncryptionKeyMismatch) {
		t.Fatalf("wrong key accepted after registration: %v", err)
	}

	restarted, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Secrets.VerifyEncryptionKey(ctx); err != nil {
		t.Fatalf("verify the key after restart: %v", err)
	}
	router = httpapi.NewRouter(restarted.Auth, restarted.Passwords, restarted.Signup, restarted.Invite, restarted.Workspace, restarted.Project, restarted.Secrets, restarted, cfg, logger)
	request("GET", resource, readerToken, "", http.StatusOK)
	cfg.SecretEncryptionKey = nil
	disabled, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	router = httpapi.NewRouter(disabled.Auth, disabled.Passwords, disabled.Signup, disabled.Invite, disabled.Workspace, disabled.Project, disabled.Secrets, disabled, cfg, logger)
	request("GET", resource, readerToken, "", http.StatusServiceUnavailable)
	request("POST", secrets, adminToken, body, http.StatusServiceUnavailable)
	request("GET", protectedValue+"?ciphertext=1", readerToken, "", http.StatusOK)
	request("DELETE", protectedPath+"/members/"+reader.ID.String(), adminToken, "", http.StatusNoContent)
	request("GET", protectedValue+"?ciphertext=1", readerToken, "", http.StatusForbidden)
	t.Run("managed devices", func(t *testing.T) {
		testManagedSecretDevices(t, request, environments, projectID, admin.ID, adminToken, reader.ID, readerToken)
	})
	t.Run("project admin assignments", func(t *testing.T) {
		path := "/api/projects/" + projectID.String() + "/members"
		otherPath := "/api/projects/" + otherID.String() + "/members"
		assignment := fmt.Sprintf(`{"email":%q,"role":"member","permissions":{"add":true}}`, otherAdmin.Email)
		request("POST", otherPath, adminToken, assignment, http.StatusForbidden)
		request("POST", path, readerToken, assignment, http.StatusForbidden)
		request("POST", path, adminToken, fmt.Sprintf(`{"email":%q,"role":"project_admin"}`, otherAdmin.Email), http.StatusForbidden)
		request("POST", path, adminToken, assignment, http.StatusCreated)
		request("POST", path, adminToken, assignment, http.StatusConflict)
		detail := request("GET", "/api/projects/"+projectID.String(), otherToken, "", http.StatusOK)
		if !strings.Contains(detail.Body.String(), `"my_role":"member"`) {
			t.Fatal("new member's existing session cannot see the project role")
		}

		pendingEmail := uuid.NewString() + "@example.com"
		pending := fmt.Sprintf(`{"email":%q,"role":"member"}`, pendingEmail)
		request("POST", path, adminToken, pending, http.StatusNotFound)
		if _, err := application.Invite.Create(ctx, pendingEmail, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		request("POST", path, adminToken, pending, http.StatusCreated)
		roster := request("GET", path, adminToken, "", http.StatusOK)
		if !strings.Contains(roster.Body.String(), pendingEmail) {
			t.Fatal("project admin cannot see the pending assignment")
		}
		roster = request("GET", path, readerToken, "", http.StatusOK)
		if strings.Contains(roster.Body.String(), pendingEmail) {
			t.Fatal("regular member can see the pending assignment")
		}
	})
}

func testManagedSecretDevices(t *testing.T, request func(string, string, string, string, int) *httptest.ResponseRecorder,
	environments string, projectID, adminID uuid.UUID, adminToken string, readerID uuid.UUID, readerToken string,
) {
	t.Helper()
	encode := func(body any) string {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	created := request("POST", environments, adminToken, `{"name":"managed","client_encrypted":true,"managed_keys":true}`, http.StatusCreated)
	var environment struct{ ID uuid.UUID }
	if err := json.Unmarshal(created.Body.Bytes(), &environment); err != nil || environment.ID == uuid.Nil {
		t.Fatal("missing managed environment ID")
	}
	env := environments + "/" + environment.ID.String()
	devices := strings.TrimSuffix(environments, "/environments") + "/secret-devices"
	secrets := env + "/secrets"
	authorityPublic, authority, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(actor uuid.UUID, token string) (secretwire.Device, ed25519.PrivateKey, secretwire.Delivery) {
		t.Helper()
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		key, signingKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		device := secretwire.Device{ID: uuid.New(), Recipient: identity.Recipient().String(), SigningKey: key}
		enrollment := secretwire.Enrollment{Device: device}
		enrollment.Sign(projectID, signingKey)
		request("POST", devices, token, encode(enrollment), http.StatusOK)
		device.User = actor
		opaque := []byte("opaque test packet")
		grant := secretwire.Grant{
			Project: projectID, Environment: environment.ID, Device: device, Authority: authorityPublic,
			PackageHash: secretwire.Digest(opaque),
		}
		grant.Sign(authority)
		return device, signingKey, secretwire.Delivery{Grant: grant, Package: opaque}
	}
	admin, adminSigner, adminPackage := enroll(adminID, adminToken)
	reader, readerSigner, readerPackage := enroll(readerID, readerToken)
	packages := env + "/device-packages"
	request("PUT", packages, readerToken, encode(readerPackage), http.StatusForbidden)
	request("PUT", packages, adminToken, encode(readerPackage), http.StatusForbidden)
	request("PUT", env+"/members/"+readerID.String(), adminToken, `{"add":false}`, http.StatusNoContent)
	request("PUT", packages, adminToken, encode(readerPackage), http.StatusNoContent)
	request("PUT", packages, adminToken, encode(adminPackage), http.StatusNoContent)
	request("GET", packages+"/"+admin.ID.String(), readerToken, "", http.StatusForbidden)

	secretID := uuid.New()
	fingerprint := bytes.Repeat([]byte{9}, 32)
	data := bytes.Repeat([]byte{8}, 32)
	operation := func(device secretwire.Device, signingKey ed25519.PrivateKey, action, key string, previous uuid.UUID, content, keyID []byte) secretwire.Operation {
		t.Helper()
		op := secretwire.Operation{ID: uuid.New(), Device: device.ID, Project: projectID, Environment: environment.ID,
			Secret: secretID, Previous: previous, Action: action, Key: key, Data: secretwire.Digest(content),
			Fingerprint: keyID, Expires: time.Now().Add(time.Minute).Unix()}
		op.Sign(signingKey)
		return op
	}
	create := operation(admin, adminSigner, "create", "TOKEN", uuid.Nil, data, fingerprint)
	record := map[string]any{"key": "TOKEN", "ciphertext": data, "key_fingerprint": fingerprint}
	request("POST", secrets, adminToken, encode(record), http.StatusForbidden)
	record["operation"] = create
	request("POST", secrets, adminToken, encode(record), http.StatusCreated)

	path := secrets + "/" + secretID.String()
	request("GET", path+"?ciphertext=1", readerToken, "", http.StatusForbidden)
	read := operation(reader, readerSigner, "read", "", uuid.Nil, nil, nil)
	res := request("POST", path+"/ciphertext", readerToken, encode(read), http.StatusOK)
	var fetched struct {
		Proof *secretwire.Proof `json:"proof"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &fetched); err != nil ||
		fetched.Proof == nil || !fetched.Proof.Verify() || fetched.Proof.Operation.ID != create.ID {
		t.Fatal("read did not return verifiable provenance")
	}
	request("POST", path+"/ciphertext", readerToken, encode(read), http.StatusConflict)
	request("POST", path+"/ciphertext", adminToken, encode(read), http.StatusForbidden)

	freshData := bytes.Repeat([]byte{7}, 32)
	update := operation(admin, adminSigner, "update", "TOKEN", create.ID, freshData, fingerprint)
	request("PATCH", path, adminToken, encode(map[string]any{
		"ciphertext": data, "key_fingerprint": fingerprint, "operation": update,
	}), http.StatusForbidden)
	request("PATCH", path, adminToken, encode(map[string]any{
		"ciphertext": freshData, "key_fingerprint": fingerprint, "operation": update,
	}), http.StatusOK)
	request("PATCH", path, adminToken, encode(map[string]any{
		"ciphertext": freshData, "key_fingerprint": fingerprint, "operation": update,
	}), http.StatusConflict)
	history := request("GET", env+"/secret-history", readerToken, "", http.StatusOK)
	if !strings.Contains(history.Body.String(), update.ID.String()) {
		t.Fatal("verified update missing from history")
	}

	request("DELETE", env+"/members/"+readerID.String(), adminToken, "", http.StatusNoContent)
	request("PUT", env+"/members/"+readerID.String(), adminToken, `{"add":false}`, http.StatusNoContent)
	read = operation(reader, readerSigner, "read", "", uuid.Nil, nil, nil)
	request("POST", path+"/ciphertext", readerToken, encode(read), http.StatusForbidden)
	request("PUT", packages, adminToken, encode(readerPackage), http.StatusNoContent)
	request("DELETE", devices+"/"+reader.ID.String(), adminToken, "", http.StatusNoContent)
	request("POST", path+"/ciphertext", readerToken, encode(read), http.StatusForbidden)

	request("DELETE", path, adminToken, "", http.StatusForbidden)
	deletion := operation(admin, adminSigner, "delete", "TOKEN", update.ID, nil, nil)
	request("DELETE", path, adminToken, encode(deletion), http.StatusNoContent)
	request("POST", secrets, adminToken, encode(record), http.StatusConflict)
}

func TestProjectSecretUpdateAndDelete(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	resetSuperUserState(t, ctx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		BcryptCost: 4, SessionTTL: time.Hour,
		SuperUserCode: uuid.NewString(), SecretEncryptionKey: bytes.Repeat([]byte{0x8f}, 32),
	}
	application, err := app.New(cfg, bundle, logger)
	if err != nil {
		t.Fatal(err)
	}
	super := bootstrapSuperAdmin(t, ctx, application, cfg.SuperUserCode, uuid.NewString()+"@example.com")
	projectID, err := application.Project.Create(ctx, project.CreateInput{Name: "Secret update project"})
	if err != nil {
		t.Fatal(err)
	}
	inviteMember := func(role project.Role, add bool) user.User {
		t.Helper()
		email := uuid.NewString() + "@example.com"
		invite, err := application.Invite.Create(ctx, email, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := application.Project.AssignMember(ctx, super, project.Assignment{
			ProjectID: projectID.ID, Email: email, Role: role, Permissions: project.MemberPermissions(false, add, false),
		}); err != nil {
			t.Fatal(err)
		}
		result, err := application.Signup.Register(ctx, email, "Secret Member", "password123", invite.Code)
		if err != nil {
			t.Fatal(err)
		}
		return result.User
	}
	admin := inviteMember(project.RoleProjectAdmin, true)
	writer := inviteMember(project.RoleMember, true)
	reader := inviteMember(project.RoleMember, false)
	login := func(account user.User) string {
		t.Helper()
		session, err := application.Auth.Login(ctx, account.Email, "password123")
		if err != nil {
			t.Fatal(err)
		}
		return session.Token
	}
	adminToken, writerToken, readerToken, superToken := login(admin), login(writer), login(reader), login(super)

	router := httpapi.NewRouter(application.Auth, application.Passwords, application.Signup, application.Invite, application.Workspace, application.Project, application.Secrets, application, cfg, logger)
	request := func(method, path, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "sealr_session", Value: token})
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, res.Code, want, res.Body.String())
		}
		return res
	}

	environments := fmt.Sprintf("/api/projects/%s/environments", projectID.ID)
	createdEnv := request("POST", environments, adminToken, `{"name":"prod"}`, http.StatusCreated)
	var adminEnv struct{ ID uuid.UUID }
	if err := json.Unmarshal(createdEnv.Body.Bytes(), &adminEnv); err != nil {
		t.Fatal(err)
	}
	createdDev := request("POST", environments, adminToken, `{"name":"dev"}`, http.StatusCreated)
	var devEnv struct{ ID uuid.UUID }
	if err := json.Unmarshal(createdDev.Body.Bytes(), &devEnv); err != nil {
		t.Fatal(err)
	}
	prod := environments + "/" + adminEnv.ID.String()
	secrets := prod + "/secrets"
	otherSecrets := environments + "/" + devEnv.ID.String() + "/secrets"
	request("PUT", prod+"/members/"+writer.ID.String(), adminToken, `{"add":true}`, http.StatusNoContent)
	request("PUT", prod+"/members/"+reader.ID.String(), adminToken, `{"add":false}`, http.StatusNoContent)

	created := request("POST", secrets, writerToken, `{"key":"API_TOKEN","value":"original value"}`, http.StatusCreated)
	var entry struct {
		ID        uuid.UUID `json:"id"`
		Key       string    `json:"key"`
		CreatedAt string    `json:"created_at"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &entry); err != nil || entry.ID == uuid.Nil {
		t.Fatalf("invalid created secret: %v", err)
	}
	resource := secrets + "/" + entry.ID.String()

	request("PATCH", resource, readerToken, `{"key":"HACKED","value":"hacked"}`, http.StatusForbidden)
	request("PUT", resource, superToken, `{"key":"HACKED","value":"hacked"}`, http.StatusForbidden)
	request("DELETE", resource, readerToken, "", http.StatusForbidden)
	request("DELETE", resource, superToken, "", http.StatusForbidden)

	updated := request("PUT", resource, writerToken, `{"key":"API_TOKEN_V2","value":"updated value"}`, http.StatusOK)
	var updatedMeta struct {
		ID        uuid.UUID `json:"id"`
		Key       string    `json:"key"`
		CreatedAt string    `json:"created_at"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &updatedMeta); err != nil {
		t.Fatal(err)
	}
	if updatedMeta.ID != entry.ID || updatedMeta.Key != "API_TOKEN_V2" || updatedMeta.CreatedAt != entry.CreatedAt {
		t.Fatalf("update did not preserve identity or created_at: %+v vs %+v", updatedMeta, entry)
	}
	if strings.Contains(updated.Body.String(), "updated value") {
		t.Fatal("update response exposed the secret value")
	}
	revealed := request("GET", resource, readerToken, "", http.StatusOK)
	var decoded struct{ Value string }
	if err := json.Unmarshal(revealed.Body.Bytes(), &decoded); err != nil || decoded.Value != "updated value" {
		t.Fatalf("updated value did not decrypt: %v", decoded.Value)
	}

	request("PATCH", resource, writerToken, `{"key":"API_TOKEN_V2","value":"updated value"}`, http.StatusOK)
	request("PATCH", resource, writerToken, `{"key":"API_TOKEN_V3"}`, http.StatusOK)
	request("PATCH", resource, writerToken, `{"value":"only value changed"}`, http.StatusOK)
	revealed = request("GET", resource, readerToken, "", http.StatusOK)
	if err := json.Unmarshal(revealed.Body.Bytes(), &decoded); err != nil || decoded.Value != "only value changed" {
		t.Fatalf("partial update did not decrypt correctly: %v", decoded.Value)
	}

	request("POST", secrets, writerToken, `{"key":"OTHER","value":"other value"}`, http.StatusCreated)
	request("PATCH", resource, writerToken, `{"key":"OTHER"}`, http.StatusConflict)
	revealed = request("GET", resource, readerToken, "", http.StatusOK)
	if err := json.Unmarshal(revealed.Body.Bytes(), &decoded); err != nil || decoded.Value != "only value changed" {
		t.Fatalf("conflicting update changed the original value: %v", decoded.Value)
	}

	request("PATCH", resource, writerToken, `{"key":"1BAD"}`, http.StatusBadRequest)
	request("PATCH", resource, writerToken, `{"value":"`+strings.Repeat("a", 65_537)+`"}`, http.StatusBadRequest)
	request("PATCH", resource, writerToken, `{}`, http.StatusBadRequest)
	request("PATCH", resource, writerToken, `{"key":"","value":""}`, http.StatusBadRequest)

	request("PATCH", otherSecrets+"/"+entry.ID.String(), adminToken, `{"key":"SCOPED"}`, http.StatusNotFound)
	request("DELETE", otherSecrets+"/"+entry.ID.String(), adminToken, "", http.StatusNotFound)

	request("DELETE", resource, writerToken, "", http.StatusNoContent)
	request("GET", resource, readerToken, "", http.StatusNotFound)
	list := request("GET", secrets, writerToken, "", http.StatusOK)
	if strings.Contains(list.Body.String(), entry.ID.String()) {
		t.Fatal("deleted secret still appears in the metadata list")
	}
	request("DELETE", resource, writerToken, "", http.StatusNotFound)

	history := prod + "/secret-history"
	// Reusing the key creates a separate history even after the old row was deleted.
	request("POST", secrets, adminToken, `{"key":"API_TOKEN_V3","value":"replacement value"}`, http.StatusCreated)
	all := request("GET", history, readerToken, "", http.StatusOK)
	var envHistory struct{ Entries []json.RawMessage }
	if err := json.Unmarshal(all.Body.Bytes(), &envHistory); err != nil || len(envHistory.Entries) != 7 {
		t.Fatalf("environment history must include all seven successful changes: %v", err)
	}

	filtered := request("GET", history+"?secret_id="+entry.ID.String(), readerToken, "", http.StatusOK)
	var audit struct {
		Entries []struct {
			ID          string    `json:"id"`
			SecretID    uuid.UUID `json:"secret_id"`
			Action      string    `json:"action"`
			ActorID     uuid.UUID `json:"actor_id"`
			ActorEmail  string    `json:"actor_email"`
			ActorName   string    `json:"actor_name"`
			ChangedAt   time.Time `json:"changed_at"`
			PreviousKey *string   `json:"previous_key"`
			CurrentKey  *string   `json:"current_key"`
		}
	}
	if err := json.Unmarshal(filtered.Body.Bytes(), &audit); err != nil || len(audit.Entries) != 5 {
		t.Fatalf("filtered history must include exactly five events: %v", err)
	}
	if strings.Contains(filtered.Body.String(), "ciphertext") || strings.Contains(filtered.Body.String(), " value") {
		t.Fatal("history list exposed protected value data")
	}
	want := []struct{ action, beforeKey, afterKey, beforeValue, afterValue string }{
		{"delete", "API_TOKEN_V3", "", "only value changed", ""},
		{"update", "API_TOKEN_V3", "API_TOKEN_V3", "updated value", "only value changed"},
		{"update", "API_TOKEN_V2", "API_TOKEN_V3", "updated value", "updated value"},
		{"update", "API_TOKEN", "API_TOKEN_V2", "original value", "updated value"},
		{"create", "", "API_TOKEN", "", "original value"},
	}
	matches := func(actual *string, expected string) bool {
		if expected == "" {
			return actual == nil
		}
		return actual != nil && *actual == expected
	}
	for i, event := range audit.Entries {
		expect := want[i]
		if event.ID == "" || event.SecretID != entry.ID || event.Action != expect.action ||
			event.ActorID != writer.ID || event.ActorEmail != writer.Email || event.ActorName != writer.Name ||
			event.ChangedAt.IsZero() || !matches(event.PreviousKey, expect.beforeKey) || !matches(event.CurrentKey, expect.afterKey) {
			t.Fatalf("unexpected metadata for history event %d", i)
		}
		revealPath := fmt.Sprintf("%s/%s/values", history, event.ID)
		res := request("GET", revealPath, adminToken, "", http.StatusOK)
		var snapshots struct {
			Previous *string `json:"previous_value"`
			Current  *string `json:"current_value"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &snapshots); err != nil ||
			!matches(snapshots.Previous, expect.beforeValue) || !matches(snapshots.Current, expect.afterValue) ||
			res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected snapshots for history event %d", i)
		}
	}
	deletion := audit.Entries[0].ID
	request("GET", history+"?before=0", readerToken, "", http.StatusBadRequest)
	request("GET", history+"?secret_id=invalid", readerToken, "", http.StatusBadRequest)
	request("GET", history+"/"+deletion+"/values", readerToken, "", http.StatusForbidden)
	request("GET", history+"/"+deletion+"/values", writerToken, "", http.StatusForbidden)
	request("GET", history, superToken, "", http.StatusForbidden)
	otherHistory := strings.TrimSuffix(otherSecrets, "/secrets") + "/secret-history"
	request("GET", otherHistory, readerToken, "", http.StatusForbidden)
	request("GET", otherHistory+"/"+deletion+"/values", adminToken, "", http.StatusNotFound)
	older := request("GET", history+"?before="+deletion, readerToken, "", http.StatusOK)
	if err := json.Unmarshal(older.Body.Bytes(), &audit); err != nil || len(audit.Entries) != 5 {
		t.Fatalf("history cursor returned the wrong number of earlier events: %v", err)
	}

	var archived []byte
	if err := pool.QueryRow(ctx, `
		SELECT previous_ciphertext FROM project_secret_history
		WHERE project_id = $1 AND environment_id = $2 AND secret_id = $3 AND action = 'delete'`,
		projectID.ID, adminEnv.ID, entry.ID).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if len(archived) == 0 || bytes.Contains(archived, []byte("only value changed")) {
		t.Fatal("historical secret must be ciphertext only")
	}

	var ciphertext []byte
	if err := pool.QueryRow(ctx, `
		SELECT ciphertext FROM project_secrets
		WHERE project_id = $1 AND environment_id = $2 AND key = 'OTHER'`,
		projectID.ID, adminEnv.ID).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("other value")) {
		t.Fatal("stored secret must be ciphertext only")
	}
}

func TestProjectSecretsSchemaReport(t *testing.T) {
	ctx := integrationContext(t)
	bundle := openTestBundle(t, ctx)
	report, err := bundle.Schema(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantColumns := map[string]string{
		"project_environments.client_encrypted":   "boolean",
		"project_environments.managed_keys":       "boolean",
		"project_secret_authorities.signing_key":  "bytea",
		"project_secret_devices.signing_key":      "bytea",
		"project_secret_device_packages.delivery": "jsonb",
		"project_secret_read_nonces.expires_at":   "timestamp with time zone",
		"project_environments.name":               "text",
		"project_environment_members.can_add":     "boolean",
		"project_secrets.ciphertext":              "bytea",
		"project_secret_history.actor_id":         "uuid",
		"project_secret_history.secret_id":        "uuid",
		"project_secret_history.changed_at":       "timestamp with time zone",
		"secret_encryption_check.key_check":       "bytea",
	}
	wantSnapshots := map[string]bool{"previous_ciphertext": true, "current_ciphertext": true}
	for _, col := range report.Columns {
		name := col.Table + "." + col.Name
		if wantType, ok := wantColumns[name]; ok {
			if col.DataType != wantType || col.Nullable {
				t.Errorf("%s has unexpected type or nullability: %+v", name, col)
			}
			delete(wantColumns, name)
		}
		if col.Table == "project_secret_history" && wantSnapshots[col.Name] {
			if col.DataType != "bytea" || !col.Nullable {
				t.Errorf("unexpected snapshot column: %+v", col)
			}
			delete(wantSnapshots, col.Name)
		}
		if (col.Table == "project_secrets" || col.Table == "project_secret_history") && strings.Contains(col.Name, "value") {
			t.Error("schema must not include a plaintext value column")
		}
	}
	if len(wantColumns) != 0 {
		t.Errorf("missing schema columns: %v", wantColumns)
	}

	if len(wantSnapshots) != 0 {
		t.Errorf("missing encrypted snapshot columns: %v", wantSnapshots)
	}

	wantIndexes := map[string]bool{
		"project_environments_name_key":          true,
		"project_environment_members_pkey":       true,
		"project_secrets_key_unique":             true,
		"project_secret_history_environment_idx": false,
		"project_secret_history_secret_idx":      false,
	}
	for _, idx := range report.Indexes {
		if wantIndexes[idx.Name] && !strings.Contains(idx.Definition, "UNIQUE INDEX") {
			t.Errorf("index %s must be unique", idx.Name)
		}
		delete(wantIndexes, idx.Name)
	}
	if len(wantIndexes) != 0 {
		t.Errorf("missing schema indexes: %v", wantIndexes)
	}
}
