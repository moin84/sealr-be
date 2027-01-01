package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"

	"sealr/internal/secretwire"
)

const maxValueBytes = 65536

var (
	keyPattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	errInvalidKey = errors.New("secret keys must use 1–128 ASCII letters, digits, or underscores and start with a letter or underscore")
)

type projectItem struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
}

type environmentItem struct {
	ID              uuid.UUID `json:"id"`
	Name            string    `json:"name"`
	ClientEncrypted bool      `json:"client_encrypted"`
	ManagedKeys     bool      `json:"managed_keys"`
}

type secretItem struct {
	ID  uuid.UUID `json:"id"`
	Key string    `json:"key"`
}

type secretScope struct {
	api             *client
	path            string
	projectID       uuid.UUID
	environmentID   uuid.UUID
	clientEncrypted bool
	cipher          *clientCipher
	managedKeys     bool
	device          *approvedDevice
}

func (c *client) printProjects(ctx context.Context, out io.Writer) error {
	projects, err := listPages[projectItem](ctx, c, "/api/projects")
	if err != nil {
		return err
	}
	for _, p := range projects {
		if _, err := fmt.Fprintf(out, "%s\t%s\n", p.Slug, p.ID); err != nil {
			return err
		}
	}
	return nil
}

func (c *client) projectID(ctx context.Context, project string) (uuid.UUID, error) {
	projects, err := listPages[projectItem](ctx, c, "/api/projects")
	if err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	for _, item := range projects {
		if item.ID.String() == project {
			id = item.ID
			break
		}
		if item.Slug == project {
			id = item.ID
		}
	}
	if id == uuid.Nil {
		return uuid.Nil, errors.New("project not found. Run sealr projects to see available projects")
	}
	return id, nil
}

func (c *client) environments(ctx context.Context, project string) (uuid.UUID, []environmentItem, error) {
	id, err := c.projectID(ctx, project)
	if err != nil {
		return uuid.Nil, nil, err
	}
	path := "/api/projects/" + id.String() + "/environments"
	var environments []environmentItem
	_, err = c.request(ctx, http.MethodGet, path, nil, &environments)
	return id, environments, err
}

func (c *client) printEnvironments(ctx context.Context, project string, out io.Writer) error {
	_, environments, err := c.environments(ctx, project)
	if err != nil {
		return err
	}
	for _, env := range environments {
		if _, err := fmt.Fprintf(out, "%s\t%s\n", env.Name, env.ID); err != nil {
			return err
		}
	}
	return nil
}

func (c *client) secrets(ctx context.Context, project, environment string) (secretScope, error) {
	projectID, environments, err := c.environments(ctx, project)
	if err != nil {
		return secretScope{}, err
	}
	var selected environmentItem
	for _, env := range environments {
		if env.ID.String() == environment {
			selected = env
			break
		}
		if env.Name == environment {
			selected = env
		}
	}
	if selected.ID == uuid.Nil {
		return secretScope{}, errors.New("environment unavailable. Run sealr environments to see accessible environments")
	}
	return secretScope{
		api: c, projectID: projectID, environmentID: selected.ID, clientEncrypted: selected.ClientEncrypted, managedKeys: selected.ManagedKeys,
		path: "/api/projects/" + projectID.String() + "/environments/" + selected.ID.String() + "/secrets",
	}, nil
}

func (s secretScope) list(ctx context.Context) (map[string]uuid.UUID, error) {
	items, err := listPages[secretItem](ctx, s.api, s.path)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]uuid.UUID, len(items))
	for _, item := range items {
		if !keyPattern.MatchString(item.Key) || item.ID == uuid.Nil {
			return nil, errors.New("invalid secret metadata from the Sealr API")
		}
		if _, exists := keys[item.Key]; exists {
			return nil, errors.New("secret list changed while reading. Try again")
		}
		keys[item.Key] = item.ID
	}
	return keys, nil
}

func (s secretScope) printKeys(ctx context.Context, out io.Writer) error {
	keys, err := s.list(ctx)
	if err != nil {
		return err
	}
	for _, key := range sortedKeys(keys) {
		if _, err := fmt.Fprintln(out, key); err != nil {
			return err
		}
	}
	return nil
}

type valueResponse struct {
	Key        string            `json:"key"`
	Value      *string           `json:"value"`
	Ciphertext []byte            `json:"ciphertext"`
	Proof      *secretwire.Proof `json:"proof"`
}

func (s secretScope) value(ctx context.Context, key string, id uuid.UUID) (string, error) {
	if s.device != nil {
		response, err := s.readSignedValue(ctx, key, id)
		if err != nil {
			return "", err
		}
		return s.cipher.open(key, response.Ciphertext)
	}
	if s.managedKeys {
		return "", errors.New("an approved device is required for this environment")
	}
	var response valueResponse
	path := s.path + "/" + id.String()
	if s.cipher != nil {
		path += "?ciphertext=1"
	}
	_, err := s.api.request(ctx, http.MethodGet, path, nil, &response)
	if err != nil {
		return "", err
	}
	if response.Key != key {
		return "", errors.New("secret changed while reading or the API returned an invalid value")
	}
	if s.cipher != nil {
		if response.Value != nil {
			return "", errors.New("server returned plaintext for a protected value")
		}
		return s.cipher.open(key, response.Ciphertext)
	}
	if response.Value == nil || response.Ciphertext != nil {
		return "", errors.New("unexpected secret encryption mode")
	}
	return *response.Value, nil
}

func (s secretScope) lookup(ctx context.Context, key string) (uuid.UUID, error) {
	keys, err := s.list(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	id, ok := keys[key]
	if !ok {
		return uuid.Nil, fmt.Errorf("secret %s was not found", key)
	}
	return id, nil
}

func (s secretScope) getOrDelete(ctx context.Context, command, key string, out io.Writer) error {
	id, err := s.lookup(ctx, key)
	if err != nil {
		return err
	}
	if command == "delete" {
		var input any
		if s.managedKeys {
			if s.device == nil {
				return errors.New("an approved device is required for this environment")
			}
			response, err := s.readSignedValue(ctx, key, id)
			if err != nil {
				return err
			}
			input = s.signedOperation("delete", id, response.Proof.Operation.ID, key, nil, nil)
		}
		_, err := s.api.request(ctx, http.MethodDelete, s.path+"/"+id.String(), input, nil)
		return err
	}
	value, err := s.value(ctx, key, id)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, value)
	return err
}

func (s secretScope) write(ctx context.Context, command, key, value string) error {
	var id uuid.UUID
	if command == "update" {
		var err error
		id, err = s.lookup(ctx, key)
		if err != nil {
			return err
		}
	}
	return s.putValue(ctx, id, key, value)
}

func (s secretScope) putValue(ctx context.Context, id uuid.UUID, key, value string) error {
	body := make(map[string]any, 2)
	if s.managedKeys && s.device == nil {
		return errors.New("an approved device is required for this environment")
	}
	if s.cipher != nil {
		ciphertext := s.cipher.seal(key, value)
		body["ciphertext"] = ciphertext
		body["key_fingerprint"] = s.cipher.fingerprint
		if s.device != nil {
			if id == uuid.Nil {
				body["operation"] = s.signedOperation("create", uuid.New(), uuid.Nil, key, ciphertext, s.cipher.fingerprint)
			} else {
				response, err := s.readSignedValue(ctx, key, id)
				if err != nil {
					return err
				}
				body["operation"] = s.signedOperation("update", id, response.Proof.Operation.ID, key, ciphertext, s.cipher.fingerprint)
			}
		}
	} else {
		body["value"] = value
	}
	if id == uuid.Nil {
		body["key"] = key
		_, err := s.api.request(ctx, http.MethodPost, s.path, body, nil)
		return err
	}
	_, err := s.api.request(ctx, http.MethodPatch, s.path+"/"+id.String(), body, nil)
	return err
}

func (s secretScope) pull(ctx context.Context, filename, format string, force bool, out io.Writer) error {
	keys, err := s.list(ctx)
	if err != nil {
		return err
	}
	values := make(map[string]string, len(keys))
	for _, key := range sortedKeys(keys) {
		value, err := s.value(ctx, key, keys[key])
		if err != nil {
			return fmt.Errorf("pull stopped at %s: %w", key, err)
		}
		values[key] = value
	}
	write := func(w io.Writer) error {
		if format == "env" {
			return encodeEnv(w, values)
		}
		return encodeJSON(w, values)
	}
	if filename == "" {
		return write(out)
	}
	return writePrivateFile(filename, force, write)
}

func (s secretScope) push(ctx context.Context, filename, format string, in io.Reader, stderr io.Writer) error {
	if filename != "-" {
		file, err := os.Open(filename)
		if err != nil {
			return fmt.Errorf("open input file: %w", err)
		}
		defer file.Close()
		in = file
	}
	decode := decodeSecrets
	if format == "env" {
		decode = decodeEnv
	}
	values, err := decode(in)
	if err != nil {
		return err
	}
	keys, err := s.list(ctx)
	if err != nil {
		return err
	}
	for i, key := range sortedKeys(values) {
		if err := s.putValue(ctx, keys[key], key, values[key]); err != nil {
			return fmt.Errorf("push stopped at %s after %d acknowledged writes: %w", key, i, err)
		}
	}
	_, err = fmt.Fprintf(stderr, "Pushed %d secrets.\n", len(values))
	return err
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func decodeSecrets(in io.Reader) (map[string]string, error) {
	decoder := json.NewDecoder(in)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("expected a JSON object mapping secret keys to strings")
	}
	values := make(map[string]string)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !keyPattern.MatchString(key) {
			return nil, errInvalidKey
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate secret key %s", key)
		}
		var raw json.RawMessage
		var value string
		if err := decoder.Decode(&raw); err != nil || !utf8.Valid(raw) || !bytes.HasPrefix(raw, []byte{'"'}) ||
			json.Unmarshal(raw, &value) != nil || len(value) > maxValueBytes {
			return nil, fmt.Errorf("value for %s must be a UTF-8 JSON string of at most %d bytes", key, maxValueBytes)
		}
		values[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("incomplete JSON object")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return values, nil
}
