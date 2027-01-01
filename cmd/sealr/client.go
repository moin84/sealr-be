package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const sessionCookie = "sealr_session"

type client struct {
	base  *url.URL
	token string
	http  *http.Client
}

type session struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func newClient(server, token string) (*client, error) {
	base, err := url.Parse(server)
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" ||
		base.ForceQuery || base.Fragment != "" || base.RawPath != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("use a Sealr URL containing only the scheme and host")
	}
	host := base.Hostname()
	loopback := strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
	if base.Scheme != "https" && !(base.Scheme == "http" && loopback) {
		return nil, errors.New("use HTTPS for Sealr. HTTP is available for loopback addresses")
	}
	return &client{
		base:  base,
		token: token,
		http: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *client) request(ctx context.Context, method, path string, input, output any) ([]*http.Cookie, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, errors.New("cannot encode API request")
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.Scheme+"://"+c.base.Host+path, body)
	if err != nil {
		return nil, errors.New("cannot construct API request")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.token})
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("cannot reach the Sealr API. Check the server address and connection")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode == http.StatusConflict || response.StatusCode == http.StatusForbidden {
			var problem struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&problem) == nil {
				switch problem.Error.Code {
				case "device_proof":
					return nil, errors.New("an approved device and valid signature are required for this environment")
				case "revision_conflict":
					return nil, errors.New("the secret changed or the signed request was already used")
				case "client_key_mismatch":
					return nil, errors.New("the environment key does not match or a project admin must initialize it")
				case "encryption_mode":
					return nil, errors.New("the requested operation does not match the environment's encryption mode")
				}
			}
		}
		return nil, apiError(response.StatusCode)
	}
	if output != nil {
		if err := json.NewDecoder(response.Body).Decode(output); err != nil {
			return nil, errors.New("invalid response from the Sealr API")
		}
	} else {
		io.Copy(io.Discard, response.Body)
	}
	return response.Cookies(), nil
}

type apiError int

func (e apiError) Error() string {
	switch int(e) {
	case http.StatusUnauthorized:
		return "authentication failed. Run sealr login with valid credentials"
	case http.StatusForbidden:
		return "access denied. Check your project membership and environment permissions"
	case http.StatusNotFound:
		return "resource not found in the selected project or environment"
	case http.StatusConflict:
		return "secret key already exists or conflicts with another change"
	case http.StatusServiceUnavailable:
		return "Sealr is unavailable. Ask your administrator to check the deployment and secret storage"
	default:
		return fmt.Sprintf("Sealr API returned HTTP %d", e)
	}
}

func sessionFile(config string) string {
	return filepath.Join(config, "sealr", "session.json")
}

func loadSession(filename string) (session, error) {
	var saved session
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return saved, errors.New("run sealr login first")
	}
	if err != nil {
		return saved, errors.New("cannot read the Sealr session")
	}
	if json.Unmarshal(data, &saved) != nil || saved.Token == "" || saved.URL == "" {
		return saved, errors.New("invalid local Sealr session. Run sealr login again")
	}
	return saved, nil
}

func login(ctx context.Context, server, email, filename string, in io.Reader, stderr io.Writer) error {
	c, err := newClient(server, "")
	if err != nil {
		return err
	}
	password, err := readInput(in, stderr, "Password", 72)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		return errors.New("cannot create the Sealr configuration directory")
	}
	cookies, err := c.request(ctx, http.MethodPost, "/api/session", map[string]string{
		"email": email, "password": password,
	}, nil)
	if err != nil {
		return err
	}
	for _, cookie := range cookies {
		if cookie.Name != sessionCookie || cookie.Value == "" || cookie.MaxAge < 0 {
			continue
		}
		if cookie.Secure && c.base.Scheme != "https" {
			return errors.New("the Sealr session requires HTTPS")
		}
		c.token = cookie.Value
		err := writePrivateJSON(filename, session{URL: server, Token: cookie.Value}, true)
		if err != nil {
			_, _ = c.request(ctx, http.MethodPost, "/api/session/logout", nil, nil)
			return errors.New("cannot save the Sealr session")
		}
		_, err = fmt.Fprintln(stderr, "Signed in to Sealr.")
		return err
	}
	return errors.New("the Sealr API did not return a session")
}

func (c *client) logout(ctx context.Context, filename string) error {
	if _, err := c.request(ctx, http.MethodPost, "/api/session/logout", nil, nil); err != nil &&
		!errors.Is(err, apiError(http.StatusUnauthorized)) {
		return err
	}
	if err := os.Remove(filename); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot remove the local Sealr session")
	}
	return nil
}

func listPages[T any](ctx context.Context, c *client, path string) ([]T, error) {
	var items []T
	for {
		var page struct {
			Items   []T  `json:"items"`
			HasMore bool `json:"has_more"`
		}
		query := "?limit=100&offset=" + strconv.Itoa(len(items))
		if _, err := c.request(ctx, http.MethodGet, path+query, nil, &page); err != nil {
			return nil, err
		}
		if page.Items == nil {
			return nil, errors.New("invalid list from the Sealr API")
		}
		items = append(items, page.Items...)
		if !page.HasMore {
			return items, nil
		}
		if len(page.Items) == 0 {
			return nil, errors.New("invalid pagination from the Sealr API")
		}
	}
}
