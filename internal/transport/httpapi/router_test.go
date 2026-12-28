package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRouterGroups shows the prefix-based group helper with /user and another
// group prefix. The production router uses /user for the current-user route;
// /another is reserved for future routes.
func TestRouterGroups(t *testing.T) {
	auth := &fakeAuthService{user: testUser(t)}
	r := newRouter()

	userGroup := r.group("/user", sessionMiddleware(auth))
	userGroup.handle("GET", "/me", &meHandler{auth: auth})

	another := r.group("/another")
	another.handle("GET", "/ping", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	tests := []struct {
		path   string
		cookie string
		status int
	}{
		{path: "/user/me", status: http.StatusUnauthorized},
		{path: "/user/me", cookie: sessionCookieName + "=bad-token", status: http.StatusUnauthorized},
		{path: "/user/me", cookie: sessionCookieName + "=valid-token", status: http.StatusOK},
		{path: "/another/ping", status: http.StatusOK},
	}

	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, tt.path, nil)
		if tt.cookie != "" {
			req.Header.Set("Cookie", tt.cookie)
		}
		recorder := httptest.NewRecorder()
		r.mux.ServeHTTP(recorder, req)
		if recorder.Code != tt.status {
			t.Errorf("%s (cookie %q) status = %d, want %d", tt.path, tt.cookie, recorder.Code, tt.status)
		}
	}
}
