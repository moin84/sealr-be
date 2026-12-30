package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"sealr/internal/config"
)

// router owns the root ServeMux and a small route-group helper.
type router struct {
	mux *http.ServeMux
}

func newRouter() *router {
	return &router{mux: http.NewServeMux()}
}

func (r *router) handle(method, pattern string, handler http.Handler) {
	r.mux.Handle(method+" "+pattern, handler)
}

type routerGroup struct {
	router     *router
	prefix     string
	middleware []func(http.Handler) http.Handler
}

// group creates a route group. The prefix must not end in "/" and every path
// passed to the group must start with "/". Middleware is applied per route in
// order, with the first middleware outermost.
func (r *router) group(prefix string, middleware ...func(http.Handler) http.Handler) *routerGroup {
	return &routerGroup{router: r, prefix: prefix, middleware: middleware}
}

func (g *routerGroup) handle(method, path string, handler http.Handler) {
	for i := len(g.middleware) - 1; i >= 0; i-- {
		handler = g.middleware[i](handler)
	}
	g.router.handle(method, g.prefix+path, handler)
}

// registerRoutes keeps all route registration in one file, grouped by
// capability. Handler implementations remain in their feature files.
func registerRoutes(r *router, authService AuthService, passwords PasswordService, signup SignupService, invite InviteService, workspace WorkspaceService, project ProjectService, secrets SecretService, readiness Readiness, cfg config.Config) {
	// System/health.
	r.handle("GET", "/healthz", &healthHandler{})
	r.handle("GET", "/readyz", &readyHandler{readiness: readiness})

	// Auth/session.
	r.handle("POST", "/api/session", &loginHandler{auth: authService, cfg: cfg})
	r.handle("POST", "/api/session/logout", &logoutHandler{auth: authService, cfg: cfg})

	// Registration + one-time super-user bootstrap gate.
	r.handle("POST", "/api/register", &registerHandler{
		signup: signup,
	})

	if invite != nil {
		r.handle("POST", "/api/invitations/lookup", &invitationLookupHandler{invite: invite})
	}

	// Invitation/project creation and updates require an active super-admin
	// session. The project list is readable by any active authenticated user.
	apiGroup := r.group("/api", sessionMiddleware(authService))
	if passwords != nil {
		handler := passwordHandlers{service: passwords, cookieSecure: cfg.CookieSecure}
		r.handle("POST", "/api/password/reset", http.HandlerFunc(handler.reset))
		apiGroup.handle("POST", "/me/password", http.HandlerFunc(handler.change))
	}
	apiGroup.handle("POST", "/invitations", &invitationHandler{invite: invite, cfg: cfg})
	if workspace != nil {
		apiGroup.handle("GET", "/members", &workspaceMembersHandler{service: workspace})
	}
	apiGroup.handle("GET", "/projects", &listProjectsHandler{project: project})
	apiGroup.handle("GET", "/projects/{id}", &getProjectHandler{project: project})
	apiGroup.handle("GET", "/me/permissions", &permissionsHandler{})
	apiGroup.handle("POST", "/projects", &createProjectHandler{project: project})
	apiGroup.handle("PATCH", "/projects/{id}", &updateProjectHandler{project: project})
	apiGroup.handle("PUT", "/projects/{id}", &updateProjectHandler{project: project})
	apiGroup.handle("POST", "/projects/{projectID}/members", &assignProjectMemberHandler{project: project})
	apiGroup.handle("GET", "/projects/{projectID}/members", &listProjectMembersHandler{project: project})

	if secrets != nil {
		registerSecretRoutes(apiGroup, secrets)
	}

	// User group: authenticated routes. The group applies the session middleware.
	// Groups are prefix-based; other groups (for example /another) follow the
	// same pattern when their routes are added.
	userGroup := r.group("/user", sessionMiddleware(authService))
	userGroup.handle("GET", "/me", &meHandler{auth: authService})

	// Compatibility alias for the previous /api/session/me contract.
	r.handle("GET", "/api/session/me", requireSession(authService, &meHandler{auth: authService}))
}

// NewRouter assembles the HTTP API. Route registration lives in
// registerRoutes; this function owns the response writer, request IDs, security
// headers, CORS/origin checks, request logging, and panic recovery.
func NewRouter(authService AuthService, passwords PasswordService, signup SignupService, invite InviteService, workspace WorkspaceService, project ProjectService, secrets SecretService, readiness Readiness, cfg config.Config, logger *slog.Logger) http.Handler {
	r := newRouter()
	registerRoutes(r, authService, passwords, signup, invite, workspace, project, secrets, readiness, cfg)

	corsed := corsMiddleware(cfg.AllowedOrigins, r.mux)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writer := &responseWriter{ResponseWriter: w}

		requestID := newRequestID()
		responseID := r.Header.Get("X-Request-ID")
		if responseID == "" {
			responseID = requestID
		}
		writer.Header().Set("X-Request-ID", responseID)
		securityHeaders(writer.Header())

		start := time.Now()
		defer func() {
			if recover() != nil {
				logger.Error("http_request_panic",
					"request_id", requestID,
					"route", r.Pattern,
				)
				if !writer.written {
					writeError(writer, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
				}
			}
		}()

		corsed.ServeHTTP(writer, r)

		status := writer.status
		if status == 0 {
			status = http.StatusOK
		}
		logRequest(logger, requestID, r.Pattern, status, time.Since(start).Milliseconds())
	})
}
