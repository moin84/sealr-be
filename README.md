# Sealr Backend

A clean, modular-monolith Go API with email/password authentication, invitation-only signup, PostgreSQL, Docker, and ledger-based migrations.

The HTTP API reference, including every endpoint, request/response examples, and curls, is in [docs/API.md](docs/API.md).

Feature overview and implementation notes are in [docs/FEATURES.md](docs/FEATURES.md). The database schema is in [docs/SCHEMA.md](docs/SCHEMA.md). Signup is invitation-only: before the first super admin exists, a one-time `SUPER_USER_CODE` bootstraps the first admin; after that, every signup must redeem a workspace invitation. There is no open normal registration.

The backend intentionally implements a small, complete surface: bootstrap/invitation-gated registration, login, logout, current user, invitation creation for super admins, project creation/update for super admins with a project list for any active user, project assignments managed by super admins and scoped project admins, and health/readiness probes. The login contract matches the existing frontend (`POST /api/session` returning `{user:{name,email}}` plus a `sealr_session` cookie).

## Features

- Email/password registration and login with bcrypt password hashing.
- Opaque session tokens: 32 random bytes in the `HttpOnly` cookie, only the SHA-256 digest stored in PostgreSQL.
- Logout and session validation with expiry; logout is idempotent.
- Deactivating a user revokes existing sessions; only active users authenticate.
- One-time super-user bootstrap: `SUPER_USER_CODE` creates a pending `users` row on startup. The first signup with that code activates the account as `super_admin`, consumes the code, but does not start a session; log in afterward. Until a super admin exists, `/api/register` requires the code; after that, it requires an invitation.
- Explicit `role` (`user` or `super_admin`) and account status (`pending`, `active`, or `inactive`) on users. Only `active` users authenticate; pending invitation/bootstrap rows cannot log in, and `inactive` is reserved for general users later.
- Invitation/join codes: an active super admin calls `POST /api/invitations` with an email; the API creates or renews a pending `users` row, returns the plaintext code/link once, and stores only its SHA-256. The invited user redeems the code with their email and credentials via `POST /api/register`; the response does not set a session cookie, so log in afterward. The code is single-use, expires after `INVITATION_TTL`, and must match the invited email.
- Projects: an active super admin calls `POST /api/projects` with a name, optional description (up to 500 characters) and optional status (default `active`), and `PATCH /api/projects/{id}` to edit its name, description or status `active`/`draft`/`archived`/`inactive`. Renaming regenerates the slug; duplicate names and colliding renames get a numeric suffix (`project-one-2`). `GET /api/projects` lists a super admin's projects or a regular user's member projects with id/name/slug/status/timestamps and the actual `member_count`; it requires an active session, while create/update require a super-admin session. `GET /api/projects/{id}` returns a project only to a super admin or a member of it.
- Project assignments: super admins can assign either project role, and project admins can add regular members to their own projects through `POST /api/projects/{projectID}/members`. Signup activates all pending assignments. Project admins receive all four permissions and members receive View plus any chosen permissions.
- Modular monolith with `user`, `auth`, `signup`, `superuser`, `invite`, and `project` capabilities, repository ports, and PostgreSQL repository implementations.
- PostgreSQL-only RDBMS persistence. The storage composition bundle keeps the app independent of the pool/SQL adapters so a replacement PostgreSQL connection can be opened, migrated, and verified separately.
- `api schema` and `api config` expose the live columns/defaults/indexes and non-secret configuration (DSN password redacted; `super_user_code_set` only).
- Standard-library `net/http` routing and middleware; no web framework.
- Project-scoped environments, member grants, encrypted secret values, and author-attributed change history with encrypted before and after values. See the [secret API](docs/API.md#project-environments-and-secrets).
- Migration runner with timestamped files, a checksummed ledger, a transaction per migration, and an advisory lock. Only pending migrations run.
- `scripts/deploy.sh` builds the image, waits for PostgreSQL, applies pending migrations, starts services, and waits for readiness.
- Docker Compose for PostgreSQL + API, non-root runtime, health checks, and graceful shutdown.

## Super-user bootstrap flow

1. Set a strong, single-use `SUPER_USER_CODE` in `.env` (for example `openssl rand -base64 32`). Keep it out of source control.
2. Deploy. On startup, after migrations and schema verification, the API ensures one pending `users` row with a placeholder email (`superuser+<uuid>@sealr.invalid`), empty name/password, `status='pending'`, `role='user'`, and the SHA-256 of the bootstrap code. `code_expires_at` and `code_used_at` are NULL. There is no separate `super_user_codes` table.
3. While no active super admin exists, `POST /api/register` requires the code. Submit it with the real email, name, and password. The API atomically activates the pending account, sets `status='active'`, `role='super_admin'`, and sets `code_used_at`, but does not start a session; log in afterward.
4. Once a super admin exists, the bootstrap code is closed/used. `Ensure` closes pending bootstrap rows and marks the super admin row's code used. `/api/register` then requires an invitation; a stale bootstrap code returns `403 setup_required`.
5. The bootstrap code is single-use. A missing code returns `400 invalid_request`; an invalid/used/expired/mismatched code returns `403 setup_required`. If a super admin exists or the code was already used, the gate stays closed; normal operator intervention/DB reset is required to create another super admin.

Security notes: the bootstrap code is never stored in plaintext, is not logged, and is compared in constant time. Pending accounts cannot log in because they are `pending`. Use a high-entropy code; the gate has no rate limiting yet. See the security notes below.

## Global account invitations

Workspace invitations grant account access. Super admins can assign projects to pending or active accounts through the [project assignment flow](docs/API.md#9-project-assignments). An active super admin calls `POST /api/invitations` with `{"email":"..."}`:

- The API generates a 32-byte random code (base64url), stores only its SHA-256 on a pending `users` row, sets `code_expires_at` to `INVITATION_TTL`, and returns `{code, link, email, expires_at}` once. The link is `FRONTEND_URL/join?code=...`.
- If the email is new, a pending user row is created. If it already has a pending `user` invitation, the code/expiry are renewed. An existing active/inactive account returns `409 email_exists`; an invalid email returns `400`; a non-super-admin request returns `403 forbidden`.
- The invited user calls `POST /api/register` with the matching email, name, password, and code. The service requires a pending `user` row, an unexpired/unused code, and a matching email; it activates the row (`status='active'`, `role='user'`, `code_used_at`) but does not start a session; log in afterward.
- Used, expired, or email-mismatched codes return the generic `403 setup_required`. A missing code returns `400`. There is no open registration path.
- There is no separate `invitations` table. Code state lives on the user row. The trade-off is that hard-deleting a user removes that row's code marker; deactivation keeps the row and used marker. Invitation codes are renewed by replacing the pending row's code/expiry, and a bootstrap row is closed by setting `code_used_at`.

The frontend exposes this at `/join?code=...` (`JoinPage.tsx`) and posts the code to `POST /api/register`.

## Standalone Docker deployment

For the full stack and browser onboarding, use the [workspace guide](../README.md). These commands run PostgreSQL and the API only. Use a trusted backend `.env` file because the scripts source it in Bash. Keep an existing file when upgrading.

```sh
cd sealr-backend
test -f .env || cp .env.example .env
# Set POSTGRES_PASSWORD, AUTO_MIGRATE=false and the initial SUPER_USER_CODE in .env.
./scripts/deploy.sh
```

The deploy script:

1. builds the API image,
2. starts PostgreSQL and waits for `pg_isready`,
3. runs `api migrate` in a one-off container (applying only pending migrations),
4. runs `docker compose up -d --remove-orphans` with `AUTO_MIGRATE=false`,
5. waits for the API to ensure super-user state and become ready.

After readiness, open the separately hosted frontend at `/join`. Enter the first admin code and account details, then sign in. Remove the code from the backend configuration and rerun the deploy script. For API-only setup, follow the [end-to-end sequence](docs/API.md#end-to-end-test-sequence). Registration returns HTTP 201 without a session. Only sign-in supplies the admin cookie needed to invite users.

Stop the services with `docker compose down`. Keep the database volume for subsequent deployments.

## Quick start with Go

Requires Go 1.27+ and a running PostgreSQL 16+ instance (the Docker Compose image uses 18).

```sh
cd sealr-backend
docker compose up -d db
export DATABASE_URL='postgres://sealr:change-me@localhost:5432/sealr?sslmode=disable'
export APP_ENV=development
export SUPER_USER_CODE='<a long random single-use code>'
export FRONTEND_URL='http://localhost:5173'
export INVITATION_TTL='168h'
go run ./cmd/api
```

By default the process runs pending migrations, verifies the schema, ensures the super-user/bootstrap state, and then starts. You can also run migrations explicitly:

```sh
go run ./cmd/api migrate
```

## API

All request bodies are JSON and capped at 1 MiB. Successful authentication endpoints return:

```json
{
  "user": {
    "name": "Ada Lovelace",
    "email": "ada@example.com"
  }
}
```

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/register` | no | Bootstrap the first super admin with `SUPER_USER_CODE` before one exists, or redeem a pending invitation after one exists. Always requires a non-empty `code`; missing code is `400`, invalid/used/expired/mismatched is `403`, existing email in the bootstrap path is `409`. Returns `201` with `{user}` and no session cookie; log in with `/api/session` afterward. |
| `POST` | `/api/invitations` | active super-admin session | Create/renew a pending invitation for an email; returns the plaintext code/link once. `403 forbidden` without a super-admin session; `409 email_exists` for an existing account. |
| `POST` | `/api/projects` | active super-admin session | Create a project from a required name; generate a unique slug and default to `active`. `400` invalid name; `403` non-super-admin. |
| `PATCH`/`PUT` | `/api/projects/{id}` | active super-admin session | Partially update `name`, `description` or `status` (`active`/`draft`/`archived`/`inactive`); renaming regenerates the slug, `PUT` is an alias. `400` invalid/no changes; `404` unknown id; `403` non-super-admin. |
| `GET` | `/api/projects` | active session (any role) | List a super admin's projects or a regular user's member projects with name/slug/status/timestamps and the actual `member_count`. `401` without a session. |
| `GET` | `/api/projects/{id}` | active super-admin session, or a member of the project | Return one project with name/slug/status/timestamps and the actual `member_count`. `403` for a regular user who is not a member; `404` for an unknown id. |
| `POST` | `/api/projects/{projectID}/members` | active super-admin session | Assign a pending or active workspace account by email, role, and permissions. Success returns `201`. |
| `GET` | `/api/projects/{projectID}/members` | active project member or super admin | List memberships with user email/name, role, and `view`/`update`/`add`/`delete`. `403` non-member; `404` unknown project. |
| `POST` | `/api/session` | no | Log in. Returns `200` and sets the session cookie. |
| `POST` | `/api/session/logout` | no (cookie optional) | Revoke the session and clear the cookie. Returns `200`. |
| `GET` | `/user/me` | yes | Return the current user through the authenticated `/user` group. Returns `401` without a valid session. |
| `GET` | `/api/session/me` | yes | Compatibility alias for `/user/me`. |
| `GET` | `/api/me/permissions` | yes | Return `can_create_projects`, `can_update_projects`, and `can_manage_members` for the session. All true for a super admin, all false for a regular user; `401` without a session. Does not expose the internal role in the user payload. |
| `GET` | `/healthz` | no | Liveness probe. |
| `GET` | `/readyz` | no | Readiness probe; checks PostgreSQL. Returns `503` on failure. |

Bootstrap example before any super admin exists:

```sh
curl -i -X POST http://localhost:8080/api/register \
  -H 'Content-Type: application/json' \
  -d '{"name":"Ada Lovelace","email":"ada@example.com","password":"correct-horse-battery","code":"<SUPER_USER_CODE>"}'
```

Sign in before calling authenticated endpoints. Use a private working directory and protect each cookie jar.

```sh
umask 077
curl -fsS -c cookies.txt -X POST http://localhost:8080/api/session \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery"}'

curl -s -b cookies.txt http://localhost:8080/user/me
```

Create a global invitation using the signed-in admin cookie.

```sh
curl -i -b cookies.txt -X POST http://localhost:8080/api/invitations \
  -H 'Content-Type: application/json' \
  -d '{"email":"grace@example.com"}'
```

Redeem the invitation with its returned code:

```sh
curl -i -X POST http://localhost:8080/api/register \
  -H 'Content-Type: application/json' \
  -d '{"name":"Grace Hopper","email":"grace@example.com","password":"another-safe-password","code":"<INVITATION_CODE>"}'
```

`/api/register` does not set a session cookie; use `/api/session` to log in.

Project management as a super admin (use the admin session cookie):

```sh
# Create a project; the API derives and stores a unique slug (for example project-one)
curl -i -b cookies.txt -X POST http://localhost:8080/api/projects \
  -H 'Content-Type: application/json' \
  -d '{"name":"Project One"}'

# List projects (any authenticated user); member_count reflects memberships
curl -s -b cookies.txt http://localhost:8080/api/projects

# Rename a project and set it inactive; the slug is regenerated
curl -i -b cookies.txt -X PATCH http://localhost:8080/api/projects/<PROJECT_ID> \
  -H 'Content-Type: application/json' \
  -d '{"name":"Renamed Project","status":"inactive"}'
```

Create/update require a super-admin session (`403` otherwise); list requires any valid session (`401` without one). Duplicate project names get a numeric slug suffix (`project-one-2`).

Assign a workspace account after inviting it. As a super admin, use its email and choose its role for each project.

```sh
curl -fsS -b cookies.txt -X POST "http://localhost:8080/api/projects/$PROJECT_ID/members"   -H 'Content-Type: application/json'   -d '{"email":"grace@example.com","role":"member","permissions":{"add":true}}'
```

Pending assignments become available after signup and sign-in. If the user already has an active account, the project appears on their next project-list request. See the [project assignment API](docs/API.md#9-project-assignments).

Errors use a consistent envelope:

```json
{"error":"invalid_credentials","message":"Email or password is incorrect."}
```

Common codes: `invalid_request` (400, including missing `code`), `invalid_credentials` (401), `unauthorized` (401), `setup_required` (403, invalid/used/expired/mismatched code), `email_exists` (409), `already_member` (409, user already a member or already assigned), `forbidden` (403, wrong origin, non-super-admin invitation or assignment), `not_ready` (503), `internal_error` (500). Login failures intentionally do not reveal whether an email exists. Code failures return the generic `setup_required` message.

Session cookie: `sealr_session`, `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=true`, `Path=/`.

### Frontend compatibility

The existing React frontend calls `POST /api/session` with `{ "email", "password" }` and reads `data.user.name` / `data.user.email`. That contract is preserved. The frontend's Vite config proxies `/api` to `http://localhost:8080` (override with `VITE_API_PROXY_TARGET`), so the login page works out of the box on one origin. The `/join?code=...` route renders the invitation signup page and posts the code to `/api/register`; workspace signup activates any project assignments tied to the account. The frontend returns to `/login` for the user to sign in. In production, serve the static build and proxy `/api/` under one HTTPS origin. See the [frontend guide](../sealr-frontend/README.md).

## Architecture

```
sealr-backend/
├── cmd/api/main.go                 # entrypoint: config, DB, migrations, super-user/invite wiring, HTTP server, graceful shutdown
├── internal/
│   ├── app/application.go          # composition root: wires storage, hasher, auth, signup, super-user, invite, project
│   ├── config/                     # environment parsing (DATABASE_URL / DATABASE_URL_FILE, SUPER_USER_CODE, FRONTEND_URL, INVITATION_TTL), validation
│   ├── database/                   # PostgreSQL pool, embedded migration runner, ledger, SQL
│   ├── redact/                     # DSN password redaction for logs/CLI output
│   ├── storage/                    # PostgreSQL bundle: repos, super-user store, ping, migrate/verify, schema report
│   ├── logging/                    # slog JSON/text logger
│   ├── modules/
│   │   ├── user/                   # account domain, roles/status, validation, repository port
│   │   │   └── repositories/      # user PostgreSQL repository implementation
│   │   ├── auth/                   # credentials, sessions, register/login/logout use cases
│   │   │   ├── password.go         # bcrypt hasher port + implementation
│   │   │   └── repositories/      # session PostgreSQL repository implementation
│   │   ├── signup/                  # bootstrap vs invitation routing, gate check, no auto-login (login required)
│   │   ├── superuser/              # one-time bootstrap policy/store port
│   │   │   ├── repositories/       # pending bootstrap user/code repository implementation
│   │   └── invite/                  # invitation creation/redemption, hashing, expiry, email match
│   │   ├── project/                   # project domain, slug generation, create/update/list service
│   │   │   └── repositories/          # project PostgreSQL repository implementation
│   └── transport/httpapi/          # routing, middleware, DTOs, handlers
├── migrations/ (embedded)          # timestamped SQL migrations
├── scripts/                        # ledger-aware migration and deploy scripts
├── Dockerfile
└── docker-compose.yml
```

Boundaries:

- Modules own their domain rules, ports, and repository implementations. They must not import the transport layer or another module's PostgreSQL repository implementation. `auth` and `superuser` may depend on the `user` shared kernel for domain types/errors/validation; `user` must not depend on them. `internal/storage` is the composition seam and may wire repositories; `app`, transport, and `cmd` must not import repository implementations directly.
- `internal/app` depends on `storage.Bundle`, not on pgx or repository implementations; it is the composition root for the current modules.
- `internal/transport/httpapi` parses requests, maps errors to status codes, sets cookies/headers, and writes JSON. It contains no business rules.
- `internal/storage` is the PostgreSQL composition seam. Replacing the connection means opening/validating a new bundle (deploy-time); an in-place runtime swap is not implemented yet.
- `internal/database` contains the PostgreSQL pool, embedded migration runner, and ledger. Module SQL lives with the module repository implementation.
- `internal/modules/superuser` owns the one-time bootstrap policy and pending-account rules; its PostgreSQL repository implementation writes the `users` row inside its redemption transaction so pending-account/code changes stay atomic. `internal/app` wires it, and `cmd/api` calls `Ensure` before accepting traffic.
- `internal/modules/signup` handles registration. It delegates to bootstrap before a super admin exists and to workspace invitation redemption afterward. Registration returns the user without a session.
- `internal/modules/invite` creates/renews pending invitations and redeems them; it hashes codes, applies expiry/email checks, and returns the plaintext code/link only on creation. `internal/app` wires it into the invitation handler and the signup use case.
- `internal/modules/project` owns project validation, slug derivation, create/update/list, assignment of workspace users to projects, and member listing. `internal/storage` wires its PostgreSQL repositories and `internal/app` composes the service. Project assignments use a per-project role and permissions.
- RDBMS support is PostgreSQL only. Dependencies point inward: transport → app → storage/modules → repository ports; repository implementations implement ports.

### Modularity

- `user` is the shared kernel: `auth` and `superuser` use its domain types/errors/validation, but neither imports the other, and `user` imports no modules. `invite` also depends on `user`.
- `internal/storage` wires the PostgreSQL repository implementations and exposes the bundle; `internal/app` composes services from that bundle, and `cmd/api` owns the process/CLI. Neither app nor transport imports repository implementations directly.
- The `superuser` PostgreSQL repository implementation intentionally writes the `users` row inside its redemption transaction so the pending account and code consumption stay atomic. That SQL stays in the adapter.
- HTTP routes are registered in labeled sections within `router.go` (system/health, auth/session, registration/bootstrap/invitation gate, global invitation creation, project create/update/list, project assignments and rosters, and the `/user` group; `/another` is shown in `TestRouterGroups` as a second prefix for future routes, and `/api/session/me` is kept as a compatibility alias).
- `go test ./internal/architecture` enforces these boundaries; it fails on repository implementation imports outside `internal/storage`, module-to-module imports outside the shared kernel, or infrastructure imports of downstream layers.

Request lifecycle: decode and size-limit → CSRF/origin check for unsafe methods → read the gate/registration use case → map sentinel errors to HTTP responses → log method, path, status, duration, and request ID (never bodies, cookies, or credentials).

Session lifecycle: login verifies the password (or verifies a dummy hash for unknown emails to reduce timing signals), creates a 256-bit token, stores only its SHA-256 digest with an expiry, and sets the cookie. Protected routes hash the cookie value, load the unexpired session, load the user, check the account is still active, and return `401` otherwise; deactivating a user revokes existing sessions. Logout deletes the session and clears the cookie.

## Migrations and deployment

Migration files are embedded and named `<YYYYMMDDHHMMSS>_description.sql`, for example `20261225172000_initial_schema.sql`.

The runner:

1. takes a transaction-scoped PostgreSQL advisory lock,
2. creates/reads `schema_migrations (version, checksum, applied_at)`,
3. applies every pending migration in one transaction and records its filename and SHA-256 checksum,
4. refuses to start if an applied migration's checksum differs from the file on disk.

Consequences: re-running migrations is safe, only new files execute, and editing an applied migration is a hard error instead of silent drift. Add a new timestamped file; never edit an applied one.

The current schema is one consolidated baseline, `20261225172000_initial_schema.sql`, which creates the final `users`/`sessions` tables, indexes, and checks, plus the append-only `20261225183000_projects.sql` migration that creates `projects` and `20261225190000_project_memberships.sql` that creates `project_members`/`project_invitations`. The `20261227130000_project_details.sql` migration adds a description and expands project statuses. The `20261228120000_project_secrets.sql` migration adds environments, grants, and encrypted secret storage. The workspace-invitations migration archives old project invitation rows while preserving joined memberships. Existing workspace links still work. Reissue outstanding project-specific invitations and assign their projects separately. Deploy the matching frontend and backend together. The historical seven-file set and the old `super_user_codes`/`invitations` schema were removed; only these new migrations remain. Existing databases built from the old ledger must be rebuilt or handled separately; this baseline is for fresh installs.

`scripts/migrate.sh` builds the API, waits for PostgreSQL, and runs the migration command in a one-off container. `scripts/deploy.sh` runs that, then reconciles the stack and waits for `/readyz`. For multiple replicas, keep `AUTO_MIGRATE=false` and run the migration step as a separate pre-deploy job so replicas do not race (the advisory lock still serializes them).

Production checklist:

- Serve over HTTPS and set `APP_ENV=production`, `COOKIE_SECURE=true`, and exact `ALLOWED_ORIGINS`.
- Set a strong `SUPER_USER_CODE` in a secret manager before the first deployment; rotate/remove it after the first super admin is created. The code is single-use and the gate closes once a super admin exists.
- Keep the frontend URL (`FRONTEND_URL`) public and set `INVITATION_TTL` to the desired invitation lifetime. Super admins issue workspace invitations and assign project roles. The plaintext link is returned in the response and there is no email delivery yet.
- Use a strong `POSTGRES_PASSWORD`/secret manager; the compose default is for local use only.
- Set `AUTO_MIGRATE=false` and run `./scripts/deploy.sh` (or an equivalent migration job) before rolling out new API replicas.
- Back up PostgreSQL before migrations; test restores before deployment. The migration runner uses one transaction for pending files.
- Keep the API image pinned by digest/tag in real deployments.
- Rate limiting and account lockout remain future work.

### Target any PostgreSQL database

The backend reads one `DATABASE_URL`, so it works with any PostgreSQL database that exists and is reachable from the API container. The deploy/migrate scripts honor the same variable:

```sh
DATABASE_URL='postgres://user:pass@db-host:5432/any_db?sslmode=require' ./scripts/migrate.sh
```

- The target database must exist; the script fails fast with a clear error if it does not.
- Inside containers, `localhost`/`127.0.0.1` is the container itself. `scripts/migrate.sh` rewrites loopback hosts to the Compose `db` service for the one-off migration container, and `scripts/deploy.sh` does the same for the long-running API. For external databases, use a hostname reachable from the Compose network. The scripts log when they perform this rewrite.
- `docker-compose.yml` passes through an optional `DATABASE_URL`, so the stack can also run against an external database by setting it in `.env` or the environment. The `db` service remains available for local defaults.
- The migration ledger is per database: each database records its own applied versions and checksums.

### Replacing the database/connection (staged)

The backend is PostgreSQL-only, so "any database" means any existing PostgreSQL target. The storage bundle lets you open and validate a replacement connection independently. Replacement is deploy-time (a new bundle/process), not an in-place runtime swap, and data migration between databases is not automated.

1. Back up the current database, for example:
   `docker compose exec -T db pg_dump -U sealr -d sealr -Fc > backup.dump`
2. Prepare/verify the target with `DATABASE_URL='postgres://user:pass@host:5432/other_db?sslmode=require' ./scripts/migrate.sh` (applies pending migrations, then verifies the schema/ledger), or with the CLI: `./bin/api migrate --database-url '...'` / `./bin/api verify --database-url '...'`.
3. Cut over by setting the new `DATABASE_URL` (or `DATABASE_URL_FILE`/secret) in the deployment and running `./scripts/deploy.sh`; it migrates/verifies, recreates the API, and waits for `/readyz`. For the Compose PostgreSQL, use `db` as the host inside containers; the scripts rewrite localhost→db.
4. Smoke-test `/healthz`, `/readyz`, bootstrap/invitation/register/login/logout. Persist the new DSN in the deployment config/secret—an environment override used for one rollout does not automatically persist.
5. Rollback: keep the old DB/connection and redeploy with it; if the target was modified and you need the old data, restore the backup. Sessions are stored per database, so existing sessions in the old DB are not valid in the new one unless sessions/data are migrated; users may need to log in again.

`make test-integration` runs the idempotence and schema/invitation/app tests against a reachable PostgreSQL instance (default `postgres://sealr:sealr@localhost:5432/sealr?sslmode=disable`). Use a disposable/test database in shared environments: the super user test resets super-admin/super user rows for isolation. It applies migrations, records the ledger, runs migrations again, fails if any already-applied migration is re-executed, and checks the live schema for the user columns (`password`, `code`, `status`, `role`, `code_expires_at`, `code_used_at`), the absence of `super_user_codes` and a separate `invitations` table, the unique email index, and a full bootstrap → super-admin → invitation → redemption → reuse/403 flow.

## Development commands

```sh
make lint       # gofmt check + go vet
make test       # go test ./...
make test-integration # migration idempotence and super-user/invitation flow against PostgreSQL
make build      # build bin/api
make build-cli  # build bin/sealr for project secret operations
make run        # run with go run (set DATABASE_URL and SUPER_USER_CODE)
make migrate    # run pending migrations via Docker (honors DATABASE_URL)
make deploy     # migrate, up, wait for readiness
```

Inspect the live schema and effective config (DSN password redacted; `super_user_code_set` only):

```sh
./bin/api schema           # columns, defaults, indexes for users/sessions/schema_migrations
./bin/api schema --database-url 'postgres://...'
./bin/api config           # non-secret settings + redacted DATABASE_URL + super_user_code_set
./bin/api verify --database-url 'postgres://...'   # no migration
```

`--database-url` also works with `migrate`/`verify`/`schema`; prefer `DATABASE_URL`, `DATABASE_URL_FILE`, or a secret manager in production because process arguments can be visible. Run `make lint` and `make test` before changing code. Integration verification uses Docker Compose + curl (the repository has no external test-service dependency).

## Configure secret storage

Generate the deployment encryption key with `openssl rand -base64 32`. For local Compose, put it in the root `.env` for the full stack or `sealr-backend/.env` for the standalone stack. In production, mount a key file readable by the API service account and set `SECRET_ENCRYPTION_KEY_FILE` to its container path. Alternatively, inject `SECRET_ENCRYPTION_KEY` through your deployment secret manager. Keep the key out of version control, database backups, logs, and client configuration.

Use the same key for every API replica and keep a separate, protected backup of it. Startup checks the configured key against the database and rejects a mismatch. On the first upgrade that adds the check, startup authenticates existing ciphertext before recording the check. Losing the key makes existing values unreadable. Rotation and re-encryption require a separate migration. With no key configured, secret writes and value reads return HTTP 503. `api config` reports whether the key is set.

Expose the API over HTTPS and disable request and response body logging on the proxy. The API process decrypts authorized reads and therefore needs access to the deployment key.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_ENV` | `development` | `development`, `production`, or `test`. |
| `SERVER_ADDR` | `:8080` | HTTP listen address. |
| `DATABASE_URL` | required if no file | PostgreSQL DSN. Environment wins over `DATABASE_URL_FILE`. |
| `DATABASE_URL_FILE` | — | Fallback DSN file (for secrets mounts); trimmed. |
| `SUPER_USER_CODE` | empty | Single-use first-super-admin bootstrap code. Required to open signup before a super admin exists; after that, invitation codes are used. Shown only as set/not-set by `api config`. Trimmed of surrounding whitespace. |
| `FRONTEND_URL` | `http://localhost:5173` | Base URL for invitation links (`/join?code=...`). Set to the public frontend origin in production. |
| `SECRET_ENCRYPTION_KEY` | unset | Base64-encoded 32-byte key. Takes precedence over the file. |
| `SECRET_ENCRYPTION_KEY_FILE` | unset | Path to a mounted file holding the same base64 key. |
| `INVITATION_TTL` | `168h` | Default invitation lifetime; must be positive. |
| `COOKIE_SECURE` | `true` in production, else `false` | Set `Secure` on the session cookie. |
| `SESSION_TTL` | `168h` | Session lifetime; minimum 1m. |
| `ALLOWED_ORIGINS` | `http://localhost:5173,http://localhost:8080` | CORS and unsafe-request origin allowlist. |
| `BCRYPT_COST` | `12` | Bcrypt cost (4–16). |
| `AUTO_MIGRATE` | `true` | Apply pending migrations on startup. Use `false` with the deploy script/replicas. |
| `LOG_LEVEL` | `info` | debug, info, warn, error. |
| `LOG_FORMAT` | `text` | `text` or `json`. |
| `SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown budget. |

Compose also reads `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`, `POSTGRES_SSLMODE`, and `API_PORT`.

## Layout and data model

- `users`: UUID primary key; normalized lowercase email with a unique expression index; name; `password` holding a bcrypt hash; `code` holding the SHA-256 hex of the invitation/bootstrap code (never plaintext), unique through `users_code_key`; `status` (`pending`, `active`, or `inactive`; `active` is the default and the only status that authenticates; `pending` is the invitation/bootstrap pre-signup state and `inactive` is reserved for general users later; the consolidated baseline normalizes legacy `disabled`/`invited` rows to `inactive`); `role` (`user` or `super_admin`); `code_expires_at` (invitation expiry, NULL for bootstrap/active accounts without an invitation expiry); `code_used_at` (set on redemption/activation, NULL while pending); timestamps. The bootstrap account is a pending row with a placeholder email and empty name/password until the code is redeemed; invitations are pending `user` rows until redeemed.
- There is no `super_user_codes` or `invitations` table. Code state lives on `users`. The bootstrap code is hashed and consumed on activation; invitation codes are hashed, single-use, and consumed on redemption. The bootstrap row is closed by setting `code_used_at` when a super admin exists. Trade-off: hard-deleting a user removes that row's code marker, so a deleted account cannot prove its old code was used; deactivation keeps the row and used marker.
- `sessions`: SHA-256 token digest primary key, user foreign key with cascade delete, creation/expiry timestamps, indexed for lookup and cleanup.

No plaintext passwords, raw session tokens, or invitation/bootstrap plaintext codes are persisted. Codes are stored only as SHA-256 hashes and looked up by hash; the bootstrap code is compared through the pending user row. Never log plaintext codes or passwords. The consolidated baseline creates the final schema; the old `super_user_codes`/separate `invitations` tables and historical renames are not present. Never edit applied migrations—add new timestamped files.

## Password recovery and updates

From **Forgot password?**, an active workspace member can reset their password once with their email and original invitation code before that code expires. Share and store invitation links as credentials during that window. Password resets end all sessions. In the signed-in account menu, **Update password** requires the current password, signs out other sessions and invalidates outstanding recovery codes. **Sign out** ends the current session.

For an expired, lost, or previously used recovery code, or for the bootstrap administrator, the deployment operator can verify the account owner's identity and issue a replacement. Run this from the Compose directory that hosts the account.

```sh
docker compose exec -T api /usr/local/bin/api password-recovery-code --email user@example.com
```

The command prints a one-time code to its caller. Share it privately with the account owner. It expires after 30 minutes and replaces any previously issued operator code. See the [API reference](docs/API.md#password-recovery-and-updates).
