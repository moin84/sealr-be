# Sealr API Reference

Complete reference for the Sealr Go backend. All endpoints use JSON and are served by the API process. The default base URL is `http://localhost:8080` (`SERVER_ADDR`, or Compose `API_PORT`).

Set `BASE_URL` before running the examples below, or replace `$BASE_URL` with your actual URL:

```bash
export BASE_URL="http://localhost:8080"
```

For deployment, project roles and the browser onboarding flow, see the [workspace guide](../../README.md). Use a private directory for cookie jars. Avoid shell tracing and keep tokens, cookie values and invitation URLs out of logs.

## At a glance

| # | Method | Path | Auth | Success | Notes |
|---|--------|------|------|---------|-------|
| 1 | `GET` | `/healthz` | none | `200` | Liveness probe; does not check the database. |
| 2 | `GET` | `/readyz` | none | `200` | Readiness probe; checks PostgreSQL. `503` when unavailable. |
| 3 | `POST` | `/api/register` | none | `201` | Creates/activates a user but does not start a session; log in with `POST /api/session` afterward. The dedicated `POST /api/project-invitations/redeem` starts a session. Always requires a non-empty `code`: bootstrap before a super admin, invitation after. Missing code `400`; invalid/used/expired/mismatched `403`; existing email `409`. |
| 4 | `POST` | `/api/session` | none | `200` | Login; starts a session. |
| 5 | `POST` | `/api/session/logout` | optional cookie | `200` | Revokes the session and clears the cookie; idempotent. |
| 6 | `GET` | `/user/me` | session cookie | `200` | Current authenticated user. |
| 7 | `GET` | `/api/session/me` | session cookie | `200` | Compatibility alias for `GET /user/me`. |
| 8 | `POST` | `/api/invitations` | active super-admin session | `201` | Creates/renews a pending invitation; returns the plaintext code/link once. `403 forbidden` without a super-admin session; `409 email_exists` for an existing account. |
| 9 | `POST` | `/api/projects` | active super-admin session | `201` | Creates a project from a required name; generates a unique slug and defaults to `active`. `400` for a blank/oversized name; `403` without a super-admin session. |
| 10 | `PATCH`/`PUT` | `/api/projects/{id}` | active super-admin session | `200` | Partially updates `name`, `description` or `status` (`active`/`draft`/`archived`/`inactive`); renaming regenerates the slug, `PUT` is an alias. `400` for invalid/empty fields or no changes; `404` for an unknown id; `403` without a super-admin session. |
| 11 | `GET` | `/api/projects` | active session (any role) | `200` | Lists a super admin's projects or a regular user's member projects with id/name/slug/status/created_at/updated_at and the actual `member_count`. `401` without a session. |
| 12 | `GET` | `/api/projects/{id}` | active super-admin session, or a member of the project | `200` | Returns one project with `member_count`. `403` for a regular user who is not a member; `404` for an unknown id. |
| 13 | `POST` | `/api/projects/{projectID}/invitations` | active super-admin or project-admin session of the project | `201` | Creates/renews a project invitation and returns the plaintext code/link once. Super admins may invite only `project_admin`; project admins may invite only `member` with `view`/`update`/`add`/`delete` (`view` forced true). `400` invalid role/expiry/permissions; `403` forbidden; `404` unknown project; `409 already_member`/`email_exists`. |
| 14 | `POST` | `/api/project-invitations/redeem` | none (code + email; password for existing accounts) | `200` | Redeems a single-use project invitation, creating the user when new or verifying the password for an existing account, adds the membership, and starts a session. `400` invalid/expired/used/mismatched code; `401` invalid credentials; `409 already_member`. |
| 15 | `GET` | `/api/projects/{projectID}/members` | active project member or super admin | `200` | Lists memberships with user email/name, role, and `view`/`update`/`add`/`delete` permissions. `403` non-member; `404` unknown project. |
| 16 | `GET` | `/api/me/permissions` | active session | `200` | Returns project creation, editing and project-admin invitation capabilities. |

The API uses `PATCH` for partial project updates (with `PUT` as an alias); there are no `DELETE` routes. The API exposes email/password registration/login, logout, current user, health/readiness probes, super-admin invitation creation, project creation/update/list, project-scoped invitations and redemption (super admins invite project admins; project admins invite members with chosen permissions), and project membership listings. Normal signup is closed: `POST /api/register` always requires a non-empty `code` and accepts a bootstrap code, a global invitation code, or a project invitation code. There is no password reset, email verification/sending, account-lockout, or rate-limiting endpoint.

## Authentication and sessions

Authentication uses an `HttpOnly` session cookie named `sealr_session`; there is no bearer token or `Authorization` header.

- `POST /api/session` and `POST /api/project-invitations/redeem` set the cookie. A successful `POST /api/register` does not; log in afterward.
- Send the cookie back on `/user/me` or `/api/session/me`, for example with `Cookie: sealr_session=<token>`. Browsers and Postman's cookie jar handle this automatically.
- Cookie attributes: `Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure` when `COOKIE_SECURE=true`. The default is `false` in development and `true` in production. `Max-Age`/`Expires` come from `SESSION_TTL` (default `168h`, minimum `1m`).
- Session tokens are 256-bit random values; only their SHA-256 digests are stored server-side. Only `active` accounts can authenticate; pending and inactive accounts cannot. Deactivating a user revokes existing sessions.
- `POST /api/session/logout` deletes the server-side session when a valid token is present and clears the cookie. It is idempotent and always returns `200`.

For plain HTTP on localhost, keep `COOKIE_SECURE=false`; browsers do not return `Secure` cookies over `http://`. In production, serve over HTTPS with `COOKIE_SECURE=true`.

## Common request and response behavior

### Request headers

- Send `Content-Type: application/json` for request bodies.
- Request bodies are capped at 1 MiB.
- Requests may include `X-Request-ID`; the response echoes it. Otherwise the server generates one.

### Response headers

Every response includes `Content-Type: application/json; charset=utf-8` for JSON bodies, `Cache-Control: no-store`, `X-Request-ID`, and security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`).

### CORS and origin checks

Unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) are rejected with `403 forbidden` when the request's `Origin` (or `Referer`) is not in `ALLOWED_ORIGINS`. If no `Origin`/`Referer` is present, the request is allowed. Defaults:

```
ALLOWED_ORIGINS=http://localhost:5173,http://localhost:8080
```

Add your front-end or Postman origin if it is not listed. `OPTIONS` preflight requests return `204` with CORS headers for allowed origins; the advertised methods are `GET, POST, PUT, PATCH, DELETE, OPTIONS` and allowed request headers are `Content-Type, X-Request-ID`. (Only the routes above actually exist.)

### Error envelope

Errors use a consistent JSON object:

```json
{
  "error": "invalid_credentials",
  "message": "Email or password is incorrect."
}
```

| Status | `error` | Meaning |
|--------|---------|---------|
| `400` | `invalid_request` | Malformed JSON, missing/invalid fields, or a password over 72 bytes. |
| `401` | `invalid_credentials` | Login or project-invitation redemption failed (wrong password/inactive account). Generic; does not reveal whether the email exists. |
| `401` | `unauthorized` | Missing, invalid, or expired session on a protected route. |
| `403` | `setup_required` | Signup is closed or the super-user code is missing, invalid, or used. |
| `403` | `forbidden` | Not authorized for the action (including a non-member/non-super-admin project invitation) or request origin not allowed. |
| `404` | `not_found` | Unknown project id on project routes. |
| `409` | `email_exists` | The email is already registered or is a pending/inactive account. |
| `409` | `already_member` | The user is already a member of the project or the invitation was already redeemed. |
| `503` | `not_ready` | Readiness check failed (database unavailable). |
| `500` | `internal_error` | Unexpected server error. |

### Validation rules

- `name`: required; trimmed; 1–100 characters. Errors: `name is required`, `name must be at most 100 characters`.
- `email`: required; trimmed and lowercased; valid address; at most 254 characters. Errors: `email is required`, `email must be at most 254 characters`, `email is invalid`.
- `password`: required; 8–72 bytes at registration (the bcrypt limit). Errors: `password must be at least 8 characters`, `password must be at most 72 bytes`. Login only rejects empty passwords and passwords longer than 72 bytes.
- `projects.name`: required for creation; trimmed; 1–100 characters. Errors: `name is required`, `name must be at most 100 characters`.
- `projects.status` defaults to `active` on creation. Valid labels are `active`, `draft`, `archived` and `inactive`. Status does not change membership or access.
- Renaming a project (supplying `name`) regenerates its slug using the same rules and collision suffixes; supplying only `status` keeps the current slug. The slug is not a request field.
- A project update must include at least one of `name` or `status`; otherwise the error is `name or status is required`.
- `invitations.role`: `project_admin` (or the `admin` alias) or `member`. Super admins may invite only project admins; project admins may invite only members. An out-of-role invitation returns `403 forbidden`; an unknown role returns `400 invalid_request` with `role must be project_admin or member`.
- `invitations.permissions`: optional object with `view`, `update`, `add`, and `delete` booleans. Members always receive `view: true`; `update`/`add`/`delete` come from the request (missing booleans default false). Project admins receive all four. Invalid JSON types produce `400 invalid_request`.
- Project invitations are single-use, email-bound, and expire after `INVITATION_TTL` (default `168h`). Redeeming requires the matching email and, for an existing account, that account's password; a new account requires `name` and `password`. Reuse, expiry, email mismatch, and unknown codes return `400 invalid_request`; an already-member redemption returns `409 already_member`.
- A user may have memberships in many projects (including project admin in multiple projects), and multiple project admins per project are allowed. Membership is per project and is not the global `users.role` (which remains `user` or `super_admin`).
- Emails are normalized to lowercase before storage and lookup; duplicates are rejected with `409`.

### Useful configuration for local testing

| Variable | Default | Notes |
|----------|---------|-------|
| `DATABASE_URL` | required | PostgreSQL connection string. |
| `SUPER_USER_CODE` | empty | Single-use first-super-admin bootstrap code. Required to open signup before a super admin exists; after that, invitation codes are used. Shown only as set/not-set by `api config`. Trimmed of surrounding whitespace. |
| `FRONTEND_URL` | `http://localhost:5173` | Base URL for invitation links (`/join?code=...`). Set to the public frontend origin in production. |
| `INVITATION_TTL` | `168h` | Default invitation lifetime; must be positive. |
| `APP_ENV` | `development` | `production` enables `COOKIE_SECURE=true` by default. |
| `COOKIE_SECURE` | `false` in development, `true` in production | Sets the `Secure` cookie flag. |
| `ALLOWED_ORIGINS` | `http://localhost:5173,http://localhost:8080` | CORS and unsafe-request origin allowlist. |
| `SESSION_TTL` | `168h` | Session lifetime; minimum `1m`. |
| `AUTO_MIGRATE` | `true` | Apply pending migrations on startup. |

If no super admin exists and `SUPER_USER_CODE` is unset, the API still starts in development but `/api/register` returns `400 invalid_request` for a missing code and `403 setup_required` for a supplied code that is not configured. In production with no super admin and no code, startup fails.

## 1. `GET /healthz`

**Auth:** none  
**Request body:** none

```bash
curl -i "$BASE_URL/healthz"
```

**Response `200 OK`**

```json
{"status":"ok"}
```

Liveness probe only; it does not verify the database.

## 2. `GET /readyz`

**Auth:** none  
**Request body:** none

```bash
curl -i "$BASE_URL/readyz"
```

**Response `200 OK`**

```json
{"status":"ok"}
```

**Response `503 Service Unavailable`** when PostgreSQL is unreachable (2-second timeout):

```json
{"error":"not_ready","message":"Database is not available."}
```

Used by deployments and container health checks.

### Session capabilities

`GET /api/me/permissions` requires an active session and returns the frontend's management capabilities without exposing the internal `users.role` value:

```json
{
  "can_create_projects": true,
  "can_update_projects": true,
  "can_invite_project_admins": true
}
```

A super admin receives `true` for all three; a regular user receives `false` for all three. The frontend uses `can_create_projects`/`can_update_projects` to show project creation/editing and `can_invite_project_admins` to show project-admin invitations; project-admin member invitations are derived from the current user's membership in `GET /api/projects/{id}/members`. Missing/invalid sessions return `401`.

## 3. `POST /api/register`

**Auth:** none. The endpoint always requires a non-empty `code`. Before a super admin exists the code must be the bootstrap code; after that it must redeem a pending invitation. Missing code is `400`; invalid/used/expired/email-mismatched code is `403`; an existing email is `409` (bootstrap) or `403` (invitation with a different email).

### Request body

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `name` | string | yes | 1–100 characters after trimming. |
| `email` | string | yes | Valid email, at most 254 characters; normalized to lowercase. |
| `password` | string | yes | 8–72 bytes. |
| `code` | string | yes | Non-empty bootstrap or invitation code. Required on every signup. |

### Create the first super admin (before any super admin exists)

```bash
curl -i -X POST "$BASE_URL/api/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Ada Lovelace",
    "email": "ada@example.com",
    "password": "correct-horse-battery",
    "code": "YOUR_SUPER_USER_CODE"
  }'
```

**Response `201 Created`** with the JSON body and no `Set-Cookie` header (log in with `POST /api/session` afterward):

```json
{"user":{"name":"Ada Lovelace","email":"ada@example.com"}}
```

This activates the pending super-user account, sets it to `super_admin`, and consumes the code (`code_used_at`), but does not start a session. The public response contains only `name` and `email`; internal `role` and `status` are not exposed. Log in with `POST /api/session` afterward.

### Redeem an invitation (after a super admin exists)

Create the invitation with `POST /api/invitations` while authenticated as a super admin, then use the returned `code` (or copy the `/join?code=...` link) here:

```bash
curl -i -X POST "$BASE_URL/api/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Grace Hopper",
    "email": "grace@example.com",
    "password": "another-safe-password",
    "code": "<INVITATION_CODE>"
  }'
```

**Response `201 Created`** with the JSON body and no `Set-Cookie` header (log in with `POST /api/session` afterward):

```json
{"user":{"name":"Grace Hopper","email":"grace@example.com"}}
```

The email must match the invitation's email. The pending user is activated as a normal `user`, `code_used_at` is set, but no session is started; log in with `POST /api/session` afterward. The dedicated `POST /api/project-invitations/redeem` starts a session. The code is single-use; reusing it returns `403`.

### Missing code

```bash
curl -i -X POST "$BASE_URL/api/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Test User",
    "email": "test@example.com",
    "password": "password123"
  }'
```

**Response `400 Bad Request`**

```json
{"error":"invalid_request","message":"code is required"}
```

### Invalid, expired, used, or mismatched code

```bash
curl -i -X POST "$BASE_URL/api/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Test User",
    "email": "test@example.com",
    "password": "password123",
    "code": "NOT_A_VALID_CODE"
  }'
```

**Response `403 Forbidden`**

```json
{"error":"setup_required","message":"Signup is invalid, expired, or requires a valid invitation code."}
```

The same generic response is returned for a bootstrap code after a super admin exists and for a code whose email does not match the pending invitation.

### Existing email

Bootstrap with an email that already exists:

```bash
curl -i -X POST "$BASE_URL/api/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Ada Again",
    "email": "ada@example.com",
    "password": "another-password",
    "code": "YOUR_SUPER_USER_CODE"
  }'
```

**Response `409 Conflict`**

```json
{"error":"email_exists","message":"An account with this email already exists."}
```

An invitation code whose `email` does not match the supplied email returns `403`, not `409`.

### Errors for this endpoint

| Status | `error` | Example message |
|--------|--------|-----------------|
| `400` | `invalid_request` | `code is required`, `name is required`, `email is invalid`, `password must be at least 8 characters`, etc. |
| `403` | `setup_required` | `Signup is invalid, expired, or requires a valid invitation code.` |
| `409` | `email_exists` | `An account with this email already exists.` (bootstrap path) |
| `500` | `internal_error` | `An unexpected error occurred.` |

Successful registration does not set a session cookie; call `POST /api/session` to log in. The dedicated `POST /api/project-invitations/redeem` sets a cookie.

## 3b. `POST /api/invitations`

**Auth:** active super-admin session cookie. Request body:

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `email` | string | yes | Valid email, at most 254 characters; normalized to lowercase. |

Creates or renews a pending invitation for that email. The response returns the plaintext code and link once; the database stores only the SHA-256 hash.

```bash
curl -sS -b cookies.txt -X POST "$BASE_URL/api/invitations" \
  -H 'Content-Type: application/json' \
  -d '{"email":"grace@example.com"}'
```

**Response `201 Created`:**

```json
{
  "code": "<plaintext invitation code>",
  "link": "http://localhost:5173/join?code=<plaintext invitation code>",
  "email": "grace@example.com",
  "expires_at": "2026-01-08T00:00:00Z"
}
```

- The code is 32 random bytes encoded as base64url; only its SHA-256 hex is stored.
- If the email has a pending `user` invitation, the invitation is renewed with a new code and expiry. If the email belongs to an active/inactive account or another pending role, the request returns `409 email_exists`.
- The link uses `FRONTEND_URL` plus `/join?code=...`; the expiry is `INVITATION_TTL` from creation time.
- Without a valid super-admin session the response is `403 forbidden`; an invalid email is `400 invalid_request`.

### Errors for this endpoint

| Status | `error` | Example message |
|--------|--------|-----------------|
| `400` | `invalid_request` | `email is required`, `email is invalid`, etc. |
| `403` | `forbidden` | `A super-admin session is required.` |
| `409` | `email_exists` | `An account with this email already exists.` |
| `500` | `internal_error` | `An unexpected error occurred.` |

## 4. `POST /api/session`

**Auth:** none  
**Request body:**

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `email` | string | yes | Non-empty; normalized to lowercase. |
| `password` | string | yes | Non-empty; at most 72 bytes. |

### Successful login

```bash
curl -fsS -c cookies.txt -X POST "$BASE_URL/api/session" \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "ada@example.com",
    "password": "correct-horse-battery"
  }'
```

**Response `200 OK`** with `Set-Cookie: sealr_session=<token>; Path=/; HttpOnly; SameSite=Lax`:

```json
{"user":{"name":"Ada Lovelace","email":"ada@example.com"}}
```

### Wrong password or unknown email

```bash
curl -i -X POST "$BASE_URL/api/session" \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "ada@example.com",
    "password": "wrong-password"
  }'
```

**Response `401 Unauthorized`**

```json
{"error":"invalid_credentials","message":"Email or password is incorrect."}
```

Missing/empty fields return `400`:

```json
{"error":"invalid_request","message":"Email and password are required."}
```

A password longer than 72 bytes returns `400` with `Password is too long.`

## 5. `POST /api/session/logout`

**Auth:** optional cookie (the endpoint does not require a valid session)

```bash
curl -i -b cookies.txt -X POST "$BASE_URL/api/session/logout"
```

**Response `200 OK`**, with the session cookie cleared:

```json
{"status":"logged_out"}
```

Logout always returns `200`, even when no cookie is sent or the token is already invalid/expired. When a valid session cookie is present, the session is deleted server-side. After logout, using the old cookie on `/user/me` returns `401`.

## 6. `GET /user/me`

**Auth:** required (`sealr_session` cookie)

```bash
curl -s -b cookies.txt "$BASE_URL/user/me"
```

**Response `200 OK`**

```json
{"user":{"name":"Ada Lovelace","email":"ada@example.com"}}
```

**Response `401 Unauthorized`** when the cookie is missing, invalid, or expired:

```json
{"error":"unauthorized","message":"Authentication required."}
```

## 7. `GET /api/session/me`

Compatibility alias for `GET /user/me`; identical auth, request, and response.

```bash
curl -s -b cookies.txt "$BASE_URL/api/session/me"
```

**Response `200 OK`**

```json
{"user":{"name":"Ada Lovelace","email":"ada@example.com"}}
```

**Response `401 Unauthorized`**

```json
{"error":"unauthorized","message":"Authentication required."}
```

## 8. Projects

Projects are created and updated only by an active super-admin session. A project has a required display name, a unique URL-safe slug derived from that name (regenerated when the name is updated), and an `active`/`draft`/`archived`/`inactive` status. The list endpoint is readable by any active authenticated user.

### 8.1 `POST /api/projects`

**Auth:** active super-admin session cookie. Request body:

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `name` | string | yes | 1–100 characters after trimming. |
| `description` | string | no | Up to 500 characters after trimming. Defaults to an empty string. |
| `status` | string | no | Active by default. Accepts `active`, `draft`, `archived` or `inactive`. |

Response `201 Created`:

```json
{
  "id": "77e5a8a4-1b1c-4996-a235-8d0d0d6c009d",
  "name": "Project One",
  "description": "",
  "slug": "project-one",
  "status": "active",
  "created_at": "2026-12-26T00:02:25.719641Z",
  "updated_at": "2026-12-26T00:02:25.719641Z"
}
```

Slug rules:

- Lowercase the name and replace runs of characters that are not ASCII letters/digits with `-`; leading/trailing hyphens are removed and repeated hyphens collapse. Example: `Project One` → `project-one`.
- If the name has no ASCII slug characters (for example an emoji-only name), the base slug is `project`.
- Slugs must be unique. On a collision the service appends `-2`, `-3`, ... until it finds a free slug (`project-one-2`, ...). A unique database index plus retry makes concurrent creation safe.
- Renaming a project regenerates the slug from the new name using the same rules; if the new slug is taken, it gets a numeric suffix. Supplying only `status` leaves the slug unchanged.

Errors: `400 invalid_request` for an invalid name, description or status; `403 forbidden` without a super-admin session; `500 internal_error` for unexpected failures.

### 8.2 `PATCH` / `PUT` /api/projects/{id}

**Auth:** active super-admin session cookie. Path: project UUID. `PATCH` is the primary partial-update verb; `PUT` is accepted as an alias with the same partial body semantics. Request body (at least one field):

```json
{"name": "Renamed Project", "status": "inactive"}
```

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `name` | string | no | 1–100 characters after trimming when provided. |
| `description` | string | no | Up to 500 trimmed characters. An empty string clears the field. |
| `status` | string | no | `active`, `draft`, `archived` or `inactive` (case-insensitive, trimmed) when provided. |

Response `200 OK` with the updated project object (same shape as creation). Providing `name` regenerates the slug from the new name (numeric suffix on collision); providing only `status` keeps the current slug. Omitted fields are unchanged, and `slug` is not a request field. An empty update returns `400` with `name, description or status is required`.

Errors: `400 invalid_request` for an invalid UUID, invalid/empty name/status, or no changes; `403 forbidden` without a super-admin session; `404 not_found` when no project has the id; `500 internal_error` for unexpected failures.

Example:

```bash
curl -i -b cookies.txt -X PATCH "$BASE_URL/api/projects/<PROJECT_ID>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Renamed Project","status":"inactive"}'
```

### 8.3 `GET /api/projects`

**Auth:** any active authenticated session (any role). Returns `200 OK` with a JSON array:

```json
[
  {
    "id": "86d36588-a27c-4168-85fd-9fc26b8c0ea2",
    "name": "Project One",
    "slug": "project-one-2",
    "status": "active",
    "created_at": "2026-12-26T00:02:25.7519Z",
    "updated_at": "2026-12-26T00:02:25.7519Z",
    "member_count": 2
  }
]
```

Projects are ordered newest first (`created_at`, then id). `member_count` is the number of rows in `project_members` (project admins and members). The dashboard searches names and slugs and filters by status in the browser. There is no pagination; the list is filtered server-side: a super admin sees every project, while a regular user sees only the projects they belong to. Errors: `401 unauthorized` without a valid session; `500 internal_error` for unexpected failures. See section 9 for invitations and membership listings.

### Project API example

```bash
# Create (as a super admin)
curl -i -b cookies.txt -X POST "$BASE_URL/api/projects" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Project One"}'

# List (as a super admin or a member of the returned projects)
curl -s -b cookies.txt "$BASE_URL/api/projects"

# Update name and status (as a super admin)
curl -i -b cookies.txt -X PATCH "$BASE_URL/api/projects/<PROJECT_ID>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Renamed Project","status":"inactive"}'
```

A regular authenticated user can call `GET /api/projects` and sees only their member projects; they get `403 forbidden` on create/update and `403 forbidden` on `GET /api/projects/{id}` for a project they do not belong to.

### 8.4 `GET /api/projects/{id}`

**Auth:** active super-admin session, or an active session for a user who is a member of the project. Path: project UUID. Returns `200 OK` with the same project object as the list, including `member_count`:

```json
{
  "id": "86d36588-a27c-4168-85fd-9fc26b8c0ea2",
  "name": "Project One",
  "description": "",
  "slug": "project-one",
  "status": "active",
  "created_at": "2026-12-26T00:02:25.7519Z",
  "updated_at": "2026-12-26T00:02:25.7519Z",
  "member_count": 2
}
```

A super admin can fetch any project. A regular user can fetch only projects they belong to; other regular users get `403 forbidden`, and an unknown id returns `404 not_found`. Errors: `401 unauthorized` without a valid session; `403 forbidden` for a non-member regular user; `404 not_found` for an unknown project; `500 internal_error` for unexpected failures.

Example:

```bash
curl -i -b member.txt "$BASE_URL/api/projects/<PROJECT_ID>"
```

## 9. Project memberships and invitations

A project membership ties a user to a project with a role and four permissions (`view`, `update`, `add`, `delete`). Every member has `view`; project admins have all four. Super admins can invite only project admins; project admins can invite only members. Users can hold memberships in many projects, and multiple project admins per project are allowed. The global `users.role` remains `user`/`super_admin`; project roles live in `project_members`.

Project invitations are project-scoped, single-use, email-bound, and expire after `INVITATION_TTL` (default 168h). Only the SHA-256 code hash is stored. The invite response includes the plaintext `code` and a `/join?code=...` link once.

### 9.1 `POST /api/projects/{projectID}/invitations`

**Auth:** active super-admin session or a session for a user who is a `project_admin` of the target project. Request:

```json
{
  "email": "member@example.com",
  "role": "member",
  "permissions": {"view": false, "update": true, "add": false, "delete": true}
}
```

| Field | Type | Required | Rules |
|-------|------|----------|-------|
| `email` | string | yes | Valid, normalized email. |
| `role` | string | yes | `project_admin` (or `admin`) for super admins; `member` for project admins. Super admins cannot invite members; project admins cannot invite project admins (`403`). |
| `permissions` | object | no | `view`/`update`/`add`/`delete` booleans. For members, `view` is forced true and the other three come from the request (missing defaults false). For project admins, all four are true. |

Response `201 Created`:

```json
{
  "id": "...",
  "project_id": "...",
  "email": "member@example.com",
  "role": "member",
  "permissions": {"view": true, "update": true, "add": false, "delete": true},
  "code": "...",
  "link": "http://localhost:5173/join?code=...",
  "expires_at": "...",
  "created_at": "..."
}
```

Creating/renewing an invitation for the same email/project replaces the pending code/expiry/settings. If the email is already an active member of the project, the response is `409 already_member`; an existing pending/inactive account returns `409 email_exists`. Unknown project → `404`; non-super-admin/non-project-admin or out-of-role → `403`; invalid role/expiry → `400`.

### 9.2 `POST /api/project-invitations/redeem`

**Auth:** none (the code and email are the invite credential; existing accounts also require their password). Request:

```json
{"code":"...", "email":"member@example.com", "name":"New Member", "password":"password123"}
```

`name` is required only when the email has no account; for an existing account it is ignored and `password` must match. On success the API creates the account (if new), adds the membership, consumes the invitation atomically, starts a session (`Set-Cookie: sealr_session=...`), and returns `200`:

```json
{
  "user": {"name": "New Member", "email": "member@example.com"},
  "membership": {
    "id": "...",
    "project_id": "...",
    "role": "member",
    "permissions": {"view": true, "update": true, "add": false, "delete": true},
    "created_at": "...",
    "updated_at": "..."
  }
}
```

The same flow works through `POST /api/register` with the project invitation code (the join page). Errors: `400 invalid_request` for unknown/expired/used/email-mismatched codes; `401 invalid_credentials` for a wrong password/inactive account; `409 already_member` if the user is already a member; `400 invalid_request` for an invalid name/password for a new user.

### 9.3 `GET /api/projects/{projectID}/members`

**Auth:** any active project member (project admin or member) or super admin. Returns `200 OK`:

```json
{
  "project_id": "...",
  "members": [
    {"id": "...", "user_id": "...", "email": "admin@example.com", "name": "Project Admin", "role": "project_admin", "status": "joined", "permissions": {"view": true, "update": true, "add": true, "delete": true}, "created_at": "...", "updated_at": "..."}
  ]
}
```

Pending invitations appear in `members` with `status: "invited"`, their invitation ID, email, role, permissions and `invitation_expires_at`. Their `user_id` is null and `name` is empty. Only unused, unexpired invitations appear. Once accepted, the joined member replaces the invitation. Project member counts include joined members only. Copyable links and codes come from the invitation creation or renewal response.

Non-members get `403 forbidden`; unknown projects get `404 not_found`.

### Membership/invitation example

```bash
# Set PROJECT_ID to the project UUID. Use the super admin cookie jar from login.
ADMIN_CODE=$(curl -s -b cookies.txt -X POST "$BASE_URL/api/projects/$PROJECT_ID/invitations" \
  -H 'Content-Type: application/json' \
  -d '{"email":"project-admin@example.com","role":"project_admin"}' | jq -r '.code')

# The project admin redeems and starts a session
curl -fsS -c project-admin.txt -X POST "$BASE_URL/api/project-invitations/redeem" \
  -H 'Content-Type: application/json' \
  -d "{\"code\":\"$ADMIN_CODE\",\"email\":\"project-admin@example.com\",\"name\":\"Project Admin\",\"password\":\"password123\"}"

# The project admin invites a member with chosen permissions (view is forced on)
MEMBER_CODE=$(curl -s -b project-admin.txt -X POST "$BASE_URL/api/projects/$PROJECT_ID/invitations" \
  -H 'Content-Type: application/json' \
  -d '{"email":"member@example.com","role":"member","permissions":{"view":false,"update":true,"add":false,"delete":true}}' | jq -r '.code')

# Accept the member invitation before checking the membership list.
printf '%s' "$MEMBER_CODE" | jq -Rs '{code:.,email:"member@example.com",name:"Team Member",password:"example-password"}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$BASE_URL/api/register"
curl -s -b project-admin.txt "$BASE_URL/api/projects/$PROJECT_ID/members"
```

A regular member can list members too (they have view), but cannot invite.

## End-to-end test sequence

Use a fresh, disposable API instance and the Bash shell with curl and jq. The example prompts for the configured bootstrap code and uses test-only passwords. Run in a private directory. Registration returns 201 without a cookie, so sign in before creating the invitation.

```bash
(
  set -euo pipefail
  umask 077
  BASE_URL=http://localhost:8080
  jar=$(mktemp)
  trap 'rm -f "$jar"' EXIT
  curl -fsS "$BASE_URL/healthz"
  curl -fsS "$BASE_URL/readyz"

  read -rs -p "Bootstrap code: " code
  echo
  printf '%s' "$code" | jq -Rs '{code:.,name:"Ada Lovelace",email:"ada@example.com",password:"correct-horse-battery"}' |
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "$BASE_URL/api/register"
  unset code

  curl -fsS -c "$jar" "$BASE_URL/api/session" -H 'Content-Type: application/json' \
    -d '{"email":"ada@example.com","password":"correct-horse-battery"}'
  curl -fsS -b "$jar" "$BASE_URL/api/session/me"
  curl -fsS -b "$jar" "$BASE_URL/api/me/permissions"

  # Pass the single-use code directly to registration.
  curl -fsS -b "$jar" "$BASE_URL/api/invitations" -H 'Content-Type: application/json' \
    -d '{"email":"grace@example.com"}' |
    jq -e '{code:.code,name:"Grace Hopper",email:.email,password:"another-safe-password"}' |
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "$BASE_URL/api/register"

  curl -fsS -b "$jar" -X POST "$BASE_URL/api/session/logout"
  test "$(curl -sS -o /dev/null -w '%{http_code}' -b "$jar" "$BASE_URL/api/session/me")" = 401
)
```

The invitation above grants global account access. To grant a project role, use the membership example in section 9 with a signed-in super admin and a project ID.

## Invitation/join-code flow (implemented)

Invitation creation is `POST /api/invitations` with an active super-admin session. It returns a plaintext code/link once and stores only the SHA-256 hash. Redemption is `POST /api/register` with the matching email and code; pending, unexpired, unused codes activate the user but do not start a session (log in afterward). Codes are single-use and expire according to `INVITATION_TTL`. There is no open normal signup. Project-scoped invitations use `POST /api/projects/{projectID}/invitations` and are redeemed with `POST /api/project-invitations/redeem` (or `POST /api/register` with the code); they add a project membership with the invited role/permissions, and the dedicated redeem starts a session. See sections 3, 3b, 8, 9, and `FEATURES.md`.

## Postman setup

- Create a collection variable `baseUrl` = `http://localhost:8080`.
- Use the cookie jar (Postman's default) so `Set-Cookie` from `/api/session` or `/api/project-invitations/redeem` is sent automatically on `/user/me`, `/api/session/me`, and logout. `/api/register` does not set a cookie. Alternatively, copy the `sealr_session` value into a `Cookie` header.
- For POST/PUT/PATCH/DELETE requests, choose **Body → raw → JSON** and set `Content-Type: application/json`. No `Authorization` header is needed.
- To create an invitation, authenticate as a super admin, send `POST /api/invitations` with `{"email":"..."}`, and save the returned `code`/`link` for the invitation flow.
- For project roles, authenticate as a super admin or project admin, send `POST /api/projects/{projectID}/invitations` with `email`, `role`, and optional `permissions`, then redeem the returned code with `POST /api/project-invitations/redeem` (or `/api/register`). `GET /api/projects/{projectID}/members` lists roles/permissions.
- If Postman or a proxy sends an `Origin` that is not in `ALLOWED_ORIGINS`, unsafe requests return `403 forbidden`. Either omit `Origin` or add the origin to `ALLOWED_ORIGINS` and restart the API.
- For local HTTP testing, make sure `COOKIE_SECURE=false`; a `Secure` cookie will not be sent back over plain HTTP by browsers. Postman generally follows the same cookie rules.
- Reset/clear cookies between independent test runs when you need to test the `401` paths.
