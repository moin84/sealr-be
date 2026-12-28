# Sealr features

## Status

Invitation/join-code-only signup is implemented. Every signup through `POST /api/register` requires a code:

- Before the first super admin exists, the one-time `SUPER_USER_CODE` bootstrap activates a `super_admin`.
- After that, the code must match a pending global or project invitation. A project admin may invite members to their own project.
- There is no open normal registration. A missing code is `400 invalid_request`; an invalid, expired, used, or email-mismatched code is `403 setup_required`; an existing active account can accept a project invitation with its current password.

Frontend: the login page is email/password, and `/join?code=...` opens `JoinPage.tsx` for invitation signup.

## Bootstrap (first super admin)

1. Set a high-entropy `SUPER_USER_CODE` (for example `openssl rand -base64 32`) before the first deploy.
2. Startup ensures a pending bootstrap user row: placeholder email `superuser+<uuid>@sealr.invalid`, empty name/password, `status='pending'`, `role='user'`, and the SHA-256 of the bootstrap code. `code_expires_at` is NULL and `code_used_at` is NULL.
3. While no `super_admin` exists, `POST /api/register` with that code, the real email/name/password, activates the pending row as `status='active'`, `role='super_admin'`, sets `code_used_at`, but does not start a session; log in with `POST /api/session` afterward.
4. After a super admin exists, only invitation codes are accepted. The bootstrap code is closed/used; `Ensure` closes pending bootstrap rows and marks the super admin row's code used.

## Global invitation creation

`POST /api/invitations` requires an active super-admin session. Request:

```json
{"email":"grace@example.com"}
```

Response `201 Created`:

```json
{
  "code": "<plaintext invitation code>",
  "link": "http://localhost:5173/join?code=<plaintext invitation code>",
  "email": "grace@example.com",
  "expires_at": "2026-01-01T00:00:00Z"
}
```

- The code is 32 random bytes encoded as base64url (43 characters). Only its SHA-256 hex is stored; the plaintext is returned once.
- Creating/renewing an invitation inserts a pending `users` row if the email is new, or renews an existing pending `user` invitation (new code, new expiry). An existing active/inactive account returns `409 email_exists`.
- The link uses `FRONTEND_URL` (default `http://localhost:5173`) plus `/join?code=...`; set it to the public frontend origin in production.
- Default expiry is `INVITATION_TTL` (default `168h`/7 days). The TTL must be positive. The plaintext code is never logged.

## Global invitation redemption

`POST /api/register` with `name`, `email`, `password`, and `code` redeems a pending invitation:

1. Look up the pending `user` row by the SHA-256 of the supplied code.
2. Require `status='pending'`, `role='user'`, `code_used_at IS NULL`, a future or NULL expiry (bootstrap uses NULL), and `email` matching the request exactly after normalization.
3. Hash the password, activate the row with `status='active'`, `role='user'`, and set `code_used_at=NOW()`, but do not start a session; log in with `POST /api/session` afterward. (The dedicated `POST /api/project-invitations/redeem` starts a session.)

Used, expired, email-mismatched, or unknown codes return the generic `403 setup_required`:

```json
{"error":"setup_required","message":"Signup is invalid, expired, or requires a valid invitation code."}
```

The code is single-use. A used row cannot be re-redeemed; a pending invitation can be renewed by another super-admin call with a new code and expiry. An existing email with no matching pending invitation is rejected as `403`; the bootstrap path returns `409 email_exists` when the supplied email already exists. Invitation creation returns `409` for an existing account.

## Projects

The [browser guide](../../README.md#create-the-workspace-and-invite-a-team) covers the full flow. The dashboard searches names and slugs and filters statuses locally after the API checks access. **Create project** and **Edit project** use the capabilities returned by `GET /api/me/permissions`. **Members → Invite person** also checks the current project role. Recipients sign out before opening the link and sign in after registration.

Projects are created and updated only by an active super-admin session. `GET /api/projects` is readable by any active authenticated user. A project has a required name, a unique slug derived from the name (regenerated on rename), and an `active`/`draft`/`archived`/`inactive` status.

- Create: `POST /api/projects` with `{"name":"Project One"}` returns `201` with `{id,name,description,slug,status,created_at,updated_at}`. The slug is derived from the name (lowercase, ASCII letters/digits separated by hyphens; no usable characters falls back to `project`), and collisions get `-2`, `-3`, ... Projects default to `active`. An optional description can contain up to 500 characters. A blank name or a name over 100 characters returns `400`; a non-super-admin returns `403`.
- Update: `PATCH` (or `PUT`) `/api/projects/{id}` with optional `{"name":"Renamed","status":"inactive"}` returns `200` with the updated project. Omitted fields are unchanged; at least one field is required. Providing `name` regenerates the slug from the new name (numeric suffix on collision); providing only `status` keeps the current slug. `slug` is not a request field. Invalid/blank name, invalid status, invalid UUID, or no changes returns `400`; an unknown id returns `404`; a non-super-admin returns `403`.
- List: `GET /api/projects` returns `200` with a JSON array of `{id,name,description,slug,status,created_at,updated_at,member_count}` objects, newest first. `member_count` is the actual number of `project_members` rows (project admins and members). A super admin sees all projects; a regular user sees only their member projects. There is no pagination; a missing session returns `401`. Also `GET /api/projects/{id}` returns a project (with `member_count`) only to a super admin or a member; other members get `403` and unknown ids `404`.

### Project memberships and invitations

A membership ties a user to a project with a role (`project_admin` or `member`) and four permissions (`view`, `update`, `add`, `delete`). Every member has `view`; project admins have all four. Super admins may invite only project admins; project admins may invite only members. A user can be a project admin of multiple projects, and multiple project admins per project are allowed. The global `users.role` stays `user`/`super_admin`; project roles are per membership.

- Invite: `POST /api/projects/{projectID}/invitations` with `{email, role, permissions?}` returns `201` with the plaintext `code`/`link`, normalized email, effective role, and permissions. Super admins can only use `role:"project_admin"` (all permissions); project admins can only use `role:"member"` and choose `update`/`add`/`delete` (`view` is forced true). Creating/renewing for the same project/email replaces the pending code/expiry/settings. Already a member → `409 already_member`; existing pending/inactive account → `409 email_exists`; unknown project → `404`; out-of-role/non-member caller → `403`; invalid role/expiry → `400`.
- Redeem: `POST /api/project-invitations/redeem` with `{code,email,name?,password}` (or `POST /api/register` with the same code) redeems the single-use, email-bound, expiring invitation. If the email has no account it creates one with `name`/`password`; if it has an active account it verifies the password and ignores `name`. On success the dedicated `POST /api/project-invitations/redeem` starts a session and returns the user plus the membership (`role` and effective permissions); `POST /api/register` with the same code creates/verifies the account and membership but does not start a session (log in afterward). Reused/expired/mismatched/unknown codes → `400`; wrong password/inactive account → `401`; already a member → `409`.
- Members: `GET /api/projects/{projectID}/members` returns the project's memberships with user email/name, role, and permissions. Any project member (admin or member) or super admin can read it; others get `403`, unknown projects `404`.

## Data model and code tracking

There are no `super_user_codes` or `invitations` tables. Code state lives on `users`:

| Column | Purpose |
| --- | --- |
| `code` | SHA-256 hex of the invitation or bootstrap code; unique via `users_code_key`. Never plaintext. |
| `status` | `pending` before redemption, `active` after, `inactive` reserved. Only `active` authenticates. |
| `role` | `super_admin` for the bootstrap account, `user` for normal invitations. |
| `code_expires_at` | Invitation expiry; NULL for the bootstrap row and active accounts without an invitation expiry. |
| `code_used_at` | Set when the code is redeemed/activated; NULL while pending. |
| `created_at`/`updated_at` | Row timestamps. |

The bootstrap row is a pending `users` row with a placeholder email and empty name/password. Invitation creation inserts or renews that pending row. Activation is atomic and sets the real email/name/password, active status, role, and `code_used_at`.

Trade-off: hard-deleting a user removes the code marker with the row, so a deleted account cannot prove its old code was used. Deactivating a user keeps the row and the used marker; deactivation is the supported way to keep an invitation/code record while preventing login. The invite service renews a pending invitation by replacing its code/expiry, and closing a bootstrap row marks it used.

Project memberships and invitations are separate from the `users.code` lifecycle: `project_members` stores the per-project role and permissions, and `project_invitations` stores single-use project invitation codes (SHA-256) bound to a project/email/role. Redeeming a project invitation creates/activates the user and inserts the membership while consuming the invitation. See `SCHEMA.md`.

## API surface

| Method | Path | Auth | Result |
| --- | --- | --- | --- |
| `POST` | `/api/register` | none | Bootstrap (no super admin), global invitation, or project invitation redemption; always requires a non-empty `code`. Missing code `400`; invalid/used/expired/mismatched `403`; existing email `409`; success `201` with `{user:{name,email}}` and no session cookie; log in afterward. The dedicated `/api/project-invitations/redeem` starts a session. Project invitations also create the project membership. |
| `POST` | `/api/invitations` | active super-admin session | Create/renew a pending global invitation; returns the plaintext code/link/email/expires_at once. `403 forbidden` without a super-admin session; `409 email_exists` for an existing account. |
| `POST` | `/api/projects` | active super-admin session | Create a project from a required name; generate a unique slug and default to `active`. `400` invalid name; `403` non-super-admin. |
| `PATCH`/`PUT` | `/api/projects/{id}` | active super-admin session | Partially update `name`, `description` or `status` (`active`/`draft`/`archived`/`inactive`); renaming regenerates the slug, `PUT` is an alias. `400` invalid/no changes; `404` unknown id; `403` non-super-admin. |
| `GET` | `/api/projects` | active session (any role) | List a super admin's projects or a regular user's member projects with name/slug/status/timestamps and the actual `member_count`. `401` without a session. |
| `GET` | `/api/projects/{id}` | active super-admin session, or a member of the project | Return one project with name/slug/status/timestamps and the actual `member_count`. `403` for a non-member regular user; `404` for an unknown id. |
| `POST` | `/api/projects/{projectID}/invitations` | active super-admin or project-admin session of the project | Create/renew a project invitation; returns the plaintext code/link and effective role/permissions. Super admins invite only `project_admin`; project admins invite only `member` with `view`/`update`/`add`/`delete` (`view` forced true). `400` invalid role/expiry; `403` forbidden; `404` unknown project; `409 already_member`/`email_exists`. |
| `POST` | `/api/project-invitations/redeem` | none (code + email; password for existing accounts) | Redeem a single-use project invitation, create/verify the account, add the membership, and start a session. `400` invalid/expired/used/mismatched; `401` invalid credentials; `409 already_member`. |
| `GET` | `/api/projects/{projectID}/members` | active project member or super admin | List memberships with user email/name, role, and `view`/`update`/`add`/`delete`. `403` non-member; `404` unknown project. |
| `POST` | `/api/session` | none | Login; existing active accounts. |
| `POST` | `/api/session/logout` | optional cookie | Revoke the session. |
| `GET` | `/api/me/permissions` | yes (active session) | Return management capabilities: `can_create_projects`, `can_update_projects`, `can_invite_project_admins`. All true for a super admin, all false for a regular user; `401` without a session. |
| `GET` | `/user/me` | session | Current user. |

There are no `DELETE` routes; project updates accept `PATCH` (with `PUT` as an alias). Project invitations are redeemed into `project_members` and are separate from the `users.code` global invitation/bootstrap lifecycle. No password reset, email verification/sending, account lockout, rate limiting, or email delivery is implemented.

## Security and operational notes

- Codes are high-entropy and stored only as SHA-256 hashes; the plaintext invitation code is returned once in the creation response and is not logged.
- Invitation creation requires an active super-admin session. There is no self-service invitation endpoint and no open signup.
- The bootstrap code is a deployment secret, compared in constant time, single-use, and closed after the first super admin.
- The browser keeps the opaque session token in an HttpOnly cookie. PostgreSQL stores only its SHA-256 digest. Only active users authenticate. Deactivating a user revokes sessions.
- Invitation links are returned by the API because there is no email delivery/verification. Integrate email delivery/verification separately if you need links sent to users.
- The superuser/invite gate has no rate limiting or lockout. Protect `SUPER_USER_CODE` and admin access like credentials.
- `FRONTEND_URL` and `INVITATION_TTL` configure links/expiry. Set `FRONTEND_URL` to the public origin, `COOKIE_SECURE=true` behind HTTPS, explicit `ALLOWED_ORIGINS`, and `AUTO_MIGRATE=false` in deployments.
- The old `super_user_codes` table and the seven-file legacy migration set were removed. The [migration sequence](SCHEMA.md) includes the baseline plus projects and membership migrations. Databases built from the old ledger must be rebuilt or handled separately.

## Verification

- `make lint`, `make test`, `go vet ./...`, `go build ./...`, and `make test-integration` against a fresh PostgreSQL database.
- Full HTTP smoke: bootstrap with `SUPER_USER_CODE` → `201`; sign in as the super admin → `200`; create an invitation → `201`; redeem the invitation → `201`; reuse the code → `403`; bootstrap code after a super admin → `403`; email-mismatched/expired invitation → `403`; non-super-admin invitation creation → `403`; create project → `201` with `project-one`-style slug; duplicate name → `project-one-2`; rename regenerates the slug with collision suffixes; status-only update keeps the slug; list projects → `200` with the actual `member_count`; super admin invites `project_admin` → `201` code/link, redeem → `200` with all permissions; project admin invites `member` with chosen permissions (`view` forced true) → `201`, redeem → `200` with those permissions; project admin inviting a project admin and super admin inviting a member → `403`; member inviting → `403`; `GET /api/projects/{id}/members` → `200` with roles/permissions; `/api/register` with a project invitation creates the membership; invalid code → `400`; invalid role → `400`; list without a session → `401`; login/me/logout; restart preserves sessions/used codes; schema has no `super_user_codes`/separate global invitations table and includes `projects`, `project_members`, and `project_invitations` with the unique slug, membership uniqueness, permission checks, and pending-invitation index. `/api/register` returns 201 with no session cookie (login required), `GET /api/projects` returns filtered lists, and `GET /api/projects/{id}` returns 200 for super admins/members and 403 for other members.
- Frontend: `npm run lint`, `npm run build`, `npm test`; `/join?code=` renders the join page and posts the code.

## Future work

- Email delivery/verification so invitation links are sent rather than returned.
- Password reset, account lockout, and rate limiting.
- Membership management beyond invitations (remove members, change roles/permissions) and a logged-in invitation-acceptance flow/UI.
- Optional expiry cleanup jobs for pending rows; current redemption checks expiry on use.
- Global invitations remain on the `users` row while project invitations use `project_invitations`; if a unified audit/ledger or multiple concurrent codes per email is required, add a unified invitation table.
