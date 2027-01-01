# Database schema

PostgreSQL 16+ (the Docker Compose image uses 18). Migrations are append-only and embedded. The repo uses one consolidated baseline, `20261225172000_initial_schema.sql`, which creates the final `users`/`sessions` schema, plus append-only migrations such as `20261225183000_projects.sql` for `projects` and `20261225190000_project_memberships.sql` for `project_members`/`project_invitations`. The old migration files were removed; existing databases built from the old ledger must be rebuilt or handled separately.

## `users`

| Column | Type | Nullable | Default | Notes |
| --- | --- | --- | --- | --- |
| `id` | `uuid` | no | `gen_random_uuid()` | Primary key. |
| `email` | `text` | no | — | Normalized lowercase email. Unique through the `LOWER(email)` expression index. |
| `name` | `text` | no | — | Display name. Pending invitation/bootstrap rows use an empty string until signup. |
| `password` | `text` | no | — | bcrypt hash. Never plaintext. Pending rows use an empty string until signup. |
| `code` | `text` | no | — | SHA-256 hex of the invitation or bootstrap code. Never the plaintext code. Unique through `users_code_key`. |
| `status` | `text` | no | `'active'` | `pending`, `active`, or `inactive` (CHECK). Only `active` authenticates. `pending` is the pre-signup invitation/bootstrap state; `inactive` is reserved for general users later. |
| `role` | `text` | no | `'user'` | `user` or `super_admin` (CHECK). The first bootstrap sets `super_admin`; normal invitation signup sets `user`. |
| `code_expires_at` | `timestamptz` | yes | — | Invitation expiry. NULL for the bootstrap code and for active accounts without an invitation expiry. |
| `code_used_at` | `timestamptz` | yes | — | Set when the code was redeemed/activated. NULL while pending. |
| `created_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Creation time. |
| `updated_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Last update time. |

Constraints/indexes:

- `users_pkey` PRIMARY KEY (`id`).
- `users_email_lower_key` UNIQUE INDEX ON `LOWER(email)`.
- `users_code_key` UNIQUE INDEX ON `code` (code hashes are unique).
- `users_status_check` CHECK (`status IN ('pending','active','inactive')`).
- `users_role_check` CHECK (`role IN ('user','super_admin')`).

## `sessions`

| Column | Type | Nullable | Default | Notes |
| --- | --- | --- | --- | --- |
| `token_hash` | `text` | no | — | SHA-256 of the opaque session token; primary key. Raw tokens are never stored. |
| `user_id` | `uuid` | no | — | User reference; cascade delete with the user. |
| `created_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Creation time. |
| `expires_at` | `timestamptz` | no | — | Absolute expiry. |

Indexes: `sessions_pkey` UNIQUE (`token_hash`), `sessions_user_id_idx`, `sessions_user_expires_idx`, `sessions_created_at_idx`, and `sessions_expires_at_idx` for cleanup.

## `projects`

Created by `20261225183000_projects.sql`. Migration `20261227130000_project_details.sql` adds descriptions and expands statuses while preserving existing rows.

| Column | Type | Nullable | Default | Notes |
| --- | --- | --- | --- | --- |
| `id` | `uuid` | no | `gen_random_uuid()` | Primary key. |
| `name` | `text` | no | — | Display name. Required, trimmed, 1–100 characters; not unique. |
| `slug` | `text` | no | — | Unique URL-safe slug derived from the name (for example `project-one`); regenerated when the name is updated (collisions get `-2`, `-3`, ...). Not a request field. |
| `description` | `text` | no | `''` | At most 500 characters. |
| `status` | `text` | no | `'active'` | `active`, `draft`, `archived` or `inactive`. |
| `created_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Creation time. |
| `updated_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Last update time. |

Constraints/indexes:

- `projects_pkey` PRIMARY KEY (`id`).
- `projects_slug_key` UNIQUE (`slug`).
- `projects_name_length_check` CHECK (`char_length(name) BETWEEN 1 AND 100`).
- `projects_slug_format_check` CHECK (`slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'`).
- `projects_description_length_check` CHECK (`char_length(description) <= 500`).
- `projects_status_check` CHECK (`status IN ('active','draft','archived','inactive')`).

The project list reports the number of `project_members` rows (project admins and members) as `member_count`. Renaming a project updates the slug using the same derivation/collision rules; a status-only update keeps the current slug.

## `project_members`

Added by `20261225190000_project_memberships.sql`.

| Column | Type | Nullable | Default | Notes |
| --- | --- | --- | --- | --- |
| `id` | `uuid` | no | `gen_random_uuid()` | Primary key. |
| `project_id` | `uuid` | no | — | References `projects(id)`; cascade delete. |
| `user_id` | `uuid` | no | — | References `users(id)`; cascade delete. |
| `role` | `text` | no | — | `project_admin` or `member` (CHECK). A user can have many memberships; multiple project admins per project are allowed. |
| `can_view` | `boolean` | no | `true` | Members always true; project admins true. |
| `can_update` | `boolean` | no | `false` | Member permission; project admins true. |
| `can_add` | `boolean` | no | `false` | Member permission; project admins true. |
| `can_delete` | `boolean` | no | `false` | Member permission; project admins true. |
| `created_at` / `updated_at` | `timestamptz` | no | `CURRENT_TIMESTAMP` | Row timestamps. |

Constraints/indexes:

- `project_members_pkey` PRIMARY KEY (`id`).
- `project_members_unique` UNIQUE (`project_id`, `user_id`).
- `project_members_permissions_check` CHECK: `project_admin` implies all four permissions true; `member` implies `can_view` true.
- `project_members_user_idx` on (`user_id`).
- `project_members_project_role_idx` on (`project_id`, `role`).

## Archived project invitations

Migration `20261228140000_workspace_invitations.sql` renames `project_invitations` to `legacy_project_invitations`. The archive retains historical rows. The API uses only workspace codes on `users`, so old project invitation links expire at upgrade. Previously joined memberships remain in `project_members`. Reissue outstanding invitations at workspace level and reassign their projects.

## `schema_migrations`

The migration runner's ledger (`version`, checksum, applied_at). It is not an application table.

## Invitation/bootstrap code tracking

There is no `super_user_codes` or `invitations` table. The `users` row tracks bootstrap and workspace invitation state.

- A pending invitation has a random high-entropy code, stored as `users.code` (SHA-256 hash), an expiry in `code_expires_at`, and NULL `code_used_at`.
- Creating/renewing an invitation for an email inserts or updates that pending user row. The plaintext code/link is returned once by `POST /api/invitations` (requires an active super-admin session).
- Signup with the code and the matching email activates the pending row: real name/password, `status='active'`, `role='user'`, and `code_used_at=NOW()`. The code is single-use and expires at `code_expires_at`; a used, expired, or email-mismatched code is rejected.
- The first super admin uses `SUPER_USER_CODE`. Startup creates/refreshes a pending bootstrap row with a placeholder email (`superuser+<uuid>@sealr.invalid`), the code hash, NULL expiry, and NULL used-at. The first signup with that code activates it as `super_admin`/`active` and sets `code_used_at`. Before a super admin exists, only the bootstrap code is accepted; after that, only invitation codes are accepted.
- The bootstrap code is closed/used when the super admin is activated. Startup `Ensure` closes any pending bootstrap rows and marks the super admin row's code used. Once a super admin exists, the gate stays closed; new signups must use invitations.
- Trade-off of tracking codes on the user row: hard-deleting the super admin removes the bootstrap code marker with it, so that deleted row cannot prove the old bootstrap code was used. Deactivating the super admin keeps the row and the used marker; the current smoke/integration tests use deactivation for that check. Invitation codes belong to their user rows for the same reason.
- Project assignments store the stable account UUID. A pending account becomes authorized when its workspace invitation is redeemed. No new project rows are required during activation.

## Sample final schema essentials

```sql
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    name TEXT NOT NULL,
    password TEXT NOT NULL,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('pending','active','inactive')),
    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('user','super_admin')),
    code_expires_at TIMESTAMPTZ,
    code_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX users_email_lower_key ON users (LOWER(email));
CREATE UNIQUE INDEX users_code_key ON users (code);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    slug TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'draft', 'archived', 'inactive')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT projects_name_length_check CHECK (char_length(name) BETWEEN 1 AND 100),
    CONSTRAINT projects_slug_format_check CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT projects_slug_key UNIQUE (slug)
);

CREATE TABLE project_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('project_admin', 'member')),
    can_view BOOLEAN NOT NULL DEFAULT true,
    can_update BOOLEAN NOT NULL DEFAULT false,
    can_add BOOLEAN NOT NULL DEFAULT false,
    can_delete BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT project_members_unique UNIQUE (project_id, user_id),
    CONSTRAINT project_members_permissions_check CHECK (
        (role = 'project_admin' AND can_view AND can_update AND can_add AND can_delete)
        OR (role = 'member' AND can_view)
    )
);
CREATE INDEX project_members_user_idx ON project_members (user_id);
CREATE INDEX project_members_project_role_idx ON project_members (project_id, role);

```

The API stores no plaintext passwords, raw session tokens, or invitation/bootstrap plaintext codes. Codes are stored only as SHA-256 hashes and looked up by hash; the bootstrap code is compared through the pending user row lookup. Never log plaintext codes or passwords.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `SUPER_USER_CODE` | empty | One-time first-super-admin bootstrap code. Required to open signup before a super admin exists; `api config` shows only `super_user_code_set`. Trimmed of surrounding whitespace. |
| `FRONTEND_URL` | `http://localhost:5173` | Base URL used to build invitation links (`/join?code=...`). Set it to the public frontend origin in production. |
| `INVITATION_TTL` | `168h` | Default invitation lifetime. |

Database connection settings are covered in the main README (`DATABASE_URL`, `DATABASE_URL_FILE`, PostgreSQL-only).

## Deployment checks

Root Compose applies pending migrations at startup when `AUTO_MIGRATE=true`. For a hosted deployment, back up the target database, set `AUTO_MIGRATE=false` in the standalone backend configuration and run `./scripts/deploy.sh` from `sealr-backend/`. The script applies pending migrations before starting the API. Check readiness and inspect the ledger without selecting credentials or invitation data.

```sql
SELECT version, applied_at FROM schema_migrations ORDER BY version;
```

A fresh install records the baseline, projects, membership, project details, project secrets, encryption check, workspace invitation, secret history, and password recovery migrations. On checksum drift, stop and compare the deployed files with their original versions. Preserve the ledger and add future changes in new migrations. See the [deployment guide](../../README.md#deploy-on-a-public-host).

## Project environments and secrets

The append-only migration `20261228120000_project_secrets.sql` adds three tables.

| Table | Columns | Constraints |
| --- | --- | --- |
| `project_environments` | `id`, `project_id`, `name`, `created_at`, `client_encrypted`, `client_key_fingerprint` | Unique name within a project. A client key fingerprint is optional until the first protected write. A present fingerprint must be 32 bytes and belong to a protected environment. |
| `project_environment_members` | `project_id`, `environment_id`, `user_id`, `can_add` | One grant per scoped environment and member. Composite foreign keys require an environment and project membership in the same project. Removing either cascades to its grants. |
| `project_secrets` | `id`, `project_id`, `environment_id`, `key`, `ciphertext`, `created_at` | Unique key within the scoped environment. A composite foreign key ties every secret to an environment in its own project. Deleting the environment cascades to its secrets. |

The append-only migration `20261228130000_secret_encryption_check.sql` adds the singleton `secret_encryption_check` table. It holds a 32-byte HMAC check derived from the deployment key. Startup serializes first-time registration and verifies existing ciphertext before recording the check on an upgraded database.

The append-only migration `20261228150000_secret_history.sql` adds `project_secret_history`. Each event stores the action, secret UUID, timestamp, author ID, author name and email at the time of the change, and before and after key/ciphertext snapshots. Create events have no prior snapshot and delete events have no new snapshot. Each mutation commits with its event. Events survive deletion of individual secrets and cascade with the environment. Indexes support browsing an environment or filtering its history by secret UUID. Deployment starts recording new changes and leaves prior activity unrecorded.

For server-encrypted environments, the deployment key stays outside PostgreSQL. Go's HKDF-SHA-256 derives a 256-bit key for each immutable project UUID with a versioned context. The API encrypts values with AES-256-GCM using a fresh random nonce. Authentication binds the ciphertext to the project, environment, secret ID, and secret key name. PostgreSQL holds the nonce and authentication tag inside `ciphertext`.

The client-encryption migrations add the fixed environment mode and a write-time key fingerprint. Existing environments keep server-side encryption. Protected environments store client ciphertext unchanged, including in history snapshots. The server's deployment-key check skips protected ciphertext. Environment names, secret key names, and timestamps are stored as metadata in both modes.

The managed-device migration adds the fixed `managed_keys` environment mode. `project_secret_authorities` stores the project signing public key. `project_secret_devices` binds enrolled public keys to project users and records revocation. `project_secret_device_packages` stores signed grants and opaque device-encrypted packages scoped by project and environment. The live secret revision points to its signed history entry. History keeps verification material after device revocation and enforces unique operation IDs. A short-lived nonce ledger rejects replayed reads.

## Password recovery

The append-only migration `20261229120000_password_recovery.sql` adds `users.invitation_recovery_used_at` and `password_recovery_codes`. The user timestamp closes invitation-based recovery on the first password change or reset. Recovery uses the existing invitation hash and expiry. The recovery code table stores a hash and expiry for the current operator-issued code per user. Password updates and session revocation commit in the same transaction as code invalidation.
