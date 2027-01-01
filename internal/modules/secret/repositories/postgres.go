package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/project"
	"sealr/internal/modules/secret"
	"sealr/internal/secretwire"
)

type Repository struct {
	pool *pgxpool.Pool
}

func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

func (r *Repository) CheckEncryptionKey(ctx context.Context, check []byte, verify func(secret.Scope, secret.EncryptedSecret) error) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// Serialize first-time registration so replicas cannot register different keys.
		if _, err := tx.Exec(ctx, "LOCK TABLE secret_encryption_check IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		var stored []byte
		err := tx.QueryRow(ctx, "SELECT key_check FROM secret_encryption_check WHERE singleton").Scan(&stored)
		switch {
		case err == nil:
			if subtle.ConstantTimeCompare(check, stored) != 1 {
				return secret.ErrEncryptionKeyMismatch
			}
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}

		// On upgrade, authenticate existing ciphertext before accepting the first check.
		if err := verifyExistingSecrets(ctx, tx, verify); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO secret_encryption_check (key_check) VALUES ($1)", check)
		return err
	})
}

func verifyExistingSecrets(ctx context.Context, tx pgx.Tx, verify func(secret.Scope, secret.EncryptedSecret) error) error {
	rows, err := tx.Query(ctx, `
		SELECT s.project_id, s.environment_id, s.id, s.key, s.ciphertext
		FROM project_secrets s
		JOIN project_environments e ON e.project_id = s.project_id AND e.id = s.environment_id
		WHERE NOT e.client_encrypted
		UNION ALL
		SELECT h.project_id, h.environment_id, h.secret_id, snapshot.key, snapshot.ciphertext
		FROM project_secret_history h
		JOIN project_environments e ON e.project_id = h.project_id AND e.id = h.environment_id
		CROSS JOIN LATERAL (VALUES (h.previous_key, h.previous_ciphertext), (h.current_key, h.current_ciphertext))
			AS snapshot(key, ciphertext)
		WHERE snapshot.key IS NOT NULL AND NOT e.client_encrypted`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope secret.Scope
		var entry secret.EncryptedSecret
		if err := rows.Scan(&scope.ProjectID, &scope.EnvironmentID, &entry.ID, &entry.Key, &entry.Ciphertext); err != nil {
			return err
		}
		if err := verify(scope, entry); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Repository) WithMembership(ctx context.Context, projectID, userID uuid.UUID, run func(secret.Operations, project.Membership) error) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var member project.Membership
		err := tx.QueryRow(ctx, `
			SELECT m.role, m.can_view, m.can_update, m.can_add, m.can_delete
			FROM project_members m
			JOIN users u ON u.id = m.user_id
			WHERE m.project_id = $1 AND m.user_id = $2
			  AND u.status = 'active' AND u.role = 'user'
			FOR SHARE OF u, m`, projectID, userID).
			Scan(&member.Role, &member.Permissions.View, &member.Permissions.Update, &member.Permissions.Add, &member.Permissions.Delete)
		if errors.Is(err, pgx.ErrNoRows) {
			return secret.ErrForbidden
		}
		if err != nil {
			return err
		}
		member.ProjectID, member.UserID = projectID, userID
		return run(operations{tx: tx, actorID: userID}, member)
	})
}

type operations struct {
	tx      pgx.Tx
	actorID uuid.UUID
}

func (r operations) CreateEnvironment(ctx context.Context, projectID uuid.UUID, name string, clientEncrypted, managedKeys bool) (secret.Environment, error) {
	env := secret.Environment{CanAdd: true, CanUpdate: true, CanDelete: true}
	err := r.tx.QueryRow(ctx, `
		INSERT INTO project_environments (project_id, name, client_encrypted, managed_keys) VALUES ($1, $2, $3, $4)
		RETURNING id, project_id, name, created_at, client_encrypted, managed_keys`, projectID, name, clientEncrypted, managedKeys).
		Scan(&env.ID, &env.ProjectID, &env.Name, &env.CreatedAt, &env.ClientEncrypted, &env.ManagedKeys)
	return env, mapError(err)
}

func (r operations) RenameEnvironment(ctx context.Context, scope secret.Scope, name string) (secret.Environment, error) {
	env := secret.Environment{CanAdd: true, CanUpdate: true, CanDelete: true}
	err := r.tx.QueryRow(ctx, `
		UPDATE project_environments SET name = $3
		WHERE project_id = $1 AND id = $2
		RETURNING id, project_id, name, created_at, client_encrypted, managed_keys`, scope.ProjectID, scope.EnvironmentID, name).
		Scan(&env.ID, &env.ProjectID, &env.Name, &env.CreatedAt, &env.ClientEncrypted, &env.ManagedKeys)
	return env, mapError(err)
}

func (r operations) ListEnvironments(ctx context.Context, projectID, userID uuid.UUID, projectAdmin bool) ([]secret.Environment, error) {
	rows, err := r.tx.Query(ctx, `
		SELECT e.id, e.project_id, e.name, e.created_at, ($3 OR COALESCE(g.can_add, false)),
		       ($3 OR COALESCE(g.can_update, false)), ($3 OR COALESCE(g.can_delete, false)), e.client_encrypted, e.managed_keys
		FROM project_environments e
		LEFT JOIN project_environment_members g
			ON g.project_id = e.project_id AND g.environment_id = e.id AND g.user_id = $2
		WHERE e.project_id = $1 AND ($3 OR g.user_id IS NOT NULL)
		ORDER BY e.name`, projectID, userID, projectAdmin)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[secret.Environment])
}

func (r operations) EnvironmentGrant(ctx context.Context, scope secret.Scope, userID uuid.UUID) (*secret.EnvironmentGrant, bool, error) {
	var clientEncrypted bool
	err := r.tx.QueryRow(ctx, `
		SELECT client_encrypted FROM project_environments
		WHERE project_id = $1 AND id = $2 FOR KEY SHARE`, scope.ProjectID, scope.EnvironmentID).Scan(&clientEncrypted)
	if err != nil {
		return nil, false, mapError(err)
	}

	grant := secret.EnvironmentGrant{UserID: userID}
	err = r.tx.QueryRow(ctx, `
		SELECT can_add, can_update, can_delete FROM project_environment_members
		WHERE project_id = $1 AND environment_id = $2 AND user_id = $3
		FOR SHARE`, scope.ProjectID, scope.EnvironmentID, userID).Scan(&grant.CanAdd, &grant.CanUpdate, &grant.CanDelete)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, clientEncrypted, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &grant, clientEncrypted, nil
}

func (r operations) CheckClientKey(ctx context.Context, scope secret.Scope, fingerprint []byte) error {
	var current []byte
	err := r.tx.QueryRow(ctx, `
		SELECT client_key_fingerprint FROM project_environments
		WHERE project_id = $1 AND id = $2 AND client_encrypted
		FOR NO KEY UPDATE`, scope.ProjectID, scope.EnvironmentID).Scan(&current)
	if err != nil {
		return mapError(err)
	}
	if current != nil {
		if !bytes.Equal(current, fingerprint) {
			return secret.ErrClientKeyMismatch
		}
		return nil
	}
	result, err := r.tx.Exec(ctx, `
		UPDATE project_environments e SET client_key_fingerprint = $3
		WHERE e.project_id = $1 AND e.id = $2 AND EXISTS (
			SELECT 1 FROM project_members m
			WHERE m.project_id = e.project_id AND m.user_id = $4 AND m.role = 'project_admin'
		)`, scope.ProjectID, scope.EnvironmentID, fingerprint, r.actorID)
	if err != nil {
		return mapError(err)
	}
	if result.RowsAffected() == 0 {
		return secret.ErrClientKeyMismatch
	}
	return nil
}

func (r operations) ListEnvironmentGrants(ctx context.Context, scope secret.Scope) ([]secret.EnvironmentGrant, error) {
	rows, err := r.tx.Query(ctx, `
		SELECT user_id, can_add, can_update, can_delete FROM project_environment_members
		WHERE project_id = $1 AND environment_id = $2 ORDER BY user_id`, scope.ProjectID, scope.EnvironmentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[secret.EnvironmentGrant])
}

func (r operations) SetEnvironmentGrant(ctx context.Context, scope secret.Scope, userID uuid.UUID, grant secret.EnvironmentGrant) error {
	result, err := r.tx.Exec(ctx, `
		INSERT INTO project_environment_members (project_id, environment_id, user_id, can_add, can_update, can_delete)
		SELECT e.project_id, e.id, m.user_id, $4, $5, $6
		FROM project_environments e
		JOIN project_members m ON m.project_id = e.project_id AND m.user_id = $3
		JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.role = 'user'
		WHERE e.project_id = $1 AND e.id = $2
		ON CONFLICT (project_id, environment_id, user_id) DO UPDATE SET
		  can_add = EXCLUDED.can_add, can_update = EXCLUDED.can_update, can_delete = EXCLUDED.can_delete`,
		scope.ProjectID, scope.EnvironmentID, userID, grant.CanAdd, grant.CanUpdate, grant.CanDelete)
	if err != nil {
		return mapError(err)
	}
	if result.RowsAffected() == 0 {
		return secret.ErrNotFound
	}
	return nil
}

func (r operations) DeleteEnvironmentGrant(ctx context.Context, scope secret.Scope, userID uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `
		DELETE FROM project_environment_members WHERE project_id = $1 AND environment_id = $2 AND user_id = $3`,
		scope.ProjectID, scope.EnvironmentID, userID)
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(ctx, `
		DELETE FROM project_secret_device_packages p USING project_secret_devices d
		WHERE p.project_id = $1 AND p.environment_id = $2
		  AND d.project_id = p.project_id AND d.id = p.device_id AND d.user_id = $3`,
		scope.ProjectID, scope.EnvironmentID, userID)
	return err
}

func (r operations) CreateSecret(ctx context.Context, scope secret.Scope, entry secret.EncryptedSecret) (secret.Metadata, error) {
	err := r.tx.QueryRow(ctx, `
		INSERT INTO project_secrets (id, project_id, environment_id, key, ciphertext, revision)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at`, entry.ID, scope.ProjectID, scope.EnvironmentID, entry.Key, entry.Ciphertext, revision(entry.Proof)).
		Scan(&entry.CreatedAt)
	if err != nil {
		return secret.Metadata{}, mapError(err)
	}
	err = r.recordSecretChange(ctx, scope, entry.ID, "create", nil, &entry, entry.Proof)
	return entry.Metadata, err
}

func (r operations) ListSecrets(ctx context.Context, scope secret.Scope) ([]secret.Metadata, error) {
	rows, err := r.tx.Query(ctx, `
		SELECT id, key, created_at FROM project_secrets
		WHERE project_id = $1 AND environment_id = $2 ORDER BY key`, scope.ProjectID, scope.EnvironmentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[secret.Metadata])
}

// ListSecretsPage returns one page of environment secrets, filtered by key and
// ordered by the requested sort, with a total count.
func (r operations) ListSecretsPage(ctx context.Context, scope secret.Scope, input secret.ListSecretsInput) ([]secret.Metadata, int, error) {
	limit := input.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := input.Offset
	if offset < 0 {
		offset = 0
	}

	args := []any{scope.ProjectID, scope.EnvironmentID}
	where := []string{"project_id = $1", "environment_id = $2"}
	if input.Query != "" {
		pattern := "%" + input.Query + "%"
		args = append(args, pattern)
		where = append(where, "key ILIKE $"+strconv.Itoa(len(args)))
	}
	whereSQL := "WHERE " + strings.Join(where, " AND ")

	var total int
	if err := r.tx.QueryRow(ctx, "SELECT COUNT(*) FROM project_secrets "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	order := "key ASC, id ASC"
	switch input.Sort {
	case "key-desc":
		order = "key DESC, id DESC"
	case "created-asc":
		order = "created_at ASC, id ASC"
	case "created-desc":
		order = "created_at DESC, id DESC"
	}

	pageArgs := append(append([]any{}, args...), limit, offset)
	limitIndex := len(args) + 1
	offsetIndex := len(args) + 2
	rows, err := r.tx.Query(ctx,
		"SELECT id, key, created_at FROM project_secrets "+whereSQL+
			" ORDER BY "+order+" LIMIT $"+strconv.Itoa(limitIndex)+" OFFSET $"+strconv.Itoa(offsetIndex),
		pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	metadata, err := pgx.CollectRows(rows, pgx.RowToStructByPos[secret.Metadata])
	return metadata, total, err
}

func (r operations) GetSecret(ctx context.Context, scope secret.Scope, id uuid.UUID) (secret.EncryptedSecret, error) {
	var entry secret.EncryptedSecret
	err := r.tx.QueryRow(ctx, `
		SELECT s.id, s.key, s.created_at, s.ciphertext, s.revision, h.device_proof
		FROM project_secrets s LEFT JOIN project_secret_history h ON h.operation_id = s.revision
		WHERE s.project_id = $1 AND s.environment_id = $2 AND s.id = $3`, scope.ProjectID, scope.EnvironmentID, id).
		Scan(&entry.ID, &entry.Key, &entry.CreatedAt, &entry.Ciphertext, nullableRevision(&entry), &entry.Proof)
	return entry, mapError(err)
}

func (r operations) UpdateSecret(ctx context.Context, scope secret.Scope, id uuid.UUID, update func(secret.EncryptedSecret) (secret.EncryptedSecret, error)) (secret.Metadata, error) {
	var entry secret.EncryptedSecret
	err := r.tx.QueryRow(ctx, `
		SELECT id, key, created_at, ciphertext, revision FROM project_secrets
		WHERE project_id = $1 AND environment_id = $2 AND id = $3
		FOR UPDATE`, scope.ProjectID, scope.EnvironmentID, id).
		Scan(&entry.ID, &entry.Key, &entry.CreatedAt, &entry.Ciphertext, nullableRevision(&entry))
	if errors.Is(err, pgx.ErrNoRows) {
		return secret.Metadata{}, secret.ErrNotFound
	}
	if err != nil {
		return secret.Metadata{}, err
	}
	updated, err := update(entry)
	if err != nil {
		return secret.Metadata{}, err
	}
	if updated.Key == entry.Key && updated.Proof == nil && bytes.Equal(updated.Ciphertext, entry.Ciphertext) {
		return entry.Metadata, nil
	}
	err = r.tx.QueryRow(ctx, `
		UPDATE project_secrets SET key = $3, ciphertext = $4, revision = $6
		WHERE project_id = $1 AND environment_id = $2 AND id = $5
		RETURNING id, key, created_at`,
		scope.ProjectID, scope.EnvironmentID, updated.Key, updated.Ciphertext, id, revision(updated.Proof)).
		Scan(&updated.ID, &updated.Key, &updated.CreatedAt)
	if err != nil {
		return secret.Metadata{}, mapError(err)
	}
	err = r.recordSecretChange(ctx, scope, id, "update", &entry, &updated, updated.Proof)
	return updated.Metadata, err
}

func (r operations) DeleteSecret(ctx context.Context, scope secret.Scope, id uuid.UUID, validate func(secret.EncryptedSecret) (*secretwire.Proof, error)) error {
	entry := secret.EncryptedSecret{Metadata: secret.Metadata{ID: id}}
	err := r.tx.QueryRow(ctx, `
		DELETE FROM project_secrets
		WHERE project_id = $1 AND environment_id = $2 AND id = $3
		RETURNING key, ciphertext, revision`, scope.ProjectID, scope.EnvironmentID, id).
		Scan(&entry.Key, &entry.Ciphertext, nullableRevision(&entry))
	if err != nil {
		return mapError(err)
	}
	proof, err := validate(entry)
	if err != nil {
		return err
	}
	return r.recordSecretChange(ctx, scope, id, "delete", &entry, nil, proof)
}

func revision(proof *secretwire.Proof) *uuid.UUID {
	if proof == nil {
		return nil
	}
	return &proof.Operation.ID
}

type revisionScanner struct {
	entry *secret.EncryptedSecret
}

func (s revisionScanner) ScanUUID(value pgtype.UUID) error {
	if value.Valid {
		s.entry.Revision = uuid.UUID(value.Bytes)
	}
	return nil
}

func nullableRevision(entry *secret.EncryptedSecret) revisionScanner {
	return revisionScanner{entry: entry}
}

func mapError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return secret.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "project_environments_name_key":
			return secret.ErrEnvironmentExists
		case "project_secrets_key_unique":
			return secret.ErrSecretExists
		}
		if pgErr.Code == "23503" {
			return secret.ErrNotFound
		}
	}
	return err
}
