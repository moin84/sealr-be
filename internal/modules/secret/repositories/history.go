package postgres

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"sealr/internal/modules/secret"
	"sealr/internal/secretwire"
)

func (r operations) recordSecretChange(ctx context.Context, scope secret.Scope, secretID uuid.UUID, action string, previous, current *secret.EncryptedSecret, proof *secretwire.Proof) error {
	var previousKey, currentKey *string
	var previousCiphertext, currentCiphertext []byte
	if previous != nil {
		previousKey, previousCiphertext = &previous.Key, previous.Ciphertext
	}
	if current != nil {
		currentKey, currentCiphertext = &current.Key, current.Ciphertext
	}
	// The actor row is already locked by WithMembership. Snapshot the attribution
	// so it survives later account changes and deletions.
	_, err := r.tx.Exec(ctx, `
		INSERT INTO project_secret_history (
			project_id, environment_id, secret_id, action, actor_id, actor_name, actor_email,
			previous_key, previous_ciphertext, current_key, current_ciphertext, operation_id, device_proof
		)
		SELECT $1, $2, $3, $4, id, name, email, $6, $7, $8, $9, $10, $11
		FROM users WHERE id = $5`, scope.ProjectID, scope.EnvironmentID, secretID, action, r.actorID,
		previousKey, previousCiphertext, currentKey, currentCiphertext, revision(proof), proof)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "project_secret_history_operation_id_key" {
		return secret.ErrRevision
	}
	return err
}

func (r operations) ListSecretHistory(ctx context.Context, scope secret.Scope, secretID *uuid.UUID, before int64, limit int) ([]secret.HistoryEntry, error) {
	rows, err := r.tx.Query(ctx, `
		SELECT id, secret_id, action, actor_id, actor_name, actor_email, changed_at, previous_key, current_key, device_proof
		FROM project_secret_history
		WHERE project_id = $1 AND environment_id = $2
			AND ($3::uuid IS NULL OR secret_id = $3)
			AND ($4::bigint = 0 OR id < $4)
		ORDER BY id DESC LIMIT $5`, scope.ProjectID, scope.EnvironmentID, secretID, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[secret.HistoryEntry])
}

func (r operations) GetSecretHistorySnapshots(ctx context.Context, scope secret.Scope, eventID int64) (previous, current *secret.EncryptedSecret, err error) {
	var secretID uuid.UUID
	var previousKey, currentKey *string
	var previousCiphertext, currentCiphertext []byte
	err = r.tx.QueryRow(ctx, `
		SELECT secret_id, previous_key, previous_ciphertext, current_key, current_ciphertext
		FROM project_secret_history WHERE project_id = $1 AND environment_id = $2 AND id = $3`,
		scope.ProjectID, scope.EnvironmentID, eventID).
		Scan(&secretID, &previousKey, &previousCiphertext, &currentKey, &currentCiphertext)
	if err != nil {
		return nil, nil, mapError(err)
	}
	if previousKey != nil {
		previous = &secret.EncryptedSecret{
			Metadata: secret.Metadata{ID: secretID, Key: *previousKey}, Ciphertext: previousCiphertext,
		}
	}
	if currentKey != nil {
		current = &secret.EncryptedSecret{
			Metadata: secret.Metadata{ID: secretID, Key: *currentKey}, Ciphertext: currentCiphertext,
		}
	}
	return previous, current, nil
}
