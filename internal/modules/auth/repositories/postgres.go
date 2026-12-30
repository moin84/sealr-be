package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/auth"
)

// SessionRepository stores only token digests.
type SessionRepository struct {
	pool *pgxpool.Pool
}

// NewSessionRepository builds a session repository from a connection pool.
func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{pool: pool}
}

// Create stores the token digest and user association.
func (r *SessionRepository) Create(ctx context.Context, tokenHash, userID, passwordHash string, expiresAt time.Time) error {
	userUUID, err := uuid.Parse(userID)
	if err != nil {
		return err
	}
	result, err := r.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at)
		SELECT $1, id, $3 FROM users WHERE id = $2 AND password = $4 AND status = 'active' FOR UPDATE`,
		tokenHash, userUUID, expiresAt, passwordHash)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return auth.ErrInvalidCredentials
	}
	return nil
}

// Load returns the user and expiry for a valid, unexpired token digest.
func (r *SessionRepository) Load(ctx context.Context, tokenHash string) (string, time.Time, error) {
	var (
		userID    uuid.UUID
		expiresAt time.Time
	)
	err := r.pool.QueryRow(ctx, `
		SELECT user_id, expires_at
		FROM sessions
		WHERE token_hash = $1 AND expires_at > NOW()`, tokenHash).
		Scan(&userID, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", time.Time{}, auth.ErrSessionNotFound
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return userID.String(), expiresAt, nil
}

// Delete removes a session. Deleting an unknown digest is a no-op.
func (r *SessionRepository) Delete(ctx context.Context, tokenHash string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}
