package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"sealr/internal/modules/auth"
	"sealr/internal/modules/user"
)

func (r *SessionRepository) SaveRecoveryCode(ctx context.Context, account user.User, codeHash string, expiresAt time.Time) error {
	result, err := r.pool.Exec(ctx, `
		INSERT INTO password_recovery_codes (user_id, code_hash, expires_at)
		SELECT id, $3, $4 FROM users WHERE id = $1 AND password = $2 AND status = 'active' FOR UPDATE
		ON CONFLICT (user_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, expires_at = EXCLUDED.expires_at`,
		account.ID, account.PasswordHash, codeHash, expiresAt)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return auth.ErrInvalidCredentials
	}
	return nil
}

// A redeemed workspace invitation can authorize one reset before its original expiry.
const validRecoveryCode = `(
	(u.role = 'user' AND u.code = $2 AND u.code_used_at IS NOT NULL
		AND u.invitation_recovery_used_at IS NULL AND u.code_expires_at > clock_timestamp())
	OR EXISTS (
		SELECT 1 FROM password_recovery_codes c
		WHERE c.user_id = u.id AND c.code_hash = $2 AND c.expires_at > clock_timestamp()
	)
)`

func (r *SessionRepository) FindRecoveryAccount(ctx context.Context, email, codeHash string) (uuid.UUID, error) {
	var id uuid.UUID
	err := r.pool.QueryRow(ctx, `
		SELECT u.id FROM users u WHERE lower(u.email) = $1 AND u.status = 'active' AND `+validRecoveryCode,
		email, codeHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, auth.ErrInvalidRecoveryCode
	}
	return id, err
}

func (r *SessionRepository) ResetPassword(ctx context.Context, id uuid.UUID, codeHash, passwordHash string) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// Serialize with issuance, login and authenticated password changes.
		var activeID uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE`, id).Scan(&activeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrInvalidRecoveryCode
		}
		if err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `
			UPDATE users u SET password = $3, updated_at = NOW(), invitation_recovery_used_at = NOW()
			WHERE u.id = $1 AND `+validRecoveryCode, id, codeHash, passwordHash)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return auth.ErrInvalidRecoveryCode
		}
		if _, err := tx.Exec(ctx, `DELETE FROM password_recovery_codes WHERE user_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
		return err
	})
}

func (r *SessionRepository) ChangePassword(ctx context.Context, id uuid.UUID, currentHash, passwordHash, sessionHash string) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `
			UPDATE users SET password = $3, updated_at = NOW(), invitation_recovery_used_at = NOW()
			WHERE id = $1 AND password = $2 AND status = 'active'`, id, currentHash, passwordHash)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return auth.ErrInvalidCredentials
		}
		var valid bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM sessions WHERE user_id = $1 AND token_hash = $2 AND expires_at > NOW())`,
			id, sessionHash).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return auth.ErrInvalidSession
		}
		if _, err := tx.Exec(ctx, `DELETE FROM password_recovery_codes WHERE user_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, id, sessionHash)
		return err
	})
}
