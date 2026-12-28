// Package postgres implements the super-user store with PostgreSQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/superuser"
	"sealr/internal/modules/user"
)

const superUserLockKey int64 = 0x5EEDF00D

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

type rowScanner interface {
	Scan(dest ...any) error
}

const userColumns = `id, email, name, password, code, status, role, code_expires_at, code_used_at, created_at, updated_at`

func scanUser(row rowScanner) (user.User, error) {
	var account user.User
	err := row.Scan(
		&account.ID,
		&account.Email,
		&account.Name,
		&account.PasswordHash,
		&account.Code,
		&account.Status,
		&account.Role,
		&account.CodeExpiresAt,
		&account.CodeUsedAt,
		&account.CreatedAt,
		&account.UpdatedAt,
	)
	return account, err
}

func (s *Store) HasSuperAdmin(ctx context.Context) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = 'super_admin' AND status = 'active')`).Scan(&exists)
	return exists, err
}

// Ensure creates or refreshes the single pending bootstrap account. The code
// hash and used/expiry state live on the user row; there is no separate code
// table. A used/closed code keeps the gate closed.
func (s *Store) Ensure(ctx context.Context, codeHash string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockSuperUser(ctx, tx); err != nil {
		return false, err
	}

	var anySuperAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = 'super_admin')`).Scan(&anySuperAdmin); err != nil {
		return false, err
	}
	if anySuperAdmin {
		if err := closeBootstrapTx(ctx, tx); err != nil {
			return false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}

	if codeHash == "" {
		if err := closeBootstrapTx(ctx, tx); err != nil {
			return false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}

	var bootstrapUsed bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM users
			WHERE status = 'pending' AND role = 'user'
			  AND email LIKE 'superuser+%@sealr.invalid'
			  AND (code_used_at IS NOT NULL
			       OR (code_expires_at IS NOT NULL AND code_expires_at <= NOW()))
		)`).Scan(&bootstrapUsed); err != nil {
		return false, err
	}
	if bootstrapUsed {
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}

	var pendingID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT id FROM users
		WHERE status = 'pending' AND role = 'user'
		  AND email LIKE 'superuser+%@sealr.invalid'
		  AND code = $1
		  AND code_used_at IS NULL
		  AND (code_expires_at IS NULL OR code_expires_at > NOW())
		LIMIT 1
		FOR UPDATE`, codeHash).Scan(&pendingID)
	switch {
	case err == nil:
		if _, err := tx.Exec(ctx, `
			UPDATE users
			SET code = $1, code_expires_at = NULL, code_used_at = NULL
			WHERE id = $2`, codeHash, pendingID); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE users
			SET code_used_at = NOW()
			WHERE status = 'pending' AND role = 'user'
			  AND email LIKE 'superuser+%@sealr.invalid'
			  AND id <> $1 AND code_used_at IS NULL`, pendingID); err != nil {
			return false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return true, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return false, err
	}

	// Replace any stale pending bootstrap row with the current code.
	if _, err := tx.Exec(ctx, `
		UPDATE users
		SET code_used_at = NOW()
		WHERE status = 'pending' AND role = 'user'
		  AND email LIKE 'superuser+%@sealr.invalid'
		  AND code_used_at IS NULL`); err != nil {
		return false, err
	}

	pendingID = uuid.New()
	email := fmt.Sprintf("superuser+%s@sealr.invalid", uuid.NewString())
	if _, err := tx.Exec(ctx, `
		INSERT INTO users (id, email, name, password, code, status, role, code_expires_at, code_used_at)
		VALUES ($1, $2, '', '', $3, 'pending', 'user', NULL, NULL)`,
		pendingID, email, codeHash); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// Redeem atomically activates the pending bootstrap account and consumes the
// code. The code hash, expiry, and used-at timestamp live on the user row.
func (s *Store) Redeem(ctx context.Context, codeHash, email, name, passwordHash string) (user.User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return user.User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockSuperUser(ctx, tx); err != nil {
		return user.User{}, err
	}

	var activeSuperAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = 'super_admin' AND status = 'active')`).Scan(&activeSuperAdmin); err != nil {
		return user.User{}, err
	}
	if activeSuperAdmin {
		return user.User{}, superuser.ErrClosed
	}

	var pendingID uuid.UUID
	var usedAt *time.Time
	var expiresAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT id, code_used_at, code_expires_at
		FROM users
		WHERE status = 'pending' AND role = 'user'
		  AND email LIKE 'superuser+%@sealr.invalid'
		  AND code = $1
		FOR UPDATE`, codeHash).Scan(&pendingID, &usedAt, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return user.User{}, superuser.ErrInvalidCode
	}
	if err != nil {
		return user.User{}, err
	}
	if usedAt != nil || (expiresAt != nil && expiresAt.Before(time.Now())) {
		return user.User{}, superuser.ErrInvalidCode
	}

	var emailExists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM users WHERE LOWER(email) = LOWER($1) AND id <> $2)`,
		email, pendingID).Scan(&emailExists); err != nil {
		return user.User{}, err
	}
	if emailExists {
		return user.User{}, user.ErrEmailExists
	}

	account, err := scanUser(tx.QueryRow(ctx, `
		UPDATE users
		SET email = $2, name = $3, password = $4, status = 'active', role = 'super_admin',
			code_used_at = NOW(), updated_at = NOW()
		WHERE id = $1 AND status = 'pending' AND role = 'user' AND code = $5 AND code_used_at IS NULL
		RETURNING `+userColumns,
		pendingID, email, name, passwordHash, codeHash))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.User{}, superuser.ErrInvalidCode
		}
		return user.User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return user.User{}, err
	}
	return account, nil
}

// Close closes any unused bootstrap code. It is idempotent.
func (s *Store) Close(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE users SET code_used_at = COALESCE(code_used_at, NOW()) WHERE role = 'super_admin'`)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		UPDATE users SET code_used_at = NOW()
		WHERE status = 'pending' AND role = 'user'
		  AND email LIKE 'superuser+%@sealr.invalid'
		  AND code_used_at IS NULL`)
	return err
}

func closeBootstrapTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET code_used_at = COALESCE(code_used_at, NOW()) WHERE role = 'super_admin'`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		UPDATE users SET code_used_at = NOW()
		WHERE status = 'pending' AND role = 'user'
		  AND email LIKE 'superuser+%@sealr.invalid'
		  AND code_used_at IS NULL`)
	return err
}

func lockSuperUser(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, superUserLockKey)
	return err
}
