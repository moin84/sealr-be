package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/user"
)

// UserRepository stores users in PostgreSQL.
type UserRepository struct {
	pool *pgxpool.Pool
}

// NewUserRepository builds a user repository from a connection pool.
func NewUserRepository(pool *pgxpool.Pool) *UserRepository {
	return &UserRepository{pool: pool}
}

const userColumns = `id, email, name, password, code, status, role, code_expires_at, code_used_at, created_at, updated_at`

// Create inserts a pending invitation/bootstrap account. The caller supplies
// the code hash, expiry, status, and role; the database fills timestamps.
func (r *UserRepository) Create(ctx context.Context, input user.User) (user.User, error) {
	const query = `
		INSERT INTO users (id, email, name, password, code, status, role, code_expires_at, code_used_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING ` + userColumns

	var created user.User
	err := r.pool.QueryRow(ctx, query,
		input.ID, input.Email, input.Name, input.PasswordHash, input.Code, input.Status, input.Role,
		input.CodeExpiresAt, input.CodeUsedAt,
	).Scan(&created.ID, &created.Email, &created.Name, &created.PasswordHash, &created.Code,
		&created.Status, &created.Role, &created.CodeExpiresAt, &created.CodeUsedAt,
		&created.CreatedAt, &created.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return user.User{}, user.ErrEmailExists
		}
		return user.User{}, err
	}
	return created, nil
}

// FindByEmail looks up a normalized email address using the indexed lower()
// expression.
func (r *UserRepository) FindByEmail(ctx context.Context, email string) (user.User, error) {
	const query = `
		SELECT ` + userColumns + `
		FROM users
		WHERE LOWER(email) = LOWER($1)`

	var found user.User
	err := r.pool.QueryRow(ctx, query, email).
		Scan(&found.ID, &found.Email, &found.Name, &found.PasswordHash, &found.Code,
			&found.Status, &found.Role, &found.CodeExpiresAt, &found.CodeUsedAt,
			&found.CreatedAt, &found.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return user.User{}, user.ErrUserNotFound
	}
	if err != nil {
		return user.User{}, err
	}
	return found, nil
}

// FindByID looks up a user by primary key.
func (r *UserRepository) FindByID(ctx context.Context, id uuid.UUID) (user.User, error) {
	const query = `
		SELECT ` + userColumns + `
		FROM users
		WHERE id = $1`

	var found user.User
	err := r.pool.QueryRow(ctx, query, id).
		Scan(&found.ID, &found.Email, &found.Name, &found.PasswordHash, &found.Code,
			&found.Status, &found.Role, &found.CodeExpiresAt, &found.CodeUsedAt,
			&found.CreatedAt, &found.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return user.User{}, user.ErrUserNotFound
	}
	if err != nil {
		return user.User{}, err
	}
	return found, nil
}

// FindByCodeHash looks up an account by the stored SHA-256 code hash.
func (r *UserRepository) FindByCodeHash(ctx context.Context, codeHash string) (user.User, error) {
	const query = `
		SELECT ` + userColumns + `
		FROM users
		WHERE code = $1`

	var found user.User
	err := r.pool.QueryRow(ctx, query, codeHash).
		Scan(&found.ID, &found.Email, &found.Name, &found.PasswordHash, &found.Code,
			&found.Status, &found.Role, &found.CodeExpiresAt, &found.CodeUsedAt,
			&found.CreatedAt, &found.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return user.User{}, user.ErrUserNotFound
	}
	if err != nil {
		return user.User{}, err
	}
	return found, nil
}

// ActivatePending moves a pending invitation/bootstrap row to an active
// account with the supplied credentials and marks its code as used.
func (r *UserRepository) ActivatePending(ctx context.Context, id uuid.UUID, email, name, passwordHash string, role string, codeUsedAt time.Time) (user.User, error) {
	const query = `
		UPDATE users
		SET email = $2, name = $3, password = $4, status = 'active', role = $5,
			code_used_at = $6, updated_at = NOW()
		WHERE id = $1 AND status = 'pending' AND role = 'user'
		RETURNING ` + userColumns

	var activated user.User
	err := r.pool.QueryRow(ctx, query, id, email, name, passwordHash, role, codeUsedAt).
		Scan(&activated.ID, &activated.Email, &activated.Name, &activated.PasswordHash, &activated.Code,
			&activated.Status, &activated.Role, &activated.CodeExpiresAt, &activated.CodeUsedAt,
			&activated.CreatedAt, &activated.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return user.User{}, user.ErrEmailExists
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return user.User{}, user.ErrUserNotFound
		}
		return user.User{}, err
	}
	return activated, nil
}

// UpdatePendingInvitation replaces the code/expiry on a pending invitation
// (for example, when an invitation is re-issued).
func (r *UserRepository) UpdatePendingInvitation(ctx context.Context, id uuid.UUID, codeHash string, codeExpiresAt time.Time) (user.User, error) {
	const query = `
		UPDATE users
		SET code = $2, code_expires_at = $3, code_used_at = NULL, updated_at = NOW()
		WHERE id = $1 AND status = 'pending' AND role = 'user'
		RETURNING ` + userColumns

	var updated user.User
	err := r.pool.QueryRow(ctx, query, id, codeHash, codeExpiresAt).
		Scan(&updated.ID, &updated.Email, &updated.Name, &updated.PasswordHash, &updated.Code,
			&updated.Status, &updated.Role, &updated.CodeExpiresAt, &updated.CodeUsedAt,
			&updated.CreatedAt, &updated.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.User{}, user.ErrUserNotFound
		}
		return user.User{}, err
	}
	return updated, nil
}
