package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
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

// ActivatePending moves a pending workspace invitation to an active
// account with the supplied credentials and marks its code as used.
func (r *UserRepository) ActivatePending(ctx context.Context, id uuid.UUID, email, name, passwordHash, codeHash string, codeUsedAt time.Time) (user.User, error) {
	const query = `
		UPDATE users
		SET name = $3, password = $4, status = 'active',
			code_used_at = $6, updated_at = NOW()
		WHERE id = $1 AND email = $2 AND status = 'pending' AND role = 'user'
		  AND code = $5 AND code_used_at IS NULL AND code_expires_at > clock_timestamp()
		RETURNING ` + userColumns

	var activated user.User
	err := r.pool.QueryRow(ctx, query, id, email, name, passwordHash, codeHash, codeUsedAt).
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

func (r *UserRepository) ListWorkspaceMembers(ctx context.Context) ([]user.WorkspaceMember, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, name, email, role, status FROM users
		WHERE NOT (status = 'pending' AND email LIKE 'superuser+%@sealr.invalid' AND code_expires_at IS NULL)
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	members := []user.WorkspaceMember{}
	for rows.Next() {
		var member user.WorkspaceMember
		if err := rows.Scan(&member.ID, &member.Name, &member.Email, &member.Role, &member.Status); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

// ListWorkspaceMembersPage returns one page of regular members plus the super
// admin, with a total count for the regular members.
func (r *UserRepository) ListWorkspaceMembersPage(ctx context.Context, input user.WorkspaceListInput) (user.WorkspacePage, error) {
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

	args := make([]any, 0, 6)
	where := []string{
		"role <> 'super_admin'",
		"NOT (status = 'pending' AND email LIKE 'superuser+%@sealr.invalid' AND code_expires_at IS NULL)",
	}
	if input.Query != "" {
		pattern := "%" + input.Query + "%"
		args = append(args, pattern, pattern)
		where = append(where, "(name ILIKE $"+strconv.Itoa(len(args)-1)+" OR email ILIKE $"+strconv.Itoa(len(args))+")")
	}
	switch input.Status {
	case "active":
		where = append(where, "status = 'active'")
	case "pending":
		where = append(where, "status = 'pending'")
	}
	whereSQL := "WHERE " + strings.Join(where, " AND ")

	var total int
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM users "+whereSQL, args...).Scan(&total); err != nil {
		return user.WorkspacePage{}, err
	}

	baseWhere := "role <> 'super_admin' AND NOT (status = 'pending' AND email LIKE 'superuser+%@sealr.invalid' AND code_expires_at IS NULL)"
	var overallTotal, pendingCount int
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE "+baseWhere).Scan(&overallTotal); err != nil {
		return user.WorkspacePage{}, err
	}
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE "+baseWhere+" AND status = 'pending'").Scan(&pendingCount); err != nil {
		return user.WorkspacePage{}, err
	}

	order := "created_at, id"
	switch input.Sort {
	case "name-asc":
		order = "lower(name) ASC, id ASC"
	case "name-desc":
		order = "lower(name) DESC, id DESC"
	}

	pageArgs := append(append([]any{}, args...), limit, offset)
	limitIndex := len(args) + 1
	offsetIndex := len(args) + 2
	rows, err := r.pool.Query(ctx,
		"SELECT id, name, email, role, status FROM users "+whereSQL+
			" ORDER BY "+order+" LIMIT $"+strconv.Itoa(limitIndex)+" OFFSET $"+strconv.Itoa(offsetIndex),
		pageArgs...)
	if err != nil {
		return user.WorkspacePage{}, err
	}
	defer rows.Close()

	items := make([]user.WorkspaceMember, 0, limit)
	for rows.Next() {
		var member user.WorkspaceMember
		if err := rows.Scan(&member.ID, &member.Name, &member.Email, &member.Role, &member.Status); err != nil {
			return user.WorkspacePage{}, err
		}
		items = append(items, member)
	}
	if err := rows.Err(); err != nil {
		return user.WorkspacePage{}, err
	}

	var superAdmin *user.WorkspaceMember
	var (
		superAdminID     uuid.UUID
		superAdminName   string
		superAdminEmail  string
		superAdminRole   string
		superAdminStatus string
	)
	err = r.pool.QueryRow(ctx, `
		SELECT id, name, email, role, status FROM users
		WHERE role = 'super_admin' AND status = 'active'
		  AND NOT (status = 'pending' AND email LIKE 'superuser+%@sealr.invalid' AND code_expires_at IS NULL)
		ORDER BY created_at, id LIMIT 1`).
		Scan(&superAdminID, &superAdminName, &superAdminEmail, &superAdminRole, &superAdminStatus)
	if err == nil {
		superAdmin = &user.WorkspaceMember{
			ID: superAdminID, Name: superAdminName, Email: superAdminEmail,
			Role: superAdminRole, Status: superAdminStatus,
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return user.WorkspacePage{}, err
	}

	return user.WorkspacePage{
		Items:        items,
		Total:        total,
		OverallTotal: overallTotal,
		PendingCount: pendingCount,
		Limit:        limit,
		Offset:       offset,
		HasMore:      offset+len(items) < total,
		SuperAdmin:   superAdmin,
	}, nil
}
