package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/project"
)

// AccessRepository stores project assignments and looks up active memberships.
type AccessRepository struct {
	pool *pgxpool.Pool
}

func NewAccessRepository(pool *pgxpool.Pool) *AccessRepository {
	return &AccessRepository{pool: pool}
}

func (r *AccessRepository) Assign(ctx context.Context, input project.Assignment, projectAdminID uuid.UUID) (project.Membership, error) {
	var result project.Membership
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if projectAdminID != uuid.Nil {
			var allowed bool
			err := tx.QueryRow(ctx, `
				SELECT true FROM project_members m JOIN users u ON u.id = m.user_id
				WHERE m.project_id = $1 AND m.user_id = $2
				  AND m.role = 'project_admin' AND u.role = 'user' AND u.status = 'active'
				FOR SHARE OF m, u`, input.ProjectID, projectAdminID).Scan(&allowed)
			if errors.Is(err, pgx.ErrNoRows) {
				return project.ErrForbidden
			}
			if err != nil {
				return err
			}
		}
		var err error
		result, err = assignMember(ctx, tx, input)
		return err
	})
	if err != nil {
		return project.Membership{}, err
	}
	return result, nil
}

func assignMember(ctx context.Context, tx pgx.Tx, input project.Assignment) (project.Membership, error) {
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM users WHERE email = $1`, input.Email).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Membership{}, project.ErrAccountUnavailable
	}
	if err != nil {
		return project.Membership{}, err
	}
	if role == "super_admin" {
		return project.Membership{}, project.ErrSuperAdminCannotBeAssigned
	}

	const query = `
		WITH target AS (
			SELECT id, email, name, status, code_expires_at
			FROM users
			WHERE email = $2 AND role = 'user'
			  AND (status = 'active' OR (status = 'pending' AND code_expires_at IS NOT NULL AND code_used_at IS NULL))
			FOR SHARE
		), assigned AS (
			INSERT INTO project_members (project_id, user_id, role, can_view, can_update, can_add, can_delete)
			SELECT $1, id, $3, $4, $5, $6, $7 FROM target
			RETURNING *
		)
		SELECT m.id, m.project_id, m.user_id, t.email, t.name, t.status,
		       m.role, m.can_view, m.can_update, m.can_add, m.can_delete,
		       m.created_at, m.updated_at, CASE WHEN t.status = 'pending' THEN t.code_expires_at END
		FROM assigned m JOIN target t ON t.id = m.user_id`

	result, err := scanMembership(tx.QueryRow(ctx, query,
		input.ProjectID, input.Email, input.Role,
		input.Permissions.View, input.Permissions.Update, input.Permissions.Add, input.Permissions.Delete))
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Membership{}, project.ErrAccountUnavailable
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "project_members_unique":
			return project.Membership{}, project.ErrAlreadyMember
		case "project_members_project_id_fkey":
			return project.Membership{}, project.ErrProjectNotFound
		}
	}
	return result, err
}

func (r *AccessRepository) Get(ctx context.Context, projectID, userID uuid.UUID) (project.Membership, error) {
	const query = `
		SELECT m.id, m.project_id, m.user_id, u.email, u.name, u.status,
		       m.role, m.can_view, m.can_update, m.can_add, m.can_delete,
		       m.created_at, m.updated_at, NULL::timestamptz
		FROM project_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.project_id = $1 AND m.user_id = $2 AND u.status = 'active'`

	result, err := scanMembership(r.pool.QueryRow(ctx, query, projectID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Membership{}, project.ErrMembershipNotFound
	}
	return result, err
}

func (r *AccessRepository) List(ctx context.Context, projectID uuid.UUID, includePending bool) ([]project.Membership, error) {
	const query = `
		SELECT m.id, m.project_id, m.user_id, u.email, u.name, u.status,
		       m.role, m.can_view, m.can_update, m.can_add, m.can_delete,
		       m.created_at, m.updated_at, CASE WHEN u.status = 'pending' THEN u.code_expires_at END
		FROM project_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.project_id = $1 AND u.role = 'user'
		  AND (u.status = 'active' OR ($2 AND u.status = 'pending'))
		ORDER BY m.created_at, m.id`

	rows, err := r.pool.Query(ctx, query, projectID, includePending)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (project.Membership, error) {
		return scanMembership(row)
	})
}

// ListPage returns one page of the roster, filtered and ordered by the input,
// with a total count. Pending rows are included only when includePending is set.
func (r *AccessRepository) ListPage(ctx context.Context, projectID uuid.UUID, includePending bool, input project.ListInput) ([]project.Membership, int, error) {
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

	args := []any{projectID}
	where := []string{"m.project_id = $1", "u.role = 'user'"}
	if includePending {
		where = append(where, "(u.status = 'active' OR u.status = 'pending')")
	} else {
		where = append(where, "u.status = 'active'")
	}
	if input.Query != "" {
		pattern := "%" + input.Query + "%"
		args = append(args, pattern, pattern)
		where = append(where, "(u.email ILIKE $"+strconv.Itoa(len(args)-1)+" OR u.name ILIKE $"+strconv.Itoa(len(args))+")")
	}
	if input.Role != "" {
		args = append(args, input.Role)
		where = append(where, "m.role = $"+strconv.Itoa(len(args)))
	}
	switch input.Status {
	case "joined":
		where = append(where, "u.status = 'active'")
	case "invited":
		where = append(where, "u.status = 'pending'")
	}

	whereSQL := "WHERE " + strings.Join(where, " AND ")
	var total int
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM project_members m JOIN users u ON u.id = m.user_id "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	order := "m.created_at, m.id"
	switch input.Sort {
	case "name-asc":
		order = "lower(u.name) ASC, u.id ASC"
	case "name-desc":
		order = "lower(u.name) DESC, u.id DESC"
	}

	pageArgs := append(append([]any{}, args...), limit, offset)
	limitIndex := len(args) + 1
	offsetIndex := len(args) + 2
	query := "SELECT m.id, m.project_id, m.user_id, u.email, u.name, u.status, " +
		"m.role, m.can_view, m.can_update, m.can_add, m.can_delete, " +
		"m.created_at, m.updated_at, CASE WHEN u.status = 'pending' THEN u.code_expires_at END " +
		"FROM project_members m JOIN users u ON u.id = m.user_id " +
		"WHERE " + strings.Join(where, " AND ") + " " +
		"ORDER BY " + order + " LIMIT $" + strconv.Itoa(limitIndex) +
		" OFFSET $" + strconv.Itoa(offsetIndex)

	rows, err := r.pool.Query(ctx, query, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]project.Membership, 0, limit)
	for rows.Next() {
		item, err := scanMembership(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func scanMembership(row pgx.Row) (project.Membership, error) {
	var m project.Membership
	err := row.Scan(&m.ID, &m.ProjectID, &m.UserID, &m.UserEmail, &m.UserName, &m.UserStatus,
		&m.Role, &m.Permissions.View, &m.Permissions.Update, &m.Permissions.Add, &m.Permissions.Delete,
		&m.CreatedAt, &m.UpdatedAt, &m.InvitationExpiresAt)
	return m, err
}
