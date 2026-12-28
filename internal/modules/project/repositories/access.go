package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/project"
)

// AccessRepository stores project memberships and project-scoped invitation
// codes. It is separate from the project CRUD repository so the project table
// and its access rules stay cohesive while adapters remain swappable.
type AccessRepository struct {
	pool *pgxpool.Pool
}

// NewAccessRepository builds an access repository from a connection pool.
func NewAccessRepository(pool *pgxpool.Pool) *AccessRepository {
	return &AccessRepository{pool: pool}
}

type membershipRow struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	UserID    uuid.UUID
	Role      string
	CanView   bool
	CanUpdate bool
	CanAdd    bool
	CanDelete bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (r membershipRow) membership() project.Membership {
	return project.Membership{
		ID:          r.ID,
		ProjectID:   r.ProjectID,
		UserID:      r.UserID,
		Role:        project.Role(r.Role),
		Permissions: project.Permissions{View: r.CanView, Update: r.CanUpdate, Add: r.CanAdd, Delete: r.CanDelete},
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

type membershipUserRow struct {
	InvitationExpiresAt *time.Time
	ID                  uuid.UUID
	ProjectID           uuid.UUID
	UserID              uuid.UUID
	Email               string
	Name                string
	Role                string
	CanView             bool
	CanUpdate           bool
	CanAdd              bool
	CanDelete           bool
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

func (r membershipUserRow) membership() project.Membership {
	return project.Membership{
		ID:                  r.ID,
		ProjectID:           r.ProjectID,
		UserID:              r.UserID,
		UserEmail:           r.Email,
		InvitationExpiresAt: r.InvitationExpiresAt,
		UserName:            r.Name,
		Role:                project.Role(r.Role),
		Permissions:         project.Permissions{View: r.CanView, Update: r.CanUpdate, Add: r.CanAdd, Delete: r.CanDelete},
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
	}
}

const membershipColumns = `id, project_id, user_id, role, can_view, can_update, can_add, can_delete, created_at, updated_at`

// Create adds a membership. A duplicate (project, user) pair returns
// project.ErrAlreadyMember.
func (r *AccessRepository) Create(ctx context.Context, input project.Membership) (project.Membership, error) {
	const query = `
		INSERT INTO project_members (project_id, user_id, role, can_view, can_update, can_add, can_delete)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING ` + membershipColumns

	var row membershipRow
	err := r.pool.QueryRow(ctx, query,
		input.ProjectID, input.UserID, string(input.Role),
		input.Permissions.View, input.Permissions.Update, input.Permissions.Add, input.Permissions.Delete,
	).Scan(&row.ID, &row.ProjectID, &row.UserID, &row.Role,
		&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
		&row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "project_members_unique" {
			return project.Membership{}, project.ErrAlreadyMember
		}
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return project.Membership{}, project.ErrProjectNotFound
		}
		return project.Membership{}, err
	}
	return row.membership(), nil
}

// Get returns one membership or project.ErrMembershipNotFound.
func (r *AccessRepository) Get(ctx context.Context, projectID, userID uuid.UUID) (project.Membership, error) {
	const query = `
		SELECT ` + membershipColumns + `
		FROM project_members
		WHERE project_id = $1 AND user_id = $2`

	var row membershipRow
	err := r.pool.QueryRow(ctx, query, projectID, userID).Scan(
		&row.ID, &row.ProjectID, &row.UserID, &row.Role,
		&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
		&row.CreatedAt, &row.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Membership{}, project.ErrMembershipNotFound
	}
	if err != nil {
		return project.Membership{}, err
	}
	return row.membership(), nil
}

// List reads joined members and pending invitations in one snapshot, so
// concurrent redemption cannot produce two entries for the same address.
func (r *AccessRepository) List(ctx context.Context, projectID uuid.UUID) ([]project.Membership, error) {
	const query = `
		SELECT m.id, m.project_id, m.user_id, u.email, u.name,
		       m.role, m.can_view, m.can_update, m.can_add, m.can_delete,
		       m.created_at, m.updated_at, NULL::timestamptz AS invitation_expires_at
		FROM project_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.project_id = $1
		UNION ALL
		SELECT i.id, i.project_id, '00000000-0000-0000-0000-000000000000'::uuid, i.email, '',
		       i.role, i.can_view, i.can_update, i.can_add, i.can_delete,
		       i.created_at, i.updated_at, i.code_expires_at
		FROM project_invitations i
		WHERE i.project_id = $1 AND i.used_at IS NULL AND i.code_expires_at > NOW()
		  AND NOT EXISTS (
		      SELECT 1 FROM project_members m
		      JOIN users u ON u.id = m.user_id
		      WHERE m.project_id = i.project_id AND u.email = i.email
		  )
		ORDER BY created_at, id`

	rows, err := r.pool.Query(ctx, query, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	memberships := make([]project.Membership, 0)
	for rows.Next() {
		var row membershipUserRow
		if err := rows.Scan(&row.ID, &row.ProjectID, &row.UserID, &row.Email, &row.Name, &row.Role,
			&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
			&row.CreatedAt, &row.UpdatedAt, &row.InvitationExpiresAt); err != nil {
			return nil, err
		}
		memberships = append(memberships, row.membership())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return memberships, nil
}

type invitationRow struct {
	ID            uuid.UUID
	ProjectID     uuid.UUID
	Email         string
	Role          string
	CanView       bool
	CanUpdate     bool
	CanAdd        bool
	CanDelete     bool
	Code          string
	CodeExpiresAt time.Time
	UsedAt        *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (r invitationRow) invitation() project.ProjectInvitation {
	return project.ProjectInvitation{
		ID:            r.ID,
		ProjectID:     r.ProjectID,
		Email:         r.Email,
		Role:          project.Role(r.Role),
		Permissions:   project.Permissions{View: r.CanView, Update: r.CanUpdate, Add: r.CanAdd, Delete: r.CanDelete},
		CodeHash:      r.Code,
		CodeExpiresAt: r.CodeExpiresAt,
		UsedAt:        r.UsedAt,
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

// CreateOrUpdate inserts a pending invitation or renews the pending invitation
// for the same project/email with a new code/expiry and settings.
func (r *AccessRepository) CreateOrUpdate(ctx context.Context, invitation project.ProjectInvitation) (project.ProjectInvitation, error) {
	const query = `
		INSERT INTO project_invitations
			(project_id, email, role, can_view, can_update, can_add, can_delete, code, code_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (project_id, email) WHERE used_at IS NULL DO UPDATE
		SET code = EXCLUDED.code,
		    role = EXCLUDED.role,
		    can_view = EXCLUDED.can_view,
		    can_update = EXCLUDED.can_update,
		    can_add = EXCLUDED.can_add,
		    can_delete = EXCLUDED.can_delete,
		    code_expires_at = EXCLUDED.code_expires_at,
		    updated_at = NOW()
		RETURNING id, project_id, email, role, can_view, can_update, can_add, can_delete,
		          code, code_expires_at, used_at, created_at, updated_at`

	var row invitationRow
	err := r.pool.QueryRow(ctx, query,
		invitation.ProjectID, invitation.Email, string(invitation.Role),
		invitation.Permissions.View, invitation.Permissions.Update, invitation.Permissions.Add, invitation.Permissions.Delete,
		invitation.CodeHash, invitation.CodeExpiresAt,
	).Scan(&row.ID, &row.ProjectID, &row.Email, &row.Role,
		&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
		&row.Code, &row.CodeExpiresAt, &row.UsedAt, &row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		return project.ProjectInvitation{}, err
	}
	return row.invitation(), nil
}

// FindByCodeHash returns the invitation with the given SHA-256 code hash or
// project.ErrInvitationNotFound.
func (r *AccessRepository) FindByCodeHash(ctx context.Context, codeHash string) (project.ProjectInvitation, error) {
	const query = `
		SELECT id, project_id, email, role, can_view, can_update, can_add, can_delete,
		       code, code_expires_at, used_at, created_at, updated_at
		FROM project_invitations
		WHERE code = $1`

	var row invitationRow
	err := r.pool.QueryRow(ctx, query, codeHash).Scan(
		&row.ID, &row.ProjectID, &row.Email, &row.Role,
		&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
		&row.Code, &row.CodeExpiresAt, &row.UsedAt, &row.CreatedAt, &row.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.ProjectInvitation{}, project.ErrInvitationNotFound
	}
	if err != nil {
		return project.ProjectInvitation{}, err
	}
	return row.invitation(), nil
}

// Redeem atomically marks the invitation used and inserts the membership. A
// used invitation or duplicate membership rolls back and returns the sentinel
// error so the caller can map it to the HTTP response.
func (r *AccessRepository) Redeem(ctx context.Context, invitationID uuid.UUID, membership project.Membership) (project.Membership, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return project.Membership{}, err
	}
	defer tx.Rollback(ctx)

	const markUsed = `
		UPDATE project_invitations
		SET used_at = NOW(), updated_at = NOW()
		WHERE id = $1 AND used_at IS NULL
		RETURNING id`
	var invited uuid.UUID
	if err := tx.QueryRow(ctx, markUsed, invitationID).Scan(&invited); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return project.Membership{}, project.ErrInvitationNotFound
		}
		return project.Membership{}, err
	}

	const insert = `
		INSERT INTO project_members (project_id, user_id, role, can_view, can_update, can_add, can_delete)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (project_id, user_id) DO NOTHING
		RETURNING ` + membershipColumns
	var row membershipRow
	err = tx.QueryRow(ctx, insert,
		membership.ProjectID, membership.UserID, string(membership.Role),
		membership.Permissions.View, membership.Permissions.Update, membership.Permissions.Add, membership.Permissions.Delete,
	).Scan(&row.ID, &row.ProjectID, &row.UserID, &row.Role,
		&row.CanView, &row.CanUpdate, &row.CanAdd, &row.CanDelete,
		&row.CreatedAt, &row.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Membership{}, project.ErrAlreadyMember
	}
	if err != nil {
		return project.Membership{}, err
	}

	created := row.membership()
	created.Role = membership.Role
	created.Permissions = membership.Permissions
	if err := tx.Commit(ctx); err != nil {
		return project.Membership{}, err
	}
	return created, nil
}
