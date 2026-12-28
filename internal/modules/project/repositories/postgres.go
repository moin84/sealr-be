package postgres

import (
	"context"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"sealr/internal/modules/project"
)

// Repository stores projects in PostgreSQL.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository builds a project repository from a connection pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

const projectColumns = `id, name, description, slug, status, created_at, updated_at`

// Create inserts a project with the supplied name and slug. The service retries
// when the unique slug constraint is violated; the adapter maps that violation
// to project.ErrSlugConflict.
func (r *Repository) Create(ctx context.Context, input project.Project) (project.Project, error) {
	const query = `
		INSERT INTO projects (name, slug, status, description)
		VALUES ($1, $2, $3, $4)
		RETURNING ` + projectColumns

	var created project.Project
	err := r.pool.QueryRow(ctx, query, input.Name, input.Slug, input.Status, input.Description).
		Scan(&created.ID, &created.Name, &created.Description, &created.Slug, &created.Status,
			&created.CreatedAt, &created.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "projects_slug_key" {
			return project.Project{}, project.ErrSlugConflict
		}
		return project.Project{}, err
	}
	return created, nil
}

// Update applies the non-nil fields from updateInput (name, description, slug, and/or
// status) and returns the updated project. A missing ID yields
// project.ErrProjectNotFound; a slug collision yields project.ErrSlugConflict
// so the service can retry with a numeric suffix.
func (r *Repository) Update(ctx context.Context, id uuid.UUID, update project.UpdateInput) (project.Project, error) {
	setColumns := ""
	args := make([]any, 0, 5)
	args = append(args, id)

	if update.Name != nil {
		setColumns += "name = $" + strconv.Itoa(len(args)+1) + ", "
		args = append(args, *update.Name)
	}
	if update.Description != nil {
		setColumns += "description = $" + strconv.Itoa(len(args)+1) + ", "
		args = append(args, *update.Description)
	}
	if update.Slug != nil {
		setColumns += "slug = $" + strconv.Itoa(len(args)+1) + ", "
		args = append(args, *update.Slug)
	}
	if update.Status != nil {
		setColumns += "status = $" + strconv.Itoa(len(args)+1) + ", "
		args = append(args, *update.Status)
	}
	if setColumns == "" {
		return project.Project{}, project.ErrNoChanges
	}
	setColumns += "updated_at = NOW()"

	query := `
		UPDATE projects
		SET ` + setColumns + `
		WHERE id = $1
		RETURNING ` + projectColumns

	var updated project.Project
	err := r.pool.QueryRow(ctx, query, args...).Scan(&updated.ID, &updated.Name, &updated.Description, &updated.Slug, &updated.Status,
		&updated.CreatedAt, &updated.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Project{}, project.ErrProjectNotFound
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "projects_slug_key" {
			return project.Project{}, project.ErrSlugConflict
		}
		return project.Project{}, err
	}
	return updated, nil
}

// Get returns a project by ID with its member count, or
// project.ErrProjectNotFound.
func (r *Repository) Get(ctx context.Context, id uuid.UUID) (project.Project, error) {
	const query = `
		SELECT p.id, p.name, p.description, p.slug, p.status, p.created_at, p.updated_at,
		       COALESCE(m.member_count, 0)
		FROM projects p
		LEFT JOIN (
			SELECT project_id, COUNT(*) AS member_count
			FROM project_members
			GROUP BY project_id
		) m ON m.project_id = p.id
		WHERE p.id = $1`

	var found project.Project
	err := r.pool.QueryRow(ctx, query, id).Scan(&found.ID, &found.Name, &found.Description, &found.Slug, &found.Status,
		&found.CreatedAt, &found.UpdatedAt, &found.MemberCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return project.Project{}, project.ErrProjectNotFound
	}
	if err != nil {
		return project.Project{}, err
	}
	return found, nil
}

// ListByMember returns the projects the user belongs to, newest first, with
// their member counts.
func (r *Repository) ListByMember(ctx context.Context, userID uuid.UUID) ([]project.Project, error) {
	const query = `
		SELECT p.id, p.name, p.description, p.slug, p.status, p.created_at, p.updated_at,
		       COALESCE(m.member_count, 0)
		FROM projects p
		JOIN project_members pm ON pm.project_id = p.id
		LEFT JOIN (
			SELECT project_id, COUNT(*) AS member_count
			FROM project_members
			GROUP BY project_id
		) m ON m.project_id = p.id
		WHERE pm.user_id = $1
		ORDER BY p.created_at DESC, p.id DESC`

	rows, err := r.pool.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := make([]project.Project, 0)
	for rows.Next() {
		var project project.Project
		if err := rows.Scan(&project.ID, &project.Name, &project.Description, &project.Slug, &project.Status,
			&project.CreatedAt, &project.UpdatedAt, &project.MemberCount); err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return projects, nil
}

// List returns all projects ordered newest first with their member counts.
func (r *Repository) List(ctx context.Context) ([]project.Project, error) {
	const query = `
		SELECT p.id, p.name, p.description, p.slug, p.status, p.created_at, p.updated_at,
		       COALESCE(m.member_count, 0)
		FROM projects p
		LEFT JOIN (
			SELECT project_id, COUNT(*) AS member_count
			FROM project_members
			GROUP BY project_id
		) m ON m.project_id = p.id
		ORDER BY p.created_at DESC, p.id DESC`

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := make([]project.Project, 0)
	for rows.Next() {
		var project project.Project
		if err := rows.Scan(&project.ID, &project.Name, &project.Description, &project.Slug, &project.Status,
			&project.CreatedAt, &project.UpdatedAt, &project.MemberCount); err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return projects, nil
}
