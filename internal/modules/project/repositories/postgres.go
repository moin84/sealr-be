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
			SELECT pm.project_id, COUNT(*) AS member_count
			FROM project_members pm
			JOIN users u ON u.id = pm.user_id AND u.status = 'active' AND u.role = 'user'
			GROUP BY pm.project_id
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
		JOIN users member ON member.id = pm.user_id AND member.status = 'active'
		LEFT JOIN (
			SELECT pm.project_id, COUNT(*) AS member_count
			FROM project_members pm
			JOIN users u ON u.id = pm.user_id AND u.status = 'active' AND u.role = 'user'
			GROUP BY pm.project_id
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

// ListPage returns one page of projects visible to the actor, filtered by the
// input and ordered by the requested sort, with a total count.
func (r *Repository) ListPage(ctx context.Context, actorID uuid.UUID, input project.ListInput, allProjects bool) ([]project.Project, int, error) {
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

	args := make([]any, 0, 8)
	where := make([]string, 0, 4)
	joins := ""
	if !allProjects {
		args = append(args, actorID)
		joins = " JOIN project_members pm ON pm.project_id = p.id JOIN users mu ON mu.id = pm.user_id AND mu.status = 'active'"
		where = append(where, "pm.user_id = $1")
	}
	if input.Query != "" {
		pattern := "%" + input.Query + "%"
		args = append(args, pattern, pattern)
		where = append(where, "(p.name ILIKE $"+strconv.Itoa(len(args)-1)+" OR p.slug ILIKE $"+strconv.Itoa(len(args))+")")
	}
	if input.Status != "" {
		args = append(args, input.Status)
		where = append(where, "p.status = $"+strconv.Itoa(len(args)))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = "WHERE " + strings.Join(where, " AND ")
	}

	var total int
	countQuery := "SELECT COUNT(*) FROM projects p" + joins + " " + whereSQL
	if err := r.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	order := "p.created_at DESC, p.id DESC"
	switch input.Sort {
	case "created-asc":
		order = "p.created_at ASC, p.id ASC"
	case "name-asc":
		order = "lower(p.name) ASC, p.id ASC"
	case "name-desc":
		order = "lower(p.name) DESC, p.id DESC"
	}

	pageArgs := append(append([]any{}, args...), limit, offset)
	limitIndex := len(args) + 1
	offsetIndex := len(args) + 2
	query := `
		SELECT p.id, p.name, p.description, p.slug, p.status, p.created_at, p.updated_at,
		       COALESCE(m.member_count, 0)
		FROM projects p
		LEFT JOIN (
			SELECT pm.project_id, COUNT(*) AS member_count
			FROM project_members pm
			JOIN users u ON u.id = pm.user_id AND u.status = 'active' AND u.role = 'user'
			GROUP BY pm.project_id
		) m ON m.project_id = p.id` + joins + " " + whereSQL + " ORDER BY " + order +
		" LIMIT $" + strconv.Itoa(limitIndex) + " OFFSET $" + strconv.Itoa(offsetIndex)

	rows, err := r.pool.Query(ctx, query, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]project.Project, 0, limit)
	for rows.Next() {
		var item project.Project
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.Slug, &item.Status,
			&item.CreatedAt, &item.UpdatedAt, &item.MemberCount); err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// List returns all projects ordered newest first with their member counts.
func (r *Repository) List(ctx context.Context) ([]project.Project, error) {
	const query = `
		SELECT p.id, p.name, p.description, p.slug, p.status, p.created_at, p.updated_at,
		       COALESCE(m.member_count, 0)
		FROM projects p
		LEFT JOIN (
			SELECT pm.project_id, COUNT(*) AS member_count
			FROM project_members pm
			JOIN users u ON u.id = pm.user_id AND u.status = 'active' AND u.role = 'user'
			GROUP BY pm.project_id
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
