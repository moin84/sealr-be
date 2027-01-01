// Package project owns project creation and updates, including slug derivation
// and the project lifecycle. It has no persistence or HTTP details.
package project

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Project is the domain representation of a project. MemberCount is populated
// by the list query and is zero for create/update results.
type Project struct {
	ID          uuid.UUID
	Name        string
	Description string
	Slug        string
	Status      string
	MemberCount int
	ActorRole   Role
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const (
	// StatusActive is the default lifecycle state for new projects.
	StatusActive = "active"
	// StatusInactive remains valid for existing projects and clients.
	StatusInactive = "inactive"
	StatusDraft    = "draft"
	StatusArchived = "archived"
)

// Repository is the persistence port implemented by the PostgreSQL adapter.
type ListInput struct {
	Limit, Offset int
	Query         string
	Status        string
	Role          string
	Sort          string
}

type Repository interface {
	Create(ctx context.Context, project Project) (Project, error)
	Update(ctx context.Context, id uuid.UUID, update UpdateInput) (Project, error)
	Get(ctx context.Context, id uuid.UUID) (Project, error)
	List(ctx context.Context) ([]Project, error)
	ListByMember(ctx context.Context, userID uuid.UUID) ([]Project, error)
	ListPage(ctx context.Context, actorID uuid.UUID, input ListInput, allProjects bool) ([]Project, int, error)
}

type CreateInput struct {
	Name        string
	Description string
	Status      *string
}

// UpdateInput carries the fields to change. A nil field leaves it unchanged.
// When Name is set, the service derives a new Slug (with a numeric suffix on
// collision) and includes it here; the repository does not derive slugs.
type UpdateInput struct {
	Name        *string
	Description *string
	Slug        *string
	Status      *string
}

var (
	// ErrProjectNotFound is returned when no project matches the ID.
	ErrProjectNotFound = errors.New("project not found")
	// ErrSlugConflict is returned when a generated slug already exists.
	// The service retries with a numeric suffix before surfacing it.
	ErrSlugConflict = errors.New("project slug conflict")
	// ErrNameRequired is returned for a missing or blank project name.
	ErrNameRequired = errors.New("name is required")
	// ErrNameTooLong is returned when a project name exceeds 100 characters.
	ErrNameTooLong        = errors.New("name must be at most 100 characters")
	ErrDescriptionTooLong = errors.New("description must be at most 500 characters")
	ErrInvalidStatus      = errors.New("status must be active, draft, archived or inactive")
	// ErrNoChanges is returned when an update carries no editable fields.
	ErrNoChanges = errors.New("name, description or status is required")
)

var nonSlugCharacters = regexp.MustCompile(`[^a-z0-9]+`)

// ValidateName returns a trimmed project name and enforces the 1-100 character
// limit. The limit is counted in runes so it matches the database's
// char_length check for non-ASCII names.
func ValidateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ErrNameRequired
	}
	if utf8.RuneCountInString(name) > 100 {
		return "", ErrNameTooLong
	}
	return name, nil
}

func validateDescription(value string) (string, error) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > 500 {
		return "", ErrDescriptionTooLong
	}
	return value, nil
}

// ValidateStatus normalizes and validates a lifecycle status.
func ValidateStatus(status string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case StatusActive, StatusDraft, StatusArchived, StatusInactive:
	default:
		return "", ErrInvalidStatus
	}
	return status, nil
}

// Slugify converts a name into a lowercase, ASCII, hyphen-separated slug. Names
// with no ASCII slug characters fall back to "project"; collisions are handled
// by the service with a numeric suffix.
func Slugify(name string) string {
	slug := nonSlugCharacters.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		return "project"
	}
	return slug
}
