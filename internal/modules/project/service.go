package project

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

// Service owns project and project membership use cases.
type Service struct {
	projects    Repository
	memberships MembershipRepository
}

// Dependencies are the repositories required by the project service.
type Dependencies struct {
	Projects    Repository
	Memberships MembershipRepository
}

func NewService(deps Dependencies) (*Service, error) {
	if deps.Projects == nil {
		return nil, errors.New("project service requires a project repository")
	}
	return &Service{projects: deps.Projects, memberships: deps.Memberships}, nil
}

// Create validates the name, derives a unique slug, and stores the project with
// the requested status (default active). Slug collisions are retried with -2, -3, ... suffixes.
func (s *Service) Create(ctx context.Context, input CreateInput) (Project, error) {
	name, err := ValidateName(input.Name)
	if err != nil {
		return Project{}, err
	}

	description, err := validateDescription(input.Description)
	if err != nil {
		return Project{}, err
	}
	status := StatusActive
	if input.Status != nil {
		status, err = ValidateStatus(*input.Status)
		if err != nil {
			return Project{}, err
		}
	}
	base := Slugify(name)
	const maxAttempts = 1000
	slug := base
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		created, err := s.projects.Create(ctx, Project{Name: name, Slug: slug, Description: description, Status: status})
		if err == nil {
			return created, nil
		}
		if !errors.Is(err, ErrSlugConflict) {
			return Project{}, err
		}
		if attempt == maxAttempts {
			return Project{}, ErrSlugConflict
		}
		slug = fmt.Sprintf("%s-%d", base, attempt+1)
	}
	return Project{}, ErrSlugConflict
}

// Update applies a partial update. Nil fields are left unchanged; at least one
// field must be supplied. Supplying name regenerates the slug (with a numeric
// suffix on collision); supplying only status keeps the existing slug. The slug
// is not a request field.
func (s *Service) Update(ctx context.Context, id uuid.UUID, input UpdateInput) (Project, error) {
	if id == (uuid.UUID{}) {
		return Project{}, ErrProjectNotFound
	}
	name, status := input.Name, input.Status
	if name == nil && status == nil && input.Description == nil {
		return Project{}, ErrNoChanges
	}

	var description *string
	if input.Description != nil {
		value, err := validateDescription(*input.Description)
		if err != nil {
			return Project{}, err
		}
		description = &value
	}
	var nameValue *string
	if name != nil {
		trimmed, err := ValidateName(*name)
		if err != nil {
			return Project{}, err
		}
		nameValue = &trimmed
	}

	var statusValue *string
	if status != nil {
		normalized, err := ValidateStatus(*status)
		if err != nil {
			return Project{}, err
		}
		statusValue = &normalized
	}

	if nameValue == nil {
		return s.projects.Update(ctx, id, UpdateInput{Status: statusValue, Description: description})
	}

	base := Slugify(*nameValue)
	const maxAttempts = 1000
	slug := base
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		updated, err := s.projects.Update(ctx, id, UpdateInput{
			Name: nameValue, Description: description,
			Slug:   &slug,
			Status: statusValue,
		})
		if err == nil {
			return updated, nil
		}
		if !errors.Is(err, ErrSlugConflict) {
			return Project{}, err
		}
		if attempt == maxAttempts {
			return Project{}, ErrSlugConflict
		}
		slug = fmt.Sprintf("%s-%d", base, attempt+1)
	}
	return Project{}, ErrSlugConflict
}

// List returns every project, newest first, with member counts.
func (s *Service) List(ctx context.Context) ([]Project, error) {
	return s.projects.List(ctx)
}

// ListForActor returns the projects visible to the actor: every project for a
// super admin, otherwise the projects the actor belongs to.
func (s *Service) ListForActor(ctx context.Context, actor user.User) ([]Project, error) {
	if actor.Role == user.RoleSuperAdmin {
		return s.projects.List(ctx)
	}
	return s.projects.ListByMember(ctx, actor.ID)
}

// ListPage returns one page of projects visible to the actor, filtered by the
// input and paginated with a total count.
func (s *Service) ListPage(ctx context.Context, actor user.User, input ListInput) ([]Project, int, error) {
	return s.projects.ListPage(ctx, actor.ID, input, actor.Role == user.RoleSuperAdmin)
}

// ListMembersPage returns one page of the roster visible to the actor. Pending
// assignments are visible to super admins and project admins.
func (s *Service) ListMembersPage(ctx context.Context, actor user.User, projectID uuid.UUID, input ListInput) ([]Membership, int, error) {
	if actor.Status != user.StatusActive {
		return nil, 0, ErrForbidden
	}
	found, err := s.GetForActor(ctx, actor, projectID)
	if err != nil {
		return nil, 0, err
	}
	return s.memberships.ListPage(ctx, projectID, actor.Role == user.RoleSuperAdmin || found.ActorRole == RoleProjectAdmin, input)
}

// GetForActor returns a project when the actor is a super admin or a member of
// it. A missing project yields ErrProjectNotFound; a non-member yields
// ErrForbidden.
func (s *Service) GetForActor(ctx context.Context, actor user.User, id uuid.UUID) (Project, error) {
	found, err := s.projects.Get(ctx, id)
	if err != nil {
		return Project{}, err
	}
	if actor.Role == user.RoleSuperAdmin {
		return found, nil
	}
	membership, err := s.memberships.Get(ctx, id, actor.ID)
	if err != nil {
		if errors.Is(err, ErrMembershipNotFound) {
			return Project{}, ErrForbidden
		}
		return Project{}, err
	}
	found.ActorRole = membership.Role
	return found, nil
}

// ListMembers returns the roster visible to the actor. Pending assignments are
// visible to super admins and project admins.
func (s *Service) ListMembers(ctx context.Context, actor user.User, projectID uuid.UUID) ([]Membership, error) {
	if actor.Status != user.StatusActive {
		return nil, ErrForbidden
	}
	found, err := s.GetForActor(ctx, actor, projectID)
	if err != nil {
		return nil, err
	}
	return s.memberships.List(ctx, projectID, actor.Role == user.RoleSuperAdmin || found.ActorRole == RoleProjectAdmin)
}

// AssignMember gives an invited or active workspace user a role in one project.
// Account activation makes any pending assignments effective.
func (s *Service) AssignMember(ctx context.Context, actor user.User, input Assignment) (Membership, error) {
	if actor.Status != user.StatusActive {
		return Membership{}, ErrForbidden
	}
	var projectAdminID uuid.UUID
	if actor.Role != user.RoleSuperAdmin {
		if actor.Role != user.RoleUser || actor.ID == uuid.Nil {
			return Membership{}, ErrForbidden
		}
		membership, err := s.memberships.Get(ctx, input.ProjectID, actor.ID)
		if errors.Is(err, ErrMembershipNotFound) {
			return Membership{}, ErrForbidden
		}
		if err != nil {
			return Membership{}, err
		}
		if membership.Role != RoleProjectAdmin {
			return Membership{}, ErrForbidden
		}
		projectAdminID = actor.ID
	}

	input.Email = user.NormalizeEmail(input.Email)
	if err := user.ValidateEmail(input.Email); err != nil {
		return Membership{}, err
	}
	input.Role = Role(strings.TrimSpace(string(input.Role)))
	switch input.Role {
	case RoleProjectAdmin:
		if projectAdminID != uuid.Nil {
			return Membership{}, ErrForbidden
		}
		input.Permissions = AllPermissions()
	case RoleMember:
		input.Permissions = MemberPermissions(input.Permissions.Update, input.Permissions.Add, input.Permissions.Delete)
	default:
		return Membership{}, ErrInvalidRole
	}

	return s.memberships.Assign(ctx, input, projectAdminID)
}
