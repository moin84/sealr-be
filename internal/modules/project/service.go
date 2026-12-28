package project

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

// Service owns project CRUD and project membership/invitation use cases. It
// depends on repository ports, the user repository, a password hasher, and the
// frontend URL used for invitation links; it has no HTTP or SQL details.
type Service struct {
	projects    Repository
	memberships MembershipRepository
	invitations InvitationRepository
	users       user.Repository
	hasher      PasswordHasher
	frontendURL string
}

// Dependencies are the collaborators required by the project service. CRUD
// only needs Projects; invitations/redemption need the rest.
type Dependencies struct {
	Projects    Repository
	Memberships MembershipRepository
	Invitations InvitationRepository
	Users       user.Repository
	Hasher      PasswordHasher
	FrontendURL string
}

// NewService wires project use cases to their collaborators.
func NewService(deps Dependencies) (*Service, error) {
	if deps.Projects == nil {
		return nil, errors.New("project service requires a project repository")
	}
	return &Service{
		projects:    deps.Projects,
		memberships: deps.Memberships,
		invitations: deps.Invitations,
		users:       deps.Users,
		hasher:      deps.Hasher,
		frontendURL: strings.TrimRight(deps.FrontendURL, "/"),
	}, nil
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
	if _, err := s.memberships.Get(ctx, id, actor.ID); err != nil {
		if errors.Is(err, ErrMembershipNotFound) {
			return Project{}, ErrForbidden
		}
		return Project{}, err
	}
	return found, nil
}

// GetMembership returns a membership after confirming the project exists.
func (s *Service) GetMembership(ctx context.Context, projectID, userID uuid.UUID) (Membership, error) {
	if _, err := s.projects.Get(ctx, projectID); err != nil {
		return Membership{}, err
	}
	return s.memberships.Get(ctx, projectID, userID)
}

// ListMembers returns joined members and pending invitations for a project.
func (s *Service) ListMembers(ctx context.Context, projectID uuid.UUID) ([]Membership, error) {
	if _, err := s.projects.Get(ctx, projectID); err != nil {
		return nil, err
	}
	return s.memberships.List(ctx, projectID)
}

// Invite creates or renews a project invitation. Super admins may invite only
// project admins; project admins may invite only members. Members always have
// view, and project admins receive all permissions. The plaintext code/link is
// returned once; only the SHA-256 hash is stored.
func (s *Service) Invite(ctx context.Context, actor user.User, projectID uuid.UUID, email, role string, permissions Permissions, expiresAt time.Time) (CreatedInvitation, error) {
	if actor.Status != user.StatusActive {
		return CreatedInvitation{}, ErrForbidden
	}
	if !expiresAt.After(time.Now()) {
		return CreatedInvitation{}, ErrInvalidExpiration
	}
	email = user.NormalizeEmail(email)
	if err := user.ValidateEmail(email); err != nil {
		return CreatedInvitation{}, err
	}
	parsedRole, err := parseRole(role)
	if err != nil {
		return CreatedInvitation{}, err
	}

	if _, err := s.projects.Get(ctx, projectID); err != nil {
		return CreatedInvitation{}, err
	}

	if actor.Role == user.RoleSuperAdmin {
		if parsedRole != RoleProjectAdmin {
			return CreatedInvitation{}, ErrForbidden
		}
		permissions = AllPermissions()
	} else {
		membership, err := s.memberships.Get(ctx, projectID, actor.ID)
		if err != nil {
			if errors.Is(err, ErrMembershipNotFound) {
				return CreatedInvitation{}, ErrForbidden
			}
			return CreatedInvitation{}, err
		}
		if membership.Role != RoleProjectAdmin {
			return CreatedInvitation{}, ErrForbidden
		}
		if parsedRole != RoleMember {
			return CreatedInvitation{}, ErrForbidden
		}
		permissions = MemberPermissions(permissions.Update, permissions.Add, permissions.Delete)
	}

	invitee, err := s.users.FindByEmail(ctx, email)
	switch {
	case err == nil:
		if invitee.Status != user.StatusActive {
			return CreatedInvitation{}, user.ErrEmailExists
		}
		if _, err := s.memberships.Get(ctx, projectID, invitee.ID); err == nil {
			return CreatedInvitation{}, ErrAlreadyMember
		} else if !errors.Is(err, ErrMembershipNotFound) {
			return CreatedInvitation{}, err
		}
	case errors.Is(err, user.ErrUserNotFound):
		// New users are created when the invitation is redeemed.
	default:
		return CreatedInvitation{}, err
	}

	code, codeHash, err := newInvitationCode()
	if err != nil {
		return CreatedInvitation{}, err
	}
	created, err := s.invitations.CreateOrUpdate(ctx, ProjectInvitation{
		ProjectID:     projectID,
		Email:         email,
		Role:          parsedRole,
		Permissions:   permissions,
		CodeHash:      codeHash,
		CodeExpiresAt: expiresAt.UTC(),
	})
	if err != nil {
		return CreatedInvitation{}, err
	}
	return CreatedInvitation{
		ID:            created.ID,
		ProjectID:     created.ProjectID,
		Email:         created.Email,
		Role:          created.Role,
		Permissions:   created.Permissions,
		Code:          code,
		Link:          s.frontendURL + "/join?code=" + url.QueryEscape(code),
		CodeExpiresAt: created.CodeExpiresAt,
		CreatedAt:     created.CreatedAt,
	}, nil
}

// RedeemInvitation redeems a single-use project invitation. If the email has no
// account it creates one with the supplied name/password; if it has an active
// account it verifies the password. On success the membership is created and
// the invitation is consumed atomically.
func (s *Service) RedeemInvitation(ctx context.Context, code, email, name, password string) (RedemptionResult, error) {
	code = strings.TrimSpace(code)
	email = user.NormalizeEmail(email)
	if code == "" {
		return RedemptionResult{}, ErrInvalidInvitation
	}
	if err := user.ValidateEmail(email); err != nil {
		return RedemptionResult{}, ErrInvalidInvitation
	}

	invitation, err := s.invitations.FindByCodeHash(ctx, hashCode(code))
	if err != nil {
		if errors.Is(err, ErrInvitationNotFound) {
			return RedemptionResult{}, ErrInvalidInvitation
		}
		return RedemptionResult{}, err
	}
	if invitation.UsedAt != nil || invitation.CodeExpiresAt.Before(time.Now()) || invitation.Email != email {
		return RedemptionResult{}, ErrInvalidInvitation
	}

	invitee, err := s.users.FindByEmail(ctx, email)
	switch {
	case errors.Is(err, user.ErrUserNotFound):
		name, err := user.ValidateName(name)
		if err != nil {
			return RedemptionResult{}, err
		}
		if err := user.ValidatePassword(password); err != nil {
			return RedemptionResult{}, err
		}
		passwordHash, err := s.hasher.Hash(password)
		if err != nil {
			return RedemptionResult{}, err
		}
		codeHash, err := newRandomHash()
		if err != nil {
			return RedemptionResult{}, err
		}
		created, err := s.users.Create(ctx, user.User{
			ID:           uuid.New(),
			Email:        email,
			Name:         name,
			PasswordHash: passwordHash,
			Code:         codeHash,
			Status:       user.StatusActive,
			Role:         user.RoleUser,
		})
		if err != nil {
			if !errors.Is(err, user.ErrEmailExists) {
				return RedemptionResult{}, err
			}
			// Lost a race to create the account; redeem into the existing one.
			invitee, err = s.users.FindByEmail(ctx, email)
			if err != nil {
				return RedemptionResult{}, ErrInvalidInvitation
			}
			if invitee.Status != user.StatusActive {
				return RedemptionResult{}, ErrInvalidCredentials
			}
			if !s.hasher.Verify(invitee.PasswordHash, password) {
				return RedemptionResult{}, ErrInvalidCredentials
			}
		} else {
			invitee = created
		}
	case err != nil:
		return RedemptionResult{}, err
	default:
		if invitee.Status != user.StatusActive {
			return RedemptionResult{}, ErrInvalidCredentials
		}
		if !s.hasher.Verify(invitee.PasswordHash, password) {
			return RedemptionResult{}, ErrInvalidCredentials
		}
	}

	if _, err := s.memberships.Get(ctx, invitation.ProjectID, invitee.ID); err == nil {
		return RedemptionResult{}, ErrAlreadyMember
	} else if !errors.Is(err, ErrMembershipNotFound) {
		return RedemptionResult{}, err
	}

	membership, err := s.invitations.Redeem(ctx, invitation.ID, Membership{
		ProjectID:   invitation.ProjectID,
		UserID:      invitee.ID,
		Role:        invitation.Role,
		Permissions: invitation.Permissions,
	})
	if err != nil {
		if errors.Is(err, ErrInvitationNotFound) {
			return RedemptionResult{}, ErrInvalidInvitation
		}
		if errors.Is(err, ErrAlreadyMember) {
			return RedemptionResult{}, ErrAlreadyMember
		}
		return RedemptionResult{}, err
	}
	return RedemptionResult{User: invitee, Membership: membership}, nil
}

func parseRole(value string) (Role, error) {
	switch strings.TrimSpace(value) {
	case string(RoleProjectAdmin), "admin":
		return RoleProjectAdmin, nil
	case string(RoleMember):
		return RoleMember, nil
	default:
		return "", ErrInvalidRole
	}
}

func newInvitationCode() (string, string, error) {
	code, hash, err := newRandomCodeAndHash()
	return code, hash, err
}

func newRandomHash() (string, error) {
	_, hash, err := newRandomCodeAndHash()
	return hash, err
}

func newRandomCodeAndHash() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	code := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(code))
	return code, hex.EncodeToString(sum[:]), nil
}

func hashCode(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
