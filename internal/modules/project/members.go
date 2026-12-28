package project

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"sealr/internal/modules/user"
)

// Role is a user's role within a single project. A user can be a project admin
// of many projects and a member of others; the role is per membership.
type Role string

const (
	// RoleProjectAdmin grants all four permissions for the project.
	RoleProjectAdmin Role = "project_admin"
	// RoleMember grants the permissions stored on the membership; view is
	// always true for members.
	RoleMember Role = "member"
)

// Permissions are the four actions a member may take within a project. Every
// member has View; Project admins have all four.
type Permissions struct {
	View   bool
	Update bool
	Add    bool
	Delete bool
}

// AllPermissions returns the full permission set.
func AllPermissions() Permissions {
	return Permissions{View: true, Update: true, Add: true, Delete: true}
}

// MemberPermissions builds a member permission set. View is always granted.
func MemberPermissions(update, add, delete bool) Permissions {
	return Permissions{View: true, Update: update, Add: add, Delete: delete}
}

// Membership is a project membership. UserEmail/UserName are populated by the
// repository query that joins users. On an invited roster entry, ID identifies
// the invitation and UserID is unset. Authorization uses Get, which returns only joined members.
type Membership struct {
	InvitationExpiresAt *time.Time
	ID                  uuid.UUID
	ProjectID           uuid.UUID
	UserID              uuid.UUID
	UserEmail           string
	UserName            string
	Role                Role
	Permissions         Permissions
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// ProjectInvitation is a stored, single-use invitation. CodeHash is the SHA-256
// of the plaintext code; the plaintext is never persisted.
type ProjectInvitation struct {
	ID            uuid.UUID
	ProjectID     uuid.UUID
	Email         string
	Role          Role
	Permissions   Permissions
	CodeHash      string
	CodeExpiresAt time.Time
	UsedAt        *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CreatedInvitation is an issued or renewed invitation. Code and Link are
// returned once; only CodeHash is stored.
type CreatedInvitation struct {
	ID            uuid.UUID
	ProjectID     uuid.UUID
	Email         string
	Role          Role
	Permissions   Permissions
	Code          string
	Link          string
	CodeExpiresAt time.Time
	CreatedAt     time.Time
}

// RedemptionResult is a successful project invitation redemption.
type RedemptionResult struct {
	User       user.User
	Membership Membership
}

// PasswordHasher hashes and verifies passwords. The auth bcrypt hasher satisfies
// this port.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(hash, password string) bool
}

// MembershipRepository stores project memberships.
type MembershipRepository interface {
	Create(ctx context.Context, membership Membership) (Membership, error)
	Get(ctx context.Context, projectID, userID uuid.UUID) (Membership, error)
	List(ctx context.Context, projectID uuid.UUID) ([]Membership, error)
}

// InvitationRepository stores project invitations and redeems them atomically
// with the membership insert.
type InvitationRepository interface {
	CreateOrUpdate(ctx context.Context, invitation ProjectInvitation) (ProjectInvitation, error)
	FindByCodeHash(ctx context.Context, codeHash string) (ProjectInvitation, error)
	Redeem(ctx context.Context, invitationID uuid.UUID, membership Membership) (Membership, error)
}

var (
	// ErrForbidden is returned when the caller is not a super admin or a project
	// admin of the target project, or attempts an action outside their role.
	ErrForbidden = errors.New("not authorized for this project action")
	// ErrAlreadyMember is returned when the user is already a member of the
	// project or the invitation has already been redeemed.
	ErrAlreadyMember = errors.New("user is already a member of this project")
	// ErrInvalidRole is returned for a role other than project_admin/member.
	ErrInvalidRole = errors.New("role must be project_admin or member")
	// ErrInvalidInvitation is returned for a missing, expired, used, or
	// email-mismatched project invitation code.
	ErrInvalidInvitation = errors.New("invalid, expired, or used invitation code")
	// ErrMembershipNotFound is returned when no membership matches the pair.
	ErrMembershipNotFound = errors.New("membership not found")
	// ErrInvitationNotFound is returned when no invitation matches the code hash.
	ErrInvitationNotFound = errors.New("invitation not found")
	// ErrInvalidCredentials is returned when an existing account's password is
	// wrong or the account is not active.
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrInvalidExpiration is returned when an invitation expiry is not in the
	// future.
	ErrInvalidExpiration = errors.New("invitation expiry must be in the future")
)
