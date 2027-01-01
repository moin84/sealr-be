package project

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Role is a user's role within a single project.
type Role string

const (
	RoleProjectAdmin Role = "project_admin"
	RoleMember       Role = "member"
)

type Permissions struct {
	View   bool
	Update bool
	Add    bool
	Delete bool
}

func AllPermissions() Permissions {
	return Permissions{View: true, Update: true, Add: true, Delete: true}
}

func MemberPermissions(update, add, delete bool) Permissions {
	return Permissions{View: true, Update: update, Add: add, Delete: delete}
}

type Membership struct {
	ID                  uuid.UUID
	ProjectID           uuid.UUID
	UserID              uuid.UUID
	UserEmail           string
	UserName            string
	UserStatus          string
	InvitationExpiresAt *time.Time
	Role                Role
	Permissions         Permissions
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type Assignment struct {
	ProjectID   uuid.UUID
	Email       string
	Role        Role
	Permissions Permissions
}

type MembershipRepository interface {
	Assign(ctx context.Context, input Assignment, projectAdminID uuid.UUID) (Membership, error)
	Get(ctx context.Context, projectID, userID uuid.UUID) (Membership, error)
	List(ctx context.Context, projectID uuid.UUID, includePending bool) ([]Membership, error)
	ListPage(ctx context.Context, projectID uuid.UUID, includePending bool, input ListInput) ([]Membership, int, error)
}

var (
	ErrForbidden                  = errors.New("not authorized for this project action")
	ErrAlreadyMember              = errors.New("user is already assigned to this project")
	ErrInvalidRole                = errors.New("role must be project_admin or member")
	ErrMembershipNotFound         = errors.New("membership not found")
	ErrAccountUnavailable         = errors.New("invite this email to Sealr before assigning it to a project")
	ErrSuperAdminCannotBeAssigned = errors.New("super admins cannot be assigned to projects")
)
