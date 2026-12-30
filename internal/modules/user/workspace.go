package user

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

var ErrWorkspaceForbidden = errors.New("workspace member list requires a super admin")

type WorkspaceMember struct {
	ID     uuid.UUID
	Name   string
	Email  string
	Role   string
	Status string
}

type WorkspaceListInput struct {
	Limit, Offset int
	Query         string
	Status        string
	Sort          string
}

type WorkspacePage struct {
	Items        []WorkspaceMember
	Total        int
	OverallTotal int
	PendingCount int
	Limit        int
	Offset       int
	HasMore      bool
	SuperAdmin   *WorkspaceMember
}

type WorkspaceRepository interface {
	ListWorkspaceMembers(ctx context.Context) ([]WorkspaceMember, error)
	ListWorkspaceMembersPage(ctx context.Context, input WorkspaceListInput) (WorkspacePage, error)
}

type WorkspaceService struct {
	users WorkspaceRepository
}

func NewWorkspaceService(users WorkspaceRepository) *WorkspaceService {
	return &WorkspaceService{users: users}
}

func (s *WorkspaceService) ListMembers(ctx context.Context, actor User) ([]WorkspaceMember, error) {
	if actor.Status != StatusActive || actor.Role != RoleSuperAdmin {
		return nil, ErrWorkspaceForbidden
	}
	return s.users.ListWorkspaceMembers(ctx)
}

func (s *WorkspaceService) ListMembersPage(ctx context.Context, actor User, input WorkspaceListInput) (WorkspacePage, error) {
	if actor.Status != StatusActive || actor.Role != RoleSuperAdmin {
		return WorkspacePage{}, ErrWorkspaceForbidden
	}
	return s.users.ListWorkspaceMembersPage(ctx, input)
}
