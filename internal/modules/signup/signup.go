// Package signup orchestrates invitation redemption and the one-time
// super-user bootstrap behind a single application use case.
package signup

import (
	"context"
	"errors"

	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
)

// Result contains the activated/created user. No session is started here; the
// client signs in separately with POST /api/session.
type Result struct {
	User user.User
}

type SuperUserResolver interface {
	HasSuperAdmin(ctx context.Context) (bool, error)
	Signup(ctx context.Context, code, email, name, password string) (user.User, error)
}

type InviteResolver interface {
	Redeem(ctx context.Context, code, email, name, password string) (user.User, error)
}

// ProjectInvitationResolver redeems a project-scoped invitation, creating or
// matching the account and adding the project membership. It is optional so the
// signup use case remains usable without project invitations wired.
type ProjectInvitationResolver interface {
	RedeemInvitation(ctx context.Context, code, email, name, password string) (project.RedemptionResult, error)
}

// Service coordinates the gate and the two redemption paths. It keeps HTTP
// and persistence concerns out of the transport handler.
type Service struct {
	superUser SuperUserResolver
	invite    InviteResolver
	project   ProjectInvitationResolver
}

// NewService wires the use case. The super-user and invite services satisfy
// their resolvers. The project invitation resolver is optional.
func NewService(superUser SuperUserResolver, invite InviteResolver, projectInvitations ProjectInvitationResolver) (*Service, error) {
	if superUser == nil || invite == nil {
		return nil, errors.New("signup requires super-user and invite dependencies")
	}
	return &Service{
		superUser: superUser,
		invite:    invite,
		project:   projectInvitations,
	}, nil
}

// Register redeems the supplied invitation code. Before a super admin exists,
// the code must be the bootstrap code; after that, it must be a pending
// invitation. On success the account is activated and returned; no session is
// created. The client signs in with POST /api/session.
func (s *Service) Register(ctx context.Context, email, name, password, code string) (Result, error) {
	hasSuperAdmin, err := s.superUser.HasSuperAdmin(ctx)
	if err != nil {
		return Result{}, err
	}

	var account user.User
	if !hasSuperAdmin {
		account, err = s.superUser.Signup(ctx, code, email, name, password)
		if err != nil {
			return Result{}, err
		}
	} else if s.project != nil {
		result, projectErr := s.project.RedeemInvitation(ctx, code, email, name, password)
		if projectErr == nil {
			account = result.User
		} else if !errors.Is(projectErr, project.ErrInvalidInvitation) {
			return Result{}, projectErr
		} else {
			account, err = s.invite.Redeem(ctx, code, email, name, password)
			if err != nil {
				return Result{}, err
			}
		}
	} else {
		account, err = s.invite.Redeem(ctx, code, email, name, password)
		if err != nil {
			return Result{}, err
		}
	}

	return Result{User: account}, nil
}
