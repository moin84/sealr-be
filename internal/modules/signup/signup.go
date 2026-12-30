// Package signup orchestrates invitation redemption and the one-time
// super-user bootstrap behind a single application use case.
package signup

import (
	"context"
	"errors"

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

// Service coordinates bootstrap and invitation redemption.
type Service struct {
	superUser SuperUserResolver
	invite    InviteResolver
}

func NewService(superUser SuperUserResolver, invite InviteResolver) (*Service, error) {
	if superUser == nil || invite == nil {
		return nil, errors.New("signup requires super-user and invite dependencies")
	}
	return &Service{superUser: superUser, invite: invite}, nil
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
	if hasSuperAdmin {
		account, err = s.invite.Redeem(ctx, code, email, name, password)
	} else {
		account, err = s.superUser.Signup(ctx, code, email, name, password)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{User: account}, nil
}
