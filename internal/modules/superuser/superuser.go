// Package superuser implements the one-time super-user provisioning flow.
// A deployment supplies a single-use code. Until a super admin exists, public
// signup is closed; the first signup with the code activates the pending
// account and consumes the code. After that, only invitations can sign up.
package superuser

import (
	"context"
	"errors"

	"sealr/internal/modules/user"
)

// Store is the persistence port for super user codes and the pending account.
type Store interface {
	// Ensure creates or refreshes the pending account for a new super user code.
	// It reports whether signup is open. A code that was already used keeps
	// signup closed.
	Ensure(ctx context.Context, codeHash string) (open bool, err error)
	// Redeem activates the pending account when codeHash matches and consumes
	// the code. It is atomic and rejects concurrent super-admin creation.
	Redeem(ctx context.Context, codeHash, email, name, passwordHash string) (user.User, error)
	HasSuperAdmin(ctx context.Context) (bool, error)
	// Close consumes an unused super user code and leaves the gate closed.
	Close(ctx context.Context) error
}

var (
	// ErrNotConfigured means no super user code is available and no super admin
	// exists, so signup cannot be opened.
	ErrNotConfigured = errors.New("super user code is not configured")
	// ErrInvalidCode means the code is missing, wrong, already used, or the
	// pending account is no longer redeemable. The API exposes it generically.
	ErrInvalidCode = errors.New("invalid signup code")
	// ErrClosed means a super admin already exists and the super-user flow is
	// no longer available.
	ErrClosed = errors.New("super admin already exists")
)
