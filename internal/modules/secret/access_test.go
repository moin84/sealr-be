package secret

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
)

type readAccessRepository struct {
	Repository
	member *project.Membership
	ops    *readAccessOperations
}

func (r readAccessRepository) WithMembership(_ context.Context, _, _ uuid.UUID, run func(Operations, project.Membership) error) error {
	if r.member == nil {
		return ErrForbidden
	}
	err := run(r.ops, *r.member)
	// Make the ciphertext unavailable once the access transaction ends.
	clear(r.ops.entry.Ciphertext)
	return err
}

type readAccessOperations struct {
	Operations
	grant *EnvironmentGrant
	entry EncryptedSecret
	reads int
}

func (o *readAccessOperations) EnvironmentGrant(context.Context, Scope, uuid.UUID) (*EnvironmentGrant, bool, error) {
	return o.grant, false, nil
}

func (o *readAccessOperations) GetSecret(context.Context, Scope, uuid.UUID) (EncryptedSecret, error) {
	o.reads++
	return o.entry, nil
}

func TestGetSecretRequiresReadAccess(t *testing.T) {
	ctx := context.Background()
	scope := Scope{ProjectID: uuid.New(), EnvironmentID: uuid.New()}
	entry := EncryptedSecret{Metadata: Metadata{ID: uuid.New(), Key: "TEST_KEY"}}
	crypto := encryption{rootKey: bytes.Repeat([]byte{1}, 32)}
	var err error
	entry.Ciphertext, err = crypto.seal(scope, entry.Metadata, "test-only value")
	if err != nil {
		t.Fatal(err)
	}
	active := user.User{ID: uuid.New(), Role: user.RoleUser, Status: user.StatusActive}
	super := user.User{ID: uuid.New(), Role: user.RoleSuperAdmin, Status: user.StatusActive}
	pending := user.User{ID: uuid.New(), Role: user.RoleUser, Status: user.StatusPending}
	member := &project.Membership{Role: project.RoleMember, Permissions: project.Permissions{View: true}}
	admin := &project.Membership{Role: project.RoleProjectAdmin}
	readOnly := EnvironmentGrant{}
	for _, tt := range []struct {
		name   string
		actor  user.User
		member *project.Membership
		grant  *EnvironmentGrant
		allow  bool
	}{
		{name: "super admin", actor: super, member: admin, grant: &readOnly},
		{name: "pending account", actor: pending, member: member, grant: &readOnly},
		{name: "outside project", actor: active, grant: &readOnly},
		{name: "no environment grant", actor: active, member: member},
		{name: "read grant", actor: active, member: member, grant: &readOnly, allow: true},
		{name: "joined project admin", actor: active, member: admin, allow: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ops := &readAccessOperations{entry: entry, grant: tt.grant}
			ops.entry.Ciphertext = bytes.Clone(entry.Ciphertext)
			svc := Service{repo: readAccessRepository{member: tt.member, ops: ops}, encryption: crypto}
			_, value, err := svc.GetSecret(ctx, tt.actor, scope, entry.ID, false)
			if tt.allow {
				if err != nil || value.Value == nil || *value.Value != "test-only value" || ops.reads != 1 {
					t.Fatalf("authorized read failed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrForbidden) || value.Value != nil || ops.reads != 0 {
				t.Fatalf("denied request reached the secret lookup or returned a value: %v", err)
			}
		})
	}
}
