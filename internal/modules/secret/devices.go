package secret

import (
	"bytes"
	"context"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"sealr/internal/modules/project"
	"sealr/internal/modules/user"
	"sealr/internal/secretwire"
)

func (s *Service) EnrollDevice(ctx context.Context, actor user.User, projectID uuid.UUID, enrollment secretwire.Enrollment) (secretwire.Device, error) {
	device := enrollment.Device
	if device.ID == uuid.Nil || device.User != uuid.Nil || len(device.Recipient) > 128 || !enrollment.Verify(projectID) {
		return secretwire.Device{}, ErrDeviceProof
	}
	if _, err := age.ParseX25519Recipient(device.Recipient); err != nil {
		return secretwire.Device{}, ErrDeviceProof
	}
	err := s.withMembership(ctx, actor, projectID, func(ops Operations, _ project.Membership) error {
		return ops.EnrollDevice(ctx, projectID, device)
	})
	if err != nil {
		return secretwire.Device{}, err
	}
	device.User = actor.ID
	return device, nil
}

func (s *Service) ListEnvironmentDevices(ctx context.Context, actor user.User, scope Scope) ([]secretwire.DeviceStatus, error) {
	var devices []secretwire.DeviceStatus
	err := s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		managed, err := ops.ManagedKeys(ctx, scope)
		if err != nil {
			return err
		}
		if !managed {
			return ErrEncryptionMode
		}
		devices, err = ops.ListEnvironmentDevices(ctx, scope)
		return err
	})
	return devices, err
}

func (s *Service) GetDevice(ctx context.Context, actor user.User, projectID, deviceID uuid.UUID) (secretwire.Device, error) {
	var device secretwire.Device
	err := s.withProjectAdmin(ctx, actor, projectID, func(ops Operations) error {
		var err error
		device, err = ops.FindDevice(ctx, projectID, deviceID)
		return err
	})
	return device, err
}

func (s *Service) RevokeDevice(ctx context.Context, actor user.User, projectID, deviceID uuid.UUID) error {
	return s.withMembership(ctx, actor, projectID, func(ops Operations, member project.Membership) error {
		return ops.RevokeDevice(ctx, projectID, deviceID, member.Role == project.RoleProjectAdmin)
	})
}

func (s *Service) PublishDevicePackage(ctx context.Context, actor user.User, scope Scope, delivery secretwire.Delivery) error {
	return s.withProjectAdmin(ctx, actor, scope.ProjectID, func(ops Operations) error {
		managed, err := ops.ManagedKeys(ctx, scope)
		if err != nil {
			return err
		}
		if !managed {
			return ErrEncryptionMode
		}
		grant := delivery.Grant
		if len(delivery.Package) == 0 || len(delivery.Package) > 16384 ||
			grant.Project != scope.ProjectID || grant.Environment != scope.EnvironmentID ||
			!bytes.Equal(grant.PackageHash, secretwire.Digest(delivery.Package)) || !grant.Verify() {
			return ErrDeviceProof
		}
		device, err := ops.FindDevice(ctx, scope.ProjectID, grant.Device.ID)
		if err != nil {
			return err
		}
		if device.User != grant.Device.User || device.Recipient != grant.Device.Recipient ||
			!bytes.Equal(device.SigningKey, grant.Device.SigningKey) {
			return ErrDeviceProof
		}
		return ops.SaveDevicePackage(ctx, scope, delivery)
	})
}

func (s *Service) GetDevicePackage(ctx context.Context, actor user.User, scope Scope, deviceID uuid.UUID) (secretwire.Delivery, error) {
	var delivery secretwire.Delivery
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, clientEncrypted bool) error {
		if !clientEncrypted {
			return ErrEncryptionMode
		}
		var err error
		delivery, err = ops.DevicePackage(ctx, scope, deviceID)
		return err
	})
	return delivery, err
}

func (s *Service) ReadManagedSecret(ctx context.Context, actor user.User, scope Scope, id uuid.UUID, op secretwire.Operation) (Metadata, SecretInput, error) {
	var metadata Metadata
	var result SecretInput
	err := s.withEnvironmentAccess(ctx, actor, scope, accessView, func(ops Operations, clientEncrypted bool) error {
		managed, err := ops.ManagedKeys(ctx, scope)
		if err != nil {
			return err
		}
		if !clientEncrypted || !managed {
			return ErrEncryptionMode
		}
		if _, err := verifyOperation(ctx, ops, scope, actor.ID, &op, "read", id, "", nil, nil); err != nil {
			return err
		}
		if op.Previous != uuid.Nil {
			return ErrDeviceProof
		}
		if err := ops.ConsumeReadNonce(ctx, op.ID); err != nil {
			return err
		}
		entry, err := ops.GetSecret(ctx, scope, id)
		if err != nil {
			return err
		}
		if entry.Proof == nil {
			return ErrDeviceProof
		}
		metadata = entry.Metadata
		result = SecretInput{Ciphertext: entry.Ciphertext, Proof: entry.Proof}
		return nil
	})
	return metadata, result, err
}

func verifyOperation(ctx context.Context, ops Operations, scope Scope, actor uuid.UUID, op *secretwire.Operation, action string, id uuid.UUID, key string, data, fingerprint []byte) (*secretwire.Proof, error) {
	now := time.Now().Unix()
	if op == nil || op.ID == uuid.Nil || op.Device == uuid.Nil || id == uuid.Nil ||
		op.Project != scope.ProjectID || op.Environment != scope.EnvironmentID ||
		op.Action != action || op.Secret != id || op.Key != key ||
		!bytes.Equal(op.Data, secretwire.Digest(data)) || !bytes.Equal(op.Fingerprint, fingerprint) ||
		op.Expires <= now || op.Expires > now+180 {
		return nil, ErrDeviceProof
	}
	delivery, err := ops.DevicePackage(ctx, scope, op.Device)
	if err != nil {
		return nil, err
	}
	proof := &secretwire.Proof{Grant: delivery.Grant, Operation: *op}
	if delivery.Grant.Device.User != actor || !proof.Verify() {
		return nil, ErrDeviceProof
	}
	return proof, nil
}
