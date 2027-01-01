package postgres

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"sealr/internal/modules/secret"
	"sealr/internal/secretwire"
)

func (r operations) ManagedKeys(ctx context.Context, scope secret.Scope) (bool, error) {
	var managed bool
	err := r.tx.QueryRow(ctx, `
		SELECT managed_keys FROM project_environments WHERE project_id = $1 AND id = $2 FOR KEY SHARE`,
		scope.ProjectID, scope.EnvironmentID).Scan(&managed)
	return managed, mapError(err)
}

func (r operations) EnrollDevice(ctx context.Context, projectID uuid.UUID, device secretwire.Device) error {
	result, err := r.tx.Exec(ctx, `
		INSERT INTO project_secret_devices (project_id, id, user_id, recipient, signing_key)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (project_id, id) DO UPDATE SET signing_key = EXCLUDED.signing_key
		WHERE project_secret_devices.user_id = EXCLUDED.user_id
		  AND project_secret_devices.recipient = EXCLUDED.recipient
		  AND project_secret_devices.signing_key = EXCLUDED.signing_key
		  AND project_secret_devices.revoked_at IS NULL`,
		projectID, device.ID, r.actorID, device.Recipient, device.SigningKey)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return secret.ErrDeviceProof
	}
	return nil
}

func (r operations) ListEnvironmentDevices(ctx context.Context, scope secret.Scope) ([]secretwire.DeviceStatus, error) {
	rows, err := r.tx.Query(ctx, `
		SELECT d.id, d.user_id, d.recipient, d.signing_key, p.device_id IS NOT NULL
		FROM project_secret_devices d
		JOIN project_members m ON m.project_id = d.project_id AND m.user_id = d.user_id
		JOIN users u ON u.id = d.user_id
		LEFT JOIN project_environment_members g
		  ON g.project_id = d.project_id AND g.environment_id = $2 AND g.user_id = d.user_id
		LEFT JOIN project_secret_device_packages p
		  ON p.project_id = d.project_id AND p.environment_id = $2 AND p.device_id = d.id
		WHERE d.project_id = $1 AND d.revoked_at IS NULL AND u.status = 'active' AND u.role = 'user'
		  AND (m.role = 'project_admin' OR g.user_id IS NOT NULL)
		ORDER BY d.user_id, d.id`, scope.ProjectID, scope.EnvironmentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (secretwire.DeviceStatus, error) {
		var item secretwire.DeviceStatus
		err := row.Scan(&item.ID, &item.User, &item.Recipient, &item.SigningKey, &item.Approved)
		if err == nil {
			item.Fingerprint = item.Device.Fingerprint()
		}
		return item, err
	})
}

func (r operations) FindDevice(ctx context.Context, projectID, deviceID uuid.UUID) (secretwire.Device, error) {
	var device secretwire.Device
	err := r.tx.QueryRow(ctx, `
		SELECT d.id, d.user_id, d.recipient, d.signing_key FROM project_secret_devices d
		JOIN project_members m ON m.project_id = d.project_id AND m.user_id = d.user_id
		JOIN users u ON u.id = d.user_id
		WHERE d.project_id = $1 AND d.id = $2 AND d.revoked_at IS NULL
		  AND u.status = 'active' AND u.role = 'user'
		FOR SHARE OF d`, projectID, deviceID).
		Scan(&device.ID, &device.User, &device.Recipient, &device.SigningKey)
	return device, mapError(err)
}

func (r operations) RevokeDevice(ctx context.Context, projectID, deviceID uuid.UUID, admin bool) error {
	result, err := r.tx.Exec(ctx, `
		UPDATE project_secret_devices SET revoked_at = CURRENT_TIMESTAMP
		WHERE project_id = $1 AND id = $2 AND revoked_at IS NULL AND ($3 OR user_id = $4)`, projectID, deviceID, admin, r.actorID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return secret.ErrNotFound
	}
	return nil
}

func (r operations) SaveDevicePackage(ctx context.Context, scope secret.Scope, delivery secretwire.Delivery) error {
	d := delivery.Grant.Device
	var role string
	err := r.tx.QueryRow(ctx, `
		SELECT m.role FROM project_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.project_id = $1 AND m.user_id = $2 AND u.status = 'active' AND u.role = 'user'
		FOR SHARE OF m`, scope.ProjectID, d.User).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return secret.ErrForbidden
	}
	if err != nil {
		return err
	}
	if role != "project_admin" {
		grant, _, err := r.EnvironmentGrant(ctx, scope, d.User)
		if err != nil {
			return err
		}
		if grant == nil {
			return secret.ErrForbidden
		}
	}
	if _, err := r.tx.Exec(ctx, `
		INSERT INTO project_secret_authorities (project_id, signing_key) VALUES ($1, $2)
		ON CONFLICT (project_id) DO NOTHING`, scope.ProjectID, delivery.Grant.Authority); err != nil {
		return err
	}
	var authority []byte
	if err := r.tx.QueryRow(ctx, `SELECT signing_key FROM project_secret_authorities WHERE project_id = $1`,
		scope.ProjectID).Scan(&authority); err != nil {
		return err
	}
	if !bytes.Equal(authority, delivery.Grant.Authority) {
		return secret.ErrDeviceProof
	}
	_, err = r.tx.Exec(ctx, `
		INSERT INTO project_secret_device_packages (project_id, environment_id, device_id, delivery)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, environment_id, device_id) DO UPDATE SET delivery = EXCLUDED.delivery`,
		scope.ProjectID, scope.EnvironmentID, d.ID, delivery)
	return err
}

func (r operations) DevicePackage(ctx context.Context, scope secret.Scope, deviceID uuid.UUID) (secretwire.Delivery, error) {
	var delivery secretwire.Delivery
	err := r.tx.QueryRow(ctx, `
		SELECT p.delivery FROM project_secret_device_packages p
		JOIN project_secret_devices d ON d.project_id = p.project_id AND d.id = p.device_id
		WHERE p.project_id = $1 AND p.environment_id = $2 AND p.device_id = $3
		  AND d.user_id = $4 AND d.revoked_at IS NULL
		FOR SHARE OF d, p`, scope.ProjectID, scope.EnvironmentID, deviceID, r.actorID).Scan(&delivery)
	if errors.Is(err, pgx.ErrNoRows) {
		return secretwire.Delivery{}, secret.ErrDeviceProof
	}
	return delivery, err
}

func (r operations) ConsumeReadNonce(ctx context.Context, id uuid.UUID) error {
	// Expired requests are rejected before entering the ledger.
	if _, err := r.tx.Exec(ctx, `DELETE FROM project_secret_read_nonces WHERE id IN (
			SELECT id FROM project_secret_read_nonces WHERE expires_at < CURRENT_TIMESTAMP
			ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED
		)`); err != nil {
		return err
	}
	result, err := r.tx.Exec(ctx, `
		INSERT INTO project_secret_read_nonces (id, expires_at) VALUES ($1, CURRENT_TIMESTAMP + interval '10 minutes')
		ON CONFLICT (id) DO NOTHING`, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return secret.ErrRevision
	}
	return nil
}
