package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	RoleAdmin  = "admin"
	RoleMember = "member"
	RoleDemo   = "demo"
)

type Organization struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	CreatedAt string `json:"createdAt"`
}

type APIKeyRecord struct {
	ID        string  `json:"id"`
	OrgID     string  `json:"orgId"`
	KeyPrefix string  `json:"keyPrefix"`
	KeyHash   string  `json:"-"` // Never serialize key hashes or secrets.
	Label     string  `json:"label"`
	Role      string  `json:"role"`
	CreatedAt string  `json:"createdAt"`
	RevokedAt *string `json:"revokedAt,omitempty"`
}

type AuthIdentity struct {
	OrgID    string
	OrgName  string
	Role     string
	KeyID    string
	IsCookie bool
}

func ValidRole(role string) bool {
	return role == RoleAdmin || role == RoleMember || role == RoleDemo
}

func (d *DB) CountOrganizations(ctx context.Context) (int, error) {
	var n int
	if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM organizations`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count organizations: %w", err)
	}
	return n, nil
}

// CreateOrganizationWithKey atomically creates an organization and its initial hashed API key.
func (d *DB) CreateOrganizationWithKey(ctx context.Context, org Organization, key APIKeyRecord) error {
	if !ValidRole(org.Role) || !ValidRole(key.Role) {
		return fmt.Errorf("invalid role")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if org.CreatedAt == "" {
		org.CreatedAt = now
	}
	if key.CreatedAt == "" {
		key.CreatedAt = now
	}

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create org tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO organizations (id, name, role, created_at) VALUES (?, ?, ?, ?)`,
		org.ID, org.Name, org.Role, org.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert organization: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO api_keys (id, org_id, key_prefix, key_hash, label, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key.ID, org.ID, key.KeyPrefix, key.KeyHash, key.Label, key.Role, key.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert api_key: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create org tx: %w", err)
	}
	return nil
}

func (d *DB) GetOrganization(ctx context.Context, orgID string) (Organization, error) {
	var o Organization
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT id, name, role, created_at FROM organizations WHERE id = ?`,
		orgID,
	).Scan(&o.ID, &o.Name, &o.Role, &o.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return o, nil
}

// GetOrganizationByName looks up an organization by its unique name (used for idempotent bootstrap).
func (d *DB) GetOrganizationByName(ctx context.Context, name string) (Organization, error) {
	var o Organization
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT id, name, role, created_at FROM organizations WHERE name = ?`,
		name,
	).Scan(&o.ID, &o.Name, &o.Role, &o.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, fmt.Errorf("get organization by name: %w", err)
	}
	return o, nil
}

func (d *DB) CreateAPIKey(ctx context.Context, key APIKeyRecord) error {
	if !ValidRole(key.Role) {
		return fmt.Errorf("invalid api key role")
	}
	if key.CreatedAt == "" {
		key.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if _, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO api_keys (id, org_id, key_prefix, key_hash, label, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key.ID, key.OrgID, key.KeyPrefix, key.KeyHash, key.Label, key.Role, key.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert api_key: %w", err)
	}
	return nil
}

func (d *DB) LookupActiveAPIKeyByHash(ctx context.Context, keyHash string) (AuthIdentity, error) {
	var id AuthIdentity
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT k.org_id, o.name, k.role, k.id
		 FROM api_keys k
		 JOIN organizations o ON o.id = k.org_id
		 WHERE k.key_hash = ? AND k.revoked_at IS NULL`,
		keyHash,
	).Scan(&id.OrgID, &id.OrgName, &id.Role, &id.KeyID)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthIdentity{}, ErrNotFound
	}
	if err != nil {
		return AuthIdentity{}, fmt.Errorf("lookup api key: %w", err)
	}
	return id, nil
}

func (d *DB) ListAPIKeysByOrg(ctx context.Context, orgID string) ([]APIKeyRecord, error) {
	rows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, org_id, key_prefix, label, role, created_at, revoked_at
		 FROM api_keys WHERE org_id = ? ORDER BY created_at DESC`,
		orgID,
	)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []APIKeyRecord
	for rows.Next() {
		var r APIKeyRecord
		var revoked sql.NullString
		if err := rows.Scan(&r.ID, &r.OrgID, &r.KeyPrefix, &r.Label, &r.Role, &r.CreatedAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			v := revoked.String
			r.RevokedAt = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RevokeAPIKey enforces tenant ownership inside the WHERE clause.
func (d *DB) RevokeAPIKey(ctx context.Context, orgID, keyID string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.ExecContext(
		ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL`,
		now, keyID, orgID,
	)
	if err != nil {
		return fmt.Errorf("revoke api key: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
