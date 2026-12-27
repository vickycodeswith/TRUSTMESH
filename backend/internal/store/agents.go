package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type AgentRecord struct {
	ID              string             `json:"id"`
	OrgID           string             `json:"orgId"`
	Name            string             `json:"name"`
	Description     string             `json:"description"`
	OwnerName       string             `json:"ownerName"`
	Category        string             `json:"category"`
	Tenant          string             `json:"tenant"`
	Visibility      string             `json:"visibility"`
	Status          string             `json:"status"`
	Availability    string             `json:"availability"`
	JWSVerified     bool               `json:"jwsVerified"`
	CardSHA256      string             `json:"cardSha256"`
	ProtocolVersion string             `json:"protocolVersion"`
	TTLSeconds      int                `json:"ttlSeconds"`
	ActiveKeyID     string             `json:"activeKeyId"`
	PublicKey       string             `json:"publicKey"`
	LastSeenAt      string             `json:"lastSeenAt"`
	ExpiresAt       string             `json:"expiresAt"`
	CreatedAt       string             `json:"createdAt"`
	UpdatedAt       string             `json:"updatedAt"`
	Capabilities    []CapabilityRecord `json:"capabilities"`
	Endpoints       []EndpointRecord   `json:"endpoints"`
}

type CapabilityRecord struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

type EndpointRecord struct {
	ID              string `json:"id"`
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
	IsPrimary       bool   `json:"isPrimary"`
	Verified        bool   `json:"verified"`
}

type AgentKeyRecord struct {
	KeyID     string  `json:"keyId"`
	AgentID   string  `json:"agentId"`
	Algorithm string  `json:"algorithm"`
	PublicKey string  `json:"publicKey"`
	Status    string  `json:"status"`
	CreatedAt string  `json:"createdAt"`
	RotatedAt *string `json:"rotatedAt,omitempty"`
	RevokedAt *string `json:"revokedAt,omitempty"`
}

type AgentCardRecord struct {
	AgentID      string `json:"agentId"`
	OrgID        string `json:"-"`
	Visibility   string `json:"-"`
	CardJSON     string `json:"cardJson"`
	CardSHA256   string `json:"cardSha256"`
	JWSProtected string `json:"jwsProtected"`
	JWSSignature string `json:"jwsSignature"`
	JWSHeader    string `json:"jwsHeader"`
	JWSKeyID     string `json:"jwsKeyId"`
	JWSVerified  bool   `json:"jwsVerified"`
	UpdatedAt    string `json:"updatedAt"`
}

type ChallengeRecord struct {
	Nonce     string
	OrgID     string
	AgentName string
	PublicKey string
	ExpiresAt int64
	UsedAt    *string
	CreatedAt string
}

type ListAgentsFilter struct {
	CallerOrgID string // Empty only for explicit admin global views.
	IsAdmin     bool
	Status      string
	Category    string
	Visibility  string
	Capability  string
	Tag         string
	Query       string
	Verified    *bool
	Available   *bool
}

func (d *DB) CreateChallenge(ctx context.Context, c ChallengeRecord) error {
	if _, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO registration_challenges (nonce, org_id, agent_name, public_key, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		c.Nonce, c.OrgID, c.AgentName, c.PublicKey, c.ExpiresAt, c.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert challenge: %w", err)
	}
	return nil
}

func (d *DB) PublicKeyExists(ctx context.Context, pubKey string) (bool, error) {
	var count int
	if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_keys WHERE public_key = ?`, pubKey).Scan(&count); err != nil {
		return false, fmt.Errorf("check public key uniqueness: %w", err)
	}
	return count > 0, nil
}

// RegisterAgentTx atomically consumes the registration challenge, inserts the agent,
// active key, capabilities, endpoints, signed AgentCard, and immutable audit event.
func (d *DB) RegisterAgentTx(
	ctx context.Context,
	challengeNonce string,
	agent AgentRecord,
	key AgentKeyRecord,
	card AgentCardRecord,
	audit AuditEvent,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	nowUnix := time.Now().UTC().Unix()

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin register agent tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Consume challenge strictly once and verify org, agent name, pubkey, and expiry.
	res, err := tx.ExecContext(
		ctx,
		`UPDATE registration_challenges
		 SET used_at = ?
		 WHERE nonce = ? AND org_id = ? AND agent_name = ? AND public_key = ? AND used_at IS NULL AND expires_at >= ?`,
		now, challengeNonce, agent.OrgID, agent.Name, key.PublicKey, nowUnix,
	)
	if err != nil {
		return fmt.Errorf("consume challenge: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrNotFound
	}

	jwsInt := 0
	if agent.JWSVerified {
		jwsInt = 1
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO agents (
			id, org_id, name, description, owner_name, category, tenant, visibility,
			status, availability, jws_verified, card_sha256, protocol_version, ttl_seconds,
			last_seen_at, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, agent.OrgID, agent.Name, agent.Description, agent.OwnerName, agent.Category,
		agent.Tenant, agent.Visibility, agent.Status, agent.Availability, jwsInt, agent.CardSHA256,
		agent.ProtocolVersion, agent.TTLSeconds, agent.LastSeenAt, agent.ExpiresAt, agent.CreatedAt, agent.UpdatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert agent: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO agent_keys (key_id, agent_id, algorithm, public_key, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		key.KeyID, agent.ID, key.Algorithm, key.PublicKey, key.Status, key.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert agent key: %w", err)
	}

	for _, capItem := range agent.Capabilities {
		tagsBytes, err := json.Marshal(capItem.Tags)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO agent_capabilities (agent_id, capability_id, name, description, tags_json)
			 VALUES (?, ?, ?, ?, ?)`,
			agent.ID, capItem.ID, capItem.Name, capItem.Description, string(tagsBytes),
		); err != nil {
			return fmt.Errorf("insert agent capability: %w", err)
		}
	}

	for _, ep := range agent.Endpoints {
		isPrimary, verified := 0, 0
		if ep.IsPrimary {
			isPrimary = 1
		}
		if ep.Verified {
			verified = 1
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO agent_endpoints (id, agent_id, url, protocol_binding, protocol_version, is_primary, verified, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ep.ID, agent.ID, ep.URL, ep.ProtocolBinding, ep.ProtocolVersion, isPrimary, verified, now, now,
		); err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return fmt.Errorf("insert agent endpoint: %w", err)
		}
	}

	cardVerified := 0
	if card.JWSVerified {
		cardVerified = 1
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO agent_cards (
			agent_id, card_json, card_sha256, jws_protected, jws_signature, jws_header_json, jws_kid, jws_verified, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, card.CardJSON, card.CardSHA256, card.JWSProtected, card.JWSSignature, card.JWSHeader, card.JWSKeyID, cardVerified, now,
	); err != nil {
		return fmt.Errorf("insert agent card: %w", err)
	}

	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit register agent tx: %w", err)
	}
	return nil
}

// GetAgentVisible enforces tenant isolation inside the SQL WHERE clause.
func (d *DB) GetAgentVisible(ctx context.Context, agentID, callerOrgID string, isAdmin bool) (AgentRecord, error) {
	query := `
		SELECT a.id, a.org_id, a.name, a.description, a.owner_name, a.category, a.tenant,
		       a.visibility, a.status, a.availability, a.jws_verified, a.card_sha256,
		       a.protocol_version, a.ttl_seconds, COALESCE(k.key_id, ''), COALESCE(k.public_key, ''),
		       a.last_seen_at, a.expires_at, a.created_at, a.updated_at
		FROM agents a
		LEFT JOIN agent_keys k ON k.agent_id = a.id AND k.status = 'active'
		WHERE a.id = ?`
	args := []any{agentID}
	if !isAdmin {
		query += ` AND (a.visibility = 'public' OR a.org_id = ?)`
		args = append(args, callerOrgID)
	}

	var rec AgentRecord
	var jws int
	err := d.sql.QueryRowContext(ctx, query, args...).Scan(
		&rec.ID, &rec.OrgID, &rec.Name, &rec.Description, &rec.OwnerName, &rec.Category, &rec.Tenant,
		&rec.Visibility, &rec.Status, &rec.Availability, &jws, &rec.CardSHA256,
		&rec.ProtocolVersion, &rec.TTLSeconds, &rec.ActiveKeyID, &rec.PublicKey,
		&rec.LastSeenAt, &rec.ExpiresAt, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentRecord{}, ErrNotFound
	}
	if err != nil {
		return AgentRecord{}, fmt.Errorf("get agent: %w", err)
	}
	rec.JWSVerified = jws == 1
	if err := d.loadAgentChildren(ctx, &rec); err != nil {
		return AgentRecord{}, err
	}
	return rec, nil
}

// GetAgentCardVisible enforces tenant isolation inside the SQL WHERE clause.
func (d *DB) GetAgentCardVisible(ctx context.Context, agentID, callerOrgID string, isAdmin bool) (AgentCardRecord, error) {
	query := `
		SELECT c.agent_id, a.org_id, a.visibility, c.card_json, c.card_sha256,
		       c.jws_protected, c.jws_signature, c.jws_header_json, c.jws_kid, c.jws_verified, c.updated_at
		FROM agent_cards c
		JOIN agents a ON a.id = c.agent_id
		WHERE c.agent_id = ?`
	args := []any{agentID}
	if !isAdmin {
		query += ` AND (a.visibility = 'public' OR a.org_id = ?)`
		args = append(args, callerOrgID)
	}
	var c AgentCardRecord
	var verified int
	err := d.sql.QueryRowContext(ctx, query, args...).Scan(
		&c.AgentID, &c.OrgID, &c.Visibility, &c.CardJSON, &c.CardSHA256,
		&c.JWSProtected, &c.JWSSignature, &c.JWSHeader, &c.JWSKeyID, &verified, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentCardRecord{}, ErrNotFound
	}
	if err != nil {
		return AgentCardRecord{}, fmt.Errorf("get agent card: %w", err)
	}
	c.JWSVerified = verified == 1
	return c, nil
}

// ListAgents enforces tenant isolation and optional discovery filters in the repository layer.
func (d *DB) ListAgents(ctx context.Context, f ListAgentsFilter) ([]AgentRecord, error) {
	var clauses []string
	var args []any

	if !f.IsAdmin {
		clauses = append(clauses, `(a.visibility = 'public' OR a.org_id = ?)`)
		args = append(args, f.CallerOrgID)
	}
	if f.Status != "" {
		clauses = append(clauses, `a.status = ?`)
		args = append(args, f.Status)
	}
	if f.Category != "" {
		clauses = append(clauses, `LOWER(a.category) = LOWER(?)`)
		args = append(args, f.Category)
	}
	if f.Visibility != "" {
		clauses = append(clauses, `a.visibility = ?`)
		args = append(args, f.Visibility)
	}
	if f.Verified != nil {
		v := 0
		if *f.Verified {
			v = 1
		}
		clauses = append(clauses, `a.jws_verified = ?`)
		args = append(args, v)
	}
	if f.Available != nil && *f.Available {
		clauses = append(clauses, `a.availability = 'available' AND a.status = 'active'`)
	}
	if f.Capability != "" {
		clauses = append(clauses, `EXISTS (SELECT 1 FROM agent_capabilities ac WHERE ac.agent_id = a.id AND (LOWER(ac.capability_id) = LOWER(?) OR LOWER(ac.name) = LOWER(?)))`)
		args = append(args, f.Capability, f.Capability)
	}
	if f.Tag != "" {
		clauses = append(clauses, `EXISTS (SELECT 1 FROM agent_capabilities ac WHERE ac.agent_id = a.id AND LOWER(ac.tags_json) LIKE ?)`)
		args = append(args, "%\""+strings.ToLower(f.Tag)+"\"%")
	}
	if f.Query != "" {
		like := "%" + strings.ToLower(f.Query) + "%"
		clauses = append(clauses, `(LOWER(a.name) LIKE ? OR LOWER(a.description) LIKE ?)`)
		args = append(args, like, like)
	}

	query := `
		SELECT a.id, a.org_id, a.name, a.description, a.owner_name, a.category, a.tenant,
		       a.visibility, a.status, a.availability, a.jws_verified, a.card_sha256,
		       a.protocol_version, a.ttl_seconds, COALESCE(k.key_id, ''), COALESCE(k.public_key, ''),
		       a.last_seen_at, a.expires_at, a.created_at, a.updated_at
		FROM agents a
		LEFT JOIN agent_keys k ON k.agent_id = a.id AND k.status = 'active'`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, ` AND `)
	}
	query += ` ORDER BY a.created_at DESC`

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []AgentRecord
	for rows.Next() {
		var rec AgentRecord
		var jws int
		if err := rows.Scan(
			&rec.ID, &rec.OrgID, &rec.Name, &rec.Description, &rec.OwnerName, &rec.Category, &rec.Tenant,
			&rec.Visibility, &rec.Status, &rec.Availability, &jws, &rec.CardSHA256,
			&rec.ProtocolVersion, &rec.TTLSeconds, &rec.ActiveKeyID, &rec.PublicKey,
			&rec.LastSeenAt, &rec.ExpiresAt, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		rec.JWSVerified = jws == 1
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := d.loadAgentChildren(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *DB) loadAgentChildren(ctx context.Context, rec *AgentRecord) error {
	capRows, err := d.sql.QueryContext(
		ctx,
		`SELECT capability_id, name, description, tags_json FROM agent_capabilities WHERE agent_id = ? ORDER BY capability_id`,
		rec.ID,
	)
	if err != nil {
		return fmt.Errorf("load capabilities: %w", err)
	}
	defer func() { _ = capRows.Close() }()
	rec.Capabilities = make([]CapabilityRecord, 0)
	for capRows.Next() {
		var c CapabilityRecord
		var tagsRaw string
		if err := capRows.Scan(&c.ID, &c.Name, &c.Description, &tagsRaw); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &c.Tags)
		if c.Tags == nil {
			c.Tags = []string{}
		}
		rec.Capabilities = append(rec.Capabilities, c)
	}
	if err := capRows.Err(); err != nil {
		return err
	}

	epRows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, url, protocol_binding, protocol_version, is_primary, verified
		 FROM agent_endpoints WHERE agent_id = ? ORDER BY is_primary DESC, id ASC`,
		rec.ID,
	)
	if err != nil {
		return fmt.Errorf("load endpoints: %w", err)
	}
	defer func() { _ = epRows.Close() }()
	rec.Endpoints = make([]EndpointRecord, 0)
	for epRows.Next() {
		var ep EndpointRecord
		var primary, verified int
		if err := epRows.Scan(&ep.ID, &ep.URL, &ep.ProtocolBinding, &ep.ProtocolVersion, &primary, &verified); err != nil {
			return err
		}
		ep.IsPrimary = primary == 1
		ep.Verified = verified == 1
		rec.Endpoints = append(rec.Endpoints, ep)
	}
	return epRows.Err()
}

// GetAgentKeyByID returns a key record along with owning agent org/status for auth checks.
func (d *DB) GetAgentKeyByID(ctx context.Context, keyID string) (AgentKeyRecord, string, string, error) {
	var k AgentKeyRecord
	var rotated, revoked sql.NullString
	var orgID, agentStatus string
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT k.key_id, k.agent_id, k.algorithm, k.public_key, k.status, k.created_at, k.rotated_at, k.revoked_at,
		        a.org_id, a.status
		 FROM agent_keys k
		 JOIN agents a ON a.id = k.agent_id
		 WHERE k.key_id = ?`,
		keyID,
	).Scan(&k.KeyID, &k.AgentID, &k.Algorithm, &k.PublicKey, &k.Status, &k.CreatedAt, &rotated, &revoked, &orgID, &agentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentKeyRecord{}, "", "", ErrNotFound
	}
	if err != nil {
		return AgentKeyRecord{}, "", "", fmt.Errorf("get agent key: %w", err)
	}
	if rotated.Valid {
		v := rotated.String
		k.RotatedAt = &v
	}
	if revoked.Valid {
		v := revoked.String
		k.RevokedAt = &v
	}
	return k, orgID, agentStatus, nil
}

// UpdateHeartbeat refreshes last_seen_at/expires_at and restores offline->active if allowed.
func (d *DB) UpdateHeartbeat(ctx context.Context, agentID, orgID, availability string, ttlSeconds int) (AgentRecord, error) {
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339)
	expires := nowTime.Add(time.Duration(ttlSeconds) * time.Second).Format(time.RFC3339)

	res, err := d.sql.ExecContext(
		ctx,
		`UPDATE agents
		 SET last_seen_at = ?, expires_at = ?, availability = ?, updated_at = ?,
		     status = CASE WHEN status = 'offline' THEN 'active' ELSE status END
		 WHERE id = ? AND org_id = ? AND status IN ('active', 'offline')`,
		now, expires, availability, now, agentID, orgID,
	)
	if err != nil {
		return AgentRecord{}, fmt.Errorf("update heartbeat: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return AgentRecord{}, err
	}
	if n == 0 {
		return AgentRecord{}, ErrNotFound
	}
	return d.GetAgentVisible(ctx, agentID, orgID, false)
}

// RotateAgentKeyTx marks the old active key as rotated, inserts the new active key,
// updates the signed AgentCard, and writes an immutable audit event atomically.
func (d *DB) RotateAgentKeyTx(
	ctx context.Context,
	agentID, orgID, oldKeyID string,
	newKey AgentKeyRecord,
	newCard AgentCardRecord,
	audit AuditEvent,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rotate key tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(
		ctx,
		`UPDATE agent_keys SET status = 'rotated', rotated_at = ?
		 WHERE key_id = ? AND agent_id = ? AND status = 'active'`,
		now, oldKeyID, agentID,
	)
	if err != nil {
		return fmt.Errorf("mark old key rotated: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO agent_keys (key_id, agent_id, algorithm, public_key, status, created_at)
		 VALUES (?, ?, ?, ?, 'active', ?)`,
		newKey.KeyID, agentID, newKey.Algorithm, newKey.PublicKey, now,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert rotated key: %w", err)
	}

	jwsInt := 0
	if newCard.JWSVerified {
		jwsInt = 1
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE agent_cards
		 SET card_json = ?, card_sha256 = ?, jws_protected = ?, jws_signature = ?,
		     jws_header_json = ?, jws_kid = ?, jws_verified = ?, updated_at = ?
		 WHERE agent_id = ?`,
		newCard.CardJSON, newCard.CardSHA256, newCard.JWSProtected, newCard.JWSSignature,
		newCard.JWSHeader, newCard.JWSKeyID, jwsInt, now, agentID,
	); err != nil {
		return fmt.Errorf("update rotated agent card: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`UPDATE agents SET card_sha256 = ?, jws_verified = ?, updated_at = ? WHERE id = ? AND org_id = ?`,
		newCard.CardSHA256, jwsInt, now, agentID, orgID,
	); err != nil {
		return fmt.Errorf("update agent card digest: %w", err)
	}

	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// SetAgentStatusAndRevokeKeys atomically updates an agent's status (e.g., blocked/revoked)
// and optionally revokes all active keys.
func (d *DB) SetAgentStatusAndRevokeKeys(ctx context.Context, agentID, orgID string, isAdmin bool, newStatus string, revokeKeys bool, audit AuditEvent) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	newAvail := "offline"
	if newStatus == "active" {
		newAvail = "available"
	}
	query := `UPDATE agents SET status = ?, availability = ?, updated_at = ? WHERE id = ?`
	args := []any{newStatus, newAvail, now, agentID}
	if !isAdmin {
		query += ` AND org_id = ?`
		args = append(args, orgID)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update agent status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if revokeKeys {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE agent_keys SET status = 'revoked', revoked_at = ? WHERE agent_id = ? AND status = 'active'`,
			now, agentID,
		); err != nil {
			return fmt.Errorf("revoke agent keys: %w", err)
		}
	}
	if err := insertAuditTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// ReapExpiredAgents marks active agents whose expires_at has passed as offline.
func (d *DB) ReapExpiredAgents(ctx context.Context) (int64, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.ExecContext(
		ctx,
		`UPDATE agents SET status = 'offline', availability = 'offline', updated_at = ?
		 WHERE status = 'active' AND expires_at < ?`,
		now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("reap expired agents: %w", err)
	}
	return res.RowsAffected()
}
