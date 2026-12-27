package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type SecurityEvent struct {
	ID          int64  `json:"id"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	OrgID       string `json:"orgId,omitempty"`
	AgentID     string `json:"agentId,omitempty"`
	KeyID       string `json:"keyId,omitempty"`
	Outcome     string `json:"outcome"`
	ReasonCode  string `json:"reasonCode"`
	Summary     string `json:"summary"`
	DetailsJSON string `json:"detailsJson"`
	CreatedAt   string `json:"createdAt"`
}

type AuditEvent struct {
	ID          int64  `json:"id"`
	ActorType   string `json:"actorType"`
	ActorID     string `json:"actorId"`
	OrgID       string `json:"orgId,omitempty"`
	Action      string `json:"action"`
	TargetType  string `json:"targetType"`
	TargetID    string `json:"targetId"`
	Outcome     string `json:"outcome"`
	DetailsJSON string `json:"detailsJson"`
	CreatedAt   string `json:"createdAt"`
}

func (d *DB) RecordSecurityEvent(ctx context.Context, ev SecurityEvent) error {
	if ev.CreatedAt == "" {
		ev.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	_, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO security_events (severity, category, org_id, agent_id, key_id, outcome, reason_code, summary, details_json, created_at)
		 VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?, ?, ?)`,
		ev.Severity, ev.Category, ev.OrgID, ev.AgentID, ev.KeyID, ev.Outcome, ev.ReasonCode, ev.Summary, ev.DetailsJSON, ev.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("record security event: %w", err)
	}
	return nil
}

func (d *DB) ListSecurityEvents(ctx context.Context, category string, limit int) ([]SecurityEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id, severity, category, COALESCE(org_id, ''), COALESCE(agent_id, ''), COALESCE(key_id, ''), outcome, reason_code, summary, details_json, created_at
	          FROM security_events`
	var args []any
	if category != "" {
		query += ` WHERE category = ?`
		args = append(args, category)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list security events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]SecurityEvent, 0)
	for rows.Next() {
		var ev SecurityEvent
		if err := rows.Scan(&ev.ID, &ev.Severity, &ev.Category, &ev.OrgID, &ev.AgentID, &ev.KeyID, &ev.Outcome, &ev.ReasonCode, &ev.Summary, &ev.DetailsJSON, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (d *DB) RecordAuditEvent(ctx context.Context, ev AuditEvent) error {
	return insertAuditExec(ctx, d.sql, ev)
}

func insertAuditTx(ctx context.Context, tx *sql.Tx, ev AuditEvent) error {
	return insertAuditExec(ctx, tx, ev)
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertAuditExec(ctx context.Context, ex sqlExecutor, ev AuditEvent) error {
	if ev.CreatedAt == "" {
		ev.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	_, err := ex.ExecContext(
		ctx,
		`INSERT INTO audit_events (actor_type, actor_id, org_id, action, target_type, target_id, outcome, details_json, created_at)
		 VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?)`,
		ev.ActorType, ev.ActorID, ev.OrgID, ev.Action, ev.TargetType, ev.TargetID, ev.Outcome, ev.DetailsJSON, ev.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

func (d *DB) ListAuditEvents(ctx context.Context, action string, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id, actor_type, actor_id, COALESCE(org_id, ''), action, target_type, target_id, outcome, details_json, created_at
	          FROM audit_events`
	var args []any
	if action != "" {
		query += ` WHERE action = ?`
		args = append(args, action)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]AuditEvent, 0)
	for rows.Next() {
		var ev AuditEvent
		if err := rows.Scan(&ev.ID, &ev.ActorType, &ev.ActorID, &ev.OrgID, &ev.Action, &ev.TargetType, &ev.TargetID, &ev.Outcome, &ev.DetailsJSON, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
