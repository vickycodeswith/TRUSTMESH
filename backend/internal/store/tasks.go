package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type TaskRecord struct {
	ID                string  `json:"id"`
	ContextID         string  `json:"contextId"`
	Tenant            string  `json:"tenant,omitempty"`
	CallerAgentID     string  `json:"callerAgentId"`
	CallerOrgID       string  `json:"callerOrgId"`
	TargetAgentID     string  `json:"targetAgentId"`
	TargetOrgID       string  `json:"targetOrgId"`
	State             string  `json:"state"`
	StatusMessageJSON *string `json:"statusMessageJson,omitempty"`
	StatusTimestamp   string  `json:"statusTimestamp"`
	ArtifactsJSON     string  `json:"artifactsJson"`
	HistoryJSON       string  `json:"historyJson"`
	MetadataJSON      string  `json:"metadataJson"`
	CreatedAt         string  `json:"createdAt"`
	UpdatedAt         string  `json:"updatedAt"`
}

type TaskAssignmentRecord struct {
	ID         string `json:"id"`
	TaskID     string `json:"taskId"`
	AgentID    string `json:"agentId"`
	Role       string `json:"role"`
	Status     string `json:"status"`
	AssignedAt string `json:"assignedAt"`
	UpdatedAt  string `json:"updatedAt"`
}

type TaskEventRecord struct {
	ID          int64  `json:"id"`
	TaskID      string `json:"taskId"`
	Seq         int    `json:"seq"`
	EventType   string `json:"eventType"`
	PayloadJSON string `json:"payloadJson"`
	CreatedAt   string `json:"createdAt"`
}

type ListTasksFilter struct {
	CallerOrgID   string
	IsAdmin       bool
	TargetAgentID string
	ContextID     string
	State         string
	StatusAfter   string
	Limit         int
	Offset        int
}

// UpsertTaskWithAssignmentsTx atomically creates or updates a task record along with
// caller/executor assignments and an optional ordered task event.
func (d *DB) UpsertTaskWithAssignmentsTx(ctx context.Context, t TaskRecord, assignments []TaskAssignmentRecord, ev *TaskEventRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if t.CreatedAt == "" {
		t.CreatedAt = now
	}
	if t.UpdatedAt == "" {
		t.UpdatedAt = now
	}
	if t.StatusTimestamp == "" {
		t.StatusTimestamp = now
	}
	if t.ArtifactsJSON == "" {
		t.ArtifactsJSON = "[]"
	}
	if t.HistoryJSON == "" {
		t.HistoryJSON = "[]"
	}
	if t.MetadataJSON == "" {
		t.MetadataJSON = "{}"
	}

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upsert task tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO tasks (
			id, context_id, tenant, caller_agent_id, caller_org_id, target_agent_id, target_org_id,
			state, status_message_json, status_timestamp, artifacts_json, history_json, metadata_json,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			state = excluded.state,
			status_message_json = excluded.status_message_json,
			status_timestamp = excluded.status_timestamp,
			artifacts_json = excluded.artifacts_json,
			history_json = excluded.history_json,
			metadata_json = excluded.metadata_json,
			updated_at = excluded.updated_at`,
		t.ID, t.ContextID, t.Tenant, t.CallerAgentID, t.CallerOrgID, t.TargetAgentID, t.TargetOrgID,
		t.State, t.StatusMessageJSON, t.StatusTimestamp, t.ArtifactsJSON, t.HistoryJSON, t.MetadataJSON,
		t.CreatedAt, t.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert task: %w", err)
	}

	for _, a := range assignments {
		if a.AssignedAt == "" {
			a.AssignedAt = now
		}
		if a.UpdatedAt == "" {
			a.UpdatedAt = now
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO task_assignments (id, task_id, agent_id, role, status, assigned_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(task_id, agent_id, role) DO UPDATE SET
			   status = excluded.status,
			   updated_at = excluded.updated_at`,
			a.ID, a.TaskID, a.AgentID, a.Role, a.Status, a.AssignedAt, a.UpdatedAt,
		); err != nil {
			return fmt.Errorf("upsert task assignment: %w", err)
		}
	}

	if ev != nil {
		if err := appendTaskEventTx(ctx, tx, ev); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// AppendTaskEvent records an ordered event for a task inside an atomic transaction.
func (d *DB) AppendTaskEvent(ctx context.Context, taskID, eventType, payloadJSON string) (TaskEventRecord, error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return TaskEventRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	ev := TaskEventRecord{
		TaskID:      taskID,
		EventType:   eventType,
		PayloadJSON: payloadJSON,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if err := appendTaskEventTx(ctx, tx, &ev); err != nil {
		return TaskEventRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskEventRecord{}, err
	}
	return ev, nil
}

func appendTaskEventTx(ctx context.Context, tx *sql.Tx, ev *TaskEventRecord) error {
	if ev.CreatedAt == "" {
		ev.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	var maxSeq sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(seq) FROM task_events WHERE task_id = ?`, ev.TaskID).Scan(&maxSeq); err != nil {
		return fmt.Errorf("query max task seq: %w", err)
	}
	ev.Seq = int(maxSeq.Int64) + 1
	res, err := tx.ExecContext(
		ctx,
		`INSERT INTO task_events (task_id, seq, event_type, payload_json, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		ev.TaskID, ev.Seq, ev.EventType, ev.PayloadJSON, ev.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert task event: %w", err)
	}
	ev.ID, _ = res.LastInsertId()
	return nil
}

// GetTaskVisible enforces caller/target org isolation inside the SQL WHERE clause.
func (d *DB) GetTaskVisible(ctx context.Context, taskID, callerOrgID string, isAdmin bool) (TaskRecord, error) {
	query := `
		SELECT id, context_id, tenant, caller_agent_id, caller_org_id, target_agent_id, target_org_id,
		       state, status_message_json, status_timestamp, artifacts_json, history_json, metadata_json,
		       created_at, updated_at
		FROM tasks
		WHERE id = ?`
	args := []any{taskID}
	if !isAdmin {
		query += ` AND (caller_org_id = ? OR target_org_id = ?)`
		args = append(args, callerOrgID, callerOrgID)
	}
	var t TaskRecord
	var msg sql.NullString
	err := d.sql.QueryRowContext(ctx, query, args...).Scan(
		&t.ID, &t.ContextID, &t.Tenant, &t.CallerAgentID, &t.CallerOrgID, &t.TargetAgentID, &t.TargetOrgID,
		&t.State, &msg, &t.StatusTimestamp, &t.ArtifactsJSON, &t.HistoryJSON, &t.MetadataJSON,
		&t.CreatedAt, &t.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskRecord{}, ErrNotFound
	}
	if err != nil {
		return TaskRecord{}, fmt.Errorf("get task: %w", err)
	}
	if msg.Valid {
		v := msg.String
		t.StatusMessageJSON = &v
	}
	return t, nil
}

// ListTasksVisible enforces tenant isolation and returns matching tasks plus total count.
func (d *DB) ListTasksVisible(ctx context.Context, f ListTasksFilter) ([]TaskRecord, int, error) {
	var clauses []string
	var args []any

	if !f.IsAdmin {
		clauses = append(clauses, `(caller_org_id = ? OR target_org_id = ?)`)
		args = append(args, f.CallerOrgID, f.CallerOrgID)
	}
	if f.TargetAgentID != "" {
		clauses = append(clauses, `target_agent_id = ?`)
		args = append(args, f.TargetAgentID)
	}
	if f.ContextID != "" {
		clauses = append(clauses, `context_id = ?`)
		args = append(args, f.ContextID)
	}
	if f.State != "" {
		clauses = append(clauses, `state = ?`)
		args = append(args, f.State)
	}
	if f.StatusAfter != "" {
		clauses = append(clauses, `status_timestamp >= ?`)
		args = append(args, f.StatusAfter)
	}

	where := ""
	if len(clauses) > 0 {
		where = ` WHERE ` + strings.Join(clauses, ` AND `)
	}

	var total int
	if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count tasks: %w", err)
	}

	limit := f.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	query := `
		SELECT id, context_id, tenant, caller_agent_id, caller_org_id, target_agent_id, target_org_id,
		       state, status_message_json, status_timestamp, artifacts_json, history_json, metadata_json,
		       created_at, updated_at
		FROM tasks` + where + ` ORDER BY updated_at DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any{}, args...), limit, offset)

	rows, err := d.sql.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]TaskRecord, 0)
	for rows.Next() {
		var t TaskRecord
		var msg sql.NullString
		if err := rows.Scan(
			&t.ID, &t.ContextID, &t.Tenant, &t.CallerAgentID, &t.CallerOrgID, &t.TargetAgentID, &t.TargetOrgID,
			&t.State, &msg, &t.StatusTimestamp, &t.ArtifactsJSON, &t.HistoryJSON, &t.MetadataJSON,
			&t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		if msg.Valid {
			v := msg.String
			t.StatusMessageJSON = &v
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

func (d *DB) ListTaskAssignments(ctx context.Context, taskID string) ([]TaskAssignmentRecord, error) {
	rows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, task_id, agent_id, role, status, assigned_at, updated_at
		 FROM task_assignments WHERE task_id = ? ORDER BY assigned_at ASC`,
		taskID,
	)
	if err != nil {
		return nil, fmt.Errorf("list task assignments: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]TaskAssignmentRecord, 0)
	for rows.Next() {
		var a TaskAssignmentRecord
		if err := rows.Scan(&a.ID, &a.TaskID, &a.AgentID, &a.Role, &a.Status, &a.AssignedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) ListTaskEvents(ctx context.Context, taskID string) ([]TaskEventRecord, error) {
	rows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, task_id, seq, event_type, payload_json, created_at
		 FROM task_events WHERE task_id = ? ORDER BY seq ASC`,
		taskID,
	)
	if err != nil {
		return nil, fmt.Errorf("list task events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]TaskEventRecord, 0)
	for rows.Next() {
		var e TaskEventRecord
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Seq, &e.EventType, &e.PayloadJSON, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
