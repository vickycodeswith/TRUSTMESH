package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type WorkflowRecord struct {
	ID               string  `json:"id"`
	OrgID            string  `json:"orgId"`
	RequesterAgentID string  `json:"requesterAgentId"`
	Title            string  `json:"title"`
	Prompt           string  `json:"prompt"`
	CorpusID         string  `json:"corpusId"`
	MinTrust         float64 `json:"minTrust"`
	State            string  `json:"state"`
	CurrentStep      string  `json:"currentStep"`
	MaxRetries       int     `json:"maxRetries"`
	FinalResultJSON  *string `json:"finalResultJson,omitempty"`
	ErrorMessage     string  `json:"errorMessage,omitempty"`
	CreatedAt        string  `json:"createdAt"`
	UpdatedAt        string  `json:"updatedAt"`
	CompletedAt      *string `json:"completedAt,omitempty"`
}

type WorkflowSubtaskRecord struct {
	ID                   string  `json:"id"`
	WorkflowID           string  `json:"workflowId"`
	StepOrder            int     `json:"stepOrder"`
	StepKey              string  `json:"stepKey"`
	RequiredCapability   string  `json:"requiredCapability"`
	DependsOnSubtaskID   *string `json:"dependsOnSubtaskId,omitempty"`
	State                string  `json:"state"`
	AssignedAgentID      *string `json:"assignedAgentId,omitempty"`
	SelectionReason      string  `json:"selectionReason"`
	A2ATaskID            *string `json:"a2aTaskId,omitempty"`
	ReceiptID            *string `json:"receiptId,omitempty"`
	Verdict              string  `json:"verdict"`
	AttemptCount         int     `json:"attemptCount"`
	MaxAttempts          int     `json:"maxAttempts"`
	ExcludedAgentIDsJSON string  `json:"excludedAgentIdsJson"`
	InputJSON            string  `json:"inputJson"`
	OutputJSON           *string `json:"outputJson,omitempty"`
	ErrorMessage         string  `json:"errorMessage,omitempty"`
	CreatedAt            string  `json:"createdAt"`
	UpdatedAt            string  `json:"updatedAt"`
}

type WorkflowEventRecord struct {
	ID          int64   `json:"id"`
	WorkflowID  string  `json:"workflowId"`
	SubtaskID   *string `json:"subtaskId,omitempty"`
	EventType   string  `json:"eventType"`
	Summary     string  `json:"summary"`
	DetailsJSON string  `json:"detailsJson"`
	CreatedAt   string  `json:"createdAt"`
}

// CreateWorkflowTx atomically inserts a workflow, its dependent subtasks, and an initial event.
func (d *DB) CreateWorkflowTx(ctx context.Context, wf WorkflowRecord, subtasks []WorkflowSubtaskRecord, ev WorkflowEventRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if wf.CreatedAt == "" {
		wf.CreatedAt = now
	}
	if wf.UpdatedAt == "" {
		wf.UpdatedAt = now
	}
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create workflow tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO workflows (
			id, org_id, requester_agent_id, title, prompt, corpus_id, min_trust,
			state, current_step, max_retries, final_result_json, error_message,
			created_at, updated_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		wf.ID, wf.OrgID, wf.RequesterAgentID, wf.Title, wf.Prompt, wf.CorpusID, wf.MinTrust,
		wf.State, wf.CurrentStep, wf.MaxRetries, wf.FinalResultJSON, wf.ErrorMessage,
		wf.CreatedAt, wf.UpdatedAt, wf.CompletedAt,
	); err != nil {
		return fmt.Errorf("insert workflow: %w", err)
	}

	for _, st := range subtasks {
		if st.CreatedAt == "" {
			st.CreatedAt = now
		}
		if st.UpdatedAt == "" {
			st.UpdatedAt = now
		}
		if st.ExcludedAgentIDsJSON == "" {
			st.ExcludedAgentIDsJSON = "[]"
		}
		if st.InputJSON == "" {
			st.InputJSON = "{}"
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO workflow_subtasks (
				id, workflow_id, step_order, step_key, required_capability, depends_on_subtask_id,
				state, assigned_agent_id, selection_reason, a2a_task_id, receipt_id, verdict,
				attempt_count, max_attempts, excluded_agent_ids_json, input_json, output_json,
				error_message, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			st.ID, st.WorkflowID, st.StepOrder, st.StepKey, st.RequiredCapability, st.DependsOnSubtaskID,
			st.State, st.AssignedAgentID, st.SelectionReason, st.A2ATaskID, st.ReceiptID, st.Verdict,
			st.AttemptCount, st.MaxAttempts, st.ExcludedAgentIDsJSON, st.InputJSON, st.OutputJSON,
			st.ErrorMessage, st.CreatedAt, st.UpdatedAt,
		); err != nil {
			return fmt.Errorf("insert workflow subtask: %w", err)
		}
	}

	if ev.CreatedAt == "" {
		ev.CreatedAt = now
	}
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO workflow_events (workflow_id, subtask_id, event_type, summary, details_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		ev.WorkflowID, ev.SubtaskID, ev.EventType, ev.Summary, ev.DetailsJSON, ev.CreatedAt,
	); err != nil {
		return fmt.Errorf("insert workflow event: %w", err)
	}

	return tx.Commit()
}

func (d *DB) UpdateWorkflow(ctx context.Context, wf WorkflowRecord) error {
	wf.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_, err := d.sql.ExecContext(
		ctx,
		`UPDATE workflows
		 SET state = ?, current_step = ?, final_result_json = ?, error_message = ?, updated_at = ?, completed_at = ?
		 WHERE id = ?`,
		wf.State, wf.CurrentStep, wf.FinalResultJSON, wf.ErrorMessage, wf.UpdatedAt, wf.CompletedAt, wf.ID,
	)
	return err
}

func (d *DB) UpdateWorkflowSubtask(ctx context.Context, st WorkflowSubtaskRecord) error {
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_, err := d.sql.ExecContext(
		ctx,
		`UPDATE workflow_subtasks
		 SET state = ?, assigned_agent_id = ?, selection_reason = ?, a2a_task_id = ?,
		     receipt_id = ?, verdict = ?, attempt_count = ?, excluded_agent_ids_json = ?,
		     input_json = ?, output_json = ?, error_message = ?, updated_at = ?
		 WHERE id = ?`,
		st.State, st.AssignedAgentID, st.SelectionReason, st.A2ATaskID,
		st.ReceiptID, st.Verdict, st.AttemptCount, st.ExcludedAgentIDsJSON,
		st.InputJSON, st.OutputJSON, st.ErrorMessage, st.UpdatedAt, st.ID,
	)
	return err
}

func (d *DB) AppendWorkflowEvent(ctx context.Context, ev WorkflowEventRecord) error {
	if ev.CreatedAt == "" {
		ev.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	_, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO workflow_events (workflow_id, subtask_id, event_type, summary, details_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		ev.WorkflowID, ev.SubtaskID, ev.EventType, ev.Summary, ev.DetailsJSON, ev.CreatedAt,
	)
	return err
}

func (d *DB) GetWorkflowVisible(ctx context.Context, workflowID, callerOrgID string, isAdmin bool) (WorkflowRecord, error) {
	query := `
		SELECT id, org_id, requester_agent_id, title, prompt, corpus_id, min_trust,
		       state, current_step, max_retries, final_result_json, error_message,
		       created_at, updated_at, completed_at
		FROM workflows WHERE id = ?`
	args := []any{workflowID}
	if !isAdmin {
		query += ` AND org_id = ?`
		args = append(args, callerOrgID)
	}
	var wf WorkflowRecord
	var finalRes, compAt sql.NullString
	err := d.sql.QueryRowContext(ctx, query, args...).Scan(
		&wf.ID, &wf.OrgID, &wf.RequesterAgentID, &wf.Title, &wf.Prompt, &wf.CorpusID, &wf.MinTrust,
		&wf.State, &wf.CurrentStep, &wf.MaxRetries, &finalRes, &wf.ErrorMessage,
		&wf.CreatedAt, &wf.UpdatedAt, &compAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return WorkflowRecord{}, ErrNotFound
	}
	if err != nil {
		return WorkflowRecord{}, fmt.Errorf("get workflow: %w", err)
	}
	if finalRes.Valid {
		v := finalRes.String
		wf.FinalResultJSON = &v
	}
	if compAt.Valid {
		v := compAt.String
		wf.CompletedAt = &v
	}
	return wf, nil
}

func (d *DB) ListWorkflowsVisible(ctx context.Context, callerOrgID string, isAdmin bool, limit int) ([]WorkflowRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	query := `
		SELECT id, org_id, requester_agent_id, title, prompt, corpus_id, min_trust,
		       state, current_step, max_retries, final_result_json, error_message,
		       created_at, updated_at, completed_at
		FROM workflows`
	var args []any
	if !isAdmin {
		query += ` WHERE org_id = ?`
		args = append(args, callerOrgID)
	}
	query += ` ORDER BY updated_at DESC, created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list workflows: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]WorkflowRecord, 0)
	for rows.Next() {
		var wf WorkflowRecord
		var finalRes, compAt sql.NullString
		if err := rows.Scan(
			&wf.ID, &wf.OrgID, &wf.RequesterAgentID, &wf.Title, &wf.Prompt, &wf.CorpusID, &wf.MinTrust,
			&wf.State, &wf.CurrentStep, &wf.MaxRetries, &finalRes, &wf.ErrorMessage,
			&wf.CreatedAt, &wf.UpdatedAt, &compAt,
		); err != nil {
			return nil, err
		}
		if finalRes.Valid {
			v := finalRes.String
			wf.FinalResultJSON = &v
		}
		if compAt.Valid {
			v := compAt.String
			wf.CompletedAt = &v
		}
		out = append(out, wf)
	}
	return out, rows.Err()
}

func (d *DB) ListWorkflowSubtasks(ctx context.Context, workflowID string) ([]WorkflowSubtaskRecord, error) {
	rows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, workflow_id, step_order, step_key, required_capability, depends_on_subtask_id,
		        state, assigned_agent_id, selection_reason, a2a_task_id, receipt_id, verdict,
		        attempt_count, max_attempts, excluded_agent_ids_json, input_json, output_json,
		        error_message, created_at, updated_at
		 FROM workflow_subtasks WHERE workflow_id = ? ORDER BY step_order ASC`,
		workflowID,
	)
	if err != nil {
		return nil, fmt.Errorf("list workflow subtasks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]WorkflowSubtaskRecord, 0)
	for rows.Next() {
		var st WorkflowSubtaskRecord
		var depID, agID, taskID, rcptID, outJSON sql.NullString
		if err := rows.Scan(
			&st.ID, &st.WorkflowID, &st.StepOrder, &st.StepKey, &st.RequiredCapability, &depID,
			&st.State, &agID, &st.SelectionReason, &taskID, &rcptID, &st.Verdict,
			&st.AttemptCount, &st.MaxAttempts, &st.ExcludedAgentIDsJSON, &st.InputJSON, &outJSON,
			&st.ErrorMessage, &st.CreatedAt, &st.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if depID.Valid {
			v := depID.String
			st.DependsOnSubtaskID = &v
		}
		if agID.Valid {
			v := agID.String
			st.AssignedAgentID = &v
		}
		if taskID.Valid {
			v := taskID.String
			st.A2ATaskID = &v
		}
		if rcptID.Valid {
			v := rcptID.String
			st.ReceiptID = &v
		}
		if outJSON.Valid {
			v := outJSON.String
			st.OutputJSON = &v
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (d *DB) ListWorkflowEvents(ctx context.Context, workflowID string) ([]WorkflowEventRecord, error) {
	rows, err := d.sql.QueryContext(
		ctx,
		`SELECT id, workflow_id, subtask_id, event_type, summary, details_json, created_at
		 FROM workflow_events WHERE workflow_id = ? ORDER BY id ASC`,
		workflowID,
	)
	if err != nil {
		return nil, fmt.Errorf("list workflow events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]WorkflowEventRecord, 0)
	for rows.Next() {
		var ev WorkflowEventRecord
		var stID sql.NullString
		if err := rows.Scan(&ev.ID, &ev.WorkflowID, &stID, &ev.EventType, &ev.Summary, &ev.DetailsJSON, &ev.CreatedAt); err != nil {
			return nil, err
		}
		if stID.Valid {
			v := stID.String
			ev.SubtaskID = &v
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
