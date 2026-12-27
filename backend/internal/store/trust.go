package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type ExecutionReceiptRecord struct {
	ID                   string  `json:"id"`
	TaskID               string  `json:"taskId"`
	RequesterAgentID     string  `json:"requesterAgentId"`
	RequesterOrgID       string  `json:"requesterOrgId"`
	ExecutorAgentID      string  `json:"executorAgentId"`
	ExecutorOrgID        string  `json:"executorOrgId"`
	VerifierAgentID      *string `json:"verifierAgentId,omitempty"`
	ReviewerAgentID      *string `json:"reviewerAgentId,omitempty"`
	CallerAssignmentID   string  `json:"callerAssignmentId"`
	ExecutorAssignmentID string  `json:"executorAssignmentId"`
	InputSHA256          string  `json:"inputSha256"`
	OutputSHA256         string  `json:"outputSha256"`
	CompletionStatus     string  `json:"completionStatus"`
	CompletedAt          string  `json:"completedAt"`
	EvidenceSHA256       string  `json:"evidenceSha256"`
	Verdict              string  `json:"verdict"`
	ReceiptHash          string  `json:"receiptHash"`
	HubKeyID             string  `json:"hubKeyId"`
	HubSig               string  `json:"hubSig"`
	AgentSig             *string `json:"agentSig,omitempty"`
	CreatedAt            string  `json:"createdAt"`
}

type EvidenceRecord struct {
	ID              string  `json:"id"`
	TaskID          string  `json:"taskId"`
	ReceiptID       string  `json:"receiptId"`
	SubjectAgentID  string  `json:"subjectAgentId"`
	VerifierType    string  `json:"verifierType"`
	VerifierAgentID *string `json:"verifierAgentId,omitempty"`
	Verdict         string  `json:"verdict"`
	Score           float64 `json:"score"`
	ChecksJSON      string  `json:"checksJson"`
	EvidenceSHA256  string  `json:"evidenceSha256"`
	VerifierSig     *string `json:"verifierSig,omitempty"`
	CreatedAt       string  `json:"createdAt"`
}

type ReviewRecord struct {
	ID              string  `json:"id"`
	TaskID          string  `json:"taskId"`
	ReceiptID       string  `json:"receiptId"`
	ReceiptHash     string  `json:"receiptHash"`
	ReviewerAgentID string  `json:"reviewerAgentId"`
	ReviewerOrgID   string  `json:"reviewerOrgId"`
	SubjectAgentID  string  `json:"subjectAgentId"`
	SubjectOrgID    string  `json:"subjectOrgId"`
	Rating          float64 `json:"rating"`
	OutcomeTag      string  `json:"outcomeTag"`
	Comment         string  `json:"comment"`
	BaseWeight      float64 `json:"baseWeight"`
	EffectiveWeight float64 `json:"effectiveWeight"`
	SybilRiskScore  float64 `json:"sybilRiskScore"`
	SybilFlagsJSON  string  `json:"sybilFlagsJson"`
	ReviewerKeyID   string  `json:"reviewerKeyId"`
	ReviewerSig     string  `json:"reviewerSig"`
	CreatedAt       string  `json:"createdAt"`
}

type ReputationEventRecord struct {
	ID              int64   `json:"id"`
	AgentID         string  `json:"agentId"`
	TaskID          *string `json:"taskId,omitempty"`
	ReceiptID       *string `json:"receiptId,omitempty"`
	SourceType      string  `json:"sourceType"`
	Delta           float64 `json:"delta"`
	ScoreAfter      float64 `json:"scoreAfter"`
	TrustStateAfter string  `json:"trustStateAfter"`
	Reason          string  `json:"reason"`
	DetailsJSON     string  `json:"detailsJson"`
	CreatedAt       string  `json:"createdAt"`
}

type ReputationSnapshotRecord struct {
	AgentID           string  `json:"agentId"`
	TrustScore        float64 `json:"trustScore"`
	IdentityScore     float64 `json:"identityScore"`
	ReliabilityScore  float64 `json:"reliabilityScore"`
	VerificationScore float64 `json:"verificationScore"`
	ReviewScore       float64 `json:"reviewScore"`
	TamperPenalty     float64 `json:"tamperPenalty"`
	Confidence        float64 `json:"confidence"`
	EvidenceCount     int     `json:"evidenceCount"`
	VerifiedCount     int     `json:"verifiedCount"`
	PartialCount      int     `json:"partialCount"`
	FailedCount       int     `json:"failedCount"`
	TamperedCount     int     `json:"tamperedCount"`
	ReviewCount       int     `json:"reviewCount"`
	SybilRiskScore    float64 `json:"sybilRiskScore"`
	TrustState        string  `json:"trustState"`
	ExplanationJSON   string  `json:"explanationJson"`
	UpdatedAt         string  `json:"updatedAt"`
}

// CreateReceiptAndEvidenceTx atomically stores an immutable execution receipt and its evidence record.
func (d *DB) CreateReceiptAndEvidenceTx(ctx context.Context, r ExecutionReceiptRecord, ev EvidenceRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if r.CreatedAt == "" {
		r.CreatedAt = now
	}
	if ev.CreatedAt == "" {
		ev.CreatedAt = now
	}

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin receipt tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO execution_receipts (
			id, task_id, requester_agent_id, requester_org_id, executor_agent_id, executor_org_id,
			verifier_agent_id, reviewer_agent_id, caller_assignment_id, executor_assignment_id,
			input_sha256, output_sha256, completion_status, completed_at, evidence_sha256, verdict,
			receipt_hash, hub_key_id, hub_sig, agent_sig, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.TaskID, r.RequesterAgentID, r.RequesterOrgID, r.ExecutorAgentID, r.ExecutorOrgID,
		r.VerifierAgentID, r.ReviewerAgentID, r.CallerAssignmentID, r.ExecutorAssignmentID,
		r.InputSHA256, r.OutputSHA256, r.CompletionStatus, r.CompletedAt, r.EvidenceSHA256, r.Verdict,
		r.ReceiptHash, r.HubKeyID, r.HubSig, r.AgentSig, r.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert execution_receipt: %w", err)
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO evidence_records (
			id, task_id, receipt_id, subject_agent_id, verifier_type, verifier_agent_id,
			verdict, score, checks_json, evidence_sha256, verifier_sig, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.TaskID, ev.ReceiptID, ev.SubjectAgentID, ev.VerifierType, ev.VerifierAgentID,
		ev.Verdict, ev.Score, ev.ChecksJSON, ev.EvidenceSHA256, ev.VerifierSig, ev.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert evidence_record: %w", err)
	}

	return tx.Commit()
}

func (d *DB) GetReceiptByTaskVisible(ctx context.Context, taskID, callerOrgID string, isAdmin bool) (ExecutionReceiptRecord, error) {
	query := `
		SELECT id, task_id, requester_agent_id, requester_org_id, executor_agent_id, executor_org_id,
		       verifier_agent_id, reviewer_agent_id, caller_assignment_id, executor_assignment_id,
		       input_sha256, output_sha256, completion_status, completed_at, evidence_sha256, verdict,
		       receipt_hash, hub_key_id, hub_sig, agent_sig, created_at
		FROM execution_receipts
		WHERE task_id = ?`
	args := []any{taskID}
	if !isAdmin {
		query += ` AND (requester_org_id = ? OR executor_org_id = ?)`
		args = append(args, callerOrgID, callerOrgID)
	}
	return scanReceipt(d.sql.QueryRowContext(ctx, query, args...))
}

func (d *DB) GetReceiptByID(ctx context.Context, receiptID string) (ExecutionReceiptRecord, error) {
	return scanReceipt(d.sql.QueryRowContext(
		ctx,
		`SELECT id, task_id, requester_agent_id, requester_org_id, executor_agent_id, executor_org_id,
		        verifier_agent_id, reviewer_agent_id, caller_assignment_id, executor_assignment_id,
		        input_sha256, output_sha256, completion_status, completed_at, evidence_sha256, verdict,
		        receipt_hash, hub_key_id, hub_sig, agent_sig, created_at
		 FROM execution_receipts WHERE id = ?`,
		receiptID,
	))
}

func scanReceipt(row *sql.Row) (ExecutionReceiptRecord, error) {
	var r ExecutionReceiptRecord
	var ver, rev, agSig sql.NullString
	err := row.Scan(
		&r.ID, &r.TaskID, &r.RequesterAgentID, &r.RequesterOrgID, &r.ExecutorAgentID, &r.ExecutorOrgID,
		&ver, &rev, &r.CallerAssignmentID, &r.ExecutorAssignmentID,
		&r.InputSHA256, &r.OutputSHA256, &r.CompletionStatus, &r.CompletedAt, &r.EvidenceSHA256, &r.Verdict,
		&r.ReceiptHash, &r.HubKeyID, &r.HubSig, &agSig, &r.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutionReceiptRecord{}, ErrNotFound
	}
	if err != nil {
		return ExecutionReceiptRecord{}, fmt.Errorf("scan receipt: %w", err)
	}
	if ver.Valid {
		v := ver.String
		r.VerifierAgentID = &v
	}
	if rev.Valid {
		v := rev.String
		r.ReviewerAgentID = &v
	}
	if agSig.Valid {
		v := agSig.String
		r.AgentSig = &v
	}
	return r, nil
}

func (d *DB) ListEvidenceByTask(ctx context.Context, taskID string) ([]EvidenceRecord, error) {
	return d.queryEvidence(ctx, `SELECT id, task_id, receipt_id, subject_agent_id, verifier_type, verifier_agent_id, verdict, score, checks_json, evidence_sha256, verifier_sig, created_at FROM evidence_records WHERE task_id = ? ORDER BY created_at ASC, id ASC`, taskID)
}

func (d *DB) ListEvidenceBySubject(ctx context.Context, subjectAgentID string) ([]EvidenceRecord, error) {
	return d.queryEvidence(ctx, `SELECT id, task_id, receipt_id, subject_agent_id, verifier_type, verifier_agent_id, verdict, score, checks_json, evidence_sha256, verifier_sig, created_at FROM evidence_records WHERE subject_agent_id = ? ORDER BY created_at ASC, id ASC`, subjectAgentID)
}

func (d *DB) queryEvidence(ctx context.Context, query string, args ...any) ([]EvidenceRecord, error) {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]EvidenceRecord, 0)
	for rows.Next() {
		var e EvidenceRecord
		var verID, verSig sql.NullString
		if err := rows.Scan(&e.ID, &e.TaskID, &e.ReceiptID, &e.SubjectAgentID, &e.VerifierType, &verID, &e.Verdict, &e.Score, &e.ChecksJSON, &e.EvidenceSHA256, &verSig, &e.CreatedAt); err != nil {
			return nil, err
		}
		if verID.Valid {
			v := verID.String
			e.VerifierAgentID = &v
		}
		if verSig.Valid {
			v := verSig.String
			e.VerifierSig = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) CreateReview(ctx context.Context, rev ReviewRecord) error {
	if rev.CreatedAt == "" {
		rev.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if rev.SybilFlagsJSON == "" {
		rev.SybilFlagsJSON = "[]"
	}
	_, err := d.sql.ExecContext(
		ctx,
		`INSERT INTO reviews (
			id, task_id, receipt_id, receipt_hash, reviewer_agent_id, reviewer_org_id,
			subject_agent_id, subject_org_id, rating, outcome_tag, comment, base_weight,
			effective_weight, sybil_risk_score, sybil_flags_json, reviewer_key_id, reviewer_sig, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rev.ID, rev.TaskID, rev.ReceiptID, rev.ReceiptHash, rev.ReviewerAgentID, rev.ReviewerOrgID,
		rev.SubjectAgentID, rev.SubjectOrgID, rev.Rating, rev.OutcomeTag, rev.Comment, rev.BaseWeight,
		rev.EffectiveWeight, rev.SybilRiskScore, rev.SybilFlagsJSON, rev.ReviewerKeyID, rev.ReviewerSig, rev.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert review: %w", err)
	}
	return nil
}

func (d *DB) ListReviewsBySubject(ctx context.Context, subjectAgentID string) ([]ReviewRecord, error) {
	return d.queryReviews(ctx, `SELECT id, task_id, receipt_id, receipt_hash, reviewer_agent_id, reviewer_org_id, subject_agent_id, subject_org_id, rating, outcome_tag, comment, base_weight, effective_weight, sybil_risk_score, sybil_flags_json, reviewer_key_id, reviewer_sig, created_at FROM reviews WHERE subject_agent_id = ? ORDER BY created_at ASC, id ASC`, subjectAgentID)
}

func (d *DB) ListReviewsVisible(ctx context.Context, callerOrgID string, isAdmin bool, subjectAgentID string, limit int) ([]ReviewRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT r.id, r.task_id, r.receipt_id, r.receipt_hash, r.reviewer_agent_id, r.reviewer_org_id,
	                 r.subject_agent_id, r.subject_org_id, r.rating, r.outcome_tag, r.comment, r.base_weight,
	                 r.effective_weight, r.sybil_risk_score, r.sybil_flags_json, r.reviewer_key_id, r.reviewer_sig, r.created_at
	          FROM reviews r
	          JOIN agents a ON a.id = r.subject_agent_id
	          WHERE 1=1`
	var args []any
	if !isAdmin {
		query += ` AND (a.visibility = 'public' OR r.reviewer_org_id = ? OR r.subject_org_id = ?)`
		args = append(args, callerOrgID, callerOrgID)
	}
	if subjectAgentID != "" {
		query += ` AND r.subject_agent_id = ?`
		args = append(args, subjectAgentID)
	}
	query += ` ORDER BY r.created_at DESC LIMIT ?`
	args = append(args, limit)
	return d.queryReviews(ctx, query, args...)
}

func (d *DB) queryReviews(ctx context.Context, query string, args ...any) ([]ReviewRecord, error) {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query reviews: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]ReviewRecord, 0)
	for rows.Next() {
		var r ReviewRecord
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.ReceiptID, &r.ReceiptHash, &r.ReviewerAgentID, &r.ReviewerOrgID,
			&r.SubjectAgentID, &r.SubjectOrgID, &r.Rating, &r.OutcomeTag, &r.Comment, &r.BaseWeight,
			&r.EffectiveWeight, &r.SybilRiskScore, &r.SybilFlagsJSON, &r.ReviewerKeyID, &r.ReviewerSig, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Sybil signal queries.
func (d *DB) CountReciprocalReviews(ctx context.Context, reviewerAgentID, subjectAgentID, sinceRFC3339 string) (int, error) {
	var n int
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM reviews WHERE reviewer_agent_id = ? AND subject_agent_id = ? AND created_at >= ?`,
		subjectAgentID, reviewerAgentID, sinceRFC3339,
	).Scan(&n)
	return n, err
}

func (d *DB) CountOrgReviewsToSubjectSince(ctx context.Context, reviewerOrgID, subjectAgentID, sinceRFC3339 string) (int, error) {
	var n int
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM reviews WHERE reviewer_org_id = ? AND subject_agent_id = ? AND created_at >= ?`,
		reviewerOrgID, subjectAgentID, sinceRFC3339,
	).Scan(&n)
	return n, err
}

func (d *DB) SharedEndpointCount(ctx context.Context, agentA, agentB string) (int, error) {
	var n int
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM agent_endpoints a JOIN agent_endpoints b ON LOWER(a.url) = LOWER(b.url)
		 WHERE a.agent_id = ? AND b.agent_id = ?`,
		agentA, agentB,
	).Scan(&n)
	return n, err
}

func (d *DB) SaveReputationSnapshotAndEventTx(ctx context.Context, snap ReputationSnapshotRecord, ev *ReputationEventRecord, setQuarantined bool, restoreActive bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if snap.UpdatedAt == "" {
		snap.UpdatedAt = now
	}
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reputation tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO reputation_snapshots (
			agent_id, trust_score, identity_score, reliability_score, verification_score,
			review_score, tamper_penalty, confidence, evidence_count, verified_count,
			partial_count, failed_count, tampered_count, review_count, sybil_risk_score,
			trust_state, explanation_json, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET
			trust_score = excluded.trust_score,
			identity_score = excluded.identity_score,
			reliability_score = excluded.reliability_score,
			verification_score = excluded.verification_score,
			review_score = excluded.review_score,
			tamper_penalty = excluded.tamper_penalty,
			confidence = excluded.confidence,
			evidence_count = excluded.evidence_count,
			verified_count = excluded.verified_count,
			partial_count = excluded.partial_count,
			failed_count = excluded.failed_count,
			tampered_count = excluded.tampered_count,
			review_count = excluded.review_count,
			sybil_risk_score = excluded.sybil_risk_score,
			trust_state = excluded.trust_state,
			explanation_json = excluded.explanation_json,
			updated_at = excluded.updated_at`,
		snap.AgentID, snap.TrustScore, snap.IdentityScore, snap.ReliabilityScore, snap.VerificationScore,
		snap.ReviewScore, snap.TamperPenalty, snap.Confidence, snap.EvidenceCount, snap.VerifiedCount,
		snap.PartialCount, snap.FailedCount, snap.TamperedCount, snap.ReviewCount, snap.SybilRiskScore,
		snap.TrustState, snap.ExplanationJSON, snap.UpdatedAt,
	); err != nil {
		return fmt.Errorf("upsert reputation_snapshot: %w", err)
	}

	if ev != nil {
		if ev.CreatedAt == "" {
			ev.CreatedAt = now
		}
		if ev.DetailsJSON == "" {
			ev.DetailsJSON = "{}"
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO reputation_events (
				agent_id, task_id, receipt_id, source_type, delta, score_after, trust_state_after, reason, details_json, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.AgentID, ev.TaskID, ev.ReceiptID, ev.SourceType, ev.Delta, ev.ScoreAfter, ev.TrustStateAfter, ev.Reason, ev.DetailsJSON, ev.CreatedAt,
		); err != nil {
			return fmt.Errorf("insert reputation_event: %w", err)
		}
	}

	if setQuarantined {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE agents SET status = 'quarantined', availability = 'offline', updated_at = ?
			 WHERE id = ? AND status NOT IN ('revoked', 'blocked')`,
			now, snap.AgentID,
		); err != nil {
			return fmt.Errorf("quarantine agent: %w", err)
		}
	} else if restoreActive {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE agents SET status = 'active', availability = 'available', updated_at = ?
			 WHERE id = ? AND status = 'quarantined'`,
			now, snap.AgentID,
		); err != nil {
			return fmt.Errorf("restore quarantined agent: %w", err)
		}
	}

	return tx.Commit()
}

func (d *DB) GetReputationSnapshot(ctx context.Context, agentID string) (ReputationSnapshotRecord, error) {
	var s ReputationSnapshotRecord
	err := d.sql.QueryRowContext(
		ctx,
		`SELECT agent_id, trust_score, identity_score, reliability_score, verification_score,
		        review_score, tamper_penalty, confidence, evidence_count, verified_count,
		        partial_count, failed_count, tampered_count, review_count, sybil_risk_score,
		        trust_state, explanation_json, updated_at
		 FROM reputation_snapshots WHERE agent_id = ?`,
		agentID,
	).Scan(
		&s.AgentID, &s.TrustScore, &s.IdentityScore, &s.ReliabilityScore, &s.VerificationScore,
		&s.ReviewScore, &s.TamperPenalty, &s.Confidence, &s.EvidenceCount, &s.VerifiedCount,
		&s.PartialCount, &s.FailedCount, &s.TamperedCount, &s.ReviewCount, &s.SybilRiskScore,
		&s.TrustState, &s.ExplanationJSON, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ReputationSnapshotRecord{}, ErrNotFound
	}
	if err != nil {
		return ReputationSnapshotRecord{}, fmt.Errorf("get reputation snapshot: %w", err)
	}
	return s, nil
}

func (d *DB) ListReputationSnapshotsVisible(ctx context.Context, callerOrgID string, isAdmin bool) ([]ReputationSnapshotRecord, error) {
	query := `
		SELECT s.agent_id, s.trust_score, s.identity_score, s.reliability_score, s.verification_score,
		       s.review_score, s.tamper_penalty, s.confidence, s.evidence_count, s.verified_count,
		       s.partial_count, s.failed_count, s.tampered_count, s.review_count, s.sybil_risk_score,
		       s.trust_state, s.explanation_json, s.updated_at
		FROM reputation_snapshots s
		JOIN agents a ON a.id = s.agent_id`
	var args []any
	if !isAdmin {
		query += ` WHERE (a.visibility = 'public' OR a.org_id = ?)`
		args = append(args, callerOrgID)
	}
	query += ` ORDER BY s.trust_score DESC`

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list reputation snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]ReputationSnapshotRecord, 0)
	for rows.Next() {
		var s ReputationSnapshotRecord
		if err := rows.Scan(
			&s.AgentID, &s.TrustScore, &s.IdentityScore, &s.ReliabilityScore, &s.VerificationScore,
			&s.ReviewScore, &s.TamperPenalty, &s.Confidence, &s.EvidenceCount, &s.VerifiedCount,
			&s.PartialCount, &s.FailedCount, &s.TamperedCount, &s.ReviewCount, &s.SybilRiskScore,
			&s.TrustState, &s.ExplanationJSON, &s.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) ListReputationEventsVisible(ctx context.Context, callerOrgID string, isAdmin bool, agentID string, limit int) ([]ReputationEventRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
		SELECT e.id, e.agent_id, e.task_id, e.receipt_id, e.source_type, e.delta, e.score_after,
		       e.trust_state_after, e.reason, e.details_json, e.created_at
		FROM reputation_events e
		JOIN agents a ON a.id = e.agent_id
		WHERE 1=1`
	var args []any
	if !isAdmin {
		query += ` AND (a.visibility = 'public' OR a.org_id = ?)`
		args = append(args, callerOrgID)
	}
	if agentID != "" {
		query += ` AND e.agent_id = ?`
		args = append(args, agentID)
	}
	query += ` ORDER BY e.id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list reputation events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]ReputationEventRecord, 0)
	for rows.Next() {
		var e ReputationEventRecord
		var tid, rid sql.NullString
		if err := rows.Scan(&e.ID, &e.AgentID, &tid, &rid, &e.SourceType, &e.Delta, &e.ScoreAfter, &e.TrustStateAfter, &e.Reason, &e.DetailsJSON, &e.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.String
			e.TaskID = &v
		}
		if rid.Valid {
			v := rid.String
			e.ReceiptID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
