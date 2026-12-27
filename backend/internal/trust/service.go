package trust

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
	"trustmesh/internal/nonce"
	"trustmesh/internal/reputation"
	"trustmesh/internal/store"
	"trustmesh/internal/verifier"
)

const (
	DefaultClockSkew = 120 * time.Second
)

type ServiceError struct {
	Code    string
	Message string
	Status  int
}

func (e *ServiceError) Error() string { return e.Message }

func errBadRequest(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: http.StatusBadRequest}
}
func errUnauthorized(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: http.StatusUnauthorized}
}
func errForbidden(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: http.StatusForbidden}
}
func errNotFound(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: http.StatusNotFound}
}
func errConflict(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: http.StatusConflict}
}

type SubmitReviewRequest struct {
	TaskID          string  `json:"taskId"`
	ReceiptID       string  `json:"receiptId"`
	ReceiptHash     string  `json:"receiptHash"`
	ReviewerAgentID string  `json:"reviewerAgentId"`
	ReviewerKeyID   string  `json:"reviewerKeyId"`
	SubjectAgentID  string  `json:"subjectAgentId"`
	Rating          float64 `json:"rating"`
	OutcomeTag      string  `json:"outcomeTag"`
	Comment         string  `json:"comment"`
	Timestamp       string  `json:"timestamp"`
	Nonce           string  `json:"nonce"`
	Signature       string  `json:"signature"`
}

type ReceiptBundle struct {
	Receipt  store.ExecutionReceiptRecord `json:"receipt"`
	Evidence []store.EvidenceRecord       `json:"evidence"`
}

type AgentTrustDetail struct {
	Snapshot        store.ReputationSnapshotRecord `json:"snapshot"`
	RecomputedMatch bool                           `json:"recomputedMatch"`
	RecentEvents    []store.ReputationEventRecord  `json:"recentEvents"`
	Explanation     reputation.Explanation         `json:"explanation"`
}

// Service manages immutable task receipts, deterministic verification, 8-gate reviews,
// Sybil/collusion signals, reproducible reputation snapshots, and quarantine/recovery.
type Service struct {
	db     *store.DB
	nonces *nonce.Store
	hubKP  crypto.KeyPair
	mu     sync.Mutex // Serializes reputation recomputation to prevent lost concurrent updates.
	nowFn  func() time.Time
}

func NewService(db *store.DB, nonces *nonce.Store, hubKP crypto.KeyPair) *Service {
	return &Service{
		db:     db,
		nonces: nonces,
		hubKP:  hubKP,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) HubPublicKeyInfo() map[string]string {
	pubB64, _ := crypto.EncodePublicKey(s.hubKP.PublicKey)
	return map[string]string{
		"keyId":     s.hubKP.KeyID,
		"algorithm": crypto.AlgorithmEd25519,
		"publicKey": pubB64,
	}
}

// IssueReceiptAndVerify derives a deterministic verification verdict and immutable
// Hub-signed receipt strictly from the persisted A2A task and assignments.
// It is idempotent: if a receipt already exists for taskID, it returns the existing bundle.
func (s *Service) IssueReceiptAndVerify(ctx context.Context, taskID string) (ReceiptBundle, error) {
	task, err := s.db.GetTaskVisible(ctx, taskID, "", true)
	if errors.Is(err, store.ErrNotFound) {
		return ReceiptBundle{}, errNotFound("TASK_NOT_FOUND", "Task not found")
	}
	if err != nil {
		return ReceiptBundle{}, err
	}
	if !a2a.TaskState(task.State).IsTerminal() {
		return ReceiptBundle{}, errBadRequest("TASK_NOT_TERMINAL", "Receipts can only be issued for terminal tasks")
	}

	// Idempotent return if already issued.
	if existing, err := s.db.GetReceiptByTaskVisible(ctx, taskID, "", true); err == nil {
		evs, _ := s.db.ListEvidenceByTask(ctx, taskID)
		return ReceiptBundle{Receipt: existing, Evidence: evs}, nil
	}

	assignments, err := s.db.ListTaskAssignments(ctx, taskID)
	if err != nil {
		return ReceiptBundle{}, err
	}
	var callerAssignID, execAssignID string
	for _, a := range assignments {
		if a.Role == "caller" && a.AgentID == task.CallerAgentID {
			callerAssignID = a.ID
		}
		if a.Role == "executor" && a.AgentID == task.TargetAgentID {
			execAssignID = a.ID
		}
	}
	if callerAssignID == "" || execAssignID == "" {
		return ReceiptBundle{}, errBadRequest("MISSING_ASSIGNMENTS", "Task lacks required caller/executor assignments")
	}

	result := verifier.Evaluate(task)
	rcptHex, err := crypto.RandomTokenHex(10)
	if err != nil {
		return ReceiptBundle{}, err
	}
	evHex, err := crypto.RandomTokenHex(10)
	if err != nil {
		return ReceiptBundle{}, err
	}
	receiptID := "rcpt_" + rcptHex
	evidenceID := "ev_" + evHex
	nowStr := s.nowFn().Format(time.RFC3339)

	canonical := CanonicalReceiptString(
		receiptID, task.ID, task.CallerAgentID, task.TargetAgentID, callerAssignID, execAssignID,
		result.InputSHA256, result.OutputSHA256, result.EvidenceSHA256,
		task.State, result.Verdict, task.StatusTimestamp,
	)
	receiptHash, hubSig, err := HashAndSignReceipt(s.hubKP, canonical)
	if err != nil {
		return ReceiptBundle{}, err
	}

	checksJSON, _ := json.Marshal(result.Checks)
	rcpt := store.ExecutionReceiptRecord{
		ID:                   receiptID,
		TaskID:               task.ID,
		RequesterAgentID:     task.CallerAgentID,
		RequesterOrgID:       task.CallerOrgID,
		ExecutorAgentID:      task.TargetAgentID,
		ExecutorOrgID:        task.TargetOrgID,
		CallerAssignmentID:   callerAssignID,
		ExecutorAssignmentID: execAssignID,
		InputSHA256:          result.InputSHA256,
		OutputSHA256:         result.OutputSHA256,
		CompletionStatus:     task.State,
		CompletedAt:          task.StatusTimestamp,
		EvidenceSHA256:       result.EvidenceSHA256,
		Verdict:              result.Verdict,
		ReceiptHash:          receiptHash,
		HubKeyID:             s.hubKP.KeyID,
		HubSig:               hubSig,
		CreatedAt:            nowStr,
	}
	ev := store.EvidenceRecord{
		ID:             evidenceID,
		TaskID:         task.ID,
		ReceiptID:      receiptID,
		SubjectAgentID: task.TargetAgentID,
		VerifierType:   "hub_deterministic",
		Verdict:        result.Verdict,
		Score:          result.Score,
		ChecksJSON:     string(checksJSON),
		EvidenceSHA256: result.EvidenceSHA256,
		CreatedAt:      nowStr,
	}

	if err := s.db.CreateReceiptAndEvidenceTx(ctx, rcpt, ev); err != nil {
		if errors.Is(err, store.ErrConflict) {
			if existing, gErr := s.db.GetReceiptByTaskVisible(ctx, taskID, "", true); gErr == nil {
				evs, _ := s.db.ListEvidenceByTask(ctx, taskID)
				return ReceiptBundle{Receipt: existing, Evidence: evs}, nil
			}
		}
		return ReceiptBundle{}, err
	}

	sourceType := "verification"
	if result.Verdict == verifier.VerdictTampered {
		sourceType = "tamper_penalty"
	}
	snap, err := s.RecomputeAndPersist(ctx, task.TargetAgentID, sourceType, &task.ID, &receiptID,
		fmt.Sprintf("deterministic verification verdict: %s", result.Verdict))
	if err != nil {
		return ReceiptBundle{}, err
	}

	if result.Verdict == verifier.VerdictFailed || result.Verdict == verifier.VerdictTampered {
		sev := "warn"
		cat := "bad_work"
		outcome := "flagged"
		if result.Verdict == verifier.VerdictTampered {
			sev = "critical"
		}
		if snap.TrustState == reputation.StateQuarantined {
			outcome = "quarantined"
		}
		s.recordSecurity(ctx, sev, cat, task.TargetOrgID, task.TargetAgentID, "", outcome,
			"VERIFICATION_"+result.Verdict,
			fmt.Sprintf("Task %s verification resulted in %s", task.ID, result.Verdict),
			map[string]any{"taskId": task.ID, "receiptId": receiptID, "trustState": snap.TrustState, "trustScore": snap.TrustScore})
		s.recordAudit(ctx, "system", "verifier", task.TargetOrgID, "trust.verification_"+strings.ToLower(result.Verdict),
			"agent", task.TargetAgentID, outcome, map[string]any{"taskId": task.ID, "receiptId": receiptID, "scoreAfter": snap.TrustScore})
	} else {
		s.recordAudit(ctx, "system", "verifier", task.TargetOrgID, "trust.receipt_issued",
			"receipt", receiptID, "allowed", map[string]any{"taskId": task.ID, "verdict": result.Verdict})
	}

	return ReceiptBundle{Receipt: rcpt, Evidence: []store.EvidenceRecord{ev}}, nil
}

func (s *Service) GetReceiptBundle(ctx context.Context, caller store.AuthIdentity, taskID string) (ReceiptBundle, error) {
	rcpt, err := s.db.GetReceiptByTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return ReceiptBundle{}, errNotFound("RECEIPT_NOT_FOUND", "Receipt not found")
	}
	if err != nil {
		return ReceiptBundle{}, err
	}
	evs, err := s.db.ListEvidenceByTask(ctx, taskID)
	if err != nil {
		return ReceiptBundle{}, err
	}
	return ReceiptBundle{Receipt: rcpt, Evidence: evs}, nil
}

// SubmitReview enforces all 8 mandatory review gates and records rejections as security events.
func (s *Service) SubmitReview(ctx context.Context, caller store.AuthIdentity, req SubmitReviewRequest) (store.ReviewRecord, error) {
	// Gate 7a: demo role strictly read-only.
	if caller.Role == store.RoleDemo {
		return store.ReviewRecord{}, errForbidden("DEMO_READ_ONLY", "Demo role cannot submit reviews")
	}
	if req.Rating < 0.0 || req.Rating > 1.0 {
		return store.ReviewRecord{}, errBadRequest("INVALID_RATING", "rating must be between 0.0 and 1.0")
	}
	switch req.OutcomeTag {
	case "accurate", "partial", "bad_work", "timeout", "invalid_output":
	default:
		return store.ReviewRecord{}, errBadRequest("INVALID_OUTCOME_TAG", "invalid outcomeTag")
	}
	if strings.TrimSpace(req.TaskID) == "" || strings.TrimSpace(req.ReceiptID) == "" || strings.TrimSpace(req.ReceiptHash) == "" {
		return store.ReviewRecord{}, errBadRequest("MISSING_RECEIPT_BINDING", "taskId, receiptId, and receiptHash are required")
	}
	if strings.TrimSpace(req.ReviewerAgentID) == "" || strings.TrimSpace(req.ReviewerKeyID) == "" || strings.TrimSpace(req.SubjectAgentID) == "" {
		return store.ReviewRecord{}, errBadRequest("MISSING_IDENTITIES", "reviewerAgentId, reviewerKeyId, and subjectAgentId are required")
	}
	if len(req.Comment) > 1024 {
		return store.ReviewRecord{}, errBadRequest("COMMENT_TOO_LONG", "comment exceeds 1024 bytes")
	}

	// Gate 5: No self-review.
	if req.ReviewerAgentID == req.SubjectAgentID {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "SELF_REVIEW_FORBIDDEN", "Blocked self-review attempt", req)
		return store.ReviewRecord{}, errForbidden("SELF_REVIEW_FORBIDDEN", "Agents cannot review themselves")
	}

	// Gate 1: Valid reviewer identity, active key, timestamp skew, Ed25519 signature, and org binding.
	if _, err := crypto.ValidateTimestamp(req.Timestamp, s.nowFn(), DefaultClockSkew); err != nil {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "REVIEW_TIMESTAMP_SKEW", "Review timestamp outside allowed window", req)
		return store.ReviewRecord{}, errUnauthorized("TIMESTAMP_SKEW", "Review timestamp outside allowed ±120s window")
	}
	if strings.TrimSpace(req.Nonce) == "" {
		return store.ReviewRecord{}, errBadRequest("MISSING_NONCE", "nonce is required")
	}
	keyRec, keyOrgID, agentStatus, err := s.db.GetAgentKeyByID(ctx, req.ReviewerKeyID)
	if errors.Is(err, store.ErrNotFound) || keyRec.AgentID != req.ReviewerAgentID || keyRec.Status != "active" {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "INVALID_REVIEWER_KEY", "Blocked review signed with unknown, mismatched, or inactive key", req)
		return store.ReviewRecord{}, errUnauthorized("INVALID_REVIEWER_KEY", "Reviewer key is unknown, mismatched, or inactive")
	}
	if err != nil {
		return store.ReviewRecord{}, err
	}
	// Gate 7b: Reviewer authorization & org policy.
	if keyOrgID != caller.OrgID {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "REVIEWER_ORG_MISMATCH", "Blocked cross-organization review impersonation", req)
		return store.ReviewRecord{}, errForbidden("REVIEWER_ORG_MISMATCH", "Reviewer agent does not belong to caller organization")
	}
	if agentStatus == "revoked" || agentStatus == "blocked" {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "REVIEWER_INACTIVE", "Blocked review from revoked or blocked agent", req)
		return store.ReviewRecord{}, errForbidden("REVIEWER_INACTIVE", "Reviewer agent is not permitted to submit reviews")
	}
	pub, err := crypto.DecodePublicKey(keyRec.PublicKey)
	if err != nil {
		return store.ReviewRecord{}, errUnauthorized("INVALID_REVIEWER_KEY", "Stored reviewer public key invalid")
	}
	if err := VerifyReviewSignature(pub, req.Signature, req.TaskID, req.ReceiptID, req.ReceiptHash, req.ReviewerAgentID, req.SubjectAgentID, req.Rating, req.OutcomeTag, req.Comment, req.Timestamp, req.Nonce); err != nil {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "INVALID_REVIEW_SIGNATURE", "Blocked review with invalid Ed25519 signature", req)
		return store.ReviewRecord{}, errUnauthorized("INVALID_REVIEW_SIGNATURE", "Review signature verification failed")
	}

	// Gate 2: Task exists and is in a terminal state.
	task, err := s.db.GetTaskVisible(ctx, req.TaskID, caller.OrgID, true)
	if errors.Is(err, store.ErrNotFound) {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "TASK_NOT_FOUND", "Blocked review referencing nonexistent task", req)
		return store.ReviewRecord{}, errNotFound("TASK_NOT_FOUND", "Backing task not found")
	}
	if err != nil {
		return store.ReviewRecord{}, err
	}
	if !a2a.TaskState(task.State).IsTerminal() {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "TASK_NOT_TERMINAL", "Blocked review on non-terminal task", req)
		return store.ReviewRecord{}, errBadRequest("TASK_NOT_TERMINAL", "Task must be in a terminal state before review")
	}

	// Gate 3 & 8: Existing valid Hub-signed receipt with exact receipt hash match.
	rcpt, err := s.db.GetReceiptByID(ctx, req.ReceiptID)
	if errors.Is(err, store.ErrNotFound) {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "FABRICATED_RECEIPT", "Blocked review referencing nonexistent receipt", req)
		return store.ReviewRecord{}, errForbidden("INVALID_RECEIPT", "Backing execution receipt not found")
	}
	if err != nil {
		return store.ReviewRecord{}, err
	}
	if rcpt.TaskID != req.TaskID || !strings.EqualFold(rcpt.ReceiptHash, strings.TrimSpace(req.ReceiptHash)) {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "RECEIPT_HASH_MISMATCH", "Blocked review with mismatched task/receipt hash", req)
		return store.ReviewRecord{}, errForbidden("RECEIPT_HASH_MISMATCH", "Receipt ID or hash does not match persisted execution receipt")
	}
	if err := VerifyReceiptSignature(s.hubKP.PublicKey, rcpt.ReceiptHash, rcpt.HubSig); err != nil {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "RECEIPT_SIGNATURE_INVALID", "Blocked review with invalid Hub receipt signature", req)
		return store.ReviewRecord{}, errForbidden("INVALID_RECEIPT", "Execution receipt signature verification failed")
	}

	// Gate 4: Reviewer and target agent match actual task assignment / receipt.
	if rcpt.RequesterAgentID != req.ReviewerAgentID || rcpt.ExecutorAgentID != req.SubjectAgentID {
		s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "REVIEW_PARTICIPANT_MISMATCH", "Blocked review where reviewer/subject did not match task assignment", req)
		return store.ReviewRecord{}, errForbidden("PARTICIPANT_MISMATCH", "Reviewer and subject must match the task's requester and executor")
	}

	// Durable replay protection on review nonce (after cheap checks, before insert).
	if s.nonces == nil {
		return store.ReviewRecord{}, &ServiceError{Code: "NONCE_STORE_UNAVAILABLE", Message: "Replay protection unavailable", Status: 503}
	}
	if err := s.nonces.CheckAndRecord(ctx, req.ReviewerKeyID, "review:"+req.Nonce, DefaultClockSkew*2); err != nil {
		if errors.Is(err, nonce.ErrReplayDetected) {
			s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "REVIEW_REPLAY", "Blocked replayed review submission", req)
			return store.ReviewRecord{}, errUnauthorized("REPLAY_DETECTED", "Review nonce has already been used")
		}
		return store.ReviewRecord{}, &ServiceError{Code: "NONCE_STORE_ERROR", Message: "Replay protection error", Status: 503}
	}

	// Assess transparent Sybil / collusion signals.
	reviewerAgent, err := s.db.GetAgentVisible(ctx, req.ReviewerAgentID, "", true)
	if err != nil {
		return store.ReviewRecord{}, err
	}
	subjectAgent, err := s.db.GetAgentVisible(ctx, req.SubjectAgentID, "", true)
	if err != nil {
		return store.ReviewRecord{}, err
	}
	reviewerSnap, _ := s.GetOrComputeSnapshot(ctx, req.ReviewerAgentID)
	now := s.nowFn()
	sybil, err := s.assessSybilRisk(ctx, reviewerAgent, subjectAgent, reviewerSnap.TrustScore, now)
	if err != nil {
		return store.ReviewRecord{}, err
	}
	flagsJSON, _ := json.Marshal(sybil.Flags)

	revHex, err := crypto.RandomTokenHex(10)
	if err != nil {
		return store.ReviewRecord{}, err
	}
	rev := store.ReviewRecord{
		ID:              "rev_" + revHex,
		TaskID:          req.TaskID,
		ReceiptID:       rcpt.ID,
		ReceiptHash:     rcpt.ReceiptHash,
		ReviewerAgentID: req.ReviewerAgentID,
		ReviewerOrgID:   reviewerAgent.OrgID,
		SubjectAgentID:  req.SubjectAgentID,
		SubjectOrgID:    subjectAgent.OrgID,
		Rating:          req.Rating,
		OutcomeTag:      req.OutcomeTag,
		Comment:         req.Comment,
		BaseWeight:      1.0,
		EffectiveWeight: sybil.EffectiveWeight,
		SybilRiskScore:  sybil.RiskScore,
		SybilFlagsJSON:  string(flagsJSON),
		ReviewerKeyID:   req.ReviewerKeyID,
		ReviewerSig:     req.Signature,
		CreatedAt:       now.Format(time.RFC3339),
	}

	// Gate 6: DB UNIQUE(task_id, reviewer_agent_id) enforces one review per reviewer per task.
	if err := s.db.CreateReview(ctx, rev); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.rejectReview(ctx, caller.OrgID, req.ReviewerAgentID, req.ReviewerKeyID, "DUPLICATE_REVIEW", "Blocked duplicate review for the same task", req)
			return store.ReviewRecord{}, errConflict("DUPLICATE_REVIEW", "Reviewer has already submitted a review for this task")
		}
		return store.ReviewRecord{}, err
	}

	if sybil.RiskScore >= 0.30 {
		s.recordSecurity(ctx, "warn", "fake_review", reviewerAgent.OrgID, req.SubjectAgentID, req.ReviewerKeyID, "flagged",
			"SYBIL_RISK_SIGNALS",
			fmt.Sprintf("Review %s flagged with Sybil risk %.2f (dampened weight %.2f)", rev.ID, sybil.RiskScore, sybil.EffectiveWeight),
			map[string]any{"reviewId": rev.ID, "flags": sybil.Flags, "riskScore": sybil.RiskScore, "effectiveWeight": sybil.EffectiveWeight})
	}

	if _, err := s.RecomputeAndPersist(ctx, req.SubjectAgentID, "review", &req.TaskID, &rcpt.ID,
		fmt.Sprintf("review %s accepted (effective weight %.2f)", rev.ID, rev.EffectiveWeight)); err != nil {
		return store.ReviewRecord{}, err
	}

	s.recordAudit(ctx, "agent", req.ReviewerAgentID, reviewerAgent.OrgID, "trust.review_submit",
		"review", rev.ID, "allowed", map[string]any{"taskId": req.TaskID, "subjectAgentId": req.SubjectAgentID, "rating": req.Rating, "effectiveWeight": rev.EffectiveWeight})
	return rev, nil
}

// RecomputeAndPersist recalculates an agent's reputation strictly from stored evidence & reviews.
func (s *Service) RecomputeAndPersist(ctx context.Context, agentID, sourceType string, taskID, receiptID *string, reason string) (store.ReputationSnapshotRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	agent, err := s.db.GetAgentVisible(ctx, agentID, "", true)
	if err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	prevScore := reputation.NeutralPrior
	prevState := reputation.StateUnverified
	if prev, err := s.db.GetReputationSnapshot(ctx, agentID); err == nil {
		prevScore = prev.TrustScore
		prevState = prev.TrustState
	}

	evs, err := s.db.ListEvidenceBySubject(ctx, agentID)
	if err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	revs, err := s.db.ListReviewsBySubject(ctx, agentID)
	if err != nil {
		return store.ReputationSnapshotRecord{}, err
	}

	snap := reputation.Compute(agent, evs, revs, s.nowFn())
	delta := mathRound4(snap.TrustScore - prevScore)

	details, _ := json.Marshal(map[string]any{
		"prevScore": prevScore,
		"prevState": prevState,
		"evidence":  snap.EvidenceCount,
		"reviews":   snap.ReviewCount,
	})
	repEv := &store.ReputationEventRecord{
		AgentID:         agentID,
		TaskID:          taskID,
		ReceiptID:       receiptID,
		SourceType:      sourceType,
		Delta:           delta,
		ScoreAfter:      snap.TrustScore,
		TrustStateAfter: snap.TrustState,
		Reason:          reason,
		DetailsJSON:     string(details),
		CreatedAt:       snap.UpdatedAt,
	}

	setQuarantined := snap.TrustState == reputation.StateQuarantined
	if err := s.db.SaveReputationSnapshotAndEventTx(ctx, snap, repEv, setQuarantined, false); err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	return snap, nil
}

// GetOrComputeSnapshot returns the stored snapshot or computes the initial neutral prior if none exists.
func (s *Service) GetOrComputeSnapshot(ctx context.Context, agentID string) (store.ReputationSnapshotRecord, error) {
	snap, err := s.db.GetReputationSnapshot(ctx, agentID)
	if err == nil {
		return snap, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.ReputationSnapshotRecord{}, err
	}
	agent, err := s.db.GetAgentVisible(ctx, agentID, "", true)
	if err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	evs, _ := s.db.ListEvidenceBySubject(ctx, agentID)
	revs, _ := s.db.ListReviewsBySubject(ctx, agentID)
	return reputation.Compute(agent, evs, revs, s.nowFn()), nil
}

// GetAgentTrustDetail returns snapshot, recent events, explanation, and verifies reproducibility.
func (s *Service) GetAgentTrustDetail(ctx context.Context, caller store.AuthIdentity, agentID string) (AgentTrustDetail, error) {
	agent, err := s.db.GetAgentVisible(ctx, agentID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return AgentTrustDetail{}, errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	if err != nil {
		return AgentTrustDetail{}, err
	}
	stored, err := s.GetOrComputeSnapshot(ctx, agentID)
	if err != nil {
		return AgentTrustDetail{}, err
	}
	evs, _ := s.db.ListEvidenceBySubject(ctx, agentID)
	revs, _ := s.db.ListReviewsBySubject(ctx, agentID)
	recomputed := reputation.Compute(agent, evs, revs, s.nowFn())
	match := stored.TrustScore == recomputed.TrustScore &&
		stored.VerificationScore == recomputed.VerificationScore &&
		stored.ReviewScore == recomputed.ReviewScore &&
		stored.TrustState == recomputed.TrustState

	events, _ := s.db.ListReputationEventsVisible(ctx, caller.OrgID, caller.Role == store.RoleAdmin, agentID, 25)
	var expl reputation.Explanation
	_ = json.Unmarshal([]byte(recomputed.ExplanationJSON), &expl)

	return AgentTrustDetail{
		Snapshot:        stored,
		RecomputedMatch: match,
		RecentEvents:    events,
		Explanation:     expl,
	}, nil
}

// RecoverQuarantinedAgent allows an admin to lift operational quarantine while PRESERVING
// all negative evidence and audit history. Agents with unmitigated tamper verdicts remain
// classified accurately by the reputation formula until clean verified work accumulates.
func (s *Service) RecoverQuarantinedAgent(ctx context.Context, caller store.AuthIdentity, agentID, reason string) (store.ReputationSnapshotRecord, error) {
	if caller.Role != store.RoleAdmin {
		return store.ReputationSnapshotRecord{}, errForbidden("FORBIDDEN", "Only administrators can recover quarantined agents")
	}
	if strings.TrimSpace(reason) == "" {
		return store.ReputationSnapshotRecord{}, errBadRequest("MISSING_REASON", "recovery reason is required")
	}
	agent, err := s.db.GetAgentVisible(ctx, agentID, "", true)
	if errors.Is(err, store.ErrNotFound) {
		return store.ReputationSnapshotRecord{}, errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	if err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	if agent.Status != "quarantined" {
		return store.ReputationSnapshotRecord{}, errBadRequest("NOT_QUARANTINED", "Agent is not currently quarantined")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	evs, _ := s.db.ListEvidenceBySubject(ctx, agentID)
	revs, _ := s.db.ListReviewsBySubject(ctx, agentID)
	snap := reputation.Compute(agent, evs, revs, s.nowFn())
	ev := &store.ReputationEventRecord{
		AgentID:         agentID,
		SourceType:      "recovery",
		Delta:           0,
		ScoreAfter:      snap.TrustScore,
		TrustStateAfter: snap.TrustState,
		Reason:          "admin lifted operational quarantine (history preserved): " + reason,
		DetailsJSON:     "{}",
		CreatedAt:       s.nowFn().Format(time.RFC3339),
	}
	if err := s.db.SaveReputationSnapshotAndEventTx(ctx, snap, ev, false, true); err != nil {
		return store.ReputationSnapshotRecord{}, err
	}
	s.recordAudit(ctx, "organization", caller.OrgID, agent.OrgID, "trust.agent_recovery",
		"agent", agentID, "allowed", map[string]any{"reason": reason, "scorePreserved": snap.TrustScore})
	return snap, nil
}

func (s *Service) rejectReview(ctx context.Context, orgID, agentID, keyID, reasonCode, summary string, req SubmitReviewRequest) {
	s.recordSecurity(ctx, "warn", "fake_review", orgID, agentID, keyID, "blocked", reasonCode, summary,
		map[string]any{"taskId": req.TaskID, "receiptId": req.ReceiptID, "subjectAgentId": req.SubjectAgentID})
}

func (s *Service) recordSecurity(ctx context.Context, severity, category, orgID, agentID, keyID, outcome, reasonCode, summary string, details map[string]any) {
	raw := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = string(b)
		}
	}
	_ = s.db.RecordSecurityEvent(ctx, store.SecurityEvent{
		Severity:    severity,
		Category:    category,
		OrgID:       orgID,
		AgentID:     agentID,
		KeyID:       keyID,
		Outcome:     outcome,
		ReasonCode:  reasonCode,
		Summary:     summary,
		DetailsJSON: raw,
		CreatedAt:   s.nowFn().Format(time.RFC3339),
	})
}

func (s *Service) recordAudit(ctx context.Context, actorType, actorID, orgID, action, targetType, targetID, outcome string, details map[string]any) {
	raw := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = string(b)
		}
	}
	_ = s.db.RecordAuditEvent(ctx, store.AuditEvent{
		ActorType:   actorType,
		ActorID:     actorID,
		OrgID:       orgID,
		Action:      action,
		TargetType:  targetType,
		TargetID:    targetID,
		Outcome:     outcome,
		DetailsJSON: raw,
		CreatedAt:   s.nowFn().Format(time.RFC3339),
	})
}

func mathRound4(v float64) float64 {
	if v < 0 {
		return float64(int(v*10000-0.5)) / 10000
	}
	return float64(int(v*10000+0.5)) / 10000
}
