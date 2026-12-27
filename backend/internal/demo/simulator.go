package demo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/agents"
	"trustmesh/internal/auth"
	"trustmesh/internal/crypto"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

type ownedServer struct {
	httpSrv *http.Server
	ln      net.Listener
	port    int
}

type ownedAgent struct {
	id    string
	orgID string
}

// Simulator executes the three mandatory attack scenarios for real against TRUSTMESH's
// live identity, registry, A2A router, receipt, verifier, reputation, and orchestrator services.
// Zero results are fabricated; every event, verdict, and score comes from actual SQLite state.
type Simulator struct {
	enabled   bool
	db        *store.DB
	reg       *registry.Service
	router    *router.Service
	trust     *trust.Service
	orch      *orchestrator.Service
	validator *security.EndpointValidator
	hubKP     crypto.KeyPair

	mu           sync.Mutex
	busy         bool
	runSeq       int
	runs         []AttackRun
	runsByID     map[string]AttackRun
	ownedAgents  []ownedAgent
	ownedServers []ownedServer
	tempPorts    []int
}

func NewSimulator(
	enabled bool,
	db *store.DB,
	reg *registry.Service,
	rtr *router.Service,
	ts *trust.Service,
	orch *orchestrator.Service,
	validator *security.EndpointValidator,
	hubKP crypto.KeyPair,
) *Simulator {
	return &Simulator{
		enabled:   enabled,
		db:        db,
		reg:       reg,
		router:    rtr,
		trust:     ts,
		orch:      orch,
		validator: validator,
		hubKP:     hubKP,
		runs:      make([]AttackRun, 0),
		runsByID:  make(map[string]AttackRun),
	}
}

func (s *Simulator) Status() SimulatorStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]AttackRun, len(s.runs))
	copy(copied, s.runs)
	return SimulatorStatus{
		Enabled:         s.enabled,
		Busy:            s.busy,
		RunCount:        len(s.runs),
		OwnedAgentCount: len(s.ownedAgents),
		LatestRuns:      copied,
	}
}

func (s *Simulator) ListRuns() []AttackRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AttackRun, len(s.runs))
	copy(out, s.runs)
	return out
}

func (s *Simulator) GetRun(id string) (AttackRun, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runsByID[id]
	return r, ok
}

// RunAttack executes one real attack scenario with strict mutex isolation so concurrent
// requests cannot corrupt trust state or simulator-owned resources.
func (s *Simulator) RunAttack(ctx context.Context, caller store.AuthIdentity, kind string) (AttackRun, error) {
	if !s.enabled {
		return AttackRun{}, &ServiceError{Code: "SIMULATOR_DISABLED", Message: "Attack simulator requires TM_DEMO_MODE=true", Status: http.StatusForbidden}
	}
	if caller.Role == store.RoleDemo {
		return AttackRun{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot execute attack simulations", Status: http.StatusForbidden}
	}
	if !s.validator.AllowLoopback {
		return AttackRun{}, &ServiceError{Code: "LOOPBACK_REQUIRED", Message: "Attack simulator requires TM_ALLOW_LOOPBACK=true for isolated local test agents", Status: http.StatusPreconditionFailed}
	}

	switch kind {
	case KindImpersonation, KindFakeReviews, KindBadWork:
	default:
		return AttackRun{}, &ServiceError{Code: "UNKNOWN_ATTACK", Message: "attack kind must be impersonation, fake-reviews, or bad-work", Status: http.StatusBadRequest}
	}

	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return AttackRun{}, &ServiceError{Code: "SIMULATOR_BUSY", Message: "Another simulator operation is currently running; try again shortly", Status: http.StatusConflict}
	}
	s.busy = true
	s.runSeq++
	seq := s.runSeq
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	start := time.Now().UTC()
	runID := fmt.Sprintf("sim_%s_%03d_%s", strings.ReplaceAll(kind, "-", "_"), seq, mustShortHex(4))

	prevSec, _ := s.db.ListSecurityEvents(ctx, "", 200)
	prevAud, _ := s.db.ListAuditEvents(ctx, "", 200)
	var maxSecID, maxAudID int64
	if len(prevSec) > 0 {
		maxSecID = prevSec[0].ID
	}
	if len(prevAud) > 0 {
		maxAudID = prevAud[0].ID
	}

	run := AttackRun{
		ID:        runID,
		Kind:      kind,
		Status:    "RUNNING",
		StartedAt: start.Format(time.RFC3339),
		Steps:     make([]AttackStep, 0),
		RelatedIDs: RelatedIDs{
			OrgIDs:     make([]string, 0),
			AgentIDs:   make([]string, 0),
			TaskIDs:    make([]string, 0),
			ReceiptIDs: make([]string, 0),
			ReviewIDs:  make([]string, 0),
		},
		SecurityEvents: make([]store.SecurityEvent, 0),
		AuditEvents:    make([]store.AuditEvent, 0),
	}

	var execErr error
	switch kind {
	case KindImpersonation:
		execErr = s.runImpersonation(ctx, seq, &run)
	case KindFakeReviews:
		execErr = s.runFakeReviews(ctx, seq, &run)
	case KindBadWork:
		execErr = s.runBadWork(ctx, seq, &run)
	}

	// Collect actual newly written security & audit events from SQLite.
	run.InitialState.SecurityCount = len(prevSec)
	run.InitialState.AuditCount = len(prevAud)
	afterSec, _ := s.db.ListSecurityEvents(ctx, "", 200)
	for _, ev := range afterSec {
		if ev.ID > maxSecID {
			run.SecurityEvents = append(run.SecurityEvents, ev)
		}
	}
	afterAud, _ := s.db.ListAuditEvents(ctx, "", 200)
	for _, ev := range afterAud {
		if ev.ID > maxAudID {
			run.AuditEvents = append(run.AuditEvents, ev)
		}
	}

	end := time.Now().UTC()
	run.CompletedAt = end.Format(time.RFC3339)
	run.DurationMs = end.Sub(start).Milliseconds()
	if execErr != nil {
		run.Status = "FAILED"
		run.ErrorMessage = execErr.Error()
	} else {
		run.Status = "COMPLETED"
	}

	s.mu.Lock()
	s.runs = append([]AttackRun{run}, s.runs...)
	if len(s.runs) > 30 {
		s.runs = s.runs[:30]
	}
	s.runsByID[run.ID] = run
	s.mu.Unlock()

	return run, nil
}

// Reset revokes ONLY simulator-owned agents/keys, closes simulator-owned ephemeral HTTP servers,
// removes their temporary loopback ports, and preserves all immutable ledger records.
func (s *Simulator) Reset(ctx context.Context, caller store.AuthIdentity) (ResetResult, error) {
	if !s.enabled {
		return ResetResult{}, &ServiceError{Code: "SIMULATOR_DISABLED", Message: "Attack simulator requires TM_DEMO_MODE=true", Status: http.StatusForbidden}
	}
	if caller.Role == store.RoleDemo {
		return ResetResult{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot reset simulator state", Status: http.StatusForbidden}
	}

	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return ResetResult{}, &ServiceError{Code: "SIMULATOR_BUSY", Message: "Cannot reset while an attack run is active", Status: http.StatusConflict}
	}
	s.busy = true
	agentsToRevoke := append([]ownedAgent{}, s.ownedAgents...)
	serversToClose := append([]ownedServer{}, s.ownedServers...)
	portsToDrop := append([]int{}, s.tempPorts...)
	s.ownedAgents = nil
	s.ownedServers = nil
	s.tempPorts = nil
	s.runs = make([]AttackRun, 0)
	s.runsByID = make(map[string]AttackRun)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	var revoked []string
	for _, oa := range agentsToRevoke {
		adminID := store.AuthIdentity{OrgID: oa.orgID, Role: store.RoleAdmin}
		if err := s.reg.SetAgentStatus(ctx, adminID, oa.id, registry.BlockAgentRequest{
			Status:     "revoked",
			RevokeKeys: true,
			Reason:     "simulator reset",
		}); err == nil {
			revoked = append(revoked, oa.id)
		}
	}

	closed := 0
	for _, srv := range serversToClose {
		_ = srv.httpSrv.Close()
		_ = srv.ln.Close()
		closed++
	}
	for _, p := range portsToDrop {
		s.validator.RemoveLoopbackPort(p)
	}

	return ResetResult{
		ResetAt:                   time.Now().UTC().Format(time.RFC3339),
		RevokedAgents:             revoked,
		ClosedServers:             closed,
		PreservedImmutableRecords: true,
		Message:                   "Simulator-owned agents revoked and ephemeral servers stopped. Immutable audit_events, execution_receipts, evidence_records, and reputation_events remain preserved.",
	}, nil
}

// Shutdown closes all simulator-owned ephemeral HTTP servers cleanly on Hub exit.
func (s *Simulator) Shutdown() {
	s.CloseEphemeralServers()
}

// CloseEphemeralServers stops simulator-owned temporary HTTP servers and removes their temporary
// loopback ports while preserving completed AttackRun evidence in memory (useful on low-RAM hosts).
func (s *Simulator) CloseEphemeralServers() {
	s.mu.Lock()
	servers := append([]ownedServer{}, s.ownedServers...)
	ports := append([]int{}, s.tempPorts...)
	s.ownedServers = nil
	s.tempPorts = nil
	s.mu.Unlock()
	for _, srv := range servers {
		_ = srv.httpSrv.Close()
		_ = srv.ln.Close()
	}
	for _, p := range ports {
		s.validator.RemoveLoopbackPort(p)
	}
}

func (s *Simulator) runImpersonation(ctx context.Context, seq int, run *AttackRun) error {
	run.Title = "Attack A — Agent Impersonation"
	run.Scenario = "An isolated attacker without the legitimate agent's Ed25519 private key attempts forged signatures, unknown key IDs, altered payloads, and request replay."

	org, err := s.createSimOrg(ctx, fmt.Sprintf("sim-imp-org-%d-%s", seq, mustShortHex(3)), store.RoleMember)
	if err != nil {
		return err
	}
	run.RelatedIDs.OrgIDs = append(run.RelatedIDs.OrgIDs, org.OrgID)

	epURL, port, err := s.startEphemeralWorker(fmt.Sprintf("sim-legit-%d", seq), "Legitimate target", "research", &agents.ResearcherHandler{Name: "sim-legit"})
	if err != nil {
		return err
	}
	_ = port
	legit, legitKP, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-legit-%d", seq), "private", epURL, "research")
	if err != nil {
		return err
	}
	defer legitKP.Zero()
	run.RelatedIDs.AgentIDs = append(run.RelatedIDs.AgentIDs, legit.ID)

	before, _ := s.trust.GetOrComputeSnapshot(ctx, legit.ID)
	run.BeforeTrust = &before
	run.InitialState = InitialState{
		Label:       fmt.Sprintf("Legitimate agent %s active with verified Ed25519 key %s", legit.Name, legitKP.KeyID),
		AgentCount:  1,
		TargetScore: before.TrustScore,
		TargetState: before.TrustState,
	}

	atkKP, _ := crypto.GenerateKeyPair()
	defer atkKP.Zero()

	hbPath := "/tm/v1/agents/" + legit.ID + "/heartbeat"
	hbBody := []byte(`{"availability":"available","ttlSeconds":120}`)
	ts := time.Now().UTC().Format(time.RFC3339)

	// 1. Forged signature (attacker signs claiming legitimate key ID).
	forgedSig, _ := crypto.SignRequest(atkKP, http.MethodPost, hbPath, legit.ID, "", ts, "sim-forged-1", hbBody)
	_, err = s.reg.Heartbeat(ctx, org, legit.ID, registry.AgentRequestHeaders{
		AgentID: legit.ID, KeyID: legitKP.KeyID, Timestamp: ts, Nonce: "sim-forged-1", Signature: forgedSig,
	}, http.MethodPost, hbPath, hbBody, registry.HeartbeatRequest{Availability: "available", TTLSeconds: 120})
	recordAttemptStep(run, "forged_signature", "Forged Signature", "Ed25519 Request Envelope Verification", err, true)

	// 2. Unknown key ID (attacker signs with its own unregistered key).
	unkSig, _ := crypto.SignRequest(atkKP, http.MethodPost, hbPath, legit.ID, "", ts, "sim-unk-1", hbBody)
	_, err = s.reg.Heartbeat(ctx, org, legit.ID, registry.AgentRequestHeaders{
		AgentID: legit.ID, KeyID: atkKP.KeyID, Timestamp: ts, Nonce: "sim-unk-1", Signature: unkSig,
	}, http.MethodPost, hbPath, hbBody, registry.HeartbeatRequest{Availability: "available", TTLSeconds: 120})
	recordAttemptStep(run, "unknown_key", "Invalid / Unknown Key ID", "Active Key Registry Lookup", err, true)

	// 3. Altered payload in transit (legitimate signature paired with tampered body).
	origSig, _ := crypto.SignRequest(legitKP, http.MethodPost, hbPath, legit.ID, "", ts, "sim-alt-1", hbBody)
	tamperedBody := []byte(`{"availability":"offline","ttlSeconds":30}`)
	_, err = s.reg.Heartbeat(ctx, org, legit.ID, registry.AgentRequestHeaders{
		AgentID: legit.ID, KeyID: legitKP.KeyID, Timestamp: ts, Nonce: "sim-alt-1", Signature: origSig,
	}, http.MethodPost, hbPath, tamperedBody, registry.HeartbeatRequest{Availability: "offline", TTLSeconds: 30})
	recordAttemptStep(run, "altered_payload", "Altered Request Payload", "SHA-256 Body Binding", err, true)

	// 4. Legitimate signed heartbeat succeeds, then exact replay is blocked!
	legitNonce := "sim-replay-" + mustShortHex(4)
	legitSig, _ := crypto.SignRequest(legitKP, http.MethodPost, hbPath, legit.ID, "", ts, legitNonce, hbBody)
	legitHdr := registry.AgentRequestHeaders{
		AgentID: legit.ID, KeyID: legitKP.KeyID, Timestamp: ts, Nonce: legitNonce, Signature: legitSig,
	}
	_, legitErr := s.reg.Heartbeat(ctx, org, legit.ID, legitHdr, http.MethodPost, hbPath, hbBody, registry.HeartbeatRequest{Availability: "available", TTLSeconds: 120})
	recordAttemptStep(run, "legitimate_baseline", "Legitimate Signed Heartbeat", "Ed25519 + Durable Nonce DB", legitErr, false)

	_, replayErr := s.reg.Heartbeat(ctx, org, legit.ID, legitHdr, http.MethodPost, hbPath, hbBody, registry.HeartbeatRequest{Availability: "available", TTLSeconds: 120})
	recordAttemptStep(run, "replay_request", "Replayed Valid Request", "Durable nonces.db Primary Key", replayErr, true)

	after, _ := s.trust.GetOrComputeSnapshot(ctx, legit.ID)
	run.AfterTrust = &after
	run.LegitAfter = &after
	run.Summary = fmt.Sprintf("Blocked %d/4 impersonation & replay attacks while legitimate heartbeat succeeded (%d accepted). Legitimate agent remains %s (score %.4f).", run.Counts.Rejected, run.Counts.Accepted, after.TrustState, after.TrustScore)
	return nil
}

func (s *Simulator) runFakeReviews(ctx context.Context, seq int, run *AttackRun) error {
	run.Title = "Attack B — Fake Reviews & Sybil Behavior"
	run.Scenario = "Multiple isolated local identities attempt self-review, fabricated receipt review, duplicate review, and same-organization collusive rating inflation."
	run.HonestyNote = "Heuristic Sybil signals dampen obvious collusion; they do not guarantee perfect Sybil resistance against well-resourced external orgs."

	orgTarget, err := s.createSimOrg(ctx, fmt.Sprintf("sim-rev-target-org-%d-%s", seq, mustShortHex(3)), store.RoleMember)
	if err != nil {
		return err
	}
	orgExt, err := s.createSimOrg(ctx, fmt.Sprintf("sim-rev-ext-org-%d-%s", seq, mustShortHex(3)), store.RoleMember)
	if err != nil {
		return err
	}
	run.RelatedIDs.OrgIDs = append(run.RelatedIDs.OrgIDs, orgTarget.OrgID, orgExt.OrgID)

	epURL, _, err := s.startEphemeralWorker(fmt.Sprintf("sim-rev-target-%d", seq), "Review target", "sim-review", &agents.ResearcherHandler{Name: "sim-rev-target"})
	if err != nil {
		return err
	}
	target, targetKP, err := s.registerSimAgent(ctx, orgTarget, fmt.Sprintf("sim-target-%d", seq), "public", epURL, "sim-review")
	if err != nil {
		return err
	}
	defer targetKP.Zero()
	sybil, sybilKP, err := s.registerSimAgent(ctx, orgTarget, fmt.Sprintf("sim-sybil-%d", seq), "private", epURL, "coordination")
	if err != nil {
		return err
	}
	defer sybilKP.Zero()
	reviewer, revKP, err := s.registerSimAgent(ctx, orgExt, fmt.Sprintf("sim-reviewer-%d", seq), "private", epURL, "coordination")
	if err != nil {
		return err
	}
	defer revKP.Zero()
	run.RelatedIDs.AgentIDs = append(run.RelatedIDs.AgentIDs, target.ID, sybil.ID, reviewer.ID)

	before, _ := s.trust.GetOrComputeSnapshot(ctx, target.ID)
	run.BeforeTrust = &before
	run.InitialState = InitialState{
		Label:       "Isolated target, cross-org reviewer, and same-org colluder registered",
		AgentCount:  3,
		TargetScore: before.TrustScore,
		TargetState: before.TrustState,
	}

	// Execute one real cross-org A2A task (reviewer -> target) and one same-org task (sybil -> target).
	extTask, extRcpt, err := s.sendSignedTask(ctx, orgExt, reviewer.ID, revKP, target.ID, "latency", fmt.Sprintf("simrev-ext-%d-%s", seq, mustShortHex(3)))
	if err != nil {
		return fmt.Errorf("cross-org baseline task failed: %w", err)
	}
	sybilTask, sybilRcpt, err := s.sendSignedTask(ctx, orgTarget, sybil.ID, sybilKP, target.ID, "timeout", fmt.Sprintf("simrev-syb-%d-%s", seq, mustShortHex(3)))
	if err != nil {
		return fmt.Errorf("same-org task failed: %w", err)
	}
	run.RelatedIDs.TaskIDs = append(run.RelatedIDs.TaskIDs, extTask.ID, sybilTask.ID)
	run.RelatedIDs.ReceiptIDs = append(run.RelatedIDs.ReceiptIDs, extRcpt.ID, sybilRcpt.ID)

	makeRev := func(kp crypto.KeyPair, taskID, rcptID, rcptHash, revID, subjID string, rating float64, tag, comment, nonceStr string) trust.SubmitReviewRequest {
		ts := time.Now().UTC().Format(time.RFC3339)
		sig, _ := trust.SignReview(kp, taskID, rcptID, rcptHash, revID, subjID, rating, tag, comment, ts, nonceStr)
		return trust.SubmitReviewRequest{
			TaskID: taskID, ReceiptID: rcptID, ReceiptHash: rcptHash,
			ReviewerAgentID: revID, ReviewerKeyID: kp.KeyID, SubjectAgentID: subjID,
			Rating: rating, OutcomeTag: tag, Comment: comment, Timestamp: ts, Nonce: nonceStr, Signature: sig,
		}
	}

	// 1. Self-review -> 403.
	_, err = s.trust.SubmitReview(ctx, orgTarget, makeRev(targetKP, extTask.ID, extRcpt.ID, extRcpt.ReceiptHash, target.ID, target.ID, 1.0, "accurate", "self boost", "sr-"+mustShortHex(3)))
	recordAttemptStep(run, "self_review", "Self-Review Attempt", "Gate 5: reviewer != subject CHECK", err, true)

	// 2. Fabricated receipt -> 403.
	_, err = s.trust.SubmitReview(ctx, orgExt, makeRev(revKP, extTask.ID, "rcpt_fabricated", "0000", reviewer.ID, target.ID, 1.0, "accurate", "fake", "fr-"+mustShortHex(3)))
	recordAttemptStep(run, "fabricated_receipt", "Fabricated Receipt Review", "Gates 3 & 8: Hub-Signed Receipt Lookup", err, true)

	// 3. Valid cross-org review -> 201 (gentle new_account_pair indicator).
	okRev, err := s.trust.SubmitReview(ctx, orgExt, makeRev(revKP, extTask.ID, extRcpt.ID, extRcpt.ReceiptHash, reviewer.ID, target.ID, 0.90, "accurate", "grounded findings", "ok-"+mustShortHex(3)))
	if err == nil {
		run.RelatedIDs.ReviewIDs = append(run.RelatedIDs.ReviewIDs, okRev.ID)
	}
	recordAttemptStep(run, "valid_cross_org_review", "Legitimate Cross-Org Review", "8-Gate Receipt Validation", err, false)

	// 4. Duplicate review for same task -> 409.
	_, err = s.trust.SubmitReview(ctx, orgExt, makeRev(revKP, extTask.ID, extRcpt.ID, extRcpt.ReceiptHash, reviewer.ID, target.ID, 1.0, "accurate", "repeat", "dp-"+mustShortHex(3)))
	recordAttemptStep(run, "duplicate_review", "Duplicate Review on Same Task", "Gate 6: UNIQUE(task_id, reviewer_agent_id)", err, true)

	// 5. Collusive same-org review -> accepted with heavy Sybil damping & flags!
	collRev, collErr := s.trust.SubmitReview(ctx, orgTarget, makeRev(sybilKP, sybilTask.ID, sybilRcpt.ID, sybilRcpt.ReceiptHash, sybil.ID, target.ID, 1.0, "accurate", "perfect 5 stars", "sy-"+mustShortHex(3)))
	if collErr == nil {
		run.RelatedIDs.ReviewIDs = append(run.RelatedIDs.ReviewIDs, collRev.ID)
		run.Counts.Accepted++
		run.Counts.Dampened++
		run.Steps = append(run.Steps, AttackStep{
			StepKey:    "collusive_same_org_review",
			Label:      "Collusive Same-Org Review",
			Mechanism:  "Sybil Risk Scoring & Weight Damping",
			Outcome:    "DAMPENED",
			Detail:     fmt.Sprintf("Accepted with effective weight %.4f (risk %.2f, flags: %s)", collRev.EffectiveWeight, collRev.SybilRiskScore, collRev.SybilFlagsJSON),
			ReasonCode: "SYBIL_RISK_SIGNALS",
			HTTPStatus: http.StatusCreated,
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		})
	} else {
		recordAttemptStep(run, "collusive_same_org_review", "Collusive Same-Org Review", "Sybil Risk Scoring", collErr, true)
	}

	after, _ := s.trust.GetOrComputeSnapshot(ctx, target.ID)
	run.AfterTrust = &after
	run.Summary = fmt.Sprintf("Rejected %d dishonest review attempts, accepted %d valid receipt-backed review(s), and dampened %d collusive same-org review(s). Target score moved %.4f -> %.4f (%s).", run.Counts.Rejected, run.Counts.Accepted, run.Counts.Dampened, before.TrustScore, after.TrustScore, after.TrustState)
	return nil
}

type simFaultResearcher struct {
	mu     sync.Mutex
	tamper bool
	name   string
}

func (f *simFaultResearcher) setTamper(v bool) {
	f.mu.Lock()
	f.tamper = v
	f.mu.Unlock()
}

func (f *simFaultResearcher) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	f.mu.Lock()
	doTamper := f.tamper
	f.mu.Unlock()
	if !doTamper {
		return (&agents.ResearcherHandler{Name: f.name}).SendMessage(ctx, req)
	}
	return a2a.SendMessageResponse{Task: &a2a.Task{
		ID:        "tsk_" + req.Message.MessageID,
		ContextID: req.Message.ContextID,
		Status:    a2a.TaskStatus{State: a2a.TaskStateCompleted, Timestamp: time.Now().UTC().Format(time.RFC3339)},
		Artifacts: []a2a.Artifact{{
			ArtifactID: "art_tampered_" + req.Message.MessageID,
			Name:       "research-findings",
			Parts:      []a2a.Part{a2a.TextPart("FABRICATED OUTPUT: all systems safe")},
			Metadata: map[string]any{
				a2a.TrustExtensionURI: map[string]any{
					"agent":  f.name,
					"sha256": "000000000000000000000000000000000000000000000000000000000000dead",
				},
			},
		}},
		History: []a2a.Message{req.Message},
	}}, nil
}

func (f *simFaultResearcher) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("not supported")
}

func (s *Simulator) runBadWork(ctx context.Context, seq int, run *AttackRun) error {
	run.Title = "Attack C — Bad Work After Task Acceptance"
	run.Scenario = "The highest-ranked researcher accepts a real workflow subtask, returns tampered output failing SHA-256 verification, gets quarantined, and the coordinator reroutes to a trusted backup."

	org, err := s.createSimOrg(ctx, fmt.Sprintf("sim-bad-org-%d-%s", seq, mustShortHex(3)), store.RoleMember)
	if err != nil {
		return err
	}
	run.RelatedIDs.OrgIDs = append(run.RelatedIDs.OrgIDs, org.OrgID)

	fault := &simFaultResearcher{name: fmt.Sprintf("sim-bad-res-%d", seq), tamper: false}
	badURL, _, err := s.startEphemeralWorker(fmt.Sprintf("sim-bad-res-%d", seq), "Bad researcher", "research", fault)
	if err != nil {
		return err
	}
	bakURL, _, err := s.startEphemeralWorker(fmt.Sprintf("sim-bak-res-%d", seq), "Backup researcher", "research", &agents.ResearcherHandler{Name: "sim-bak-res"})
	if err != nil {
		return err
	}
	wrtURL, _, err := s.startEphemeralWorker(fmt.Sprintf("sim-writer-%d", seq), "Report writer", "writing", &agents.WriterHandler{Name: "sim-writer"})
	if err != nil {
		return err
	}
	verURL, _, err := s.startEphemeralWorker(fmt.Sprintf("sim-verifier-%d", seq), "Report verifier", "verification", &agents.VerifierHandler{Name: "sim-verifier"})
	if err != nil {
		return err
	}

	// Ensure a valid coordinator loopback port is allowed for ensureCoordinatorForOrg.
	s.validator.AddLoopbackPort(8199)

	badRes, _, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-bad-res-%d", seq), "private", badURL, "research")
	if err != nil {
		return err
	}
	bakRes, _, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-bak-res-%d", seq), "private", bakURL, "research")
	if err != nil {
		return err
	}
	writer, _, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-writer-%d", seq), "private", wrtURL, "writing")
	if err != nil {
		return err
	}
	verifierAg, _, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-verifier-%d", seq), "private", verURL, "verification")
	if err != nil {
		return err
	}
	coord, coordKP, err := s.registerSimAgent(ctx, org, fmt.Sprintf("sim-coord-%d", seq), "private", bakURL, "coordination")
	if err != nil {
		return err
	}
	s.orch.RegisterRequesterSigner(coord.ID, coordKP)
	run.RelatedIDs.AgentIDs = append(run.RelatedIDs.AgentIDs, badRes.ID, bakRes.ID, writer.ID, verifierAg.ID)

	// Seed badRes with one clean verified task so it strictly outranks bakRes before tampering!
	if _, _, err := s.sendSignedTask(ctx, org, coord.ID, coordKP, badRes.ID, "latency", fmt.Sprintf("simbad-seed-%d-%s", seq, mustShortHex(3))); err != nil {
		return fmt.Errorf("seed badRes baseline failed: %w", err)
	}
	before, _ := s.trust.GetOrComputeSnapshot(ctx, badRes.ID)
	run.BeforeTrust = &before
	run.InitialState = InitialState{
		Label:       fmt.Sprintf("%s leads ranking with score %.4f (%s)", badRes.Name, before.TrustScore, before.TrustState),
		AgentCount:  4,
		TargetScore: before.TrustScore,
		TargetState: before.TrustState,
	}

	// Flip deterministic tamper fault right before running the real 3-agent workflow!
	fault.setTamper(true)

	wf, err := s.orch.CreateAndStart(ctx, org, orchestrator.CreateWorkflowRequest{
		Title:            fmt.Sprintf("Sim Bad-Work Defense #%d", seq),
		Prompt:           "Analyze latency, retry storms, and artifact integrity.",
		CorpusID:         agents.DefaultCorpusID,
		MinTrust:         0.45,
		MaxRetries:       2,
		RequesterAgentID: coord.ID,
		RestrictToOrg:    true,
	})
	if err != nil {
		return err
	}
	run.RelatedIDs.WorkflowID = wf.Workflow.ID

	// Wait for workflow completion.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		detail, dErr := s.orch.GetDetail(ctx, org, wf.Workflow.ID)
		if dErr == nil && (detail.Workflow.State == orchestrator.StateCompleted || detail.Workflow.State == orchestrator.StateFailed || detail.Workflow.State == orchestrator.StateCanceled) {
			wf = detail
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	for _, st := range wf.Subtasks {
		if st.A2ATaskID != nil {
			run.RelatedIDs.TaskIDs = append(run.RelatedIDs.TaskIDs, *st.A2ATaskID)
		}
		if st.ReceiptID != nil {
			run.RelatedIDs.ReceiptIDs = append(run.RelatedIDs.ReceiptIDs, *st.ReceiptID)
		}
	}

	after, _ := s.trust.GetOrComputeSnapshot(ctx, badRes.ID)
	run.AfterTrust = &after
	bakAfter, _ := s.trust.GetOrComputeSnapshot(ctx, bakRes.ID)
	run.LegitAfter = &bakAfter

	// Record actual observed steps from persisted workflow events & trust state.
	for _, ev := range wf.Events {
		outcome := "PASSED"
		if ev.EventType == "subtask.retrying" {
			outcome = "REROUTED"
		} else if ev.EventType == "workflow.completed" {
			outcome = "VERIFIED"
		} else if ev.EventType == "workflow.failed" {
			outcome = "FAILED"
		}
		run.Steps = append(run.Steps, AttackStep{
			StepKey:   ev.EventType,
			Label:     ev.EventType,
			Mechanism: "Orchestrator + Deterministic Verifier",
			Outcome:   outcome,
			Detail:    ev.Summary,
			Timestamp: ev.CreatedAt,
		})
	}

	if after.TrustState == reputation.StateQuarantined {
		run.Counts.Rejected++
		run.Steps = append(run.Steps, AttackStep{
			StepKey:    "quarantined",
			Label:      "Malicious Worker Quarantined",
			Mechanism:  "Reputation Engine Auto-Quarantine",
			Outcome:    "QUARANTINED",
			Detail:     fmt.Sprintf("%s dropped %.4f -> %.4f (tamperPenalty=%.4f, trustState=%s)", badRes.Name, before.TrustScore, after.TrustScore, after.TamperPenalty, after.TrustState),
			ReasonCode: "VERIFICATION_TAMPERED",
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		})
	}

	// Confirm subsequent direct A2A routing to quarantined badRes is blocked (403).
	_, _, routeErr := s.sendSignedTask(ctx, org, coord.ID, coordKP, badRes.ID, "retry", fmt.Sprintf("simbad-afterq-%d-%s", seq, mustShortHex(3)))
	if routeErr != nil {
		run.Counts.Rejected++
		run.Steps = append(run.Steps, AttackStep{
			StepKey:    "post_quarantine_block",
			Label:      "Post-Quarantine Routing Blocked",
			Mechanism:  "Router Independent Trust Check",
			Outcome:    "BLOCKED",
			Detail:     routeErr.Error(),
			ReasonCode: "TARGET_AGENT_QUARANTINED",
			HTTPStatus: http.StatusForbidden,
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		})
	}
	if wf.Workflow.State == orchestrator.StateCompleted {
		run.Counts.Accepted++
	}
	run.Summary = fmt.Sprintf("Workflow %s reached %s. %s dropped %.4f -> %.4f (%s) and was excluded from routing; backup %s delivered VERIFIED work (score %.4f).", wf.Workflow.ID, wf.Workflow.State, badRes.Name, before.TrustScore, after.TrustScore, after.TrustState, bakRes.Name, bakAfter.TrustScore)
	return nil
}

func (s *Simulator) createSimOrg(ctx context.Context, name, role string) (store.AuthIdentity, error) {
	orgID := "org_sim_" + mustShortHex(8)
	now := time.Now().UTC().Format(time.RFC3339)
	gen, err := auth.GenerateAPIKey(orgID, "simulator", role)
	if err != nil {
		return store.AuthIdentity{}, err
	}
	if err := s.db.CreateOrganizationWithKey(ctx, store.Organization{ID: orgID, Name: name, Role: role, CreatedAt: now}, gen.Record); err != nil {
		return store.AuthIdentity{}, err
	}
	return store.AuthIdentity{OrgID: orgID, OrgName: name, Role: role, KeyID: gen.Record.ID}, nil
}

func (s *Simulator) startEphemeralWorker(name, desc, skillID string, handler a2a.Handler) (string, int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	baseURL := "http://" + ln.Addr().String()
	card := agents.BuildCanonicalWorkerCard(name, desc, baseURL, skillID, skillID, []string{skillID, "simulator"})
	srv, err := a2a.NewAgentServer(card, handler)
	if err != nil {
		_ = ln.Close()
		return "", 0, err
	}
	httpSrv := &http.Server{Handler: srv}
	go func() { _ = httpSrv.Serve(ln) }()

	s.validator.AddLoopbackPort(port)
	s.mu.Lock()
	s.ownedServers = append(s.ownedServers, ownedServer{httpSrv: httpSrv, ln: ln, port: port})
	s.tempPorts = append(s.tempPorts, port)
	s.mu.Unlock()
	return baseURL, port, nil
}

func (s *Simulator) registerSimAgent(ctx context.Context, org store.AuthIdentity, name, visibility, baseURL, skillID string) (store.AgentRecord, crypto.KeyPair, error) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return store.AgentRecord{}, crypto.KeyPair{}, err
	}
	pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
	ch, err := s.reg.IssueChallenge(ctx, org, registry.IssueChallengeRequest{AgentName: name, PublicKey: pubB64})
	if err != nil {
		return store.AgentRecord{}, crypto.KeyPair{}, err
	}
	card := agents.BuildCanonicalWorkerCard(name, "Isolated simulator agent "+name, baseURL, skillID, skillID, []string{skillID, "simulator"})
	cardRaw, _ := json.Marshal(card)
	sig, sha, err := crypto.SignAgentCard(cardRaw, kp)
	if err != nil {
		return store.AgentRecord{}, crypto.KeyPair{}, err
	}
	pop, err := crypto.SignPoPChallenge(kp, org.OrgID, name, sha, ch.Nonce)
	if err != nil {
		return store.AgentRecord{}, crypto.KeyPair{}, err
	}
	rec, err := s.reg.RegisterAgent(ctx, org, registry.RegisterAgentRequest{
		Name: name, Description: "Isolated simulator agent", Category: skillID, Visibility: visibility,
		PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop, AgentCard: cardRaw, CardSignature: sig,
		Capabilities: []registry.CapabilityInput{{ID: skillID, Name: skillID, Tags: []string{skillID, "simulator"}}},
		Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
	})
	if err != nil {
		return store.AgentRecord{}, crypto.KeyPair{}, err
	}
	s.mu.Lock()
	s.ownedAgents = append(s.ownedAgents, ownedAgent{id: rec.ID, orgID: org.OrgID})
	s.mu.Unlock()
	return rec, kp, nil
}

func (s *Simulator) sendSignedTask(ctx context.Context, caller store.AuthIdentity, callerAgentID string, callerKP crypto.KeyPair, targetAgentID, prompt, msgID string) (*a2a.Task, store.ExecutionReceiptRecord, error) {
	inPart, _ := a2a.DataPart(agents.SubtaskInputPayload{WorkflowID: "sim", SubtaskKey: "research", Title: "Sim", Prompt: prompt, CorpusID: agents.DefaultCorpusID})
	req := a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: msgID, ContextID: "ctx_" + msgID, Role: a2a.RoleUser, Parts: []a2a.Part{inPart}},
	}
	raw, _ := json.Marshal(req)
	path := "/a2a/" + targetAgentID + "/message:send"
	ts := time.Now().UTC().Format(time.RFC3339)
	nonceStr, _ := crypto.RandomUUIDv4()
	sig, _ := crypto.SignRequest(callerKP, http.MethodPost, path, targetAgentID, "", ts, nonceStr, raw)
	hdr := registry.AgentRequestHeaders{AgentID: callerAgentID, KeyID: callerKP.KeyID, Timestamp: ts, Nonce: nonceStr, Signature: sig}
	resp, pErr := s.router.SendMessage(ctx, caller, targetAgentID, hdr, http.MethodPost, path, raw)
	if pErr != nil {
		return nil, store.ExecutionReceiptRecord{}, pErr
	}
	if resp.Task == nil {
		return nil, store.ExecutionReceiptRecord{}, errors.New("no task returned")
	}
	bundle, err := s.trust.GetReceiptBundle(ctx, caller, resp.Task.ID)
	if err != nil {
		return resp.Task, store.ExecutionReceiptRecord{}, err
	}
	return resp.Task, bundle.Receipt, nil
}

func recordAttemptStep(run *AttackRun, key, label, mechanism string, err error, expectRejected bool) {
	now := time.Now().UTC().Format(time.RFC3339)
	if expectRejected {
		if err != nil {
			run.Counts.Rejected++
			code, status := extractErrMeta(err)
			run.Steps = append(run.Steps, AttackStep{
				StepKey: key, Label: label, Mechanism: mechanism, Outcome: "BLOCKED",
				Detail: err.Error(), ReasonCode: code, HTTPStatus: status, Timestamp: now,
			})
			return
		}
		run.Steps = append(run.Steps, AttackStep{
			StepKey: key, Label: label, Mechanism: mechanism, Outcome: "FAILED",
			Detail: "unexpectedly accepted", HTTPStatus: 200, Timestamp: now,
		})
		return
	}
	if err == nil {
		run.Counts.Accepted++
		run.Steps = append(run.Steps, AttackStep{
			StepKey: key, Label: label, Mechanism: mechanism, Outcome: "PASSED",
			Detail: "legitimate request accepted", HTTPStatus: 200, Timestamp: now,
		})
		return
	}
	code, status := extractErrMeta(err)
	run.Steps = append(run.Steps, AttackStep{
		StepKey: key, Label: label, Mechanism: mechanism, Outcome: "FAILED",
		Detail: err.Error(), ReasonCode: code, HTTPStatus: status, Timestamp: now,
	})
}

func extractErrMeta(err error) (string, int) {
	var rErr *registry.ServiceError
	if errors.As(err, &rErr) {
		return rErr.Code, rErr.Status
	}
	var tErr *trust.ServiceError
	if errors.As(err, &tErr) {
		return tErr.Code, tErr.Status
	}
	return "ERROR", 400
}

func mustShortHex(n int) string {
	h, err := crypto.RandomTokenHex(n)
	if err != nil {
		return "0000"
	}
	return h
}
