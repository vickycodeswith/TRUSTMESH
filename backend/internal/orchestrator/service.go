package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/agents"
	"trustmesh/internal/crypto"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/router"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
	"trustmesh/internal/verifier"
)

const (
	StatePending   = "PENDING"
	StateRunning   = "RUNNING"
	StatePaused    = "PAUSED"
	StateCompleted = "COMPLETED"
	StateFailed    = "FAILED"
	StateCanceled  = "CANCELED"

	DefaultSubtaskTimeout = 10 * time.Second
	DefaultMaxRetries     = 2
)

type ServiceError struct {
	Code    string
	Message string
	Status  int
}

func (e *ServiceError) Error() string { return e.Message }

type CreateWorkflowRequest struct {
	Title            string  `json:"title"`
	Prompt           string  `json:"prompt"`
	CorpusID         string  `json:"corpusId"`
	MinTrust         float64 `json:"minTrust"`
	MaxRetries       int     `json:"maxRetries"`
	RequesterAgentID string  `json:"requesterAgentId"`
	RestrictToOrg    bool    `json:"restrictToOrg,omitempty"`
}

type WorkflowDetail struct {
	Workflow store.WorkflowRecord          `json:"workflow"`
	Subtasks []store.WorkflowSubtaskRecord `json:"subtasks"`
	Events   []store.WorkflowEventRecord   `json:"events"`
}

// RequesterSigner resolves the requester agent's signing key pair for real signed A2A dispatch.
// In local demos the coordinator registers an internal requester identity in the org's scope
// (held strictly in memory, never serialized or exposed via API).
type Service struct {
	db             *store.DB
	reg            *registry.Service
	router         *router.Service
	trust          *trust.Service
	subtaskTimeout time.Duration
	keysDir        string
	baseCtx        context.Context

	mu            sync.Mutex
	wg            sync.WaitGroup
	running       map[string]context.CancelFunc
	pauseState    map[string]bool
	orgRestricted map[string]bool
	requesterKeys map[string]crypto.KeyPair
}

func NewService(baseCtx context.Context, db *store.DB, reg *registry.Service, rtr *router.Service, ts *trust.Service) *Service {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return &Service{
		db:             db,
		reg:            reg,
		router:         rtr,
		trust:          ts,
		subtaskTimeout: DefaultSubtaskTimeout,
		baseCtx:        baseCtx,
		running:        make(map[string]context.CancelFunc),
		pauseState:     make(map[string]bool),
		orgRestricted:  make(map[string]bool),
		requesterKeys:  make(map[string]crypto.KeyPair),
	}
}

func (s *Service) SetSubtaskTimeout(d time.Duration) {
	if d > 0 {
		s.subtaskTimeout = d
	}
}

func (s *Service) SetKeysDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keysDir = dir
}

// ensureCoordinatorForOrg creates or reuses a genuine Ed25519-registered coordinator
// identity for caller.OrgID when no explicit requesterAgentId is provided (e.g. from UI).
func (s *Service) ensureCoordinatorForOrg(ctx context.Context, caller store.AuthIdentity) (string, error) {
	coordName := "coordinator"
	existing, err := s.reg.ListAgents(ctx, caller, registry.DiscoverQuery{Query: coordName})
	if err == nil {
		for _, ag := range existing {
			if ag.OrgID == caller.OrgID && ag.Name == coordName && ag.Status == "active" {
				s.mu.Lock()
				_, hasKey := s.requesterKeys[ag.ID]
				keysDir := s.keysDir
				s.mu.Unlock()
				if hasKey {
					return ag.ID, nil
				}
				if keysDir != "" {
					if kp, kErr := crypto.LoadSeedFile(filepath.Join(keysDir, caller.OrgID+"-coordinator.seed")); kErr == nil && kp.KeyID == ag.ActiveKeyID {
						s.RegisterRequesterSigner(ag.ID, kp)
						return ag.ID, nil
					}
				}
			}
		}
	}

	s.mu.Lock()
	keysDir := s.keysDir
	s.mu.Unlock()
	var kp crypto.KeyPair
	if keysDir != "" {
		kp, err = trust.LoadOrCreateHubKeyPair(filepath.Join(keysDir, caller.OrgID+"-coordinator.seed"))
	} else {
		kp, err = crypto.GenerateKeyPair()
	}
	if err != nil {
		return "", err
	}
	pubB64, err := crypto.EncodePublicKey(kp.PublicKey)
	if err != nil {
		return "", err
	}
	ch, err := s.reg.IssueChallenge(ctx, caller, registry.IssueChallengeRequest{
		AgentName: coordName,
		PublicKey: pubB64,
	})
	if err != nil {
		return "", err
	}
	card := agents.BuildCanonicalWorkerCard(coordName, "TRUSTMESH workflow coordinator identity", "http://127.0.0.1:8199", "coordination", "Workflow Coordination", []string{"coordination", "orchestration"})
	cardRaw, _ := json.Marshal(card)
	sig, cardSHA, err := crypto.SignAgentCard(cardRaw, kp)
	if err != nil {
		return "", err
	}
	pop, err := crypto.SignPoPChallenge(kp, caller.OrgID, coordName, cardSHA, ch.Nonce)
	if err != nil {
		return "", err
	}
	rec, err := s.reg.RegisterAgent(ctx, caller, registry.RegisterAgentRequest{
		Name: coordName, Description: "TRUSTMESH workflow coordinator identity", Category: "coordination",
		Visibility: "private", PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
		AgentCard: cardRaw, CardSignature: sig,
		Capabilities: []registry.CapabilityInput{{ID: "coordination", Name: "Workflow Coordination", Tags: []string{"coordination"}}},
		Endpoints:    []registry.EndpointInput{{URL: "http://127.0.0.1:8199", ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
	})
	if err != nil {
		return "", err
	}
	s.RegisterRequesterSigner(rec.ID, kp)
	return rec.ID, nil
}

// RegisterRequesterSigner binds an Ed25519 keypair in memory for a registered coordinator/requester agent
// so every orchestrated subtask executes as a genuinely signed A2A v1.0.1 request through the Hub router.
func (s *Service) RegisterRequesterSigner(agentID string, kp crypto.KeyPair) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requesterKeys[agentID] = kp
}

func (s *Service) Wait() {
	s.wg.Wait()
}

// CreateAndStart persists a workflow with 3 dependent subtasks (research -> write -> verify)
// and starts asynchronous execution using the caller's real authenticated identity.
func (s *Service) CreateAndStart(ctx context.Context, caller store.AuthIdentity, req CreateWorkflowRequest) (WorkflowDetail, error) {
	if caller.Role == store.RoleDemo {
		return WorkflowDetail{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot create workflows", Status: http.StatusForbidden}
	}
	title := strings.TrimSpace(req.Title)
	prompt := strings.TrimSpace(req.Prompt)
	if len(title) < 3 || len(title) > 120 {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_TITLE", Message: "title must be 3-120 characters", Status: http.StatusBadRequest}
	}
	if len(prompt) < 3 || len(prompt) > 2000 {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_PROMPT", Message: "prompt must be 3-2000 characters", Status: http.StatusBadRequest}
	}
	corpusID := strings.TrimSpace(req.CorpusID)
	if corpusID == "" {
		corpusID = agents.DefaultCorpusID
	}
	if len(agents.SearchCorpus(corpusID, "")) == 0 {
		return WorkflowDetail{}, &ServiceError{Code: "UNKNOWN_CORPUS", Message: "unknown corpusId: " + corpusID, Status: http.StatusBadRequest}
	}
	minTrust := req.MinTrust
	if minTrust == 0 {
		minTrust = 0.45
	}
	if minTrust < 0 || minTrust > 1 {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_MIN_TRUST", Message: "minTrust must be between 0.0 and 1.0", Status: http.StatusBadRequest}
	}
	maxRetries := req.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	}
	if maxRetries < 0 || maxRetries > 5 {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_MAX_RETRIES", Message: "maxRetries must be between 0 and 5", Status: http.StatusBadRequest}
	}

	reqAgentID := strings.TrimSpace(req.RequesterAgentID)
	if reqAgentID == "" {
		id, err := s.ensureCoordinatorForOrg(ctx, caller)
		if err != nil {
			return WorkflowDetail{}, &ServiceError{Code: "COORDINATOR_INIT_FAILED", Message: "failed to initialize coordinator identity: " + err.Error(), Status: http.StatusPreconditionFailed}
		}
		reqAgentID = id
	}
	reqAgent, err := s.db.GetAgentVisible(ctx, reqAgentID, caller.OrgID, false)
	if errors.Is(err, store.ErrNotFound) || reqAgent.OrgID != caller.OrgID {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_REQUESTER_AGENT", Message: "requesterAgentId not found in caller organization", Status: http.StatusForbidden}
	}
	if err != nil {
		return WorkflowDetail{}, err
	}
	s.mu.Lock()
	_, hasSigner := s.requesterKeys[reqAgentID]
	s.mu.Unlock()
	if !hasSigner {
		return WorkflowDetail{}, &ServiceError{Code: "REQUESTER_SIGNER_UNAVAILABLE", Message: "coordinator signing identity is not bound for requesterAgentId", Status: http.StatusPreconditionFailed}
	}

	wfHex, _ := crypto.RandomTokenHex(10)
	wfID := "wf_" + wfHex
	now := time.Now().UTC().Format(time.RFC3339)
	maxAttempts := maxRetries + 1

	sub1ID := "sub_" + mustHex(8)
	sub2ID := "sub_" + mustHex(8)
	sub3ID := "sub_" + mustHex(8)

	initInput, _ := json.Marshal(agents.SubtaskInputPayload{
		WorkflowID: wfID,
		SubtaskKey: "research",
		Title:      title,
		Prompt:     prompt,
		CorpusID:   corpusID,
	})

	subtasks := []store.WorkflowSubtaskRecord{
		{
			ID: sub1ID, WorkflowID: wfID, StepOrder: 1, StepKey: "research",
			RequiredCapability: "research", State: "PENDING", MaxAttempts: maxAttempts,
			ExcludedAgentIDsJSON: "[]", InputJSON: string(initInput), CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: sub2ID, WorkflowID: wfID, StepOrder: 2, StepKey: "write",
			RequiredCapability: "writing", DependsOnSubtaskID: &sub1ID, State: "PENDING", MaxAttempts: maxAttempts,
			ExcludedAgentIDsJSON: "[]", InputJSON: "{}", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: sub3ID, WorkflowID: wfID, StepOrder: 3, StepKey: "verify",
			RequiredCapability: "verification", DependsOnSubtaskID: &sub2ID, State: "PENDING", MaxAttempts: maxAttempts,
			ExcludedAgentIDsJSON: "[]", InputJSON: "{}", CreatedAt: now, UpdatedAt: now,
		},
	}

	wf := store.WorkflowRecord{
		ID: wfID, OrgID: caller.OrgID, RequesterAgentID: reqAgentID,
		Title: title, Prompt: prompt, CorpusID: corpusID, MinTrust: minTrust,
		State: StatePending, CurrentStep: "research", MaxRetries: maxRetries,
		CreatedAt: now, UpdatedAt: now,
	}

	ev := store.WorkflowEventRecord{
		WorkflowID:  wfID,
		EventType:   "workflow.created",
		Summary:     fmt.Sprintf("Workflow %q created with 3 dependent subtasks (research -> write -> verify)", title),
		DetailsJSON: fmt.Sprintf(`{"minTrust":%.2f,"maxRetries":%d,"corpusId":%q}`, minTrust, maxRetries, corpusID),
		CreatedAt:   now,
	}

	if err := s.db.CreateWorkflowTx(ctx, wf, subtasks, ev); err != nil {
		return WorkflowDetail{}, err
	}
	if req.RestrictToOrg {
		s.mu.Lock()
		s.orgRestricted[wfID] = true
		s.mu.Unlock()
	}

	_ = s.db.RecordAuditEvent(ctx, store.AuditEvent{
		ActorType:   "organization",
		ActorID:     caller.OrgID,
		OrgID:       caller.OrgID,
		Action:      "workflow.create",
		TargetType:  "workflow",
		TargetID:    wfID,
		Outcome:     "allowed",
		DetailsJSON: fmt.Sprintf(`{"title":%q,"requesterAgentId":%q}`, title, reqAgentID),
		CreatedAt:   now,
	})

	s.launch(wfID, caller)
	return s.GetDetail(ctx, caller, wfID)
}

func (s *Service) launch(wfID string, caller store.AuthIdentity) {
	s.mu.Lock()
	if _, already := s.running[wfID]; already {
		s.mu.Unlock()
		return // Prevent duplicate execution.
	}
	runCtx, cancel := context.WithCancel(s.baseCtx)
	s.running[wfID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.running, wfID)
			delete(s.pauseState, wfID)
			delete(s.orgRestricted, wfID)
			s.mu.Unlock()
			cancel()
		}()
		s.executeWorkflow(runCtx, caller, wfID)
	}()
}

func (s *Service) executeWorkflow(ctx context.Context, caller store.AuthIdentity, wfID string) {
	wf, err := s.db.GetWorkflowVisible(ctx, wfID, caller.OrgID, true)
	if err != nil {
		return
	}
	if wf.State == StateCompleted || wf.State == StateCanceled || wf.State == StateFailed {
		return
	}
	wf.State = StateRunning
	_ = s.db.UpdateWorkflow(ctx, wf)
	s.emitEvent(ctx, wf.ID, nil, "workflow.started", "Coordinator started workflow execution", nil)

	var researchOut agents.ResearchOutput
	var writerOut agents.WriterOutput
	var verifierOut agents.VerificationOutput
	stepArtifacts := make(map[string]any)

	for {
		if ctx.Err() != nil {
			s.markWorkflowCanceled(context.Background(), wf)
			return
		}
		if s.isPaused(wf.ID) {
			if wf.State != StatePaused {
				wf.State = StatePaused
				_ = s.db.UpdateWorkflow(context.Background(), wf)
				s.emitEvent(context.Background(), wf.ID, nil, "workflow.paused", "Workflow paused by operator", nil)
			}
			select {
			case <-ctx.Done():
				s.markWorkflowCanceled(context.Background(), wf)
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		if wf.State == StatePaused {
			wf.State = StateRunning
			_ = s.db.UpdateWorkflow(context.Background(), wf)
			s.emitEvent(context.Background(), wf.ID, nil, "workflow.resumed", "Workflow resumed by operator", nil)
		}

		subtasks, err := s.db.ListWorkflowSubtasks(ctx, wf.ID)
		if err != nil {
			s.failWorkflow(wf, "failed to load subtasks: "+err.Error())
			return
		}

		// Find next incomplete subtask respecting dependency order.
		var next *store.WorkflowSubtaskRecord
		completedMap := make(map[string]bool)
		for i := range subtasks {
			if subtasks[i].State == "COMPLETED" {
				completedMap[subtasks[i].ID] = true
				if subtasks[i].OutputJSON != nil {
					switch subtasks[i].StepKey {
					case "research":
						_ = json.Unmarshal([]byte(*subtasks[i].OutputJSON), &researchOut)
					case "write":
						_ = json.Unmarshal([]byte(*subtasks[i].OutputJSON), &writerOut)
					case "verify":
						_ = json.Unmarshal([]byte(*subtasks[i].OutputJSON), &verifierOut)
					}
				}
			}
		}
		for i := range subtasks {
			st := &subtasks[i]
			if st.State == "COMPLETED" || st.State == "CANCELED" {
				continue
			}
			if st.DependsOnSubtaskID != nil && !completedMap[*st.DependsOnSubtaskID] {
				continue
			}
			next = st
			break
		}

		if next == nil {
			// All subtasks completed cleanly!
			now := time.Now().UTC().Format(time.RFC3339)
			finalPayload := map[string]any{
				"title":        wf.Title,
				"corpusId":     wf.CorpusID,
				"research":     researchOut,
				"report":       writerOut,
				"verification": verifierOut,
				"steps":        stepArtifacts,
				"completedAt":  now,
			}
			rawFinal, _ := json.Marshal(finalPayload)
			finalStr := string(rawFinal)
			wf.State = StateCompleted
			wf.CurrentStep = ""
			wf.FinalResultJSON = &finalStr
			wf.CompletedAt = &now
			_ = s.db.UpdateWorkflow(context.Background(), wf)
			s.emitEvent(context.Background(), wf.ID, nil, "workflow.completed", "All 3 subtasks completed and verified", map[string]any{"verdict": verifierOut.Verdict})
			_ = s.db.RecordAuditEvent(context.Background(), store.AuditEvent{
				ActorType: "system", ActorID: "coordinator", OrgID: wf.OrgID,
				Action: "workflow.complete", TargetType: "workflow", TargetID: wf.ID, Outcome: "allowed",
				DetailsJSON: fmt.Sprintf(`{"verdict":%q}`, verifierOut.Verdict), CreatedAt: now,
			})
			return
		}

		wf.CurrentStep = next.StepKey
		_ = s.db.UpdateWorkflow(ctx, wf)

		// Prepare structured input payload from actual upstream outputs.
		inPayload := agents.SubtaskInputPayload{
			WorkflowID: wf.ID,
			SubtaskKey: next.StepKey,
			Title:      wf.Title,
			Prompt:     wf.Prompt,
			CorpusID:   wf.CorpusID,
		}
		if next.StepKey == "write" {
			inPayload.Research = researchOut
		} else if next.StepKey == "verify" {
			inPayload.Research = researchOut
			inPayload.Writer = writerOut
		}
		inBytes, _ := json.Marshal(inPayload)
		next.InputJSON = string(inBytes)

		ok, failMsg := s.executeSubtaskAttempt(ctx, caller, wf, next, inPayload)
		if ctx.Err() != nil {
			s.markWorkflowCanceled(context.Background(), wf)
			return
		}
		if ok {
			stepArtifacts[next.StepKey] = map[string]any{
				"agentId":   strVal(next.AssignedAgentID),
				"a2aTaskId": strVal(next.A2ATaskID),
				"receiptId": strVal(next.ReceiptID),
				"verdict":   next.Verdict,
			}
			continue
		}

		if next.AttemptCount >= next.MaxAttempts {
			next.State = "FAILED"
			next.ErrorMessage = failMsg
			_ = s.db.UpdateWorkflowSubtask(context.Background(), *next)
			s.emitEvent(context.Background(), wf.ID, &next.ID, "subtask.failed", fmt.Sprintf("Subtask %s exhausted retries (%d/%d): %s", next.StepKey, next.AttemptCount, next.MaxAttempts, failMsg), nil)
			s.failWorkflow(wf, fmt.Sprintf("subtask %s failed after %d attempts: %s", next.StepKey, next.AttemptCount, failMsg))
			return
		}

		next.State = "RETRYING"
		next.ErrorMessage = failMsg
		_ = s.db.UpdateWorkflowSubtask(context.Background(), *next)
		s.emitEvent(context.Background(), wf.ID, &next.ID, "subtask.retrying", fmt.Sprintf("Subtask %s failed (%s); rerouting eligible peer (attempt %d/%d)", next.StepKey, failMsg, next.AttemptCount+1, next.MaxAttempts), nil)
	}
}

func (s *Service) executeSubtaskAttempt(
	ctx context.Context,
	caller store.AuthIdentity,
	wf store.WorkflowRecord,
	st *store.WorkflowSubtaskRecord,
	payload agents.SubtaskInputPayload,
) (bool, string) {
	var excluded []string
	_ = json.Unmarshal([]byte(st.ExcludedAgentIDsJSON), &excluded)
	excludedSet := make(map[string]bool, len(excluded))
	for _, id := range excluded {
		excludedSet[id] = true
	}

	s.mu.Lock()
	restrictToOrg := s.orgRestricted[wf.ID]
	s.mu.Unlock()
	target, reason, err := s.selectEligibleAgent(ctx, caller, wf.MinTrust, st.RequiredCapability, excludedSet, restrictToOrg)
	if err != nil {
		st.AttemptCount++
		return false, err.Error()
	}

	st.AttemptCount++
	st.AssignedAgentID = &target.ID
	st.SelectionReason = reason
	st.State = "RUNNING"
	st.ErrorMessage = ""
	_ = s.db.UpdateWorkflowSubtask(ctx, *st)
	s.emitEvent(ctx, wf.ID, &st.ID, "subtask.assigned", fmt.Sprintf("Assigned %s to %s (%s)", st.StepKey, target.Name, reason),
		map[string]any{"agentId": target.ID, "attempt": st.AttemptCount})

	s.mu.Lock()
	reqKP, hasKP := s.requesterKeys[wf.RequesterAgentID]
	s.mu.Unlock()
	if !hasKP {
		return false, "requester signer unavailable"
	}

	part, err := a2a.DataPart(payload)
	if err != nil {
		return false, "encode subtask input failed"
	}
	msgID := fmt.Sprintf("%s_%s_a%d", wf.ID, st.StepKey, st.AttemptCount)
	sendReq := a2a.SendMessageRequest{
		Message: a2a.Message{
			MessageID: msgID,
			ContextID: wf.ID,
			Role:      a2a.RoleUser,
			Parts:     []a2a.Part{part},
		},
		Metadata: map[string]any{
			a2a.TrustExtensionURI: map[string]any{
				"outputContract": map[string]any{
					"requireArtifact": true,
					"minParts":        1,
				},
			},
		},
	}
	rawBody, _ := json.Marshal(sendReq)
	path := "/a2a/" + target.ID + "/message:send"
	ts := time.Now().UTC().Format(time.RFC3339)
	nonceStr, err := crypto.RandomUUIDv4()
	if err != nil {
		return false, "nonce generation failed"
	}
	sig, err := crypto.SignRequest(reqKP, http.MethodPost, path, target.ID, target.Tenant, ts, nonceStr, rawBody)
	if err != nil {
		return false, "request signing failed"
	}
	hdr := registry.AgentRequestHeaders{
		AgentID:   wf.RequesterAgentID,
		KeyID:     reqKP.KeyID,
		Timestamp: ts,
		Nonce:     nonceStr,
		Signature: sig,
		Tenant:    target.Tenant,
	}

	attemptCtx, cancel := context.WithTimeout(ctx, s.subtaskTimeout)
	defer cancel()

	resp, pErr := s.router.SendMessage(attemptCtx, caller, target.ID, hdr, http.MethodPost, path, rawBody)
	if pErr != nil {
		s.excludeAgent(st, target.ID)
		return false, fmt.Sprintf("agent %s A2A error (%s): %s", target.Name, pErr.Reason, pErr.Message)
	}
	if resp.Task == nil {
		s.excludeAgent(st, target.ID)
		return false, "agent returned no Task object"
	}
	st.A2ATaskID = &resp.Task.ID

	// Check persisted receipt & deterministic verification verdict.
	if s.trust != nil {
		bundle, rErr := s.trust.GetReceiptBundle(context.Background(), caller, resp.Task.ID)
		if rErr == nil {
			st.ReceiptID = &bundle.Receipt.ID
			st.Verdict = bundle.Receipt.Verdict
			if bundle.Receipt.Verdict == verifier.VerdictFailed || bundle.Receipt.Verdict == verifier.VerdictTampered {
				s.excludeAgent(st, target.ID)
				return false, fmt.Sprintf("verification %s on task %s", bundle.Receipt.Verdict, resp.Task.ID)
			}
		}
	}

	if resp.Task.Status.State != a2a.TaskStateCompleted {
		s.excludeAgent(st, target.ID)
		return false, "task ended in state " + string(resp.Task.Status.State)
	}

	// Extract actual structured JSON artifact output for downstream dependency steps.
	outJSON, err := extractTaskArtifactJSON(resp.Task)
	if err != nil {
		s.excludeAgent(st, target.ID)
		return false, "missing or invalid task artifact: " + err.Error()
	}

	// If verify step itself returned FAILED verdict, treat subtask as failed.
	if st.StepKey == "verify" {
		var vo agents.VerificationOutput
		if json.Unmarshal([]byte(outJSON), &vo) == nil && vo.Verdict == "FAILED" {
			st.Verdict = "FAILED"
			st.OutputJSON = &outJSON
			s.excludeAgent(st, target.ID)
			return false, "independent verifier rejected report"
		}
	}

	st.OutputJSON = &outJSON
	st.State = "COMPLETED"
	_ = s.db.UpdateWorkflowSubtask(context.Background(), *st)
	s.emitEvent(context.Background(), wf.ID, &st.ID, "subtask.completed",
		fmt.Sprintf("Subtask %s completed by %s (verdict=%s)", st.StepKey, target.Name, st.Verdict),
		map[string]any{"agentId": target.ID, "a2aTaskId": resp.Task.ID, "receiptId": strVal(st.ReceiptID), "verdict": st.Verdict})
	return true, ""
}

func (s *Service) selectEligibleAgent(ctx context.Context, caller store.AuthIdentity, minTrust float64, capability string, excluded map[string]bool, restrictToOrg bool) (store.AgentRecord, string, error) {
	candidates, err := s.reg.DiscoverAgents(ctx, caller, registry.DiscoverQuery{
		Capability: capability,
		Status:     "active",
	})
	if err != nil {
		return store.AgentRecord{}, "", err
	}

	type ranked struct {
		agent store.AgentRecord
		score float64
		state string
		tier  int
	}
	var eligible []ranked
	for _, ag := range candidates {
		if restrictToOrg && ag.OrgID != caller.OrgID {
			continue
		}
		if excluded[ag.ID] {
			continue
		}
		if ag.Status != "active" || ag.Availability != "available" {
			continue
		}
		if !ag.JWSVerified || ag.ActiveKeyID == "" {
			continue
		}
		snap, err := s.trust.GetOrComputeSnapshot(ctx, ag.ID)
		if err != nil {
			continue
		}
		// Critical: NEVER assign work to a reputation-QUARANTINED agent even if agents.status was recovered!
		if snap.TrustState == reputation.StateQuarantined || snap.TrustState == reputation.StateUnverified {
			continue
		}
		if snap.TrustScore < minTrust {
			continue
		}
		tier := 1
		switch snap.TrustState {
		case reputation.StateTrusted:
			tier = 3
		case reputation.StateVerified:
			tier = 2
		}
		eligible = append(eligible, ranked{agent: ag, score: snap.TrustScore, state: snap.TrustState, tier: tier})
	}
	if len(eligible) == 0 {
		return store.AgentRecord{}, "", fmt.Errorf("no eligible active agent with capability %q and trust >= %.2f", capability, minTrust)
	}
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].tier != eligible[j].tier {
			return eligible[i].tier > eligible[j].tier
		}
		if eligible[i].score != eligible[j].score {
			return eligible[i].score > eligible[j].score
		}
		return eligible[i].agent.ID < eligible[j].agent.ID
	})
	best := eligible[0]
	reason := fmt.Sprintf("state=%s score=%.4f capability=%s candidates=%d", best.state, best.score, capability, len(eligible))
	return best.agent, reason, nil
}

// Pause requests pausing a running workflow safely before the next subtask/attempt.
func (s *Service) Pause(ctx context.Context, caller store.AuthIdentity, wfID string) (WorkflowDetail, error) {
	if caller.Role == store.RoleDemo {
		return WorkflowDetail{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot pause workflows", Status: http.StatusForbidden}
	}
	wf, err := s.db.GetWorkflowVisible(ctx, wfID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return WorkflowDetail{}, &ServiceError{Code: "WORKFLOW_NOT_FOUND", Message: "Workflow not found", Status: http.StatusNotFound}
	}
	if err != nil {
		return WorkflowDetail{}, err
	}
	if wf.State != StateRunning && wf.State != StatePending {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_STATE", Message: "cannot pause workflow in state " + wf.State, Status: http.StatusConflict}
	}
	s.mu.Lock()
	s.pauseState[wfID] = true
	s.mu.Unlock()
	wf.State = StatePaused
	_ = s.db.UpdateWorkflow(ctx, wf)
	s.emitEvent(ctx, wfID, nil, "workflow.paused", "Workflow paused by operator", nil)
	return s.GetDetail(ctx, caller, wfID)
}

// Resume lifts a pause flag and resumes workflow execution.
func (s *Service) Resume(ctx context.Context, caller store.AuthIdentity, wfID string) (WorkflowDetail, error) {
	if caller.Role == store.RoleDemo {
		return WorkflowDetail{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot resume workflows", Status: http.StatusForbidden}
	}
	wf, err := s.db.GetWorkflowVisible(ctx, wfID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return WorkflowDetail{}, &ServiceError{Code: "WORKFLOW_NOT_FOUND", Message: "Workflow not found", Status: http.StatusNotFound}
	}
	if err != nil {
		return WorkflowDetail{}, err
	}
	if wf.State != StatePaused {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_STATE", Message: "workflow is not paused", Status: http.StatusConflict}
	}
	s.mu.Lock()
	delete(s.pauseState, wfID)
	_, running := s.running[wfID]
	s.mu.Unlock()
	wf.State = StateRunning
	_ = s.db.UpdateWorkflow(ctx, wf)
	s.emitEvent(ctx, wfID, nil, "workflow.resumed", "Workflow resumed by operator", nil)
	if !running {
		s.launch(wfID, caller)
	}
	return s.GetDetail(ctx, caller, wfID)
}

// Cancel cancels an active or paused workflow and propagates context cancellation.
func (s *Service) Cancel(ctx context.Context, caller store.AuthIdentity, wfID string) (WorkflowDetail, error) {
	if caller.Role == store.RoleDemo {
		return WorkflowDetail{}, &ServiceError{Code: "DEMO_READ_ONLY", Message: "Demo role cannot cancel workflows", Status: http.StatusForbidden}
	}
	wf, err := s.db.GetWorkflowVisible(ctx, wfID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return WorkflowDetail{}, &ServiceError{Code: "WORKFLOW_NOT_FOUND", Message: "Workflow not found", Status: http.StatusNotFound}
	}
	if err != nil {
		return WorkflowDetail{}, err
	}
	if wf.State == StateCompleted || wf.State == StateFailed || wf.State == StateCanceled {
		return WorkflowDetail{}, &ServiceError{Code: "INVALID_STATE", Message: "workflow already terminal: " + wf.State, Status: http.StatusConflict}
	}
	s.mu.Lock()
	cancel := s.running[wfID]
	delete(s.pauseState, wfID)
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.markWorkflowCanceled(ctx, wf)
	return s.GetDetail(ctx, caller, wfID)
}

func (s *Service) GetDetail(ctx context.Context, caller store.AuthIdentity, wfID string) (WorkflowDetail, error) {
	wf, err := s.db.GetWorkflowVisible(ctx, wfID, caller.OrgID, caller.Role == store.RoleAdmin)
	if errors.Is(err, store.ErrNotFound) {
		return WorkflowDetail{}, &ServiceError{Code: "WORKFLOW_NOT_FOUND", Message: "Workflow not found", Status: http.StatusNotFound}
	}
	if err != nil {
		return WorkflowDetail{}, err
	}
	subtasks, _ := s.db.ListWorkflowSubtasks(ctx, wfID)
	events, _ := s.db.ListWorkflowEvents(ctx, wfID)
	return WorkflowDetail{Workflow: wf, Subtasks: subtasks, Events: events}, nil
}

func (s *Service) ListWorkflows(ctx context.Context, caller store.AuthIdentity, limit int) ([]store.WorkflowRecord, error) {
	return s.db.ListWorkflowsVisible(ctx, caller.OrgID, caller.Role == store.RoleAdmin, limit)
}

func (s *Service) isPaused(wfID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pauseState[wfID]
}

func (s *Service) markWorkflowCanceled(ctx context.Context, wf store.WorkflowRecord) {
	now := time.Now().UTC().Format(time.RFC3339)
	wf.State = StateCanceled
	wf.CompletedAt = &now
	_ = s.db.UpdateWorkflow(ctx, wf)
	if subtasks, err := s.db.ListWorkflowSubtasks(ctx, wf.ID); err == nil {
		for _, st := range subtasks {
			if st.State != "COMPLETED" && st.State != "FAILED" && st.State != "CANCELED" {
				st.State = "CANCELED"
				_ = s.db.UpdateWorkflowSubtask(ctx, st)
			}
		}
	}
	s.emitEvent(ctx, wf.ID, nil, "workflow.canceled", "Workflow canceled by operator", nil)
}

func (s *Service) failWorkflow(wf store.WorkflowRecord, msg string) {
	now := time.Now().UTC().Format(time.RFC3339)
	wf.State = StateFailed
	wf.ErrorMessage = msg
	wf.CompletedAt = &now
	_ = s.db.UpdateWorkflow(context.Background(), wf)
	s.emitEvent(context.Background(), wf.ID, nil, "workflow.failed", msg, nil)
	_ = s.db.RecordAuditEvent(context.Background(), store.AuditEvent{
		ActorType: "system", ActorID: "coordinator", OrgID: wf.OrgID,
		Action: "workflow.fail", TargetType: "workflow", TargetID: wf.ID, Outcome: "failed",
		DetailsJSON: fmt.Sprintf(`{"error":%q}`, msg), CreatedAt: now,
	})
}

func (s *Service) excludeAgent(st *store.WorkflowSubtaskRecord, agentID string) {
	var list []string
	_ = json.Unmarshal([]byte(st.ExcludedAgentIDsJSON), &list)
	for _, id := range list {
		if id == agentID {
			return
		}
	}
	list = append(list, agentID)
	raw, _ := json.Marshal(list)
	st.ExcludedAgentIDsJSON = string(raw)
}

func (s *Service) emitEvent(ctx context.Context, wfID string, subID *string, evType, summary string, details map[string]any) {
	raw := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = string(b)
		}
	}
	_ = s.db.AppendWorkflowEvent(ctx, store.WorkflowEventRecord{
		WorkflowID:  wfID,
		SubtaskID:   subID,
		EventType:   evType,
		Summary:     summary,
		DetailsJSON: raw,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	})
}

func extractTaskArtifactJSON(t *a2a.Task) (string, error) {
	for _, art := range t.Artifacts {
		for _, p := range art.Parts {
			if len(p.Data) > 0 {
				return string(p.Data), nil
			}
			if p.Text != nil && strings.TrimSpace(*p.Text) != "" {
				if json.Valid([]byte(*p.Text)) {
					return *p.Text, nil
				}
				b, _ := json.Marshal(map[string]string{"text": *p.Text})
				return string(b), nil
			}
		}
	}
	return "", errors.New("task contains no artifact part")
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func mustHex(n int) string {
	h, err := crypto.RandomTokenHex(n)
	if err != nil {
		return "0000000000000000"
	}
	return h
}
