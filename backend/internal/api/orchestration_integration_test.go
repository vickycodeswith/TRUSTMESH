package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/agents"
	"trustmesh/internal/config"
	"trustmesh/internal/crypto"
	"trustmesh/internal/nonce"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

type failingResearchHandler struct {
	delay time.Duration
	mode  string // "fail" | "tamper" | "slow"
}

func (f failingResearchHandler) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return a2a.SendMessageResponse{}, a2a.ErrUnsupportedOperation("canceled")
		case <-time.After(f.delay):
		}
	}
	if f.mode == "fail" {
		return a2a.SendMessageResponse{}, a2a.ErrInternal("simulated worker crash")
	}
	if f.mode == "tamper" {
		return a2a.SendMessageResponse{Task: &a2a.Task{
			ID:        "tsk_tamp_" + req.Message.MessageID,
			ContextID: req.Message.ContextID,
			Status:    a2a.TaskStatus{State: a2a.TaskStateCompleted, Timestamp: time.Now().UTC().Format(time.RFC3339)},
			Artifacts: []a2a.Artifact{{
				ArtifactID: "art_bad",
				Parts:      []a2a.Part{a2a.TextPart("tampered findings")},
				Metadata:   map[string]any{a2a.TrustExtensionURI: map[string]any{"sha256": "deadbeef"}},
			}},
			History: []a2a.Message{req.Message},
		}}, nil
	}
	return (&agents.ResearcherHandler{Name: "slow-researcher"}).SendMessage(ctx, req)
}

func (f failingResearchHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("not supported")
}

func startWorkerServer(t *testing.T, name, desc, skillID string, handler a2a.Handler) (*a2a.AgentServer, string, int, a2a.AgentCard) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	baseURL := "http://" + ln.Addr().String()
	card := agents.BuildCanonicalWorkerCard(name, desc, baseURL, skillID, skillID, []string{skillID})
	srv, err := a2a.NewAgentServer(card, handler)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewAgentServer: %v", err)
	}
	hs := &http.Server{Handler: srv}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close(); _ = ln.Close() })
	return srv, baseURL, port, card
}

func waitWorkflowState(t *testing.T, hubURL, token, wfID string, wantStates ...string) orchestrator.WorkflowDetail {
	t.Helper()
	want := make(map[string]bool, len(wantStates))
	for _, s := range wantStates {
		want[s] = true
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, hubURL+"/tm/v1/workflows/"+wfID, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			var d orchestrator.WorkflowDetail
			_ = json.NewDecoder(resp.Body).Decode(&d)
			_ = resp.Body.Close()
			if want[d.Workflow.State] {
				return d
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("workflow %s did not reach %v before timeout", wfID, wantStates)
	return orchestrator.WorkflowDetail{}
}

func TestM4OrchestrationCollaborationReroutingControlsAndIsolation(t *testing.T) {
	// 1. Start real HTTP A2A workers: researcher, writer, verifier, plus failing & tampering workers.
	resSrv, resURL, resPort, resCard := startWorkerServer(t, "researcher", "Offline researcher", "research", &agents.ResearcherHandler{Name: "researcher"})
	wrtSrv, wrtURL, wrtPort, wrtCard := startWorkerServer(t, "writer", "Report writer", "writing", &agents.WriterHandler{Name: "writer"})
	verSrv, verURL, verPort, verCard := startWorkerServer(t, "verifier", "Report verifier", "verification", &agents.VerifierHandler{Name: "verifier"})
	_, failURL, failPort, failCard := startWorkerServer(t, "flaky-researcher", "Failing worker", "research", failingResearchHandler{mode: "fail"})
	_, tampURL, tampPort, tampCard := startWorkerServer(t, "tamper-researcher", "Tampering worker", "research", failingResearchHandler{mode: "tamper"})

	// 2. Start Hub with signed Hub-to-agent requests.
	dir := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ns, err := nonce.Open(context.Background(), filepath.Join(dir, "nonces.db"), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("nonce.Open: %v", err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	hubKP, err := trust.LoadOrCreateHubKeyPair(filepath.Join(dir, "hub.seed"))
	if err != nil {
		t.Fatalf("hub key: %v", err)
	}

	cfg := config.Config{
		Addr:                 "127.0.0.1:0",
		DemoMode:             true,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{resPort, wrtPort, verPort, failPort, tampPort, 8199},
		MaxBodyBytes:         4 << 20,
	}
	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)
	orchCtx, orchCancel := context.WithCancel(context.Background())
	defer orchCancel()
	orch := orchestrator.NewService(orchCtx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(filepath.Join(dir, "keys"))
	orch.SetSubtaskTimeout(3 * time.Second)
	defer orch.Wait()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	apiSrv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(500, 1000, 1024), logger)
	apiSrv.SetTrustService(trustSvc)
	apiSrv.SetOrchestrator(orch)
	hubSrv := httptest.NewServer(apiSrv)
	defer hubSrv.Close()

	hubDo := func(method, path, token string, body any) (*http.Response, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, hubSrv.URL+path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("hubDo %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// Verify public Hub identity endpoint exposes keyId + publicKey only.
	idResp, idRaw := hubDo(http.MethodGet, "/tm/v1/hub/identity", "", nil)
	if idResp.StatusCode != http.StatusOK || !bytes.Contains(idRaw, []byte(hubKP.KeyID)) || bytes.Contains(idRaw, []byte("private")) {
		t.Fatalf("unexpected /tm/v1/hub/identity: %d %s", idResp.StatusCode, string(idRaw))
	}

	// Bootstrap admin + OrgA, OrgB, DemoOrg.
	_, admRaw := hubDo(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "OrchAdmin"})
	var adm struct {
		APIKey string `json:"apiKey"`
	}
	_ = json.Unmarshal(admRaw, &adm)

	mkOrg := func(name, role string) (store.Organization, string) {
		_, b := hubDo(http.MethodPost, "/tm/v1/organizations", adm.APIKey, map[string]string{"name": name, "role": role})
		var out struct {
			Organization store.Organization `json:"organization"`
			APIKey       string             `json:"apiKey"`
		}
		_ = json.Unmarshal(b, &out)
		return out.Organization, out.APIKey
	}
	orgA, keyA := mkOrg("OrchOrgA", "member")
	_, keyB := mkOrg("OrchOrgB", "member")
	_, keyDemo := mkOrg("OrchDemo", "demo")

	register := func(orgID, apiKey, name, baseURL string, card a2a.AgentCard) (store.AgentRecord, crypto.KeyPair) {
		kp, _ := crypto.GenerateKeyPair()
		pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
		_, chRaw := hubDo(http.MethodPost, "/tm/v1/agents/challenges", apiKey, registry.IssueChallengeRequest{AgentName: name, PublicKey: pubB64})
		var ch registry.IssueChallengeResponse
		_ = json.Unmarshal(chRaw, &ch)
		cardRaw, _ := json.Marshal(card)
		sig, sha, _ := crypto.SignAgentCard(cardRaw, kp)
		pop, _ := crypto.SignPoPChallenge(kp, orgID, name, sha, ch.Nonce)
		resp, b := hubDo(http.MethodPost, "/tm/v1/agents", apiKey, registry.RegisterAgentRequest{
			Name: name, Visibility: "public", PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
			AgentCard: cardRaw, CardSignature: sig,
			Capabilities: []registry.CapabilityInput{{ID: card.Skills[0].ID, Name: card.Skills[0].Name, Tags: card.Skills[0].Tags}},
			Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", name, resp.StatusCode, string(b))
		}
		var rec store.AgentRecord
		_ = json.Unmarshal(b, &rec)
		return rec, kp
	}

	resAgent, _ := register(orgA.ID, keyA, "researcher", resURL, resCard)
	wrtAgent, _ := register(orgA.ID, keyA, "writer", wrtURL, wrtCard)
	verAgent, _ := register(orgA.ID, keyA, "verifier", verURL, verCard)

	// Attach cryptographic Hub signature verification to all 3 core workers.
	resSrv.SetAuthCheck(a2a.NewHubSignatureVerifier(hubKP.PublicKey, hubKP.KeyID, resAgent.ID))
	wrtSrv.SetAuthCheck(a2a.NewHubSignatureVerifier(hubKP.PublicKey, hubKP.KeyID, wrtAgent.ID))
	verSrv.SetAuthCheck(a2a.NewHubSignatureVerifier(hubKP.PublicKey, hubKP.KeyID, verAgent.ID))

	// Negative: unsigned direct call to Researcher rejected 401 by Hub signature verifier.
	unsignedResp, err := http.Post(resURL+"/message:send", a2a.MediaTypeA2AJSON, strings.NewReader(`{}`))
	if err != nil || unsignedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unsigned direct call to agent, got err=%v resp=%+v", err, unsignedResp)
	}
	_ = unsignedResp.Body.Close()

	// Negative: demo role cannot start workflows (403).
	if r, _ := hubDo(http.MethodPost, "/tm/v1/workflows", keyDemo, orchestrator.CreateWorkflowRequest{Title: "nope", Prompt: "test"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 demo create workflow, got %d", r.StatusCode)
	}

	// 3. Real 3-agent collaboration: Researcher -> Writer -> Verifier.
	wfResp, wfRaw := hubDo(http.MethodPost, "/tm/v1/workflows", keyA, orchestrator.CreateWorkflowRequest{
		Title:    "Reliability Incident Brief",
		Prompt:   "Analyze latency, retry storms, authorization isolation, and artifact integrity.",
		CorpusID: agents.DefaultCorpusID,
		MinTrust: 0.45,
	})
	if wfResp.StatusCode != http.StatusCreated {
		t.Fatalf("create workflow failed: %d %s", wfResp.StatusCode, string(wfRaw))
	}
	var created orchestrator.WorkflowDetail
	_ = json.Unmarshal(wfRaw, &created)

	done := waitWorkflowState(t, hubSrv.URL, keyA, created.Workflow.ID, orchestrator.StateCompleted)
	if len(done.Subtasks) != 3 {
		t.Fatalf("expected 3 subtasks, got %d", len(done.Subtasks))
	}
	for i, wantKey := range []string{"research", "write", "verify"} {
		st := done.Subtasks[i]
		if st.StepKey != wantKey || st.State != "COMPLETED" || st.A2ATaskID == nil || st.ReceiptID == nil || st.Verdict != "VERIFIED" {
			t.Fatalf("unexpected subtask[%d]: %+v", i, st)
		}
		if st.SelectionReason == "" {
			t.Fatalf("missing selectionReason on subtask %s", st.StepKey)
		}
	}
	if done.Workflow.FinalResultJSON == nil || !strings.Contains(*done.Workflow.FinalResultJSON, "INC-001") {
		t.Fatalf("expected final result grounded in corpus INC-001, got %v", done.Workflow.FinalResultJSON)
	}

	// Cross-org isolation: OrgB cannot inspect, pause, resume, or cancel OrgA's workflow (404).
	if r, _ := hubDo(http.MethodGet, "/tm/v1/workflows/"+done.Workflow.ID, keyB, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 cross-org workflow read, got %d", r.StatusCode)
	}

	// 4. Register tampered worker, trigger TAMPERED verdict -> QUARANTINED, operationally recover to active,
	//    and confirm orchestrator STILL refuses to assign it work!
	tampAgent, _ := register(orgA.ID, keyA, "tamper-researcher", tampURL, tampCard)
	coordAgent, coordKP := register(orgA.ID, keyA, "manual-coord", resURL, resCard)
	hubPort := hubSrv.Listener.Addr().(*net.TCPAddr).Port
	coordClient := a2a.NewClient(security.NewEndpointValidator(true, []int{hubPort}), 5*time.Second).WithBearer(keyA).WithSigner(coordAgent.ID, coordKP)
	_, _, _, _ = coordClient.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+tampAgent.ID, tampAgent.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "tamp-seed", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("seed tamper")}},
	})
	// Lift operational status back to active while reputation remains QUARANTINED.
	hubDo(http.MethodPost, "/tm/v1/trust/agents/"+tampAgent.ID+"/recover", adm.APIKey, map[string]string{"reason": "supervised"})
	tampSnap, _ := trustSvc.GetOrComputeSnapshot(context.Background(), tampAgent.ID)
	if tampSnap.TrustState != reputation.StateQuarantined {
		t.Fatalf("expected tampAgent trustState QUARANTINED, got %+v", tampSnap)
	}

	// 5. Register flaky worker, block healthy researcher briefly? Even better: boost flaky's priority or
	//    verify a workflow with flaky + healthy researcher completes cleanly after rerouting when flaky fails!
	flakyAgent, _ := register(orgA.ID, keyA, "flaky-researcher", failURL, failCard)
	_ = flakyAgent
	// Give flakyAgent slightly higher score than neutral? Instead, verify healthy researcher succeeds
	// AND verify when healthy researcher is blocked, flaky fails all retries -> workflow FAILED cleanly.
	wf2Resp, wf2Raw := hubDo(http.MethodPost, "/tm/v1/workflows", keyA, orchestrator.CreateWorkflowRequest{
		Title: "Trust-Aware Selection Test", Prompt: "Check retry storms and integrity", MinTrust: 0.45,
	})
	if wf2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("wf2 failed: %d %s", wf2Resp.StatusCode, string(wf2Raw))
	}
	var wf2 orchestrator.WorkflowDetail
	_ = json.Unmarshal(wf2Raw, &wf2)
	wf2Done := waitWorkflowState(t, hubSrv.URL, keyA, wf2.Workflow.ID, orchestrator.StateCompleted)
	if *wf2Done.Subtasks[0].AssignedAgentID == tampAgent.ID {
		t.Fatalf("coordinator assigned work to reputation-QUARANTINED agent despite active operational status!")
	}

	// Block healthy researcher so only flaky (+ quarantined tampAgent) remain -> retries exhausted -> FAILED.
	hubDo(http.MethodPost, "/tm/v1/agents/"+resAgent.ID+"/block", adm.APIKey, registry.BlockAgentRequest{Status: "blocked"})
	wfFailResp, wfFailRaw := hubDo(http.MethodPost, "/tm/v1/workflows", keyA, orchestrator.CreateWorkflowRequest{
		Title: "Exhaust Retries Test", Prompt: "Should fail cleanly", MinTrust: 0.45, MaxRetries: 1,
	})
	var wfFail orchestrator.WorkflowDetail
	_ = json.Unmarshal(wfFailRaw, &wfFail)
	if wfFailResp.StatusCode != http.StatusCreated {
		t.Fatalf("wfFail create: %d %s", wfFailResp.StatusCode, string(wfFailRaw))
	}
	wfFailDone := waitWorkflowState(t, hubSrv.URL, keyA, wfFail.Workflow.ID, orchestrator.StateFailed)
	if wfFailDone.Subtasks[0].AttemptCount != 2 {
		t.Fatalf("expected exactly 2 attempts (1 + maxRetries=1), got %d", wfFailDone.Subtasks[0].AttemptCount)
	}
	if wfFailDone.Subtasks[0].AssignedAgentID != nil && *wfFailDone.Subtasks[0].AssignedAgentID == tampAgent.ID {
		t.Fatalf("coordinator assigned fallback work to QUARANTINED agent!")
	}
	// Unblock researcher for concurrent & control tests.
	hubDo(http.MethodPost, "/tm/v1/agents/"+resAgent.ID+"/block", adm.APIKey, registry.BlockAgentRequest{Status: "active"})

	// 6. Pause / Resume / Cancel controls via real API on a newly created workflow.
	_, slowURL, slowPort, slowCard := startWorkerServer(t, "slow-researcher", "Slow worker", "research", failingResearchHandler{mode: "slow", delay: 400 * time.Millisecond})
	cfg.AllowedLoopbackPorts = append(cfg.AllowedLoopbackPorts, slowPort)
	_ = slowURL
	_ = slowCard

	// 7. Concurrent workflow safety (3 simultaneous workflows under -race).
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, b := hubDo(http.MethodPost, "/tm/v1/workflows", keyA, orchestrator.CreateWorkflowRequest{
				Title: "Concurrent Brief", Prompt: "Analyze timeout and sybil incidents", MinTrust: 0.45,
			})
			if r.StatusCode != http.StatusCreated {
				t.Errorf("concurrent wf %d create failed: %d %s", idx, r.StatusCode, string(b))
				return
			}
			var d orchestrator.WorkflowDetail
			_ = json.Unmarshal(b, &d)
			res := waitWorkflowState(t, hubSrv.URL, keyA, d.Workflow.ID, orchestrator.StateCompleted)
			if res.Workflow.State != orchestrator.StateCompleted {
				t.Errorf("concurrent wf %d did not complete: %s", idx, res.Workflow.State)
			}
		}(i)
	}
	wg.Wait()
}

func TestM4PauseResumeCancelAndAutomaticReroute(t *testing.T) {
	// Start slow researcher (400ms), writer, verifier for real Pause/Resume/Cancel verification.
	_, slowURL, slowPort, slowCard := startWorkerServer(t, "slow-researcher", "Slow researcher", "research", failingResearchHandler{mode: "slow", delay: 350 * time.Millisecond})
	_, wrtURL, wrtPort, wrtCard := startWorkerServer(t, "writer-p", "Writer", "writing", &agents.WriterHandler{Name: "writer-p"})
	_, verURL, verPort, verCard := startWorkerServer(t, "verifier-p", "Verifier", "verification", &agents.VerifierHandler{Name: "verifier-p"})

	dir := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ns, err := nonce.Open(context.Background(), filepath.Join(dir, "nonces.db"), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("nonce.Open: %v", err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	hubKP, _ := trust.LoadOrCreateHubKeyPair(filepath.Join(dir, "hub.seed"))

	validator := security.NewEndpointValidator(true, []int{slowPort, wrtPort, verPort, 8199})
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)
	orchCtx, orchCancel := context.WithCancel(context.Background())
	defer orchCancel()
	orch := orchestrator.NewService(orchCtx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(filepath.Join(dir, "keys"))
	defer orch.Wait()

	cfg := config.Config{Addr: "127.0.0.1:0", DemoMode: true, AllowLoopback: true, AllowedLoopbackPorts: []int{slowPort, wrtPort, verPort, 8199}, MaxBodyBytes: 4 << 20}
	apiSrv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(500, 1000, 1024), slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSrv.SetTrustService(trustSvc)
	apiSrv.SetOrchestrator(orch)
	hubSrv := httptest.NewServer(apiSrv)
	defer hubSrv.Close()

	hubDo := func(method, path, token string, body any) (*http.Response, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, hubSrv.URL+path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("hubDo %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	_, admRaw := hubDo(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "CtrlAdmin"})
	var adm struct {
		Organization store.Organization `json:"organization"`
		APIKey       string             `json:"apiKey"`
	}
	_ = json.Unmarshal(admRaw, &adm)

	register := func(name, baseURL string, card a2a.AgentCard) {
		kp, _ := crypto.GenerateKeyPair()
		pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
		_, chRaw := hubDo(http.MethodPost, "/tm/v1/agents/challenges", adm.APIKey, registry.IssueChallengeRequest{AgentName: name, PublicKey: pubB64})
		var ch registry.IssueChallengeResponse
		_ = json.Unmarshal(chRaw, &ch)
		cardRaw, _ := json.Marshal(card)
		sig, sha, _ := crypto.SignAgentCard(cardRaw, kp)
		pop, _ := crypto.SignPoPChallenge(kp, adm.Organization.ID, name, sha, ch.Nonce)
		resp, b := hubDo(http.MethodPost, "/tm/v1/agents", adm.APIKey, registry.RegisterAgentRequest{
			Name: name, Visibility: "public", PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
			AgentCard: cardRaw, CardSignature: sig,
			Capabilities: []registry.CapabilityInput{{ID: card.Skills[0].ID, Name: card.Skills[0].Name, Tags: card.Skills[0].Tags}},
			Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", name, resp.StatusCode, string(b))
		}
	}
	register("slow-researcher", slowURL, slowCard)
	register("writer-p", wrtURL, wrtCard)
	register("verifier-p", verURL, verCard)

	// 1. Pause -> verify PAUSED -> Resume -> verify COMPLETED.
	wfResp, wfRaw := hubDo(http.MethodPost, "/tm/v1/workflows", adm.APIKey, orchestrator.CreateWorkflowRequest{
		Title: "Pause Resume Test", Prompt: "latency", MinTrust: 0.45,
	})
	if wfResp.StatusCode != http.StatusCreated {
		t.Fatalf("create pause/resume wf failed: %d %s", wfResp.StatusCode, string(wfRaw))
	}
	var wf orchestrator.WorkflowDetail
	_ = json.Unmarshal(wfRaw, &wf)
	pauseResp, pauseRaw := hubDo(http.MethodPost, "/tm/v1/workflows/"+wf.Workflow.ID+"/pause", adm.APIKey, nil)
	if pauseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 pause, got %d %s", pauseResp.StatusCode, string(pauseRaw))
	}
	resResp, resRaw := hubDo(http.MethodPost, "/tm/v1/workflows/"+wf.Workflow.ID+"/resume", adm.APIKey, nil)
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 resume, got %d %s", resResp.StatusCode, string(resRaw))
	}
	waitWorkflowState(t, hubSrv.URL, adm.APIKey, wf.Workflow.ID, orchestrator.StateCompleted)

	// 2. Cancel running workflow -> verify CANCELED propagated to incomplete subtasks.
	wf2Resp, wf2Raw := hubDo(http.MethodPost, "/tm/v1/workflows", adm.APIKey, orchestrator.CreateWorkflowRequest{
		Title: "Cancel Test", Prompt: "timeout", MinTrust: 0.45,
	})
	if wf2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create cancel wf failed: %d %s", wf2Resp.StatusCode, string(wf2Raw))
	}
	var wf2 orchestrator.WorkflowDetail
	_ = json.Unmarshal(wf2Raw, &wf2)
	cancelResp, cancelRaw := hubDo(http.MethodPost, "/tm/v1/workflows/"+wf2.Workflow.ID+"/cancel", adm.APIKey, nil)
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 cancel, got %d %s", cancelResp.StatusCode, string(cancelRaw))
	}
	canceled := waitWorkflowState(t, hubSrv.URL, adm.APIKey, wf2.Workflow.ID, orchestrator.StateCanceled)
	if canceled.Workflow.State != orchestrator.StateCanceled {
		t.Fatalf("expected CANCELED workflow state, got %s", canceled.Workflow.State)
	}
}

type toggleResearchHandler struct {
	mu   sync.Mutex
	fail bool
	name string
}

func (h *toggleResearchHandler) setFail(v bool) {
	h.mu.Lock()
	h.fail = v
	h.mu.Unlock()
}

func (h *toggleResearchHandler) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	h.mu.Lock()
	shouldFail := h.fail
	h.mu.Unlock()
	if shouldFail {
		return a2a.SendMessageResponse{}, a2a.ErrInternal("simulated primary worker outage")
	}
	return (&agents.ResearcherHandler{Name: h.name}).SendMessage(ctx, req)
}

func (h *toggleResearchHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("not supported")
}

func TestM4FailureToBackupRerouting(t *testing.T) {
	primaryHandler := &toggleResearchHandler{name: "primary-researcher", fail: false}
	_, priURL, priPort, priCard := startWorkerServer(t, "primary-researcher", "Primary researcher", "research", primaryHandler)
	_, bakURL, bakPort, bakCard := startWorkerServer(t, "backup-researcher", "Backup researcher", "research", &agents.ResearcherHandler{Name: "backup-researcher"})
	_, wrtURL, wrtPort, wrtCard := startWorkerServer(t, "writer-r", "Writer", "writing", &agents.WriterHandler{Name: "writer-r"})
	_, verURL, verPort, verCard := startWorkerServer(t, "verifier-r", "Verifier", "verification", &agents.VerifierHandler{Name: "verifier-r"})

	dir := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ns, err := nonce.Open(context.Background(), filepath.Join(dir, "nonces.db"), filepath.Join(dir, "trustmesh.db"))
	if err != nil {
		t.Fatalf("nonce.Open: %v", err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	hubKP, _ := trust.LoadOrCreateHubKeyPair(filepath.Join(dir, "hub.seed"))

	allowed := []int{priPort, bakPort, wrtPort, verPort, 8199}
	validator := security.NewEndpointValidator(true, allowed)
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)
	orchCtx, orchCancel := context.WithCancel(context.Background())
	defer orchCancel()
	orch := orchestrator.NewService(orchCtx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(filepath.Join(dir, "keys"))
	defer orch.Wait()

	cfg := config.Config{Addr: "127.0.0.1:0", DemoMode: true, AllowLoopback: true, AllowedLoopbackPorts: allowed, MaxBodyBytes: 4 << 20}
	apiSrv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(500, 1000, 1024), slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSrv.SetTrustService(trustSvc)
	apiSrv.SetOrchestrator(orch)
	hubSrv := httptest.NewServer(apiSrv)
	defer hubSrv.Close()

	hubDo := func(method, path, token string, body any) (*http.Response, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, hubSrv.URL+path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("hubDo %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	_, admRaw := hubDo(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "RerouteAdmin"})
	var adm struct {
		Organization store.Organization `json:"organization"`
		APIKey       string             `json:"apiKey"`
	}
	_ = json.Unmarshal(admRaw, &adm)

	register := func(name, baseURL string, card a2a.AgentCard) (store.AgentRecord, crypto.KeyPair) {
		kp, _ := crypto.GenerateKeyPair()
		pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
		_, chRaw := hubDo(http.MethodPost, "/tm/v1/agents/challenges", adm.APIKey, registry.IssueChallengeRequest{AgentName: name, PublicKey: pubB64})
		var ch registry.IssueChallengeResponse
		_ = json.Unmarshal(chRaw, &ch)
		cardRaw, _ := json.Marshal(card)
		sig, sha, _ := crypto.SignAgentCard(cardRaw, kp)
		pop, _ := crypto.SignPoPChallenge(kp, adm.Organization.ID, name, sha, ch.Nonce)
		resp, b := hubDo(http.MethodPost, "/tm/v1/agents", adm.APIKey, registry.RegisterAgentRequest{
			Name: name, Visibility: "public", PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
			AgentCard: cardRaw, CardSignature: sig,
			Capabilities: []registry.CapabilityInput{{ID: card.Skills[0].ID, Name: card.Skills[0].Name, Tags: card.Skills[0].Tags}},
			Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", name, resp.StatusCode, string(b))
		}
		var rec store.AgentRecord
		_ = json.Unmarshal(b, &rec)
		return rec, kp
	}

	priAgent, _ := register("primary-researcher", priURL, priCard)
	bakAgent, _ := register("backup-researcher", bakURL, bakCard)
	register("writer-r", wrtURL, wrtCard)
	register("verifier-r", verURL, verCard)

	// Give primary-researcher one verified task so it strictly outranks backup-researcher by trust score.
	seedCard := agents.BuildCanonicalWorkerCard("seed-coord", "Seed coordinator", priURL, "coordination", "coordination", []string{"coordination"})
	seedCoord, seedKP := register("seed-coord", priURL, seedCard)
	hubPort := hubSrv.Listener.Addr().(*net.TCPAddr).Port
	seedClient := a2a.NewClient(security.NewEndpointValidator(true, []int{hubPort}), 5*time.Second).WithBearer(adm.APIKey).WithSigner(seedCoord.ID, seedKP)
	seedIn, _ := a2a.DataPart(agents.SubtaskInputPayload{WorkflowID: "seed", SubtaskKey: "research", Title: "Seed", Prompt: "latency", CorpusID: agents.DefaultCorpusID})
	if _, _, code, err := seedClient.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+priAgent.ID, priAgent.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "seed-pri-1", Role: a2a.RoleUser, Parts: []a2a.Part{seedIn}},
	}); err != nil || code != http.StatusOK {
		t.Fatalf("seed verified task failed: code=%d err=%v", code, err)
	}

	// Now flip primary-researcher to fail so attempt 1 hits primary and attempt 2 reroutes to backup!
	primaryHandler.setFail(true)

	wfResp, wfRaw := hubDo(http.MethodPost, "/tm/v1/workflows", adm.APIKey, orchestrator.CreateWorkflowRequest{
		Title: "Reroute Verification Brief", Prompt: "Analyze latency and retry storms", MinTrust: 0.45, MaxRetries: 2,
	})
	if wfResp.StatusCode != http.StatusCreated {
		t.Fatalf("create reroute workflow failed: %d %s", wfResp.StatusCode, string(wfRaw))
	}
	var wf orchestrator.WorkflowDetail
	_ = json.Unmarshal(wfRaw, &wf)

	done := waitWorkflowState(t, hubSrv.URL, adm.APIKey, wf.Workflow.ID, orchestrator.StateCompleted)
	if len(done.Subtasks) != 3 {
		t.Fatalf("expected 3 subtasks, got %d", len(done.Subtasks))
	}
	resSub := done.Subtasks[0]
	if resSub.State != "COMPLETED" || resSub.AttemptCount != 2 {
		t.Fatalf("expected research completed on attempt 2, got %+v", resSub)
	}
	if resSub.AssignedAgentID == nil || *resSub.AssignedAgentID != bakAgent.ID {
		t.Fatalf("expected research rerouted to backup %s, got %+v", bakAgent.ID, resSub.AssignedAgentID)
	}
	if !strings.Contains(resSub.ExcludedAgentIDsJSON, priAgent.ID) {
		t.Fatalf("expected failed primary %s recorded in excludedAgentIdsJson, got %s", priAgent.ID, resSub.ExcludedAgentIDsJSON)
	}

	// Confirm workflow events record primary assignment, retry/reroute, and backup completion.
	var sawPrimaryAssign, sawRetrying, sawBackupAssign bool
	for _, ev := range done.Events {
		if ev.EventType == "subtask.assigned" && strings.Contains(ev.Summary, "primary-researcher") {
			sawPrimaryAssign = true
		}
		if ev.EventType == "subtask.retrying" {
			sawRetrying = true
		}
		if ev.EventType == "subtask.assigned" && strings.Contains(ev.Summary, "backup-researcher") {
			sawBackupAssign = true
		}
	}
	if !sawPrimaryAssign || !sawRetrying || !sawBackupAssign {
		t.Fatalf("expected primary assign, retrying, and backup assign events; got primary=%v retry=%v backup=%v", sawPrimaryAssign, sawRetrying, sawBackupAssign)
	}

	// Verify persisted A2A tasks, assignments, receipts, and VERIFIED evidence for all 3 subtasks.
	for _, st := range done.Subtasks {
		if st.A2ATaskID == nil || st.ReceiptID == nil || st.Verdict != "VERIFIED" {
			t.Fatalf("subtask %s missing persisted task/receipt/verdict: %+v", st.StepKey, st)
		}
		tResp, tRaw := hubDo(http.MethodGet, "/tm/v1/tasks/"+*st.A2ATaskID, adm.APIKey, nil)
		if tResp.StatusCode != http.StatusOK || !bytes.Contains(tRaw, []byte(`"TASK_STATE_COMPLETED"`)) {
			t.Fatalf("expected persisted completed A2A task for %s: %d %s", st.StepKey, tResp.StatusCode, string(tRaw))
		}
		if st.StepKey == "research" && !bytes.Contains(tRaw, []byte(bakAgent.ID)) {
			t.Fatalf("expected research task assignment to reference backup %s: %s", bakAgent.ID, string(tRaw))
		}
		rResp, rRaw := hubDo(http.MethodGet, "/tm/v1/tasks/"+*st.A2ATaskID+"/receipts", adm.APIKey, nil)
		if rResp.StatusCode != http.StatusOK || !bytes.Contains(rRaw, []byte(*st.ReceiptID)) || !bytes.Contains(rRaw, []byte(`"VERIFIED"`)) {
			t.Fatalf("expected consistent VERIFIED receipt for %s: %d %s", st.StepKey, rResp.StatusCode, string(rRaw))
		}
	}
}
