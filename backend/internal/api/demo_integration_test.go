package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"trustmesh/internal/config"
	"trustmesh/internal/demo"
	"trustmesh/internal/nonce"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

type demoTestEnv struct {
	*testEnv
	trustSvc  *trust.Service
	orch      *orchestrator.Service
	sim       *demo.Simulator
	validator *security.EndpointValidator
}

func newDemoTestEnv(t *testing.T, demoMode bool) *demoTestEnv {
	t.Helper()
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

	hubKP, err := trust.LoadOrCreateHubKeyPair(filepath.Join(dir, "hub_ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateHubKeyPair: %v", err)
	}
	t.Cleanup(func() { hubKP.Zero() })

	cfg := config.Config{
		Addr:                 "127.0.0.1:8080",
		DemoMode:             demoMode,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{8101, 8102, 8103, 8199},
	}
	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)

	ctx, cancel := context.WithCancel(context.Background())
	orch := orchestrator.NewService(ctx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(dir)
	sim := demo.NewSimulator(demoMode, db, reg, rtr, trustSvc, orch, validator, hubKP)
	t.Cleanup(func() {
		cancel()
		orch.Wait()
		sim.Shutdown()
	})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(500, 1000, 1024), logger)
	srv.SetTrustService(trustSvc)
	srv.SetOrchestrator(orch)
	srv.SetSimulator(sim)

	return &demoTestEnv{
		testEnv:   &testEnv{srv: srv, db: db, nonces: ns},
		trustSvc:  trustSvc,
		orch:      orch,
		sim:       sim,
		validator: validator,
	}
}

func (e *demoTestEnv) bootstrapAdmin(t *testing.T, name string) (store.Organization, string) {
	t.Helper()
	rec := e.doJSON(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": name}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap admin %s failed: %d %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		Organization store.Organization `json:"organization"`
		APIKey       string             `json:"apiKey"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Organization, out.APIKey
}

func (e *demoTestEnv) createOrg(t *testing.T, adminKey, name, role string) (store.Organization, string) {
	t.Helper()
	rec := e.doJSON(http.MethodPost, "/tm/v1/organizations", adminKey, map[string]string{"name": name, "role": role}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create org %s failed: %d %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		Organization store.Organization `json:"organization"`
		APIKey       string             `json:"apiKey"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Organization, out.APIKey
}

func TestM5SimulatorDisabledAndAuthorization(t *testing.T) {
	// 1. When TM_DEMO_MODE=false, demo routes must not be mounted (404).
	disabled := newDemoTestEnv(t, false)
	_, adminKeyOff := disabled.bootstrapAdmin(t, "AdminOff")
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/tm/v1/demo/status"},
		{http.MethodGet, "/tm/v1/demo/runs"},
		{http.MethodPost, "/tm/v1/demo/attacks/impersonation"},
		{http.MethodPost, "/tm/v1/demo/reset"},
	} {
		rec := disabled.doJSON(tc.method, tc.path, adminKeyOff, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when demo mode disabled for %s %s, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. When TM_DEMO_MODE=true, enforce unauth (401), member (403 cross-org), and demo read-only (403 on write).
	enabled := newDemoTestEnv(t, true)
	_, adminKey := enabled.bootstrapAdmin(t, "AdminOn")
	_, memberKey := enabled.createOrg(t, adminKey, "MemberOrg", store.RoleMember)
	_, demoKey := enabled.createOrg(t, adminKey, "DemoOrg", store.RoleDemo)

	if rec := enabled.doJSON(http.MethodGet, "/tm/v1/demo/status", "", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated demo status, got %d", rec.Code)
	}
	if rec := enabled.doJSON(http.MethodGet, "/tm/v1/demo/status", memberKey, nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member reading demo status, got %d", rec.Code)
	}
	if rec := enabled.doJSON(http.MethodPost, "/tm/v1/demo/attacks/impersonation", memberKey, nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member executing attack, got %d", rec.Code)
	}
	if rec := enabled.doJSON(http.MethodGet, "/tm/v1/demo/status", demoKey, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 demo reading status, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := enabled.doJSON(http.MethodGet, "/tm/v1/demo/runs", demoKey, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 demo reading runs, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := enabled.doJSON(http.MethodPost, "/tm/v1/demo/attacks/impersonation", demoKey, nil, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "DEMO_READ_ONLY") {
		t.Fatalf("expected 403 DEMO_READ_ONLY on demo attack run, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := enabled.doJSON(http.MethodPost, "/tm/v1/demo/reset", demoKey, nil, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "DEMO_READ_ONLY") {
		t.Fatalf("expected 403 DEMO_READ_ONLY on demo reset, got %d: %s", rec.Code, rec.Body.String())
	}
	// Unknown attack kind rejected.
	if rec := enabled.doJSON(http.MethodPost, "/tm/v1/demo/attacks/not-a-real-attack", adminKey, nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown attack kind, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestM5AllThreeAttacksResetAndIsolation(t *testing.T) {
	env := newDemoTestEnv(t, true)
	_, adminKey := env.bootstrapAdmin(t, "SimAdmin")
	extOrg, extKey := env.createOrg(t, adminKey, "ExternalNonSimOrg", store.RoleMember)
	extAgent, _ := env.registerSignedAgent(t, extOrg.ID, extKey, "ext-protected-agent", "private", "http://127.0.0.1:8101", "research")

	// --- Attack A: Agent Impersonation ---
	recA := env.doJSON(http.MethodPost, "/tm/v1/demo/attacks/impersonation", adminKey, nil, nil)
	if recA.Code != http.StatusOK {
		t.Fatalf("attack A failed: %d %s", recA.Code, recA.Body.String())
	}
	var runA demo.AttackRun
	if err := json.Unmarshal(recA.Body.Bytes(), &runA); err != nil {
		t.Fatalf("decode runA: %v", err)
	}
	if runA.Status != "COMPLETED" {
		t.Fatalf("expected runA COMPLETED, got %s (%s)", runA.Status, runA.ErrorMessage)
	}
	if runA.Counts.Rejected != 4 || runA.Counts.Accepted != 1 {
		t.Fatalf("expected 4 rejected & 1 accepted in Attack A, got %+v (steps=%+v)", runA.Counts, runA.Steps)
	}
	if len(runA.SecurityEvents) == 0 {
		t.Fatalf("expected real security events captured in Attack A")
	}
	if len(runA.RelatedIDs.AgentIDs) != 1 {
		t.Fatalf("expected legit agent ID recorded")
	}
	legitAg, err := env.db.GetAgentVisible(context.Background(), runA.RelatedIDs.AgentIDs[0], "", true)
	if err != nil || legitAg.Status != "active" {
		t.Fatalf("expected legitimate agent to remain active, got %+v err=%v", legitAg, err)
	}
	// Ensure no private key material leaks in JSON response.
	if strings.Contains(recA.Body.String(), "privateKey") || strings.Contains(recA.Body.String(), "apiKey") {
		t.Fatalf("secret field name leaked in Attack A response")
	}

	// --- Attack B: Fake Reviews & Sybil Behavior ---
	recB := env.doJSON(http.MethodPost, "/tm/v1/demo/attacks/fake-reviews", adminKey, nil, nil)
	if recB.Code != http.StatusOK {
		t.Fatalf("attack B failed: %d %s", recB.Code, recB.Body.String())
	}
	var runB demo.AttackRun
	if err := json.Unmarshal(recB.Body.Bytes(), &runB); err != nil {
		t.Fatalf("decode runB: %v", err)
	}
	if runB.Status != "COMPLETED" {
		t.Fatalf("expected runB COMPLETED, got %s (%s)", runB.Status, runB.ErrorMessage)
	}
	if runB.Counts.Rejected != 3 || runB.Counts.Accepted != 2 || runB.Counts.Dampened != 1 {
		t.Fatalf("expected 3 rejected, 2 accepted, 1 dampened in Attack B, got %+v (steps=%+v)", runB.Counts, runB.Steps)
	}
	if runB.HonestyNote == "" {
		t.Fatalf("expected explicit Sybil honesty note in Attack B")
	}
	if len(runB.SecurityEvents) == 0 || len(runB.AuditEvents) == 0 {
		t.Fatalf("expected real security & audit events in Attack B, got sec=%d aud=%d", len(runB.SecurityEvents), len(runB.AuditEvents))
	}
	// Verify dampened step records Sybil flags.
	foundDamp := false
	for _, st := range runB.Steps {
		if st.StepKey == "collusive_same_org_review" && st.Outcome == "DAMPENED" {
			foundDamp = true
		}
	}
	if !foundDamp {
		t.Fatalf("expected collusive_same_org_review DAMPENED step, got %+v", runB.Steps)
	}

	// --- Attack C: Bad Work After Task Acceptance ---
	recC := env.doJSON(http.MethodPost, "/tm/v1/demo/attacks/bad-work", adminKey, nil, nil)
	if recC.Code != http.StatusOK {
		t.Fatalf("attack C failed: %d %s", recC.Code, recC.Body.String())
	}
	var runC demo.AttackRun
	if err := json.Unmarshal(recC.Body.Bytes(), &runC); err != nil {
		t.Fatalf("decode runC: %v", err)
	}
	if runC.Status != "COMPLETED" {
		t.Fatalf("expected runC COMPLETED, got %s (%s)", runC.Status, runC.ErrorMessage)
	}
	if runC.AfterTrust == nil || runC.AfterTrust.TrustState != reputation.StateQuarantined {
		t.Fatalf("expected bad researcher QUARANTINED, got %+v", runC.AfterTrust)
	}
	if runC.LegitAfter == nil || runC.LegitAfter.VerifiedCount < 1 {
		t.Fatalf("expected backup researcher to hold verified completion, got %+v", runC.LegitAfter)
	}
	if runC.RelatedIDs.WorkflowID == "" || len(runC.RelatedIDs.TaskIDs) == 0 || len(runC.RelatedIDs.ReceiptIDs) == 0 {
		t.Fatalf("expected real workflow, task, and receipt IDs in Attack C: %+v", runC.RelatedIDs)
	}
	hasReroute, hasQuarantined, hasBlocked, hasVerified := false, false, false, false
	for _, st := range runC.Steps {
		switch st.Outcome {
		case "REROUTED":
			hasReroute = true
		case "QUARANTINED":
			hasQuarantined = true
		case "BLOCKED":
			if st.ReasonCode == "TARGET_AGENT_QUARANTINED" {
				hasBlocked = true
			}
		case "VERIFIED":
			hasVerified = true
		}
	}
	if !hasReroute || !hasQuarantined || !hasBlocked || !hasVerified {
		t.Fatalf("expected REROUTED/QUARANTINED/BLOCKED/VERIFIED in Attack C, got reroute=%v quarantined=%v blocked=%v verified=%v steps=%+v",
			hasReroute, hasQuarantined, hasBlocked, hasVerified, runC.Steps)
	}

	// Verify receipt & evidence integrity for every task recorded in Attack C.
	for _, taskID := range runC.RelatedIDs.TaskIDs {
		bundle, err := env.trustSvc.GetReceiptBundle(context.Background(), store.AuthIdentity{Role: store.RoleAdmin}, taskID)
		if err != nil {
			t.Fatalf("missing receipt bundle for task %s: %v", taskID, err)
		}
		if len(bundle.Evidence) == 0 || bundle.Receipt.EvidenceSHA256 != bundle.Evidence[0].EvidenceSHA256 {
			t.Fatalf("receipt/evidence hash mismatch for task %s (evidence len=%d)", taskID, len(bundle.Evidence))
		}
	}

	// Record counts of immutable audit & receipt records before Reset.
	auditBefore, _ := env.db.ListAuditEvents(context.Background(), "", 200)
	receiptsBefore := make(map[string]string, len(runC.RelatedIDs.TaskIDs))
	for _, taskID := range runC.RelatedIDs.TaskIDs {
		b, err := env.trustSvc.GetReceiptBundle(context.Background(), store.AuthIdentity{Role: store.RoleAdmin}, taskID)
		if err != nil {
			t.Fatalf("missing receipt before reset for %s: %v", taskID, err)
		}
		receiptsBefore[taskID] = b.Receipt.ReceiptHash
	}

	// Confirm GET /tm/v1/demo/runs/{id} returns runC.
	getRunRec := env.doJSON(http.MethodGet, "/tm/v1/demo/runs/"+runC.ID, adminKey, nil, nil)
	if getRunRec.Code != http.StatusOK || !strings.Contains(getRunRec.Body.String(), runC.ID) {
		t.Fatalf("expected GET run by ID to return %s, got %d %s", runC.ID, getRunRec.Code, getRunRec.Body.String())
	}

	// --- Reset simulator state ---
	resetRec := env.doJSON(http.MethodPost, "/tm/v1/demo/reset", adminKey, nil, nil)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset failed: %d %s", resetRec.Code, resetRec.Body.String())
	}
	var resetRes demo.ResetResult
	_ = json.Unmarshal(resetRec.Body.Bytes(), &resetRes)
	if !resetRes.PreservedImmutableRecords || len(resetRes.RevokedAgents) == 0 || resetRes.ClosedServers == 0 {
		t.Fatalf("unexpected reset result: %+v", resetRes)
	}

	// Non-simulator org's agent MUST remain untouched and active.
	afterExt, err := env.db.GetAgentVisible(context.Background(), extAgent.ID, "", true)
	if err != nil || afterExt.Status != "active" {
		t.Fatalf("reset unexpectedly modified non-simulator agent: %+v err=%v", afterExt, err)
	}
	// Immutable audit events & receipts MUST be preserved.
	auditAfter, _ := env.db.ListAuditEvents(context.Background(), "", 200)
	if len(auditAfter) < len(auditBefore) {
		t.Fatalf("reset violated audit immutability: audit %d->%d", len(auditBefore), len(auditAfter))
	}
	for taskID, hashBefore := range receiptsBefore {
		b, err := env.trustSvc.GetReceiptBundle(context.Background(), store.AuthIdentity{Role: store.RoleAdmin}, taskID)
		if err != nil || b.Receipt.ReceiptHash != hashBefore {
			t.Fatalf("reset violated receipt immutability for %s: err=%v hash=%s want=%s", taskID, err, b.Receipt.ReceiptHash, hashBefore)
		}
	}
	// Simulator-owned agents MUST be revoked.
	for _, agID := range resetRes.RevokedAgents {
		ag, gErr := env.db.GetAgentVisible(context.Background(), agID, "", true)
		if gErr != nil || ag.Status != "revoked" {
			t.Fatalf("expected simulator agent %s revoked after reset, got %+v err=%v", agID, ag, gErr)
		}
	}
}

func TestM5ConcurrentAttackRunsRejectedSafely(t *testing.T) {
	env := newDemoTestEnv(t, true)
	_, adminKey := env.bootstrapAdmin(t, "SimRaceAdmin")

	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := env.doJSON(http.MethodPost, "/tm/v1/demo/attacks/impersonation", adminKey, nil, nil)
			codes[idx] = rec.Code
			bodies[idx] = rec.Body.String()
		}(i)
	}
	wg.Wait()

	okCount, busyCount := 0, 0
	for i, code := range codes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			if strings.Contains(bodies[i], "SIMULATOR_BUSY") {
				busyCount++
			}
		}
	}
	// Either one completed and one hit SIMULATOR_BUSY, or both ran sequentially if extremely fast.
	if okCount == 0 || (okCount+busyCount) != 2 {
		t.Fatalf("expected safe mutex serialization (200 + 409 SIMULATOR_BUSY or sequential 200s), got codes=%v bodies=%v", codes, bodies)
	}
}
