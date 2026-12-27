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
	"trustmesh/internal/config"
	"trustmesh/internal/crypto"
	"trustmesh/internal/nonce"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
	"trustmesh/internal/verifier"
)

type trustTestAgentHandler struct {
	name string
}

func (h *trustTestAgentHandler) SendMessage(_ context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	text := ""
	if len(req.Message.Parts) > 0 && req.Message.Parts[0].Text != nil {
		text = *req.Message.Parts[0].Text
	}
	taskID := "tsk_" + req.Message.MessageID
	ctxID := "ctx_" + req.Message.MessageID
	meta := map[string]any{}
	if strings.Contains(text, "TAMPER_OUTPUT") {
		meta[a2a.TrustExtensionURI] = map[string]any{"sha256": "000000000000000000000000000000000000000000000000000000000000dead"}
	}
	t := &a2a.Task{
		ID:        taskID,
		ContextID: ctxID,
		Status: a2a.TaskStatus{
			State:     a2a.TaskStateCompleted,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Artifacts: []a2a.Artifact{
			{
				ArtifactID: "art_" + req.Message.MessageID,
				Name:       "output",
				Parts:      []a2a.Part{a2a.TextPart("result: " + text)},
				Metadata:   meta,
			},
		},
		History: []a2a.Message{req.Message},
	}
	return a2a.SendMessageResponse{Task: t}, nil
}

func (h *trustTestAgentHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("not needed")
}

func startTrustTestAgent(t *testing.T, name, capID string) (string, int, a2a.AgentCard) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	baseURL := "http://" + ln.Addr().String()
	streaming := false
	card := a2a.AgentCard{
		Name:        name,
		Description: "Trust integration agent " + name,
		Version:     "1.0.0",
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion},
		},
		Capabilities:       a2a.AgentCapabilities{Streaming: &streaming},
		DefaultInputModes:  []string{"text/plain"},
		DefaultOutputModes: []string{"text/plain"},
		Skills:             []a2a.AgentSkill{{ID: capID, Name: capID, Description: capID, Tags: []string{capID}}},
	}
	a2aSrv, err := a2a.NewAgentServer(card, &trustTestAgentHandler{name: name})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewAgentServer: %v", err)
	}
	httpSrv := &http.Server{Handler: a2aSrv}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close(); _ = ln.Close() })
	return baseURL, port, card
}

func TestM3ReceiptsReviewsSybilQuarantineRecoveryAndConcurrency(t *testing.T) {
	urlA, portA, cardA := startTrustTestAgent(t, "caller-a", "planning")
	urlB, portB, cardB := startTrustTestAgent(t, "worker-b", "analysis")
	urlC, portC, cardC := startTrustTestAgent(t, "evil-c", "analysis")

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
		t.Fatalf("LoadOrCreateHubKeyPair: %v", err)
	}

	cfg := config.Config{
		Addr:                 "127.0.0.1:0",
		DemoMode:             true,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{portA, portB, portC},
		MaxBodyBytes:         4 << 20,
	}
	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	apiSrv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(500, 1000, 1024), logger)
	apiSrv.SetTrustService(trustSvc)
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
		req.Header.Set(a2a.HeaderVersion, a2a.ProtocolVersion)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("hubDo %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// Bootstrap orgs.
	_, admRaw := hubDo(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "TrustAdmin"})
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
	orgA, keyA := mkOrg("OrgA", "member")
	orgB, keyB := mkOrg("OrgB", "member")
	orgC, keyC := mkOrg("OrgC", "member")
	_, keyDemo := mkOrg("DemoOrg", "demo")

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

	agentA, kpA := register(orgA.ID, keyA, "caller-a", urlA, cardA)
	agentA2, kpA2 := register(orgA.ID, keyA, "sameorg-a2", urlA, cardA) // Same org as caller-a for Sybil test.
	agentB, kpB := register(orgB.ID, keyB, "worker-b", urlB, cardB)
	agentC, _ := register(orgC.ID, keyC, "evil-c", urlC, cardC)

	hubPort := hubSrv.Listener.Addr().(*net.TCPAddr).Port
	clientA := a2a.NewClient(security.NewEndpointValidator(true, []int{hubPort}), 5*time.Second).WithBearer(keyA).WithSigner(agentA.ID, kpA)

	// 1. Clean task A -> B auto-issues Hub-signed VERIFIED receipt & updates reputation.
	sendResp, _, code, err := clientA.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "ok1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("clean analysis")}},
	})
	if err != nil || code != http.StatusOK || sendResp.Task == nil {
		t.Fatalf("clean SendMessage failed: code=%d err=%v", code, err)
	}

	rcptResp, rcptRaw := hubDo(http.MethodGet, "/tm/v1/tasks/"+sendResp.Task.ID+"/receipts", keyA, nil)
	if rcptResp.StatusCode != http.StatusOK {
		t.Fatalf("get receipt failed: %d %s", rcptResp.StatusCode, string(rcptRaw))
	}
	var bundle trust.ReceiptBundle
	_ = json.Unmarshal(rcptRaw, &bundle)
	if bundle.Receipt.Verdict != verifier.VerdictVerified {
		t.Fatalf("expected VERIFIED verdict, got %+v", bundle.Receipt)
	}
	if err := trust.VerifyReceiptSignature(hubKP.PublicKey, bundle.Receipt.ReceiptHash, bundle.Receipt.HubSig); err != nil {
		t.Fatalf("hub receipt signature verification failed: %v", err)
	}

	// Cross-org OrgC cannot read OrgA<->OrgB receipt (404).
	if rC, _ := hubDo(http.MethodGet, "/tm/v1/tasks/"+sendResp.Task.ID+"/receipts", keyC, nil); rC.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 cross-org receipt read, got %d", rC.StatusCode)
	}

	// DB immutability triggers block UPDATE/DELETE on execution_receipts, evidence_records, reputation_events.
	if _, err := db.ExecRaw(context.Background(), `UPDATE execution_receipts SET verdict = 'TAMPERED'`); err == nil {
		t.Fatalf("expected execution_receipts UPDATE blocked by trigger")
	}
	if _, err := db.ExecRaw(context.Background(), `DELETE FROM evidence_records`); err == nil {
		t.Fatalf("expected evidence_records DELETE blocked by trigger")
	}
	if _, err := db.ExecRaw(context.Background(), `DELETE FROM reputation_events`); err == nil {
		t.Fatalf("expected reputation_events DELETE blocked by trigger")
	}

	// 2. Test ALL review gates!
	makeReview := func(kp crypto.KeyPair, taskID, rcptID, rcptHash, revID, subjID string, rating float64, nonceStr string) trust.SubmitReviewRequest {
		ts := time.Now().UTC().Format(time.RFC3339)
		sig, _ := trust.SignReview(kp, taskID, rcptID, rcptHash, revID, subjID, rating, "accurate", "solid work", ts, nonceStr)
		return trust.SubmitReviewRequest{
			TaskID: taskID, ReceiptID: rcptID, ReceiptHash: rcptHash,
			ReviewerAgentID: revID, ReviewerKeyID: kp.KeyID, SubjectAgentID: subjID,
			Rating: rating, OutcomeTag: "accurate", Comment: "solid work",
			Timestamp: ts, Nonce: nonceStr, Signature: sig,
		}
	}

	// Self-review blocked (403).
	selfReq := makeReview(kpB, sendResp.Task.ID, bundle.Receipt.ID, bundle.Receipt.ReceiptHash, agentB.ID, agentB.ID, 1.0, "rn-self")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyB, selfReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 self-review, got %d", r.StatusCode)
	}
	// Fabricated receipt blocked (403).
	fabReq := makeReview(kpA, sendResp.Task.ID, "rcpt_fake", "deadbeef", agentA.ID, agentB.ID, 1.0, "rn-fab")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, fabReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 fabricated receipt, got %d", r.StatusCode)
	}
	// Mismatched receipt hash blocked (403).
	badHashReq := makeReview(kpA, sendResp.Task.ID, bundle.Receipt.ID, "0000000000000000000000000000000000000000000000000000000000000000", agentA.ID, agentB.ID, 1.0, "rn-hash")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, badHashReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 mismatched hash, got %d", r.StatusCode)
	}
	// Wrong participant (OrgB trying to review itself via OrgA's task) blocked (403).
	mismatchReq := makeReview(kpB, sendResp.Task.ID, bundle.Receipt.ID, bundle.Receipt.ReceiptHash, agentB.ID, agentA.ID, 1.0, "rn-mis")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyB, mismatchReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 participant mismatch, got %d", r.StatusCode)
	}
	// Invalid signature blocked (401).
	badSigReq := makeReview(kpA, sendResp.Task.ID, bundle.Receipt.ID, bundle.Receipt.ReceiptHash, agentA.ID, agentB.ID, 1.0, "rn-sig")
	badSigReq.Comment = "tampered after signing"
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, badSigReq); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 tampered review signature, got %d", r.StatusCode)
	}
	// Demo role blocked (403).
	okReq := makeReview(kpA, sendResp.Task.ID, bundle.Receipt.ID, bundle.Receipt.ReceiptHash, agentA.ID, agentB.ID, 0.95, "rn-ok")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyDemo, okReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 demo review, got %d", r.StatusCode)
	}
	// Valid cross-org review succeeds (201) — brand-new pair flagged gently (<0.30 risk, NOT quarantined!).
	okRevResp, okRevRaw := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, okReq)
	if okRevResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 valid review, got %d %s", okRevResp.StatusCode, string(okRevRaw))
	}
	var savedRev store.ReviewRecord
	_ = json.Unmarshal(okRevRaw, &savedRev)
	if savedRev.SybilRiskScore >= 0.30 {
		t.Fatalf("new independent pair should NOT be flagged as high Sybil risk, got %+v", savedRev)
	}
	// Replay of exact review nonce blocked (401).
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, okReq); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 replayed review nonce, got %d", r.StatusCode)
	}
	// Duplicate review with new nonce blocked (409).
	dupReq := makeReview(kpA, sendResp.Task.ID, bundle.Receipt.ID, bundle.Receipt.ReceiptHash, agentA.ID, agentB.ID, 1.0, "rn-dup")
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, dupReq); r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 duplicate review, got %d", r.StatusCode)
	}

	// 3. Same-org review is dampened (<=0.10 weight) with same_organization + shared_endpoint flags.
	sameResp, _, _, err := clientA.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentA2.ID, agentA2.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "same1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("internal")}},
	})
	if err != nil || sameResp.Task == nil {
		t.Fatalf("same-org SendMessage failed: %v", err)
	}
	_, sameRcptRaw := hubDo(http.MethodGet, "/tm/v1/tasks/"+sameResp.Task.ID+"/receipts", keyA, nil)
	var sameBundle trust.ReceiptBundle
	_ = json.Unmarshal(sameRcptRaw, &sameBundle)
	sameRevReq := makeReview(kpA, sameResp.Task.ID, sameBundle.Receipt.ID, sameBundle.Receipt.ReceiptHash, agentA.ID, agentA2.ID, 1.0, "rn-same")
	sameRevResp, sameRevRaw := hubDo(http.MethodPost, "/tm/v1/trust/reviews", keyA, sameRevReq)
	if sameRevResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 dampened same-org review, got %d %s", sameRevResp.StatusCode, string(sameRevRaw))
	}
	var sameRev store.ReviewRecord
	_ = json.Unmarshal(sameRevRaw, &sameRev)
	if sameRev.EffectiveWeight > 0.10 || !strings.Contains(sameRev.SybilFlagsJSON, "same_organization") {
		t.Fatalf("expected heavily dampened same-org review with flag, got %+v", sameRev)
	}
	_ = kpA2

	// 4. TAMPER_OUTPUT task -> TAMPERED verdict -> QUARANTINED -> blocked from discover & routing!
	tampResp, _, _, err := clientA.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentC.ID, agentC.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "bad1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("TAMPER_OUTPUT")}},
	})
	if err != nil || tampResp.Task == nil {
		t.Fatalf("TAMPER_OUTPUT SendMessage failed: %v", err)
	}
	_, tampDetailRaw := hubDo(http.MethodGet, "/tm/v1/trust/agents/"+agentC.ID, adm.APIKey, nil)
	var tampDetail trust.AgentTrustDetail
	_ = json.Unmarshal(tampDetailRaw, &tampDetail)
	if tampDetail.Snapshot.TrustState != reputation.StateQuarantined || !tampDetail.RecomputedMatch {
		t.Fatalf("expected QUARANTINED + reproducible snapshot, got %+v", tampDetail)
	}
	// Quarantined agent excluded from discovery and blocked from new tasks (403).
	_, discRaw := hubDo(http.MethodGet, "/tm/v1/agents/discover?capability=analysis", keyA, nil)
	if bytes.Contains(discRaw, []byte(agentC.ID)) {
		t.Fatalf("quarantined agentC leaked in discover: %s", string(discRaw))
	}
	if _, _, blockCode, _ := clientA.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentC.ID, agentC.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "afterq", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("retry")}},
	}); blockCode != http.StatusForbidden {
		t.Fatalf("expected 403 routing to quarantined agentC, got %d", blockCode)
	}

	// Admin recovery lifts operational quarantine while preserving negative history & score.
	if r, _ := hubDo(http.MethodPost, "/tm/v1/trust/agents/"+agentC.ID+"/recover", keyA, map[string]string{"reason": "hack"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 non-admin recovery, got %d", r.StatusCode)
	}
	recResp, recRaw := hubDo(http.MethodPost, "/tm/v1/trust/agents/"+agentC.ID+"/recover", adm.APIKey, map[string]string{"reason": "remediated under supervision"})
	if recResp.StatusCode != http.StatusOK || !bytes.Contains(recRaw, []byte(`"recovered":true`)) {
		t.Fatalf("expected 200 admin recovery, got %d %s", recResp.StatusCode, string(recRaw))
	}

	// Verify exact recovery invariants:
	// 1. Operational status is now active.
	agCRecResp, agCRecRaw := hubDo(http.MethodGet, "/tm/v1/agents/"+agentC.ID, keyA, nil)
	if agCRecResp.StatusCode != http.StatusOK || !bytes.Contains(agCRecRaw, []byte(`"status":"active"`)) {
		t.Fatalf("expected operational status active after recovery, got %d %s", agCRecResp.StatusCode, string(agCRecRaw))
	}
	// 2. Reputation trust state REMAINS QUARANTINED and recomputes deterministically.
	_, postRecDetailRaw := hubDo(http.MethodGet, "/tm/v1/trust/agents/"+agentC.ID, adm.APIKey, nil)
	var postRecDetail trust.AgentTrustDetail
	_ = json.Unmarshal(postRecDetailRaw, &postRecDetail)
	if postRecDetail.Snapshot.TrustState != reputation.StateQuarantined || !postRecDetail.RecomputedMatch {
		t.Fatalf("expected trustState to REMAIN QUARANTINED with recomputedMatch=true after recovery, got %+v", postRecDetail)
	}
	// 3. Receipt signature and immutable TAMPERED evidence remain intact.
	tampRcptResp, tampRcptRaw := hubDo(http.MethodGet, "/tm/v1/tasks/"+tampResp.Task.ID+"/receipts", adm.APIKey, nil)
	if tampRcptResp.StatusCode != http.StatusOK {
		t.Fatalf("expected tampered receipt intact, got %d %s", tampRcptResp.StatusCode, string(tampRcptRaw))
	}
	var tampBundle trust.ReceiptBundle
	_ = json.Unmarshal(tampRcptRaw, &tampBundle)
	if tampBundle.Receipt.Verdict != verifier.VerdictTampered || len(tampBundle.Evidence) == 0 {
		t.Fatalf("expected TAMPERED receipt & evidence intact, got %+v", tampBundle)
	}
	if err := trust.VerifyReceiptSignature(hubKP.PublicKey, tampBundle.Receipt.ReceiptHash, tampBundle.Receipt.HubSig); err != nil {
		t.Fatalf("tampered receipt Hub signature invalid after recovery: %v", err)
	}
	// 4. Discovery STILL excludes agentC despite operational status=active.
	_, discAfterRaw := hubDo(http.MethodGet, "/tm/v1/agents/discover?capability=analysis", keyA, nil)
	if bytes.Contains(discAfterRaw, []byte(agentC.ID)) {
		t.Fatalf("trust-quarantined agentC leaked in discover after operational recovery: %s", string(discAfterRaw))
	}
	// 5. A2A routing (HTTP+JSON SendMessage, streaming, and JSON-RPC) STILL rejects agentC (403 TARGET_AGENT_QUARANTINED).
	_, afterRecBody, afterRecCode, _ := clientA.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentC.ID, agentC.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "afterrec", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("bypass attempt")}},
	})
	if afterRecCode != http.StatusForbidden || !bytes.Contains(afterRecBody, []byte("TARGET_AGENT_QUARANTINED")) {
		t.Fatalf("expected 403 TARGET_AGENT_QUARANTINED on SendMessage after recovery, got %d %s", afterRecCode, string(afterRecBody))
	}
	streamAfterCode, _ := clientA.SendStreamingMessage(context.Background(), hubSrv.URL+"/a2a/"+agentC.ID, agentC.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "afterrec-s", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("stream bypass")}},
	}, func(a2a.StreamResponse) error { return nil })
	if streamAfterCode != http.StatusForbidden {
		t.Fatalf("expected 403 on streaming SendStreamingMessage after recovery, got %d", streamAfterCode)
	}
	rpcAfter, _, _, _ := clientA.CallJSONRPC(context.Background(), hubSrv.URL+"/a2a/"+agentC.ID, agentC.ID, "", a2a.MethodSendMessage, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "afterrec-r", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("jsonrpc bypass")}},
	})
	if rpcAfter.Error == nil || !strings.Contains(rpcAfter.Error.Message, "QUARANTINED") {
		t.Fatalf("expected JSON-RPC error blocking quarantined target after recovery, got %+v", rpcAfter)
	}

	// 5. Reproducibility endpoint & trust overview.
	recompResp, recompRaw := hubDo(http.MethodGet, "/tm/v1/trust/agents/"+agentB.ID+"/recompute", keyA, nil)
	if recompResp.StatusCode != http.StatusOK || !bytes.Contains(recompRaw, []byte(`"recomputedMatch":true`)) {
		t.Fatalf("expected reproducible recompute match, got %d %s", recompResp.StatusCode, string(recompRaw))
	}

	// 6. Concurrent reputation recomputes are race-free & deterministic.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := trustSvc.RecomputeAndPersist(context.Background(), agentB.ID, "recompute", nil, nil, "concurrency check"); err != nil {
				t.Errorf("concurrent recompute failed: %v", err)
			}
		}()
	}
	wg.Wait()

	// Security events must include tamper and fake-review rejections.
	_, secRaw := hubDo(http.MethodGet, "/tm/v1/security/events?limit=100", adm.APIKey, nil)
	for _, codeStr := range []string{"VERIFICATION_TAMPERED", "TARGET_AGENT_QUARANTINED", "SELF_REVIEW_FORBIDDEN", "FABRICATED_RECEIPT", "DUPLICATE_REVIEW", "REVIEW_REPLAY"} {
		if !bytes.Contains(secRaw, []byte(codeStr)) {
			t.Errorf("expected security event %q missing from %s", codeStr, string(secRaw))
		}
	}
}
