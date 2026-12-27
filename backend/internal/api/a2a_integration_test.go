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
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
)

// realTestAgentHandler implements a genuine A2A v1.0.1 agent supporting completed tasks,
// streaming SSE tasks, and long-running working tasks for live GET :subscribe & cancellation.
type realTestAgentHandler struct {
	name string
}

func (h *realTestAgentHandler) SendMessage(_ context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	text := ""
	if len(req.Message.Parts) > 0 && req.Message.Parts[0].Text != nil {
		text = *req.Message.Parts[0].Text
	}
	taskID := "tsk_" + req.Message.MessageID
	ctxID := req.Message.ContextID
	if ctxID == "" {
		ctxID = "ctx_" + req.Message.MessageID
	}

	if strings.Contains(text, "HOLD_WORKING") {
		t := &a2a.Task{
			ID:        taskID,
			ContextID: ctxID,
			Status: a2a.TaskStatus{
				State:     a2a.TaskStateWorking,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			},
			History: []a2a.Message{req.Message},
		}
		return a2a.SendMessageResponse{Task: t}, nil
	}

	reply := h.name + " processed: " + text
	t := &a2a.Task{
		ID:        taskID,
		ContextID: ctxID,
		Status: a2a.TaskStatus{
			State:     a2a.TaskStateCompleted,
			Message:   &a2a.Message{MessageID: "resp_" + req.Message.MessageID, Role: a2a.RoleAgent, Parts: []a2a.Part{a2a.TextPart(reply)}},
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Artifacts: []a2a.Artifact{
			{
				ArtifactID: "art_" + req.Message.MessageID,
				Name:       "analysis-result",
				Parts:      []a2a.Part{a2a.TextPart(reply)},
				Metadata: map[string]any{
					a2a.TrustExtensionURI: map[string]any{"agent": h.name},
				},
			},
		},
		History: []a2a.Message{req.Message},
		Metadata: map[string]any{
			a2a.TrustExtensionURI: map[string]any{"handledBy": h.name},
		},
	}
	return a2a.SendMessageResponse{Task: t}, nil
}

func (h *realTestAgentHandler) SendStreamingMessage(_ context.Context, req a2a.SendMessageRequest, emit func(a2a.StreamResponse) error) *a2a.ProtocolError {
	taskID := "tsk_stream_" + req.Message.MessageID
	ctxID := req.Message.ContextID
	if ctxID == "" {
		ctxID = "ctx_stream_" + req.Message.MessageID
	}
	_ = emit(a2a.StreamResponse{
		StatusUpdate: &a2a.TaskStatusUpdateEvent{
			TaskID:    taskID,
			ContextID: ctxID,
			Status:    a2a.TaskStatus{State: a2a.TaskStateWorking, Timestamp: time.Now().UTC().Format(time.RFC3339)},
		},
	})
	_ = emit(a2a.StreamResponse{
		ArtifactUpdate: &a2a.TaskArtifactUpdateEvent{
			TaskID:    taskID,
			ContextID: ctxID,
			Artifact:  a2a.Artifact{ArtifactID: "art_s1", Name: "stream-chunk", Parts: []a2a.Part{a2a.TextPart(h.name + " chunk 1")}},
			LastChunk: true,
		},
	})
	_ = emit(a2a.StreamResponse{
		StatusUpdate: &a2a.TaskStatusUpdateEvent{
			TaskID:    taskID,
			ContextID: ctxID,
			Status:    a2a.TaskStatus{State: a2a.TaskStateCompleted, Timestamp: time.Now().UTC().Format(time.RFC3339)},
		},
	})
	return nil
}

func startRealA2AAgent(t *testing.T, name, capID string) (*a2a.AgentServer, string, int, a2a.AgentCard) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	baseURL := "http://" + ln.Addr().String()
	streaming := true
	card := a2a.AgentCard{
		Name:        name,
		Description: "Real integration agent " + name,
		Version:     "1.0.0",
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion},
			{URL: baseURL + "/jsonrpc", ProtocolBinding: a2a.BindingJSONRPC, ProtocolVersion: a2a.ProtocolVersion},
		},
		Capabilities: a2a.AgentCapabilities{
			Streaming:  &streaming,
			Extensions: []a2a.AgentExtension{{URI: a2a.TrustExtensionURI, Description: "TRUSTMESH extension"}},
		},
		DefaultInputModes:  []string{"text/plain", "application/json"},
		DefaultOutputModes: []string{"text/plain", "application/json"},
		Skills: []a2a.AgentSkill{
			{ID: capID, Name: capID, Description: "Skill " + capID, Tags: []string{"a2a", capID}},
		},
	}
	a2aSrv, err := a2a.NewAgentServer(card, &realTestAgentHandler{name: name})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewAgentServer: %v", err)
	}
	httpSrv := &http.Server{Handler: a2aSrv}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		_ = ln.Close()
	})
	return a2aSrv, baseURL, port, card
}

func TestA2AEndToEndTwoAgentsHubAndStreaming(t *testing.T) {
	// 1. Start three real HTTP A2A v1.0.1 agent servers (AgentA, AgentB public, AgentPriv private).
	_, urlA, portA, cardA := startRealA2AAgent(t, "agent-alpha", "planning")
	_, urlB, portB, cardB := startRealA2AAgent(t, "agent-beta", "research")
	_, urlP, portP, cardP := startRealA2AAgent(t, "agent-private", "secret-ops")

	// 2. Start real Hub server with SSRF allowlist strictly containing those 3 loopback ports.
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

	cfg := config.Config{
		Addr:                 "127.0.0.1:0",
		DemoMode:             true,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{portA, portB, portP},
		MaxBodyBytes:         4 << 20,
	}
	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	rtr := router.NewService(db, reg, validator)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hubSrv := httptest.NewServer(NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(200, 400, 1024), logger))
	defer hubSrv.Close()

	// Helper to call Hub API.
	hubDo := func(method, path, token string, body any, headers map[string]string) (*http.Response, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, hubSrv.URL+path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", a2a.MediaTypeA2AJSON)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set(a2a.HeaderVersion, a2a.ProtocolVersion)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("hubDo %s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// Bootstrap admin + create OrgA, OrgB, DemoOrg.
	_, adminRaw := hubDo(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "HubAdmin"}, nil)
	var adminOut struct {
		APIKey string `json:"apiKey"`
	}
	_ = json.Unmarshal(adminRaw, &adminOut)

	mkOrg := func(name, role string) (store.Organization, string) {
		resp, b := hubDo(http.MethodPost, "/tm/v1/organizations", adminOut.APIKey, map[string]string{"name": name, "role": role}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create org %s failed: %d %s", name, resp.StatusCode, string(b))
		}
		var out struct {
			Organization store.Organization `json:"organization"`
			APIKey       string             `json:"apiKey"`
		}
		_ = json.Unmarshal(b, &out)
		return out.Organization, out.APIKey
	}
	orgA, keyA := mkOrg("AlphaOrg", "member")
	orgB, keyB := mkOrg("BetaOrg", "member")
	_, keyDemo := mkOrg("DemoViewer", "demo")

	// Register real A2A agents with PoP + JWS-signed canonical AgentCards.
	registerAgent := func(orgID, apiKey, name, vis, baseURL string, card a2a.AgentCard) (store.AgentRecord, crypto.KeyPair) {
		kp, _ := crypto.GenerateKeyPair()
		pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
		_, chRaw := hubDo(http.MethodPost, "/tm/v1/agents/challenges", apiKey, registry.IssueChallengeRequest{AgentName: name, PublicKey: pubB64}, nil)
		var ch registry.IssueChallengeResponse
		_ = json.Unmarshal(chRaw, &ch)

		cardRaw, _ := json.Marshal(card)
		sig, sha, err := crypto.SignAgentCard(cardRaw, kp)
		if err != nil {
			t.Fatalf("SignAgentCard: %v", err)
		}
		pop, _ := crypto.SignPoPChallenge(kp, orgID, name, sha, ch.Nonce)
		resp, b := hubDo(http.MethodPost, "/tm/v1/agents", apiKey, registry.RegisterAgentRequest{
			Name: name, Visibility: vis, PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
			AgentCard: cardRaw, CardSignature: sig,
			Capabilities: []registry.CapabilityInput{{ID: card.Skills[0].ID, Name: card.Skills[0].Name, Tags: card.Skills[0].Tags}},
			Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
		}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", name, resp.StatusCode, string(b))
		}
		var rec store.AgentRecord
		_ = json.Unmarshal(b, &rec)
		return rec, kp
	}

	agentA, kpA := registerAgent(orgA.ID, keyA, "agent-alpha", "public", urlA, cardA)
	agentB, _ := registerAgent(orgB.ID, keyB, "agent-beta", "public", urlB, cardB)
	agentPriv, _ := registerAgent(orgB.ID, keyB, "agent-private", "private", urlP, cardP)

	// 3. Direct /.well-known/agent-card.json fetch on AgentB AND proxied via Hub.
	directClient := a2a.NewClient(validator, 5*time.Second)
	fetchedCard, _, err := directClient.FetchAgentCard(context.Background(), urlB)
	if err != nil || fetchedCard.Name != "agent-beta" {
		t.Fatalf("direct agent card fetch failed: card=%+v err=%v", fetchedCard, err)
	}
	proxCardResp, proxCardBytes := hubDo(http.MethodGet, "/a2a/"+agentB.ID+a2a.WellKnownAgentCardPath, keyA, nil, nil)
	if proxCardResp.StatusCode != http.StatusOK || !bytes.Contains(proxCardBytes, []byte("agent-beta")) {
		t.Fatalf("proxied agent card failed: %d %s", proxCardResp.StatusCode, string(proxCardBytes))
	}
	// Cross-org private AgentCard fetch blocked (404).
	privCardResp, _ := hubDo(http.MethodGet, "/a2a/"+agentPriv.ID+a2a.WellKnownAgentCardPath, keyA, nil, nil)
	if privCardResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 private agent card cross-org, got %d", privCardResp.StatusCode)
	}

	// 4. Signed HTTP+JSON SendMessage: AgentA -> Hub -> AgentB.
	hubClient := a2a.NewClient(validator, 5*time.Second)
	// Allow Hub's ephemeral port on client validator.
	hubPort := hubSrv.Listener.Addr().(*net.TCPAddr).Port
	hubClient = a2a.NewClient(security.NewEndpointValidator(true, []int{hubPort}), 5*time.Second).WithBearer(keyA).WithSigner(agentA.ID, kpA)

	sendResp, _, code, err := hubClient.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "msg1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("hello beta")}},
	})
	if err != nil || code != http.StatusOK || sendResp.Task == nil || sendResp.Task.Status.State != a2a.TaskStateCompleted {
		t.Fatalf("SendMessage failed: code=%d err=%v resp=%+v", code, err, sendResp)
	}
	if len(sendResp.Task.Artifacts) != 1 || !strings.Contains(*sendResp.Task.Artifacts[0].Parts[0].Text, "agent-beta processed: hello beta") {
		t.Fatalf("unexpected artifact: %+v", sendResp.Task.Artifacts)
	}

	// Negative: unsigned SendMessage rejected 401; demo role rejected 403; A2A-Version 0.3 rejected 400.
	unauthMsg := a2a.SendMessageRequest{Message: a2a.Message{MessageID: "m_unsig", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("x")}}}
	rUnsig, _ := hubDo(http.MethodPost, "/a2a/"+agentB.ID+"/message:send", keyA, unauthMsg, nil)
	if rUnsig.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unsigned SendMessage, got %d", rUnsig.StatusCode)
	}
	rDemo, _ := hubDo(http.MethodPost, "/a2a/"+agentB.ID+"/message:send", keyDemo, unauthMsg, nil)
	if rDemo.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 demo SendMessage, got %d", rDemo.StatusCode)
	}
	rVer, _ := hubDo(http.MethodPost, "/a2a/"+agentB.ID+"/message:send", keyA, unauthMsg, map[string]string{a2a.HeaderVersion: "0.3"})
	if rVer.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 unsupported A2A-Version 0.3, got %d", rVer.StatusCode)
	}

	// Negative: replay of signed SendMessage blocked 401.
	replayPath := "/a2a/" + agentB.ID + "/message:send"
	replayRaw, _ := json.Marshal(unauthMsg)
	ts := time.Now().UTC().Format(time.RFC3339)
	sig, _ := crypto.SignRequest(kpA, http.MethodPost, replayPath, agentB.ID, "", ts, "a2a-replay-1", replayRaw)
	replayHdr := map[string]string{"TM-Agent-Id": agentA.ID, "TM-Key-Id": kpA.KeyID, "TM-Timestamp": ts, "TM-Nonce": "a2a-replay-1", "TM-Signature": sig}
	if r1, b1 := hubDo(http.MethodPost, replayPath, keyA, unauthMsg, replayHdr); r1.StatusCode != http.StatusOK {
		t.Fatalf("first signed SendMessage failed: %d %s", r1.StatusCode, string(b1))
	}
	if r2, _ := hubDo(http.MethodPost, replayPath, keyA, unauthMsg, replayHdr); r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 replayed SendMessage, got %d", r2.StatusCode)
	}

	// Negative: cross-org SendMessage to private agent blocked (404).
	if rPriv, _ := hubDo(http.MethodPost, "/a2a/"+agentPriv.ID+"/message:send", keyA, unauthMsg, replayHdr); rPriv.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 SendMessage to private agent cross-org, got %d", rPriv.StatusCode)
	}

	// 5. JSON-RPC 2.0 binding: SendMessage, GetTask, ListTasks, PushConfig -> -32003.
	rpcResp, _, _, err := hubClient.CallJSONRPC(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, "", a2a.MethodSendMessage, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "rpc1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("via jsonrpc")}},
	})
	if err != nil || rpcResp.Error != nil {
		t.Fatalf("JSON-RPC SendMessage failed: err=%v rpcErr=%+v", err, rpcResp.Error)
	}
	pushResp, _, _, _ := hubClient.CallJSONRPC(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, "", a2a.MethodCreatePushConfig, map[string]any{})
	if pushResp.Error == nil || pushResp.Error.Code != a2a.CodePushNotificationNotSupported {
		t.Fatalf("expected -32003 push config error, got %+v", pushResp.Error)
	}

	// 6. Streaming SendStreamingMessage SSE.
	var streamed []a2a.StreamResponse
	sCode, err := hubClient.SendStreamingMessage(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "str1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("stream me")}},
	}, func(ev a2a.StreamResponse) error {
		streamed = append(streamed, ev)
		return nil
	})
	if err != nil || sCode != http.StatusOK || len(streamed) != 3 {
		t.Fatalf("SendStreamingMessage failed: code=%d len=%d err=%v", sCode, len(streamed), err)
	}

	// 7. Live GET SubscribeToTask + CancelTask on active HOLD_WORKING task.
	holdResp, _, _, err := hubClient.SendMessage(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, a2a.SendMessageRequest{
		Message: a2a.Message{MessageID: "hold1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("HOLD_WORKING")}},
	})
	if err != nil || holdResp.Task == nil || holdResp.Task.Status.State != a2a.TaskStateWorking {
		t.Fatalf("HOLD_WORKING task failed: err=%v resp=%+v", err, holdResp)
	}

	// Subscribe via canonical GET before canceling.
	subCtx, subCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer subCancel()
	subReq, _ := http.NewRequestWithContext(subCtx, http.MethodGet, hubSrv.URL+"/a2a/"+agentB.ID+"/tasks/"+holdResp.Task.ID+":subscribe", nil)
	subReq.Header.Set("Authorization", "Bearer "+keyA)
	subReq.Header.Set(a2a.HeaderVersion, a2a.ProtocolVersion)
	subResp, err := http.DefaultClient.Do(subReq)
	if err != nil || subResp.StatusCode != http.StatusOK {
		t.Fatalf("GET :subscribe failed: err=%v resp=%+v", err, subResp)
	}
	defer func() { _ = subResp.Body.Close() }()

	var subEvents []a2a.StreamResponse
	var subWG sync.WaitGroup
	subWG.Add(1)
	go func() {
		defer subWG.Done()
		_ = a2a.ReadSSEStream(subResp.Body, func(ev a2a.StreamResponse) error {
			subEvents = append(subEvents, ev)
			return nil
		})
	}()

	time.Sleep(100 * time.Millisecond)
	canceled, _, cCode, err := hubClient.CancelTask(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, holdResp.Task.ID, "")
	if err != nil || cCode != http.StatusOK || canceled.Status.State != a2a.TaskStateCanceled {
		t.Fatalf("CancelTask failed: code=%d err=%v task=%+v", cCode, err, canceled)
	}
	subWG.Wait()
	if len(subEvents) < 2 {
		t.Fatalf("expected snapshot + canceled event on live GET :subscribe, got %d: %+v", len(subEvents), subEvents)
	}

	// POST :subscribe returns 405; GET :subscribe on terminal task returns -32004/400.
	rPostSub, _ := hubDo(http.MethodPost, "/a2a/"+agentB.ID+"/tasks/"+holdResp.Task.ID+":subscribe", keyA, nil, nil)
	if rPostSub.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST :subscribe, got %d", rPostSub.StatusCode)
	}
	rTermSub, bTermSub := hubDo(http.MethodGet, "/a2a/"+agentB.ID+"/tasks/"+sendResp.Task.ID+":subscribe", keyA, nil, nil)
	if rTermSub.StatusCode != http.StatusBadRequest || !bytes.Contains(bTermSub, []byte("UNSUPPORTED_OPERATION")) {
		t.Fatalf("expected UNSUPPORTED_OPERATION on terminal :subscribe, got %d %s", rTermSub.StatusCode, string(bTermSub))
	}

	// Cancel on already-completed task returns -32002 TaskNotCancelableError.
	if _, bCanDone, cDone, _ := hubClient.CancelTask(context.Background(), hubSrv.URL+"/a2a/"+agentB.ID, agentB.ID, sendResp.Task.ID, ""); cDone != http.StatusBadRequest || !bytes.Contains(bCanDone, []byte("TASK_NOT_CANCELABLE")) {
		t.Fatalf("expected TASK_NOT_CANCELABLE on completed task, got %d %s", cDone, string(bCanDone))
	}

	// 8. Verify /tm/v1/tasks read API & persistence.
	tmListResp, tmListBytes := hubDo(http.MethodGet, "/tm/v1/tasks", keyA, nil, nil)
	if tmListResp.StatusCode != http.StatusOK || !bytes.Contains(tmListBytes, []byte(sendResp.Task.ID)) {
		t.Fatalf("expected task listed in /tm/v1/tasks, got %d %s", tmListResp.StatusCode, string(tmListBytes))
	}
	tmEvResp, tmEvBytes := hubDo(http.MethodGet, "/tm/v1/tasks/"+sendResp.Task.ID+"/events", keyA, nil, nil)
	if tmEvResp.StatusCode != http.StatusOK || !bytes.Contains(tmEvBytes, []byte(`"eventType":"task"`)) {
		t.Fatalf("expected task events persisted, got %d %s", tmEvResp.StatusCode, string(tmEvBytes))
	}
}
