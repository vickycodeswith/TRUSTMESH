package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/auth"
	"trustmesh/internal/config"
	"trustmesh/internal/crypto"
	"trustmesh/internal/nonce"
	"trustmesh/internal/registry"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
)

type testEnv struct {
	srv    *Server
	db     *store.DB
	nonces *nonce.Store
}

func newTestEnv(t *testing.T, demoMode bool) *testEnv {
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

	cfg := config.Config{
		Addr:                 "127.0.0.1:8080",
		DemoMode:             demoMode,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{8101, 8102, 8103},
	}
	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	rtr := router.NewService(db, reg, validator)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(cfg, db, ns, reg, rtr, security.NewRateLimiter(100, 200, 1024), logger)
	return &testEnv{srv: srv, db: db, nonces: ns}
}

func (e *testEnv) doJSON(method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func canonicalTestCardJSON(name, endpointURL, capID string) json.RawMessage {
	streaming := true
	card := a2a.AgentCard{
		Name:        name,
		Description: "Test agent " + name,
		Version:     "1.0.0",
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: endpointURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion},
		},
		Capabilities:       a2a.AgentCapabilities{Streaming: &streaming},
		DefaultInputModes:  []string{"text/plain", "application/json"},
		DefaultOutputModes: []string{"text/plain", "application/json"},
		Skills: []a2a.AgentSkill{
			{ID: capID, Name: capID, Description: "Test capability", Tags: []string{"evidence", "research"}},
		},
	}
	raw, _ := json.Marshal(card)
	return raw
}

func (e *testEnv) registerSignedAgent(t *testing.T, orgID, apiKey, name, visibility, endpointURL string, capID string) (store.AgentRecord, crypto.KeyPair) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)

	chRec := e.doJSON(http.MethodPost, "/tm/v1/agents/challenges", apiKey, registry.IssueChallengeRequest{
		AgentName: name,
		PublicKey: pubB64,
	}, nil)
	if chRec.Code != http.StatusCreated {
		t.Fatalf("issue challenge failed: %d %s", chRec.Code, chRec.Body.String())
	}
	var ch registry.IssueChallengeResponse
	_ = json.Unmarshal(chRec.Body.Bytes(), &ch)

	card := canonicalTestCardJSON(name, endpointURL, capID)
	cardSig, cardSHA, err := crypto.SignAgentCard(card, kp)
	if err != nil {
		t.Fatalf("SignAgentCard: %v", err)
	}
	popSig, err := crypto.SignPoPChallenge(kp, orgID, name, cardSHA, ch.Nonce)
	if err != nil {
		t.Fatalf("SignPoPChallenge: %v", err)
	}

	regRec := e.doJSON(http.MethodPost, "/tm/v1/agents", apiKey, registry.RegisterAgentRequest{
		Name:           name,
		Description:    "Test " + name,
		Category:       "research",
		Visibility:     visibility,
		PublicKey:      pubB64,
		ChallengeNonce: ch.Nonce,
		PoPSignature:   popSig,
		AgentCard:      card,
		CardSignature:  cardSig,
		Capabilities: []registry.CapabilityInput{
			{ID: capID, Name: capID, Tags: []string{"evidence", "research"}},
		},
		Endpoints: []registry.EndpointInput{
			{URL: endpointURL, ProtocolBinding: "HTTP+JSON", ProtocolVersion: "1.0", IsPrimary: true},
		},
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register agent failed: %d %s", regRec.Code, regRec.Body.String())
	}
	var agent store.AgentRecord
	_ = json.Unmarshal(regRec.Body.Bytes(), &agent)
	return agent, kp
}

func TestHealthEndpoint(t *testing.T) {
	env := newTestEnv(t, true)
	rec := env.doJSON(http.MethodGet, "/tm/v1/health", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers")
	}
	var body HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if body.Status != "ok" || !body.DB.OK || !body.DB.ForeignKeys || !body.NonceDBOK || body.Milestone != "M4" {
		t.Fatalf("unexpected health body: %+v", body)
	}
}

func TestM1IdentityAuthIsolationRotationAndReplay(t *testing.T) {
	env := newTestEnv(t, true)

	// 1. Bootstrap admin org
	adminRec := env.doJSON(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "AdminOrg"}, nil)
	if adminRec.Code != http.StatusCreated {
		t.Fatalf("bootstrap org failed: %d %s", adminRec.Code, adminRec.Body.String())
	}
	var adminResp struct {
		Organization store.Organization `json:"organization"`
		APIKey       string             `json:"apiKey"`
	}
	_ = json.Unmarshal(adminRec.Body.Bytes(), &adminResp)

	// Verify API key is NOT stored in plaintext in SQLite
	keysRec := env.doJSON(http.MethodGet, "/tm/v1/api-keys", adminResp.APIKey, nil, nil)
	if bytes.Contains(keysRec.Body.Bytes(), []byte(adminResp.APIKey)) {
		t.Fatalf("API key plaintext leaked in list endpoint")
	}

	// Reject query parameter authentication
	qRec := env.doJSON(http.MethodGet, "/tm/v1/organizations/me?api_key="+adminResp.APIKey, "", nil, nil)
	if qRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query-string api_key, got %d", qRec.Code)
	}

	// 2. Create Org A (member), Org B (member), and DemoOrg (demo read-only)
	createOrg := func(name, role string) (store.Organization, string) {
		r := env.doJSON(http.MethodPost, "/tm/v1/organizations", adminResp.APIKey, map[string]string{"name": name, "role": role}, nil)
		if r.Code != http.StatusCreated {
			t.Fatalf("create org %s failed: %d %s", name, r.Code, r.Body.String())
		}
		var out struct {
			Organization store.Organization `json:"organization"`
			APIKey       string             `json:"apiKey"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out.Organization, out.APIKey
	}
	orgA, keyA := createOrg("OrgA", "member")
	orgB, keyB := createOrg("OrgB", "member")
	_, keyDemo := createOrg("DemoOrg", "demo")

	// Member cannot create org or mint admin API key
	if r := env.doJSON(http.MethodPost, "/tm/v1/organizations", keyA, map[string]string{"name": "Rogue"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member create org, got %d", r.Code)
	}
	if r := env.doJSON(http.MethodPost, "/tm/v1/api-keys", keyA, map[string]string{"label": "esc", "role": "admin"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member admin key escalation, got %d", r.Code)
	}

	// Demo role is strictly read-only (works on GET via cookie, blocked on POST)
	demoPost := env.doJSON(http.MethodPost, "/tm/v1/agents/challenges", keyDemo, map[string]string{"agentName": "x", "publicKey": "y"}, nil)
	if demoPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 demo write, got %d", demoPost.Code)
	}
	cookieReq := httptest.NewRequest(http.MethodGet, "/tm/v1/agents", nil)
	cookieReq.AddCookie(&http.Cookie{Name: auth.DemoSessionCookie, Value: keyDemo})
	cookieRec := httptest.NewRecorder()
	env.srv.ServeHTTP(cookieRec, cookieReq)
	if cookieRec.Code != http.StatusOK {
		t.Fatalf("expected 200 demo cookie read, got %d: %s", cookieRec.Code, cookieRec.Body.String())
	}

	// Non-demo key rejected when passed as cookie
	nonDemoCookieReq := httptest.NewRequest(http.MethodGet, "/tm/v1/agents", nil)
	nonDemoCookieReq.AddCookie(&http.Cookie{Name: auth.DemoSessionCookie, Value: keyA})
	nonDemoCookieRec := httptest.NewRecorder()
	env.srv.ServeHTTP(nonDemoCookieRec, nonDemoCookieReq)
	if nonDemoCookieRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 non-demo key in cookie, got %d", nonDemoCookieRec.Code)
	}

	// 3. Register public agent in OrgA and private agent in OrgB
	pubAgent, kpA := env.registerSignedAgent(t, orgA.ID, keyA, "researcher", "public", "http://127.0.0.1:8101", "evidence-research")
	privAgent, _ := env.registerSignedAgent(t, orgB.ID, keyB, "secret-agent", "private", "http://127.0.0.1:8102", "evidence-research")

	// Reject SSRF metadata endpoint during registration
	badKP, _ := crypto.GenerateKeyPair()
	badPub, _ := crypto.EncodePublicKey(badKP.PublicKey)
	chBadRec := env.doJSON(http.MethodPost, "/tm/v1/agents/challenges", keyA, registry.IssueChallengeRequest{AgentName: "ssrf-bot", PublicKey: badPub}, nil)
	var chBad registry.IssueChallengeResponse
	_ = json.Unmarshal(chBadRec.Body.Bytes(), &chBad)
	badCard := canonicalTestCardJSON("ssrf-bot", "http://169.254.169.254/latest/meta-data/", "bad")
	badCardSig, badSHA, _ := crypto.SignAgentCard(badCard, badKP)
	badPoP, _ := crypto.SignPoPChallenge(badKP, orgA.ID, "ssrf-bot", badSHA, chBad.Nonce)
	ssrfReg := env.doJSON(http.MethodPost, "/tm/v1/agents", keyA, registry.RegisterAgentRequest{
		Name: "ssrf-bot", PublicKey: badPub, ChallengeNonce: chBad.Nonce, PoPSignature: badPoP,
		AgentCard: badCard, CardSignature: badCardSig,
		Endpoints: []registry.EndpointInput{{URL: "http://169.254.169.254/latest/meta-data/"}},
	}, nil)
	if ssrfReg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF endpoint block, got %d: %s", ssrfReg.Code, ssrfReg.Body.String())
	}

	// 4. Tenant isolation: OrgA cannot see OrgB's private agent on list, discover, detail, card, or heartbeat
	listA := env.doJSON(http.MethodGet, "/tm/v1/agents", keyA, nil, nil)
	if bytes.Contains(listA.Body.Bytes(), []byte(privAgent.ID)) || !bytes.Contains(listA.Body.Bytes(), []byte(pubAgent.ID)) {
		t.Fatalf("tenant isolation failed on list: %s", listA.Body.String())
	}
	discA := env.doJSON(http.MethodGet, "/tm/v1/agents/discover?capability=evidence-research", keyA, nil, nil)
	if bytes.Contains(discA.Body.Bytes(), []byte(privAgent.ID)) || !bytes.Contains(discA.Body.Bytes(), []byte(pubAgent.ID)) {
		t.Fatalf("tenant isolation failed on discover: %s", discA.Body.String())
	}
	if r := env.doJSON(http.MethodGet, "/tm/v1/agents/"+privAgent.ID, keyA, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 private agent detail cross-org, got %d", r.Code)
	}
	if r := env.doJSON(http.MethodGet, "/tm/v1/agents/"+privAgent.ID+"/card", keyA, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 private agent card cross-org, got %d", r.Code)
	}
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+privAgent.ID+"/heartbeat", keyA, map[string]any{}, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 private agent heartbeat cross-org, got %d", r.Code)
	}

	// 5. Valid signed heartbeat succeeds; replayed heartbeat rejected
	hbPath := "/tm/v1/agents/" + pubAgent.ID + "/heartbeat"
	hbBody := map[string]any{"availability": "available", "ttlSeconds": 120}
	hbRaw, _ := json.Marshal(hbBody)
	ts := time.Now().UTC().Format(time.RFC3339)
	hbSig, _ := crypto.SignRequest(kpA, http.MethodPost, hbPath, pubAgent.ID, "", ts, "hb-nonce-1", hbRaw)
	hbHeaders := map[string]string{
		"TM-Agent-Id":  pubAgent.ID,
		"TM-Key-Id":    kpA.KeyID,
		"TM-Timestamp": ts,
		"TM-Nonce":     "hb-nonce-1",
		"TM-Signature": hbSig,
	}
	if r := env.doJSON(http.MethodPost, hbPath, keyA, hbBody, hbHeaders); r.Code != http.StatusOK {
		t.Fatalf("expected 200 signed heartbeat, got %d: %s", r.Code, r.Body.String())
	}
	if r := env.doJSON(http.MethodPost, hbPath, keyA, hbBody, hbHeaders); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 replayed heartbeat, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Dual-signed key rotation: single sig fails; dual sig succeeds; old key then rejected!
	newKP, _ := crypto.GenerateKeyPair()
	newPubB64, _ := crypto.EncodePublicKey(newKP.PublicKey)
	rotTS := time.Now().UTC().Format(time.RFC3339)
	rotCard := canonicalTestCardJSON("researcher", "http://127.0.0.1:8101", "evidence-research")
	rotCardSig, _, _ := crypto.SignAgentCard(rotCard, newKP)
	oldRotSig, _ := crypto.SignKeyRotation(kpA, pubAgent.ID, orgA.ID, kpA.KeyID, newKP.KeyID, newPubB64, rotTS, "rot-nonce-1")
	newRotSig, _ := crypto.SignKeyRotation(newKP, pubAgent.ID, orgA.ID, kpA.KeyID, newKP.KeyID, newPubB64, rotTS, "rot-nonce-1")

	badRot := env.doJSON(http.MethodPost, "/tm/v1/agents/"+pubAgent.ID+"/rotate-key", keyA, registry.RotateKeyRequest{
		NewPublicKey: newPubB64, OldKeyID: kpA.KeyID, Timestamp: rotTS, Nonce: "rot-nonce-1",
		OldSignature: oldRotSig, NewSignature: oldRotSig, AgentCard: rotCard, CardSignature: rotCardSig,
	}, nil)
	if badRot.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 invalid dual signature rotation, got %d", badRot.Code)
	}

	okRot := env.doJSON(http.MethodPost, "/tm/v1/agents/"+pubAgent.ID+"/rotate-key", keyA, registry.RotateKeyRequest{
		NewPublicKey: newPubB64, OldKeyID: kpA.KeyID, Timestamp: rotTS, Nonce: "rot-nonce-1",
		OldSignature: oldRotSig, NewSignature: newRotSig, AgentCard: rotCard, CardSignature: rotCardSig,
	}, nil)
	if okRot.Code != http.StatusOK {
		t.Fatalf("expected 200 dual signature rotation, got %d: %s", okRot.Code, okRot.Body.String())
	}

	// Heartbeat with rotated (old) key must be rejected!
	oldHB2Sig, _ := crypto.SignRequest(kpA, http.MethodPost, hbPath, pubAgent.ID, "", rotTS, "hb-nonce-2", hbRaw)
	oldHB2 := env.doJSON(http.MethodPost, hbPath, keyA, hbBody, map[string]string{
		"TM-Agent-Id": pubAgent.ID, "TM-Key-Id": kpA.KeyID, "TM-Timestamp": rotTS, "TM-Nonce": "hb-nonce-2", "TM-Signature": oldHB2Sig,
	})
	if oldHB2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 heartbeat with rotated key, got %d", oldHB2.Code)
	}

	// Security & audit events recorded (accessible to admin, forbidden to member)
	if r := env.doJSON(http.MethodGet, "/tm/v1/security/events", keyA, nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member reading security events, got %d", r.Code)
	}
	secEv := env.doJSON(http.MethodGet, "/tm/v1/security/events", adminResp.APIKey, nil, nil)
	if secEv.Code != http.StatusOK || !bytes.Contains(secEv.Body.Bytes(), []byte("REPLAY_DETECTED")) || !bytes.Contains(secEv.Body.Bytes(), []byte("SSRF_ENDPOINT_BLOCKED")) {
		t.Fatalf("expected replay & ssrf security events recorded, got %d %s", secEv.Code, secEv.Body.String())
	}
	auditEv := env.doJSON(http.MethodGet, "/tm/v1/audit", adminResp.APIKey, nil, nil)
	if auditEv.Code != http.StatusOK || !bytes.Contains(auditEv.Body.Bytes(), []byte("agent.key_rotate")) {
		t.Fatalf("expected agent.key_rotate audit event recorded, got %d %s", auditEv.Code, auditEv.Body.String())
	}
}

func TestM1APIKeyRevocationBlockAndDelete(t *testing.T) {
	env := newTestEnv(t, true)

	// Bootstrap admin org and create OrgA (member), OrgB (member), DemoOrg (demo).
	adminRec := env.doJSON(http.MethodPost, "/tm/v1/organizations", "", map[string]string{"name": "AdminOrg2"}, nil)
	if adminRec.Code != http.StatusCreated {
		t.Fatalf("bootstrap org failed: %d %s", adminRec.Code, adminRec.Body.String())
	}
	var adminResp struct {
		APIKey string `json:"apiKey"`
	}
	_ = json.Unmarshal(adminRec.Body.Bytes(), &adminResp)

	createOrg := func(name, role string) (store.Organization, string) {
		r := env.doJSON(http.MethodPost, "/tm/v1/organizations", adminResp.APIKey, map[string]string{"name": name, "role": role}, nil)
		if r.Code != http.StatusCreated {
			t.Fatalf("create org %s failed: %d %s", name, r.Code, r.Body.String())
		}
		var out struct {
			Organization store.Organization `json:"organization"`
			APIKey       string             `json:"apiKey"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out.Organization, out.APIKey
	}
	orgA, keyA := createOrg("OrgA2", "member")
	orgB, keyB := createOrg("OrgB2", "member")
	_, keyDemo := createOrg("DemoOrg2", "demo")

	// --- 1. DELETE /tm/v1/api-keys/{id} ---
	mintedRec := env.doJSON(http.MethodPost, "/tm/v1/api-keys", keyA, map[string]string{"label": "temp-worker"}, nil)
	if mintedRec.Code != http.StatusCreated {
		t.Fatalf("mint key failed: %d %s", mintedRec.Code, mintedRec.Body.String())
	}
	var minted struct {
		APIKey    string             `json:"apiKey"`
		KeyRecord store.APIKeyRecord `json:"keyRecord"`
	}
	_ = json.Unmarshal(mintedRec.Body.Bytes(), &minted)

	// Demo role forbidden.
	if r := env.doJSON(http.MethodDelete, "/tm/v1/api-keys/"+minted.KeyRecord.ID, keyDemo, nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 demo revoke api key, got %d", r.Code)
	}
	// Cross-org revoke blocked (404, does not leak or revoke OrgA's key).
	if r := env.doJSON(http.MethodDelete, "/tm/v1/api-keys/"+minted.KeyRecord.ID, keyB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-org revoke api key, got %d", r.Code)
	}
	// Key still works after failed cross-org revoke.
	if r := env.doJSON(http.MethodGet, "/tm/v1/organizations/me", minted.APIKey, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("expected minted key still valid, got %d", r.Code)
	}
	// Owner revokes successfully.
	if r := env.doJSON(http.MethodDelete, "/tm/v1/api-keys/"+minted.KeyRecord.ID, keyA, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 owner revoke api key, got %d: %s", r.Code, r.Body.String())
	}
	// Revoked key can no longer authenticate.
	if r := env.doJSON(http.MethodGet, "/tm/v1/organizations/me", minted.APIKey, nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 using revoked api key, got %d", r.Code)
	}
	// Double-revoke returns 404.
	if r := env.doJSON(http.MethodDelete, "/tm/v1/api-keys/"+minted.KeyRecord.ID, keyA, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 double revoke api key, got %d", r.Code)
	}

	// --- 2. POST /tm/v1/agents/{id}/block ---
	agentA, kpA := env.registerSignedAgent(t, orgA.ID, keyA, "worker-a", "public", "http://127.0.0.1:8101", "analysis")
	agentB, kpB := env.registerSignedAgent(t, orgB.ID, keyB, "worker-b", "private", "http://127.0.0.1:8102", "analysis")

	// Demo role forbidden.
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentA.ID+"/block", keyDemo, registry.BlockAgentRequest{Status: "blocked"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 demo block agent, got %d", r.Code)
	}
	// Invalid status rejected.
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentA.ID+"/block", keyA, registry.BlockAgentRequest{Status: "paused"}, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid block status, got %d", r.Code)
	}
	// Member cannot quarantine (admin only).
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentA.ID+"/block", keyA, registry.BlockAgentRequest{Status: "quarantined"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 member quarantine, got %d", r.Code)
	}
	// Cross-org member cannot block OrgB's private agent (404, no leak).
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentB.ID+"/block", keyA, registry.BlockAgentRequest{Status: "blocked"}, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-org block private agent, got %d", r.Code)
	}
	// Owner blocks agentA; heartbeat & key rotation must subsequently be rejected.
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentA.ID+"/block", keyA, registry.BlockAgentRequest{Status: "blocked", Reason: "manual review"}, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 owner block agent, got %d: %s", r.Code, r.Body.String())
	}
	hbPathA := "/tm/v1/agents/" + agentA.ID + "/heartbeat"
	hbBody := map[string]any{"availability": "available"}
	hbRaw, _ := json.Marshal(hbBody)
	ts := time.Now().UTC().Format(time.RFC3339)
	sigA, _ := crypto.SignRequest(kpA, http.MethodPost, hbPathA, agentA.ID, "", ts, "blk-nonce-1", hbRaw)
	if r := env.doJSON(http.MethodPost, hbPathA, keyA, hbBody, map[string]string{
		"TM-Agent-Id": agentA.ID, "TM-Key-Id": kpA.KeyID, "TM-Timestamp": ts, "TM-Nonce": "blk-nonce-1", "TM-Signature": sigA,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 heartbeat on blocked agent, got %d: %s", r.Code, r.Body.String())
	}
	// Blocked agent disappears from active discovery.
	disc := env.doJSON(http.MethodGet, "/tm/v1/agents/discover?capability=analysis", keyA, nil, nil)
	if bytes.Contains(disc.Body.Bytes(), []byte(agentA.ID)) {
		t.Fatalf("blocked agent should not appear in discover: %s", disc.Body.String())
	}
	// Admin can quarantine agentA.
	if r := env.doJSON(http.MethodPost, "/tm/v1/agents/"+agentA.ID+"/block", adminResp.APIKey, registry.BlockAgentRequest{Status: "quarantined", Reason: "anomaly"}, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 admin quarantine agent, got %d: %s", r.Code, r.Body.String())
	}

	// --- 3. DELETE /tm/v1/agents/{id} ---
	// Demo role forbidden.
	if r := env.doJSON(http.MethodDelete, "/tm/v1/agents/"+agentB.ID, keyDemo, nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 demo delete agent, got %d", r.Code)
	}
	// Cross-org delete blocked (404).
	if r := env.doJSON(http.MethodDelete, "/tm/v1/agents/"+agentB.ID, keyA, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-org delete agent, got %d", r.Code)
	}
	// Owner deletes (revokes agent & keys).
	if r := env.doJSON(http.MethodDelete, "/tm/v1/agents/"+agentB.ID, keyB, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 owner delete agent, got %d: %s", r.Code, r.Body.String())
	}
	// Deleted agent's key is now revoked and rejected on heartbeat.
	hbPathB := "/tm/v1/agents/" + agentB.ID + "/heartbeat"
	sigB, _ := crypto.SignRequest(kpB, http.MethodPost, hbPathB, agentB.ID, "", ts, "del-nonce-1", hbRaw)
	delHB := env.doJSON(http.MethodPost, hbPathB, keyB, hbBody, map[string]string{
		"TM-Agent-Id": agentB.ID, "TM-Key-Id": kpB.KeyID, "TM-Timestamp": ts, "TM-Nonce": "del-nonce-1", "TM-Signature": sigB,
	})
	if delHB.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 heartbeat with revoked key after delete, got %d: %s", delHB.Code, delHB.Body.String())
	}
	// Agent record remains marked revoked (history preserved, not silently deleted).
	getB := env.doJSON(http.MethodGet, "/tm/v1/agents/"+agentB.ID, keyB, nil, nil)
	if getB.Code != http.StatusOK || !bytes.Contains(getB.Body.Bytes(), []byte(`"status":"revoked"`)) {
		t.Fatalf("expected revoked status preserved for owner, got %d %s", getB.Code, getB.Body.String())
	}

	// Verify immutable audit events for all three operations.
	auditEv := env.doJSON(http.MethodGet, "/tm/v1/audit?limit=100", adminResp.APIKey, nil, nil)
	if auditEv.Code != http.StatusOK {
		t.Fatalf("list audit failed: %d", auditEv.Code)
	}
	for _, action := range []string{"api_key.revoke", "agent.status_blocked", "agent.status_quarantined", "agent.status_revoked"} {
		if !bytes.Contains(auditEv.Body.Bytes(), []byte(action)) {
			t.Errorf("expected audit event %q missing from %s", action, auditEv.Body.String())
		}
	}
}
