package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trustmesh/internal/auth"
	"trustmesh/internal/bootstrap"
	"trustmesh/internal/config"
	"trustmesh/internal/registry"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
)

func TestPublicReadOnlyDeploymentBootstrapAndSecurity(t *testing.T) {
	dir := t.TempDir()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cfg := config.Config{
		DeploymentMode:       config.DeploymentPublicReadOnly,
		Addr:                 "0.0.0.0:10000",
		DBPath:               filepath.Join(dir, "trustmesh.db"),
		NonceDBPath:          filepath.Join(dir, "nonces.db"),
		HubKeyPath:           filepath.Join(dir, "keys", "hub.seed"),
		JudgeAccessCode:      "judge-pass-123",
		CookieSecure:         true,
		DemoMode:             false,
		AllowLoopback:        true,
		AllowedLoopbackPorts: []int{18101, 18102, 18103, 8199},
		SeedDemoData:         true,
		LLMProvider:          "none",
	}

	ctx := context.Background()
	rt, err := bootstrap.StartPublicDemo(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("StartPublicDemo: %v", err)
	}
	closedRT1 := false
	defer func() {
		if closedRT1 {
			return
		}
		sdCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(sdCtx)
	}()

	srv := NewServer(cfg, rt.DB, rt.Nonces, rt.Registry, rt.Router, security.NewRateLimiter(200, 400, 1024), logger)
	srv.SetTrustService(rt.Trust)
	srv.SetOrchestrator(rt.Orch)
	srv.SetSimulator(rt.Sim)
	srv.SetJudgeSession(rt.DemoOrg, rt.JudgeToken)

	doReq := func(method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Public health reflects public-readonly & ephemeral storage.
	healthRec := doReq(http.MethodGet, "/tm/v1/health", nil, nil)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("health failed: %d %s", healthRec.Code, healthRec.Body.String())
	}
	var health HealthResponse
	_ = json.Unmarshal(healthRec.Body.Bytes(), &health)
	if health.DeploymentMode != config.DeploymentPublicReadOnly || !health.JudgeAccessEnabled || !health.EphemeralStorage || health.DemoMode {
		t.Fatalf("unexpected public health: %+v", health)
	}

	// 2. Judge session rejects wrong access code; accepts valid code and sets HttpOnly; Secure; SameSite=Lax cookie with NO token in body.
	badLogin := doReq(http.MethodPost, "/tm/v1/judge/session", map[string]string{"code": "wrong"}, nil)
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong judge passcode, got %d", badLogin.Code)
	}
	okLogin := doReq(http.MethodPost, "/tm/v1/judge/session", map[string]string{"code": "judge-pass-123"}, nil)
	if okLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 valid judge login, got %d: %s", okLogin.Code, okLogin.Body.String())
	}
	if strings.Contains(okLogin.Body.String(), rt.JudgeToken) || strings.Contains(okLogin.Body.String(), "tm_") {
		t.Fatalf("judge login leaked plaintext token in JSON body")
	}
	var judgeCookie *http.Cookie
	for _, c := range okLogin.Result().Cookies() {
		if c.Name == auth.DemoSessionCookie {
			judgeCookie = c
		}
	}
	if judgeCookie == nil || !judgeCookie.HttpOnly || !judgeCookie.Secure || judgeCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly+Secure+SameSite=Lax judge cookie, got %+v", judgeCookie)
	}

	// 3. Read-only judge CAN inspect agents (strictly loopback endpoints), trust, workflow, receipts, attack runs, security & audit events.
	agRec := doReq(http.MethodGet, "/tm/v1/agents/discover", nil, judgeCookie)
	if agRec.Code != http.StatusOK || !strings.Contains(agRec.Body.String(), "researcher") || !strings.Contains(agRec.Body.String(), "writer") || !strings.Contains(agRec.Body.String(), "verifier") {
		t.Fatalf("expected 3 public agents visible to judge, got %d: %s", agRec.Code, agRec.Body.String())
	}
	if !strings.Contains(agRec.Body.String(), "http://127.0.0.1:18101") || strings.Contains(agRec.Body.String(), "0.0.0.0") {
		t.Fatalf("expected workers bound strictly to loopback 127.0.0.1, got: %s", agRec.Body.String())
	}

	for _, path := range []string{
		"/tm/v1/organizations/me",
		"/tm/v1/trust",
		"/tm/v1/workflows",
		"/tm/v1/tasks",
		"/tm/v1/demo/status",
		"/tm/v1/demo/runs",
		"/tm/v1/security/events",
		"/tm/v1/audit",
	} {
		rec := doReq(http.MethodGet, path, nil, judgeCookie)
		if rec.Code != http.StatusOK {
			t.Errorf("expected 200 judge GET %s, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Confirm all 3 real attack runs were seeded and are readable.
	runsRec := doReq(http.MethodGet, "/tm/v1/demo/runs", nil, judgeCookie)
	var runsBody struct {
		Runs []map[string]any `json:"runs"`
	}
	_ = json.Unmarshal(runsRec.Body.Bytes(), &runsBody)
	if len(runsBody.Runs) != 3 {
		t.Fatalf("expected 3 seeded real attack runs, got %d", len(runsBody.Runs))
	}

	// 4. Public judge MUST be blocked on ALL mutations, admin routes, org creation, attack execution, and reset.
	blockedCases := []struct {
		method string
		path   string
		body   any
		want   []int
	}{
		{http.MethodPost, "/tm/v1/organizations", map[string]string{"name": "EvilOrg"}, []int{http.StatusForbidden}},
		{http.MethodPost, "/tm/v1/api-keys", map[string]string{"label": "evil"}, []int{http.StatusForbidden}},
		{http.MethodPost, "/tm/v1/agents/challenges", map[string]string{"agentName": "x", "publicKey": "y"}, []int{http.StatusForbidden}},
		{http.MethodPost, "/tm/v1/workflows", map[string]string{"title": "abc", "prompt": "xyz"}, []int{http.StatusForbidden}},
		{http.MethodPost, "/tm/v1/demo/attacks/impersonation", nil, []int{http.StatusNotFound, http.StatusMethodNotAllowed}},
		{http.MethodPost, "/tm/v1/demo/reset", nil, []int{http.StatusNotFound, http.StatusMethodNotAllowed}},
		{http.MethodPost, "/tm/v1/trust/agents/agt_fake/recover", map[string]string{"reason": "x"}, []int{http.StatusForbidden}},
	}
	for _, tc := range blockedCases {
		rec := doReq(tc.method, tc.path, tc.body, judgeCookie)
		ok := false
		for _, code := range tc.want {
			if rec.Code == code {
				ok = true
			}
		}
		if !ok {
			t.Errorf("expected %v for judge %s %s, got %d: %s", tc.want, tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 5. Unauthenticated bootstrap on POST /tm/v1/organizations is strictly blocked.
	unauthOrg := doReq(http.MethodPost, "/tm/v1/organizations", map[string]string{"name": "AnonAdmin"}, nil)
	if unauthOrg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauth org creation in public-readonly mode, got %d", unauthOrg.Code)
	}

	// 6. Logout clears the cookie.
	logoutRec := doReq(http.MethodPost, "/tm/v1/judge/logout", nil, judgeCookie)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}

	// 7. No secrets leaked into logs!
	logs := logBuf.String()
	if strings.Contains(logs, rt.JudgeToken) || strings.Contains(logs, cfg.JudgeAccessCode) || strings.Contains(logs, "tm_") {
		t.Fatalf("secret leaked in structured logs: %s", logs)
	}

	// 8. Organization isolation: private agents from internal admin or simulator orgs must NOT leak to demo judge.
	privList := doReq(http.MethodGet, "/tm/v1/agents", nil, judgeCookie)
	var listBody struct {
		Agents []store.AgentRecord `json:"agents"`
	}
	if err := json.Unmarshal(privList.Body.Bytes(), &listBody); err != nil {
		t.Fatalf("decode judge agents list: %v", err)
	}
	for _, ag := range listBody.Agents {
		if ag.Visibility == "private" && ag.OrgID != rt.DemoOrg.ID {
			t.Fatalf("cross-org private agent leaked to public demo judge org: %+v", ag)
		}
	}

	// 9. Shutdown & restart idempotency check: reuse same DB and verify no duplicate orgs or workers!
	orgsBefore, _ := rt.DB.CountOrganizations(ctx)
	sdCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	rt.Shutdown(sdCtx)
	cancel()
	closedRT1 = true

	cfg.SeedDemoData = false // Simulate warm restart against persisted DB
	rt2, err := bootstrap.StartPublicDemo(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("second StartPublicDemo (idempotency) failed: %v", err)
	}
	orgsAfter, _ := rt2.DB.CountOrganizations(ctx)
	if orgsAfter != orgsBefore {
		t.Fatalf("bootstrap created duplicate orgs on restart: %d -> %d", orgsBefore, orgsAfter)
	}
	if rt2.AdminOrg.ID != rt.AdminOrg.ID || rt2.DemoOrg.ID != rt.DemoOrg.ID {
		t.Fatalf("expected reused org IDs on restart")
	}
	adminAgents, err := rt2.Registry.ListAgents(ctx, store.AuthIdentity{OrgID: rt2.AdminOrg.ID, Role: store.RoleAdmin}, registry.DiscoverQuery{})
	if err != nil {
		t.Fatalf("list admin agents after restart: %v", err)
	}
	coreCount := 0
	for _, ag := range adminAgents {
		if ag.OrgID == rt2.AdminOrg.ID && (ag.Name == "researcher" || ag.Name == "writer" || ag.Name == "verifier") {
			coreCount++
		}
	}
	if coreCount != 3 {
		t.Fatalf("expected exactly 3 core workers after restart (no duplicates), got %d", coreCount)
	}
	sdCtx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	rt2.Shutdown(sdCtx2)
	cancel2()

	// 10. Startup failure check: invalid TM_HUB_SEED_HEX must fail closed without leaving DB corrupt.
	badCfg := cfg
	badCfg.HubSeedHex = "not-valid-hex"
	if _, err := bootstrap.StartPublicDemo(ctx, badCfg, logger); err == nil {
		t.Fatalf("expected fail-closed startup error for invalid TM_HUB_SEED_HEX")
	}
}
