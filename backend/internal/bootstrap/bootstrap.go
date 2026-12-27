package bootstrap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/agents"
	"trustmesh/internal/auth"
	"trustmesh/internal/config"
	"trustmesh/internal/crypto"
	"trustmesh/internal/demo"
	"trustmesh/internal/nonce"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/registry"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

const (
	InternalAdminOrgName = "trustmesh-internal-admin"
	PublicDemoOrgName    = "trustmesh-public-demo"
)

type workerHandle struct {
	name    string
	addr    string
	httpSrv *http.Server
	ln      net.Listener
	kp      crypto.KeyPair
}

// Runtime holds all initialized TRUSTMESH production components for graceful shutdown.
type Runtime struct {
	DB       *store.DB
	Nonces   *nonce.Store
	Registry *registry.Service
	Trust    *trust.Service
	Router   *router.Service
	Orch     *orchestrator.Service
	Sim      *demo.Simulator
	HubKP    crypto.KeyPair

	AdminOrg   store.Organization
	DemoOrg    store.Organization
	JudgeToken string // Kept strictly in memory for HttpOnly cookie minting; never logged/serialized.

	workers []*workerHandle
	logger  *slog.Logger
}

// Shutdown cleanly closes workers, simulator servers, orchestrator goroutines, keys, and SQLite DBs.
func (rt *Runtime) Shutdown(ctx context.Context) {
	if rt.Sim != nil {
		rt.Sim.Shutdown()
	}
	for _, w := range rt.workers {
		_ = w.httpSrv.Shutdown(ctx)
		_ = w.ln.Close()
		w.kp.Zero()
	}
	if rt.Orch != nil {
		rt.Orch.Wait()
	}
	rt.HubKP.Zero()
	if rt.Nonces != nil {
		_ = rt.Nonces.Close()
	}
	if rt.DB != nil {
		_ = rt.DB.Close()
	}
}

// LoadHubKeyPair loads the Hub Ed25519 signing identity from TM_HUB_SEED_HEX (preferred on ephemeral hosts)
// or falls back to a dedicated production seed file (separate from local keys).
func LoadHubKeyPair(cfg config.Config) (crypto.KeyPair, error) {
	if cfg.HubSeedHex != "" {
		seed, err := hex.DecodeString(cfg.HubSeedHex)
		if err != nil || len(seed) != 32 {
			return crypto.KeyPair{}, errors.New("TM_HUB_SEED_HEX must be valid 64-char hex encoding of 32 bytes")
		}
		return crypto.FromSeed(seed)
	}
	return trust.LoadOrCreateHubKeyPair(cfg.HubKeyPath)
}

// StartPublicDemo runs the idempotent 8-step production startup sequence:
//  1. Open trustmesh.db & nonces.db (WAL, FK ON, aliasing guards).
//  2. Load dedicated Hub Ed25519 identity.
//  3. Idempotently create or recover internal-admin and public-demo organizations (no plaintext logs).
//  4. Start researcher (:8101), writer (:8102), verifier (:8103) strictly bound to 127.0.0.1.
//  5. Register all 3 workers idempotently and confirm active discovery.
//  6. Optionally seed ONE real 3-agent workflow (inside public-demo org) and 3 real attack runs
//     (via internal simulator, closing ephemeral attack sockets afterwards to save free-tier RAM).
func StartPublicDemo(ctx context.Context, cfg config.Config, logger *slog.Logger) (*Runtime, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	rt := &Runtime{logger: logger}
	cleanupOnErr := func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rt.Shutdown(sdCtx)
	}

	db, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}
	rt.DB = db

	ns, err := nonce.Open(ctx, cfg.NonceDBPath, cfg.DBPath)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("open nonce db: %w", err)
	}
	rt.Nonces = ns

	hubKP, err := LoadHubKeyPair(cfg)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("load hub keypair: %w", err)
	}
	rt.HubKP = hubKP

	validator := security.NewEndpointValidator(true, cfg.AllowedLoopbackPorts)
	reg := registry.NewService(db, ns, validator)
	trustSvc := trust.NewService(db, ns, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)
	orch := orchestrator.NewService(ctx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(filepath.Dir(cfg.HubKeyPath))
	// Internal simulator is enabled strictly inside Go for startup showcase seeding;
	// public HTTP mutation routes (POST /attacks/*, POST /reset) are NEVER mounted in public-readonly mode.
	sim := demo.NewSimulator(true, db, reg, rtr, trustSvc, orch, validator, hubKP)

	rt.Registry = reg
	rt.Trust = trustSvc
	rt.Router = rtr
	rt.Orch = orch
	rt.Sim = sim

	adminOrg, adminID, err := ensureOrgWithFreshKey(ctx, db, InternalAdminOrgName, store.RoleAdmin, "bootstrap-internal-admin")
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("ensure internal admin org: %w", err)
	}
	rt.AdminOrg = adminOrg

	demoOrg, judgePlaintext, judgeKeyID, err := ensureDemoOrgAndJudgeKey(ctx, db, PublicDemoOrgName)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("ensure public demo org: %w", err)
	}
	rt.DemoOrg = demoOrg
	rt.JudgeToken = judgePlaintext
	_ = judgeKeyID

	if err := rt.startLoopbackWorkers(ctx, cfg, adminID); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("start loopback workers: %w", err)
	}

	if err := rt.verifyWorkersActive(ctx, adminID); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("verify workers active: %w", err)
	}

	if cfg.SeedDemoData {
		if err := rt.seedShowcaseData(ctx, adminID, demoOrg); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("seed showcase data: %w", err)
		}
	}

	logger.Info(
		"trustmesh public-readonly runtime initialized",
		"deploymentMode", cfg.DeploymentMode,
		"hubKeyId", hubKP.KeyID,
		"workers", len(rt.workers),
		"seeded", cfg.SeedDemoData,
		"ephemeralStorage", true,
	)
	return rt, nil
}

func ensureOrgWithFreshKey(ctx context.Context, db *store.DB, name, role, label string) (store.Organization, store.AuthIdentity, error) {
	org, err := db.GetOrganizationByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		orgHex, err := crypto.RandomTokenHex(10)
		if err != nil {
			return store.Organization{}, store.AuthIdentity{}, err
		}
		org = store.Organization{
			ID:        "org_" + orgHex,
			Name:      name,
			Role:      role,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		gen, err := auth.GenerateAPIKey(org.ID, label, role)
		if err != nil {
			return store.Organization{}, store.AuthIdentity{}, err
		}
		if err := db.CreateOrganizationWithKey(ctx, org, gen.Record); err != nil {
			return store.Organization{}, store.AuthIdentity{}, err
		}
		return org, store.AuthIdentity{OrgID: org.ID, OrgName: org.Name, Role: role, KeyID: gen.Record.ID}, nil
	}
	if err != nil {
		return store.Organization{}, store.AuthIdentity{}, err
	}
	gen, err := auth.GenerateAPIKey(org.ID, label, role)
	if err != nil {
		return store.Organization{}, store.AuthIdentity{}, err
	}
	if err := db.CreateAPIKey(ctx, gen.Record); err != nil {
		return store.Organization{}, store.AuthIdentity{}, err
	}
	return org, store.AuthIdentity{OrgID: org.ID, OrgName: org.Name, Role: role, KeyID: gen.Record.ID}, nil
}

func ensureDemoOrgAndJudgeKey(ctx context.Context, db *store.DB, name string) (store.Organization, string, string, error) {
	org, err := db.GetOrganizationByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		orgHex, err := crypto.RandomTokenHex(10)
		if err != nil {
			return store.Organization{}, "", "", err
		}
		org = store.Organization{
			ID:        "org_" + orgHex,
			Name:      name,
			Role:      store.RoleDemo,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		gen, err := auth.GenerateAPIKey(org.ID, "public-judge-readonly", store.RoleDemo)
		if err != nil {
			return store.Organization{}, "", "", err
		}
		if err := db.CreateOrganizationWithKey(ctx, org, gen.Record); err != nil {
			return store.Organization{}, "", "", err
		}
		return org, gen.Plaintext, gen.Record.ID, nil
	}
	if err != nil {
		return store.Organization{}, "", "", err
	}
	gen, err := auth.GenerateAPIKey(org.ID, "public-judge-readonly", store.RoleDemo)
	if err != nil {
		return store.Organization{}, "", "", err
	}
	if err := db.CreateAPIKey(ctx, gen.Record); err != nil {
		return store.Organization{}, "", "", err
	}
	return org, gen.Plaintext, gen.Record.ID, nil
}

func (rt *Runtime) startLoopbackWorkers(ctx context.Context, cfg config.Config, adminID store.AuthIdentity) error {
	keysDir := filepath.Dir(cfg.HubKeyPath)
	type spec struct {
		name      string
		desc      string
		addr      string
		skillID   string
		skillName string
		tags      []string
		handler   a2a.Handler
	}
	p1, p2, p3 := 8101, 8102, 8103
	if len(cfg.AllowedLoopbackPorts) >= 3 {
		p1, p2, p3 = cfg.AllowedLoopbackPorts[0], cfg.AllowedLoopbackPorts[1], cfg.AllowedLoopbackPorts[2]
	}
	specs := []spec{
		{
			name:      "researcher",
			desc:      "Searches the deterministic offline corpus and returns structured cited findings.",
			addr:      fmt.Sprintf("127.0.0.1:%d", p1),
			skillID:   "research",
			skillName: "Evidence Research",
			tags:      []string{"research", "evidence", "corpus"},
			handler:   &agents.ResearcherHandler{Name: "researcher"},
		},
		{
			name:      "writer",
			desc:      "Synthesizes structured research findings into an evidence-backed report.",
			addr:      fmt.Sprintf("127.0.0.1:%d", p2),
			skillID:   "writing",
			skillName: "Report Writing",
			tags:      []string{"writing", "report", "synthesis"},
			handler:   &agents.WriterHandler{Name: "writer"},
		},
		{
			name:      "verifier",
			desc:      "Independently audits generated reports for structure, citations, and grounding.",
			addr:      fmt.Sprintf("127.0.0.1:%d", p3),
			skillID:   "verification",
			skillName: "Independent Verification",
			tags:      []string{"verification", "audit", "quality"},
			handler:   &agents.VerifierHandler{Name: "verifier"},
		},
	}

	for _, sp := range specs {
		// Strictly bind loopback only — worker ports are NEVER exposed to public traffic.
		ln, err := net.Listen("tcp", sp.addr)
		if err != nil {
			return fmt.Errorf("listen %s (%s): %w", sp.name, sp.addr, err)
		}
		baseURL := "http://" + ln.Addr().String()
		kp, err := loadOrCreateWorkerKey(filepath.Join(keysDir, sp.name+".seed"))
		if err != nil {
			_ = ln.Close()
			return err
		}

		card := agents.BuildCanonicalWorkerCard(sp.name, sp.desc, baseURL, sp.skillID, sp.skillName, sp.tags)
		agentSrv, err := a2a.NewAgentServer(card, sp.handler)
		if err != nil {
			_ = ln.Close()
			kp.Zero()
			return err
		}

		agentRec, err := rt.ensureWorkerRegistered(ctx, adminID, sp.name, sp.desc, sp.skillID, sp.skillName, sp.tags, baseURL, card, kp)
		if err != nil {
			_ = ln.Close()
			kp.Zero()
			return fmt.Errorf("register %s: %w", sp.name, err)
		}
		agentSrv.SetAuthCheck(a2a.NewHubSignatureVerifier(rt.HubKP.PublicKey, rt.HubKP.KeyID, agentRec.ID))

		httpSrv := &http.Server{
			Handler:           agentSrv,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
		go func(s *http.Server, l net.Listener) {
			_ = s.Serve(l)
		}(httpSrv, ln)

		rt.workers = append(rt.workers, &workerHandle{name: sp.name, addr: sp.addr, httpSrv: httpSrv, ln: ln, kp: kp})
	}
	return nil
}

func (rt *Runtime) ensureWorkerRegistered(
	ctx context.Context,
	adminID store.AuthIdentity,
	name, desc, skillID, skillName string,
	tags []string,
	baseURL string,
	card a2a.AgentCard,
	kp crypto.KeyPair,
) (store.AgentRecord, error) {
	// Idempotent check: reuse existing active agent with matching name in internal admin org.
	existing, err := rt.Registry.ListAgents(ctx, adminID, registry.DiscoverQuery{Query: name})
	if err == nil {
		for _, ag := range existing {
			if ag.OrgID == adminID.OrgID && ag.Name == name && ag.Status == "active" {
				return ag, nil
			}
		}
	}

	pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)
	ch, err := rt.Registry.IssueChallenge(ctx, adminID, registry.IssueChallengeRequest{
		AgentName: name,
		PublicKey: pubB64,
	})
	if err != nil {
		return store.AgentRecord{}, err
	}
	cardRaw, _ := json.Marshal(card)
	sig, cardSHA, err := crypto.SignAgentCard(cardRaw, kp)
	if err != nil {
		return store.AgentRecord{}, err
	}
	pop, err := crypto.SignPoPChallenge(kp, adminID.OrgID, name, cardSHA, ch.Nonce)
	if err != nil {
		return store.AgentRecord{}, err
	}
	return rt.Registry.RegisterAgent(ctx, adminID, registry.RegisterAgentRequest{
		Name: name, Description: desc, Category: skillID, Visibility: "public",
		PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
		AgentCard: cardRaw, CardSignature: sig,
		Capabilities: []registry.CapabilityInput{{ID: skillID, Name: skillName, Description: desc, Tags: tags}},
		Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
	})
}

func (rt *Runtime) verifyWorkersActive(ctx context.Context, adminID store.AuthIdentity) error {
	found := make(map[string]bool)
	agentsList, err := rt.Registry.DiscoverAgents(ctx, adminID, registry.DiscoverQuery{Status: "active"})
	if err != nil {
		return err
	}
	for _, ag := range agentsList {
		found[ag.Name] = true
	}
	for _, req := range []string{"researcher", "writer", "verifier"} {
		if !found[req] {
			return fmt.Errorf("required worker %q not active in discovery", req)
		}
	}
	return nil
}

func (rt *Runtime) seedShowcaseData(ctx context.Context, adminID store.AuthIdentity, demoOrg store.Organization) error {
	// Skip duplicate workflow seeding if demo org already has a completed showcase workflow.
	existingWfs, err := rt.Orch.ListWorkflows(ctx, store.AuthIdentity{OrgID: demoOrg.ID, Role: store.RoleMember}, 5)
	if err == nil && len(existingWfs) > 0 && len(rt.Sim.ListRuns()) > 0 {
		return nil
	}

	// Mint an ephemeral member identity scoped strictly to demoOrg so the showcase workflow,
	// its A2A tasks, and receipts live inside demoOrg (preserving strict org isolation for judges).
	ephemGen, err := auth.GenerateAPIKey(demoOrg.ID, "bootstrap-showcase-ephemeral", store.RoleMember)
	if err != nil {
		return err
	}
	if err := rt.DB.CreateAPIKey(ctx, ephemGen.Record); err != nil {
		return err
	}
	// Immediately revoke the ephemeral writer key on return so zero persistent write keys remain.
	defer func() {
		_ = rt.DB.RevokeAPIKey(ctx, demoOrg.ID, ephemGen.Record.ID)
	}()

	demoWriter := store.AuthIdentity{OrgID: demoOrg.ID, OrgName: demoOrg.Name, Role: store.RoleMember, KeyID: ephemGen.Record.ID}
	wf, err := rt.Orch.CreateAndStart(ctx, demoWriter, orchestrator.CreateWorkflowRequest{
		Title:      "TRUSTMESH Reliability & Integrity Brief",
		Prompt:     "Analyze latency, retry storms, authorization isolation, and artifact integrity risks.",
		CorpusID:   agents.DefaultCorpusID,
		MinTrust:   0.45,
		MaxRetries: 2,
	})
	if err != nil {
		return fmt.Errorf("seed workflow create: %w", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		detail, dErr := rt.Orch.GetDetail(ctx, demoWriter, wf.Workflow.ID)
		if dErr == nil && detail.Workflow.State == orchestrator.StateCompleted {
			wf = detail
			break
		}
		if dErr == nil && (detail.Workflow.State == orchestrator.StateFailed || detail.Workflow.State == orchestrator.StateCanceled) {
			return fmt.Errorf("seed workflow ended in %s: %s", detail.Workflow.State, detail.Workflow.ErrorMessage)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if wf.Workflow.State != orchestrator.StateCompleted {
		return fmt.Errorf("seed workflow timed out in state %s", wf.Workflow.State)
	}

	// Execute all 3 real attack scenarios internally so public judges can inspect authentic evidence.
	for _, kind := range []string{demo.KindImpersonation, demo.KindFakeReviews, demo.KindBadWork} {
		run, rErr := rt.Sim.RunAttack(ctx, adminID, kind)
		if rErr != nil {
			return fmt.Errorf("seed attack %s: %w", kind, rErr)
		}
		if run.Status != "COMPLETED" {
			return fmt.Errorf("seed attack %s ended in %s: %s", kind, run.Status, run.ErrorMessage)
		}
	}
	// Release ephemeral attack HTTP servers to keep free-tier Render RAM low; run summaries stay readable.
	rt.Sim.CloseEphemeralServers()
	return nil
}

func loadOrCreateWorkerKey(path string) (crypto.KeyPair, error) {
	if _, err := os.Lstat(path); err == nil {
		return crypto.LoadSeedFile(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return crypto.KeyPair{}, err
	}
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return crypto.KeyPair{}, err
	}
	if err := crypto.SaveSeedFile(path, kp.PrivateKey); err != nil {
		return crypto.KeyPair{}, err
	}
	return kp, nil
}
