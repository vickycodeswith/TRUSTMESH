package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/agents"
	"trustmesh/internal/crypto"
	"trustmesh/internal/registry"
	"trustmesh/internal/store"
)

type workerSpec struct {
	Name        string
	Description string
	Addr        string
	SkillID     string
	SkillName   string
	Tags        []string
	Handler     a2a.Handler
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	hubURL := strings.TrimRight(envOr("TM_HUB_URL", "http://127.0.0.1:8080"), "/")
	apiKey := strings.TrimSpace(os.Getenv("TM_API_KEY"))
	keysDir := envOr("TM_KEYS_DIR", "./data/keys")
	if apiKey == "" {
		logger.Error("TM_API_KEY is required so agents can register with the TRUSTMESH Hub")
		os.Exit(1)
	}

	orgID, err := fetchMyOrgID(hubURL, apiKey)
	if err != nil {
		logger.Error("failed to query organization from Hub", "error", err)
		os.Exit(1)
	}
	hubKeyID, hubPubB64, err := fetchHubIdentity(hubURL)
	if err != nil {
		logger.Error("failed to fetch Hub signing identity", "error", err)
		os.Exit(1)
	}
	hubPub, err := crypto.DecodePublicKey(hubPubB64)
	if err != nil {
		logger.Error("invalid Hub public key", "error", err)
		os.Exit(1)
	}

	specs := []workerSpec{
		{
			Name:        "researcher",
			Description: "Searches the deterministic offline corpus and returns structured cited findings.",
			Addr:        envOr("TM_RESEARCHER_ADDR", "127.0.0.1:8101"),
			SkillID:     "research",
			SkillName:   "Evidence Research",
			Tags:        []string{"research", "evidence", "corpus"},
			Handler:     &agents.ResearcherHandler{Name: "researcher"},
		},
		{
			Name:        "writer",
			Description: "Synthesizes structured research findings into an evidence-backed report.",
			Addr:        envOr("TM_WRITER_ADDR", "127.0.0.1:8102"),
			SkillID:     "writing",
			SkillName:   "Report Writing",
			Tags:        []string{"writing", "report", "synthesis"},
			Handler:     &agents.WriterHandler{Name: "writer"},
		},
		{
			Name:        "verifier",
			Description: "Independently audits generated reports for structure, citations, and grounding.",
			Addr:        envOr("TM_VERIFIER_ADDR", "127.0.0.1:8103"),
			SkillID:     "verification",
			SkillName:   "Independent Verification",
			Tags:        []string{"verification", "audit", "quality"},
			Handler:     &agents.VerifierHandler{Name: "verifier"},
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	var servers []*http.Server
	type registeredWorker struct {
		id  string
		kp  crypto.KeyPair
		url string
	}
	var regWorkers []registeredWorker

	for _, sp := range specs {
		baseURL := "http://" + sp.Addr
		kp, err := loadOrCreateKey(filepath.Join(keysDir, sp.Name+".seed"))
		if err != nil {
			logger.Error("failed to load/create agent key", "agent", sp.Name, "error", err)
			os.Exit(1)
		}
		defer kp.Zero()

		card := agents.BuildCanonicalWorkerCard(sp.Name, sp.Description, baseURL, sp.SkillID, sp.SkillName, sp.Tags)
		agentSrv, err := a2a.NewAgentServer(card, sp.Handler)
		if err != nil {
			logger.Error("failed to create A2A server", "agent", sp.Name, "error", err)
			os.Exit(1)
		}

		agentRec, err := registerWorker(ctx, hubURL, apiKey, orgID, sp, baseURL, card, kp)
		if err != nil {
			logger.Error("failed to register worker with Hub", "agent", sp.Name, "error", err)
			os.Exit(1)
		}
		// Cryptographically verify every inbound request genuinely originated from the Hub.
		agentSrv.SetAuthCheck(a2a.NewHubSignatureVerifier(hubPub, hubKeyID, agentRec.ID))

		httpSrv := &http.Server{
			Addr:              sp.Addr,
			Handler:           agentSrv,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
		servers = append(servers, httpSrv)
		regWorkers = append(regWorkers, registeredWorker{id: agentRec.ID, kp: kp, url: baseURL})

		wg.Add(1)
		go func(srv *http.Server, name string) {
			defer wg.Done()
			logger.Info("a2a worker agent listening", "agent", name, "addr", srv.Addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("worker server failed", "agent", name, "error", err)
			}
		}(httpSrv, sp.Name)
	}

	// Periodic signed heartbeats keeping all three workers active.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, rw := range regWorkers {
					_ = sendSignedHeartbeat(ctx, hubURL, apiKey, rw.id, rw.kp)
				}
			}
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down worker agents")
	sdCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(sdCtx)
	}
	wg.Wait()
}

func loadOrCreateKey(path string) (crypto.KeyPair, error) {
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

func fetchMyOrgID(hubURL, apiKey string) (string, error) {
	req, _ := http.NewRequest(http.MethodGet, hubURL+"/tm/v1/organizations/me", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var org store.Organization
	if err := json.NewDecoder(resp.Body).Decode(&org); err != nil {
		return "", err
	}
	return org.ID, nil
}

func fetchHubIdentity(hubURL string) (string, string, error) {
	resp, err := http.Get(hubURL + "/tm/v1/hub/identity")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var info struct {
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", "", err
	}
	return info.KeyID, info.PublicKey, nil
}

func registerWorker(ctx context.Context, hubURL, apiKey, orgID string, sp workerSpec, baseURL string, card a2a.AgentCard, kp crypto.KeyPair) (store.AgentRecord, error) {
	pubB64, _ := crypto.EncodePublicKey(kp.PublicKey)

	chBody, _ := json.Marshal(registry.IssueChallengeRequest{AgentName: sp.Name, PublicKey: pubB64})
	chReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/tm/v1/agents/challenges", bytes.NewReader(chBody))
	chReq.Header.Set("Authorization", "Bearer "+apiKey)
	chReq.Header.Set("Content-Type", "application/json")
	chResp, err := http.DefaultClient.Do(chReq)
	if err != nil {
		return store.AgentRecord{}, err
	}
	defer func() { _ = chResp.Body.Close() }()
	chRaw, _ := io.ReadAll(chResp.Body)
	if chResp.StatusCode == http.StatusConflict {
		// Already registered with this key: look up existing agent record.
		return findAgentByName(ctx, hubURL, apiKey, sp.Name)
	}
	if chResp.StatusCode != http.StatusCreated {
		return store.AgentRecord{}, fmt.Errorf("challenge failed HTTP %d: %s", chResp.StatusCode, string(chRaw))
	}
	var ch registry.IssueChallengeResponse
	_ = json.Unmarshal(chRaw, &ch)

	cardRaw, _ := json.Marshal(card)
	sig, cardSHA, err := crypto.SignAgentCard(cardRaw, kp)
	if err != nil {
		return store.AgentRecord{}, err
	}
	pop, err := crypto.SignPoPChallenge(kp, orgID, sp.Name, cardSHA, ch.Nonce)
	if err != nil {
		return store.AgentRecord{}, err
	}
	regBody, _ := json.Marshal(registry.RegisterAgentRequest{
		Name: sp.Name, Description: sp.Description, Category: sp.SkillID, Visibility: "public",
		PublicKey: pubB64, ChallengeNonce: ch.Nonce, PoPSignature: pop,
		AgentCard: cardRaw, CardSignature: sig,
		Capabilities: []registry.CapabilityInput{{ID: sp.SkillID, Name: sp.SkillName, Description: sp.Description, Tags: sp.Tags}},
		Endpoints:    []registry.EndpointInput{{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion, IsPrimary: true}},
	})
	regReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/tm/v1/agents", bytes.NewReader(regBody))
	regReq.Header.Set("Authorization", "Bearer "+apiKey)
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil {
		return store.AgentRecord{}, err
	}
	defer func() { _ = regResp.Body.Close() }()
	regRaw, _ := io.ReadAll(regResp.Body)
	if regResp.StatusCode != http.StatusCreated {
		return store.AgentRecord{}, fmt.Errorf("register failed HTTP %d: %s", regResp.StatusCode, string(regRaw))
	}
	var rec store.AgentRecord
	_ = json.Unmarshal(regRaw, &rec)
	return rec, nil
}

func findAgentByName(ctx context.Context, hubURL, apiKey, name string) (store.AgentRecord, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hubURL+"/tm/v1/agents?q="+name, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return store.AgentRecord{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Agents []store.AgentRecord `json:"agents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return store.AgentRecord{}, err
	}
	for _, a := range out.Agents {
		if a.Name == name {
			return a, nil
		}
	}
	return store.AgentRecord{}, fmt.Errorf("existing agent %q not found", name)
}

func sendSignedHeartbeat(ctx context.Context, hubURL, apiKey, agentID string, kp crypto.KeyPair) error {
	path := "/tm/v1/agents/" + agentID + "/heartbeat"
	body := []byte(`{"availability":"available","ttlSeconds":300}`)
	ts := time.Now().UTC().Format(time.RFC3339)
	nonce, err := crypto.RandomUUIDv4()
	if err != nil {
		return err
	}
	sig, err := crypto.SignRequest(kp, http.MethodPost, path, agentID, "", ts, nonce, body)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("TM-Agent-Id", agentID)
	req.Header.Set("TM-Key-Id", kp.KeyID)
	req.Header.Set("TM-Timestamp", ts)
	req.Header.Set("TM-Nonce", nonce)
	req.Header.Set("TM-Signature", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
