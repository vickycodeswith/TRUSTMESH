package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	maxSmallBodyBytes = int64(64 << 10) // 64 KiB for auth/card/challenge/rotation payloads
)

type Server struct {
	cfg        config.Config
	db         *store.DB
	nonces     *nonce.Store
	auth       *auth.Authenticator
	registry   *registry.Service
	router     *router.Service
	trust      *trust.Service
	orch       *orchestrator.Service
	sim        *demo.Simulator
	judgeToken string // Server-only read-only demo token used solely to mint HttpOnly cookies.
	judgeOrg   store.Organization
	limiter    *security.RateLimiter
	logger     *slog.Logger
	handler    http.Handler
}

type HealthResponse struct {
	Status             string             `json:"status"`
	Service            string             `json:"service"`
	ProtocolVersion    string             `json:"protocolVersion"`
	Milestone          string             `json:"milestone"`
	DeploymentMode     string             `json:"deploymentMode"`
	DemoMode           bool               `json:"demoMode"`
	JudgeAccessEnabled bool               `json:"judgeAccessEnabled"`
	EphemeralStorage   bool               `json:"ephemeralStorage"`
	Timestamp          string             `json:"timestamp"`
	DB                 store.HealthStatus `json:"db"`
	NonceDBOK          bool               `json:"nonceDbOk"`
}

func NewServer(
	cfg config.Config,
	db *store.DB,
	nonces *nonce.Store,
	reg *registry.Service,
	rtr *router.Service,
	limiter *security.RateLimiter,
	logger *slog.Logger,
) *Server {
	s := &Server{
		cfg:      cfg,
		db:       db,
		nonces:   nonces,
		auth:     auth.NewAuthenticator(db, cfg.DemoMode || cfg.IsPublicReadOnly()),
		registry: reg,
		router:   rtr,
		limiter:  limiter,
		logger:   logger,
	}
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.registerA2ARoutes(mux)
	s.registerTrustRoutes(mux)
	s.registerWorkflowRoutes(mux)
	s.registerDemoRoutes(mux)
	s.registerJudgeRoutes(mux)

	var h http.Handler = mux
	h = s.rateLimitMiddleware(h)
	h = security.WithRequestID(h)
	h = s.headersMiddleware(h)
	s.handler = h
	return s
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /tm/v1/health", s.handleHealth)

	// Organizations & API keys
	mux.HandleFunc("POST /tm/v1/organizations", s.handleCreateOrganization)
	mux.HandleFunc("GET /tm/v1/organizations/me", s.requireAuth(s.handleGetMyOrganization))
	mux.HandleFunc("POST /tm/v1/api-keys", s.requireAuth(s.handleCreateAPIKey))
	mux.HandleFunc("GET /tm/v1/api-keys", s.requireAuth(s.handleListAPIKeys))
	mux.HandleFunc("DELETE /tm/v1/api-keys/{id}", s.requireAuth(s.handleRevokeAPIKey))

	// Agents, Identity & Discovery
	mux.HandleFunc("POST /tm/v1/agents/challenges", s.requireAuth(s.handleIssueChallenge))
	mux.HandleFunc("POST /tm/v1/agents", s.requireAuth(s.handleRegisterAgent))
	mux.HandleFunc("GET /tm/v1/agents", s.requireAuth(s.handleListAgents))
	mux.HandleFunc("GET /tm/v1/agents/discover", s.requireAuth(s.handleDiscoverAgents))
	mux.HandleFunc("GET /tm/v1/agents/{id}", s.requireAuth(s.handleGetAgent))
	mux.HandleFunc("GET /tm/v1/agents/{id}/card", s.requireAuth(s.handleGetAgentCard))
	mux.HandleFunc("POST /tm/v1/agents/{id}/heartbeat", s.requireAuth(s.handleHeartbeat))
	mux.HandleFunc("POST /tm/v1/agents/{id}/rotate-key", s.requireAuth(s.handleRotateKey))
	mux.HandleFunc("POST /tm/v1/agents/{id}/block", s.requireAuth(s.handleBlockAgent))
	mux.HandleFunc("DELETE /tm/v1/agents/{id}", s.requireAuth(s.handleDeleteAgent))

	// Security & Audit
	mux.HandleFunc("GET /tm/v1/security/events", s.requireAuth(s.handleListSecurityEvents))
	mux.HandleFunc("GET /tm/v1/audit", s.requireAuth(s.handleListAuditEvents))
}

// SetTrustService wires M3 trust/reputation handlers and discovery eligibility filtering.
func (s *Server) SetTrustService(ts *trust.Service) {
	s.trust = ts
}

// SetOrchestrator wires M4 workflow orchestration and human controls.
func (s *Server) SetOrchestrator(o *orchestrator.Service) {
	s.orch = o
}

// SetSimulator wires M5 local-only attack simulator routes (active only when TM_DEMO_MODE=true).
func (s *Server) SetSimulator(sim *demo.Simulator) {
	s.sim = sim
}

// SetJudgeSession binds the dedicated read-only demo org and server-side token used ONLY to mint
// HttpOnly; Secure; SameSite=Lax cookies in public-readonly deployment mode. Never exposed in JSON/logs.
func (s *Server) SetJudgeSession(org store.Organization, token string) {
	s.judgeOrg = org
	s.judgeToken = token
}

func (s *Server) registerJudgeRoutes(mux *http.ServeMux) {
	if !s.cfg.IsPublicReadOnly() {
		return
	}
	mux.HandleFunc("POST /tm/v1/judge/session", s.handleJudgeSession)
	mux.HandleFunc("POST /tm/v1/judge/logout", s.handleJudgeLogout)
}

type judgeSessionRequest struct {
	Code string `json:"code"`
}

func (s *Server) handleJudgeSession(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.IsPublicReadOnly() || s.judgeToken == "" {
		writeError(w, r, http.StatusNotFound, "JUDGE_ACCESS_DISABLED", "Public read-only judge access is not enabled")
		return
	}
	if s.cfg.JudgeAccessCode != "" {
		var req judgeSessionRequest
		if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
			return
		}
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Code)), []byte(s.cfg.JudgeAccessCode)) != 1 {
			writeError(w, r, http.StatusUnauthorized, "INVALID_ACCESS_CODE", "Invalid judge access code")
			return
		}
	}
	auth.SetDemoSessionCookie(w, s.judgeToken, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": s.judgeOrg,
		"readOnly":     true,
		"cookieAuth":   true,
	})
}

func (s *Server) handleJudgeLogout(w http.ResponseWriter, _ *http.Request) {
	auth.ClearDemoSessionCookie(w, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]any{"loggedOut": true})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) headersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		security.ApplyHeaders(w)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.limiter != nil && r.URL.Path != "/tm/v1/health" {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			if !s.limiter.Allow(host) {
				_ = s.db.RecordSecurityEvent(r.Context(), store.SecurityEvent{
					Severity:   "warn",
					Category:   "rate_limit",
					Outcome:    "blocked",
					ReasonCode: "RATE_LIMIT_EXCEEDED",
					Summary:    "Rate limit exceeded for client",
					CreatedAt:  time.Now().UTC().Format(time.RFC3339),
				})
				writeError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many requests")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next func(http.ResponseWriter, *http.Request, store.AuthIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := s.auth.ExtractAndVerify(r)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrQueryAuthForbidden):
				writeError(w, r, http.StatusUnauthorized, "QUERY_PARAM_AUTH_FORBIDDEN", err.Error())
			case errors.Is(err, auth.ErrDemoReadOnly):
				writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", err.Error())
			case errors.Is(err, auth.ErrForbidden):
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", err.Error())
			default:
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Valid Authorization: Bearer token required")
			}
			return
		}
		next(w, r.WithContext(auth.WithIdentity(r.Context(), id)), id)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	dbStatus, err := s.db.HealthCheck(ctx)
	nonceOK := false
	if s.nonces != nil {
		if nErr := s.nonces.Ping(ctx); nErr == nil {
			nonceOK = true
		} else {
			s.logger.Error("nonce database health check failed", "error", nErr)
		}
	}

	statusText := "ok"
	httpCode := http.StatusOK
	if err != nil || !dbStatus.OK || !nonceOK {
		statusText = "degraded"
		httpCode = http.StatusServiceUnavailable
		if err != nil {
			s.logger.Error("database health check failed", "error", err)
		}
	}

	mode := s.cfg.DeploymentMode
	if mode == "" {
		mode = config.DeploymentLocal
	}
	writeJSON(w, httpCode, HealthResponse{
		Status:             statusText,
		Service:            "trustmesh-hub",
		ProtocolVersion:    config.ProtocolVersion,
		Milestone:          "M6",
		DeploymentMode:     mode,
		DemoMode:           s.cfg.DemoMode,
		JudgeAccessEnabled: s.cfg.IsPublicReadOnly() && s.judgeToken != "",
		EphemeralStorage:   s.cfg.IsPublicReadOnly(),
		Timestamp:          time.Now().UTC().Format(time.RFC3339),
		DB:                 dbStatus,
		NonceDBOK:          nonceOK,
	})
}

type createOrgRequest struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

func (s *Server) handleCreateOrganization(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IsPublicReadOnly() {
		writeError(w, r, http.StatusForbidden, "PUBLIC_READ_ONLY_MODE", "Organization creation is disabled in public read-only mode")
		return
	}
	count, err := s.db.CountOrganizations(r.Context())
	if err != nil {
		s.logger.Error("count organizations failed", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}

	var caller store.AuthIdentity
	isBootstrap := count == 0
	if !isBootstrap {
		id, authErr := s.auth.ExtractAndVerify(r)
		if authErr != nil {
			if errors.Is(authErr, auth.ErrQueryAuthForbidden) {
				writeError(w, r, http.StatusUnauthorized, "QUERY_PARAM_AUTH_FORBIDDEN", authErr.Error())
				return
			}
			if errors.Is(authErr, auth.ErrDemoReadOnly) {
				writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", authErr.Error())
				return
			}
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Admin Bearer token required")
			return
		}
		if id.Role != store.RoleAdmin {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only admin organizations can create organizations")
			return
		}
		caller = id
	}

	var req createOrgRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) < 2 || len(name) > 80 {
		writeError(w, r, http.StatusBadRequest, "INVALID_ORG_NAME", "Organization name must be 2-80 characters")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if isBootstrap {
		role = store.RoleAdmin
	} else if role == "" {
		role = store.RoleMember
	}
	if !store.ValidRole(role) {
		writeError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Role must be admin, member, or demo")
		return
	}

	orgHex, err := crypto.RandomTokenHex(12)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "ID generation failed")
		return
	}
	org := store.Organization{
		ID:        "org_" + orgHex,
		Name:      name,
		Role:      role,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	genKey, err := auth.GenerateAPIKey(org.ID, "initial", role)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "API key generation failed")
		return
	}
	if err := s.db.CreateOrganizationWithKey(r.Context(), org, genKey.Record); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, r, http.StatusConflict, "ORG_EXISTS", "Organization name already exists")
			return
		}
		s.logger.Error("create organization failed", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}

	actorType, actorID := "system", "bootstrap"
	if !isBootstrap {
		actorType, actorID = "organization", caller.OrgID
	}
	_ = s.db.RecordAuditEvent(r.Context(), store.AuditEvent{
		ActorType:   actorType,
		ActorID:     actorID,
		OrgID:       org.ID,
		Action:      "organization.create",
		TargetType:  "organization",
		TargetID:    org.ID,
		Outcome:     "allowed",
		DetailsJSON: `{"role":"` + role + `","bootstrap":` + strconv.FormatBool(isBootstrap) + `}`,
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"organization": org,
		"apiKey":       genKey.Plaintext, // Returned ONCE only.
		"keyRecord":    genKey.Record,
	})
}

func (s *Server) handleGetMyOrganization(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	org, err := s.db.GetOrganization(r.Context(), caller.OrgID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "ORG_NOT_FOUND", "Organization not found")
		return
	}
	writeJSON(w, http.StatusOK, org)
}

type createAPIKeyRequest struct {
	Label string `json:"label"`
	Role  string `json:"role"`
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if caller.Role == store.RoleDemo {
		writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", "Demo role cannot create API keys")
		return
	}
	var req createAPIKeyRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "api-key"
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = caller.Role
	}
	if !store.ValidRole(role) {
		writeError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Invalid role")
		return
	}
	// Prevent privilege escalation: member cannot mint admin keys.
	if caller.Role != store.RoleAdmin && role == store.RoleAdmin {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot mint a higher-privilege API key")
		return
	}
	genKey, err := auth.GenerateAPIKey(caller.OrgID, label, role)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Key generation failed")
		return
	}
	if err := s.db.CreateAPIKey(r.Context(), genKey.Record); err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	_ = s.db.RecordAuditEvent(r.Context(), store.AuditEvent{
		ActorType:  "organization",
		ActorID:    caller.OrgID,
		OrgID:      caller.OrgID,
		Action:     "api_key.create",
		TargetType: "api_key",
		TargetID:   genKey.Record.ID,
		Outcome:    "allowed",
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"apiKey":    genKey.Plaintext,
		"keyRecord": genKey.Record,
	})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	keys, err := s.db.ListAPIKeysByOrg(r.Context(), caller.OrgID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	if keys == nil {
		keys = []store.APIKeyRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"apiKeys": keys})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if caller.Role == store.RoleDemo {
		writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", "Demo role cannot revoke API keys")
		return
	}
	keyID := r.PathValue("id")
	if err := s.db.RevokeAPIKey(r.Context(), caller.OrgID, keyID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "API_KEY_NOT_FOUND", "API key not found")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	_ = s.db.RecordAuditEvent(r.Context(), store.AuditEvent{
		ActorType:  "organization",
		ActorID:    caller.OrgID,
		OrgID:      caller.OrgID,
		Action:     "api_key.revoke",
		TargetType: "api_key",
		TargetID:   keyID,
		Outcome:    "allowed",
	})
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": keyID})
}

func (s *Server) handleIssueChallenge(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	var req registry.IssueChallengeRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	resp, err := s.registry.IssueChallenge(r.Context(), caller, req)
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	var req registry.RegisterAgentRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	agent, err := s.registry.RegisterAgent(r.Context(), caller, req)
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, agent)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	agents, err := s.registry.ListAgents(r.Context(), caller, parseDiscoverQuery(r))
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	if agents == nil {
		agents = []store.AgentRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (s *Server) handleDiscoverAgents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	agents, err := s.registry.DiscoverAgents(r.Context(), caller, parseDiscoverQuery(r))
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	if agents == nil {
		agents = []store.AgentRecord{}
	}

	minTrustRaw := strings.TrimSpace(r.URL.Query().Get("minTrust"))
	trustStateFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("trustState")))
	var minTrust float64
	hasMinTrust := false
	if minTrustRaw != "" {
		v, pErr := strconv.ParseFloat(minTrustRaw, 64)
		if pErr != nil || v < 0 || v > 1 {
			writeError(w, r, http.StatusBadRequest, "INVALID_MIN_TRUST", "minTrust must be between 0.0 and 1.0")
			return
		}
		minTrust = v
		hasMinTrust = true
	}

	if s.trust != nil {
		filtered := make([]store.AgentRecord, 0, len(agents))
		trustMap := make(map[string]store.ReputationSnapshotRecord, len(agents))
		for _, ag := range agents {
			snap, tErr := s.trust.GetOrComputeSnapshot(r.Context(), ag.ID)
			if tErr != nil {
				continue
			}
			// Never surface quarantined agents in standard discovery.
			if snap.TrustState == "QUARANTINED" && trustStateFilter != "QUARANTINED" {
				continue
			}
			if hasMinTrust && snap.TrustScore < minTrust {
				continue
			}
			if trustStateFilter != "" && snap.TrustState != trustStateFilter {
				continue
			}
			filtered = append(filtered, ag)
			trustMap[ag.ID] = snap
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": filtered, "trust": trustMap})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	agent, err := s.registry.GetAgent(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleGetAgentCard(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	card, err := s.registry.GetAgentCard(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	rawBody, err := readRawLimited(w, r, maxSmallBodyBytes)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body too large or unreadable")
		return
	}
	var req registry.HeartbeatRequest
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON body")
			return
		}
	}
	hdr := extractAgentHeaders(r)
	agent, err := s.registry.Heartbeat(r.Context(), caller, r.PathValue("id"), hdr, r.Method, r.URL.RequestURI(), rawBody, req)
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	var req registry.RotateKeyRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	agent, err := s.registry.RotateKey(r.Context(), caller, r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleBlockAgent(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	var req registry.BlockAgentRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	if err := s.registry.SetAgentStatus(r.Context(), caller, r.PathValue("id"), req); err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "id": r.PathValue("id"), "status": req.Status})
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if err := s.registry.DeleteAgent(r.Context(), caller, r.PathValue("id")); err != nil {
		s.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": r.PathValue("id")})
}

func (s *Server) handleListSecurityEvents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if caller.Role != store.RoleAdmin && !((s.cfg.DemoMode || s.cfg.IsPublicReadOnly()) && caller.Role == store.RoleDemo) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Admin role required")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.db.ListSecurityEvents(r.Context(), strings.TrimSpace(r.URL.Query().Get("category")), limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if caller.Role != store.RoleAdmin && !((s.cfg.DemoMode || s.cfg.IsPublicReadOnly()) && caller.Role == store.RoleDemo) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Admin role required")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.db.ListAuditEvents(r.Context(), strings.TrimSpace(r.URL.Query().Get("action")), limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	var svcErr *registry.ServiceError
	if errors.As(err, &svcErr) {
		writeError(w, r, svcErr.Status, svcErr.Code, svcErr.Message)
		return
	}
	s.logger.Error("internal api error", "path", r.URL.Path, "error", err)
	writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
}

func parseDiscoverQuery(r *http.Request) registry.DiscoverQuery {
	q := r.URL.Query()
	dq := registry.DiscoverQuery{
		Capability: q.Get("capability"),
		Tag:        q.Get("tag"),
		Category:   q.Get("category"),
		Query:      q.Get("q"),
		Status:     q.Get("status"),
		Visibility: q.Get("visibility"),
	}
	if v := strings.TrimSpace(q.Get("verified")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			dq.Verified = &b
		}
	}
	if v := strings.TrimSpace(q.Get("available")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			dq.Available = &b
		}
	}
	return dq
}

func extractAgentHeaders(r *http.Request) registry.AgentRequestHeaders {
	return registry.AgentRequestHeaders{
		AgentID:   strings.TrimSpace(r.Header.Get("TM-Agent-Id")),
		KeyID:     strings.TrimSpace(r.Header.Get("TM-Key-Id")),
		Timestamp: strings.TrimSpace(r.Header.Get("TM-Timestamp")),
		Nonce:     strings.TrimSpace(r.Header.Get("TM-Nonce")),
		Signature: strings.TrimSpace(r.Header.Get("TM-Signature")),
		Tenant:    strings.TrimSpace(r.Header.Get("TM-Tenant")),
	}
}

func readRawLimited(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer func() { _ = r.Body.Close() }()
	return io.ReadAll(r.Body)
}

func readJSONLimited(w http.ResponseWriter, r *http.Request, limit int64, dst any) ([]byte, error) {
	raw, err := readRawLimited(w, r, limit)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return nil, err
	}
	return raw, nil
}
