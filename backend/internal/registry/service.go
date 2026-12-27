package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
	"trustmesh/internal/nonce"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
)

const (
	ChallengeTTL     = 120 * time.Second
	DefaultAgentTTL  = 300
	MinAgentTTL      = 30
	MaxAgentTTL      = 86400
	DefaultClockSkew = 120 * time.Second
)

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)

// Service implements agent identity, PoP registration, JWS AgentCard validation,
// discovery, signed heartbeats, dual-signed key rotation, and strict tenant isolation.
type Service struct {
	db        *store.DB
	nonces    *nonce.Store
	validator *security.EndpointValidator
	nowFn     func() time.Time
}

func NewService(db *store.DB, nonces *nonce.Store, validator *security.EndpointValidator) *Service {
	return &Service{
		db:        db,
		nonces:    nonces,
		validator: validator,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// IssueChallenge creates a single-use PoP registration challenge for an org + agent name + pubkey.
func (s *Service) IssueChallenge(ctx context.Context, caller store.AuthIdentity, req IssueChallengeRequest) (IssueChallengeResponse, error) {
	if caller.Role == store.RoleDemo {
		return IssueChallengeResponse{}, errForbidden("DEMO_READ_ONLY", "Demo role cannot issue registration challenges")
	}
	name := strings.TrimSpace(req.AgentName)
	if !namePattern.MatchString(name) {
		return IssueChallengeResponse{}, errBadRequest("INVALID_AGENT_NAME", "Agent name must be 2-64 alphanumeric, dot, underscore, or hyphen characters")
	}
	if _, err := crypto.DecodePublicKey(strings.TrimSpace(req.PublicKey)); err != nil {
		return IssueChallengeResponse{}, errBadRequest("INVALID_PUBLIC_KEY", "Public key must be an unpadded base64url Ed25519 key")
	}
	exists, err := s.db.PublicKeyExists(ctx, strings.TrimSpace(req.PublicKey))
	if err != nil {
		return IssueChallengeResponse{}, err
	}
	if exists {
		return IssueChallengeResponse{}, errConflict("PUBLIC_KEY_EXISTS", "Public key is already registered to another agent")
	}

	nonceVal, err := crypto.RandomTokenHex(32)
	if err != nil {
		return IssueChallengeResponse{}, err
	}
	now := s.nowFn()
	expiresAt := now.Add(ChallengeTTL).Unix()
	err = s.db.CreateChallenge(ctx, store.ChallengeRecord{
		Nonce:     nonceVal,
		OrgID:     caller.OrgID,
		AgentName: name,
		PublicKey: strings.TrimSpace(req.PublicKey),
		ExpiresAt: expiresAt,
		CreatedAt: now.Format(time.RFC3339),
	})
	if err != nil {
		return IssueChallengeResponse{}, err
	}
	return IssueChallengeResponse{
		Nonce:     nonceVal,
		OrgID:     caller.OrgID,
		AgentName: name,
		ExpiresAt: expiresAt,
	}, nil
}

// RegisterAgent verifies PoP signature, RFC 8785 JCS + RFC 7515 JWS AgentCard signature,
// and SSRF safety of every endpoint URL before committing atomically to SQLite.
func (s *Service) RegisterAgent(ctx context.Context, caller store.AuthIdentity, req RegisterAgentRequest) (store.AgentRecord, error) {
	if caller.Role == store.RoleDemo {
		return store.AgentRecord{}, errForbidden("DEMO_READ_ONLY", "Demo role cannot register agents")
	}
	name := strings.TrimSpace(req.Name)
	if !namePattern.MatchString(name) {
		return store.AgentRecord{}, errBadRequest("INVALID_AGENT_NAME", "Invalid agent name")
	}
	vis := strings.ToLower(strings.TrimSpace(req.Visibility))
	if vis == "" {
		vis = "public"
	}
	if vis != "public" && vis != "private" {
		return store.AgentRecord{}, errBadRequest("INVALID_VISIBILITY", "Visibility must be \"public\" or \"private\"")
	}
	category := strings.TrimSpace(req.Category)
	if category == "" {
		category = "general"
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = DefaultAgentTTL
	}
	if ttl < MinAgentTTL || ttl > MaxAgentTTL {
		return store.AgentRecord{}, errBadRequest("INVALID_TTL", fmt.Sprintf("ttlSeconds must be between %d and %d", MinAgentTTL, MaxAgentTTL))
	}
	if strings.TrimSpace(req.ChallengeNonce) == "" {
		return store.AgentRecord{}, errBadRequest("MISSING_CHALLENGE", "challengeNonce is required")
	}
	if len(req.AgentCard) == 0 {
		return store.AgentRecord{}, errBadRequest("MISSING_AGENT_CARD", "agentCard is required")
	}
	if len(req.Endpoints) == 0 {
		return store.AgentRecord{}, errBadRequest("MISSING_ENDPOINTS", "At least one endpoint is required")
	}

	pubKeyB64 := strings.TrimSpace(req.PublicKey)
	pub, err := crypto.DecodePublicKey(pubKeyB64)
	if err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_PUBLIC_KEY", "Invalid Ed25519 public key")
	}
	kid, err := crypto.KeyIDFromPublicKey(pub)
	if err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_PUBLIC_KEY", "Could not derive key ID")
	}

	// Validate canonical A2A v1.0.1 AgentCard schema (rejecting v0.3 legacy fields).
	if _, err := a2a.ValidateAgentCardJSON(req.AgentCard); err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_AGENT_CARD", fmt.Sprintf("Canonical A2A v1.0.1 AgentCard validation failed: %v", err))
	}

	// Verify JCS-canonicalized RFC 7515 JWS AgentCard signature.
	cardSHA256, err := crypto.VerifyAgentCard(req.AgentCard, req.CardSignature, pub, kid)
	if err != nil {
		s.recordSecurity(ctx, "warn", "impersonation", caller.OrgID, "", kid, "blocked", "INVALID_CARD_SIGNATURE",
			fmt.Sprintf("Rejected agent registration %q: invalid JWS AgentCard signature", name),
			map[string]any{"agentName": name, "error": err.Error()})
		return store.AgentRecord{}, errUnauthorized("INVALID_CARD_SIGNATURE", fmt.Sprintf("AgentCard JWS verification failed: %v", err))
	}

	// Verify Proof-of-Possession over challenge + org + name + pubkey + cardSHA256.
	if err := crypto.VerifyPoPChallenge(pub, req.PoPSignature, caller.OrgID, name, cardSHA256, req.ChallengeNonce); err != nil {
		s.recordSecurity(ctx, "warn", "impersonation", caller.OrgID, "", kid, "blocked", "INVALID_POP_SIGNATURE",
			fmt.Sprintf("Rejected agent registration %q: invalid PoP signature", name),
			map[string]any{"agentName": name})
		return store.AgentRecord{}, errUnauthorized("INVALID_POP_SIGNATURE", "Proof-of-possession signature verification failed")
	}

	// Validate all endpoints against SSRF rules before saving anything.
	endpoints := make([]store.EndpointRecord, 0, len(req.Endpoints))
	hasPrimary := false
	for i, ep := range req.Endpoints {
		if _, _, err := s.validator.ValidateURL(ctx, ep.URL); err != nil {
			s.recordSecurity(ctx, "warn", "ssrf", caller.OrgID, "", kid, "blocked", "SSRF_ENDPOINT_BLOCKED",
				fmt.Sprintf("Blocked unsafe endpoint URL during registration of %q", name),
				map[string]any{"agentName": name, "url": ep.URL, "reason": err.Error()})
			return store.AgentRecord{}, errBadRequest("FORBIDDEN_ENDPOINT", fmt.Sprintf("Endpoint URL rejected by SSRF policy: %v", err))
		}
		binding := strings.TrimSpace(ep.ProtocolBinding)
		if binding == "" {
			binding = "HTTP+JSON"
		}
		protoVer := strings.TrimSpace(ep.ProtocolVersion)
		if protoVer == "" {
			protoVer = "1.0"
		}
		isPrimary := ep.IsPrimary
		if i == 0 && !hasPrimary {
			isPrimary = true
		}
		if isPrimary {
			hasPrimary = true
		}
		epIDHex, _ := crypto.RandomTokenHex(8)
		endpoints = append(endpoints, store.EndpointRecord{
			ID:              "ep_" + epIDHex,
			URL:             strings.TrimSpace(ep.URL),
			ProtocolBinding: binding,
			ProtocolVersion: protoVer,
			IsPrimary:       isPrimary,
			Verified:        false, // Active probing happens separately in M2.
		})
	}

	// Canonicalize card JSON stored in DB (preserving JWS separately).
	canonicalCard, err := crypto.CanonicalizeJSON(req.AgentCard)
	if err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_AGENT_CARD", fmt.Sprintf("AgentCard canonicalization failed: %v", err))
	}

	caps := make([]store.CapabilityRecord, 0, len(req.Capabilities))
	for _, c := range req.Capabilities {
		id := strings.TrimSpace(c.ID)
		cName := strings.TrimSpace(c.Name)
		if id == "" || cName == "" {
			return store.AgentRecord{}, errBadRequest("INVALID_CAPABILITY", "Each capability requires id and name")
		}
		tags := c.Tags
		if tags == nil {
			tags = []string{}
		}
		caps = append(caps, store.CapabilityRecord{
			ID:          id,
			Name:        cName,
			Description: strings.TrimSpace(c.Description),
			Tags:        tags,
		})
	}

	agentHex, err := crypto.RandomTokenHex(12)
	if err != nil {
		return store.AgentRecord{}, err
	}
	now := s.nowFn()
	nowStr := now.Format(time.RFC3339)
	expiresStr := now.Add(time.Duration(ttl) * time.Second).Format(time.RFC3339)

	agent := store.AgentRecord{
		ID:              "agt_" + agentHex,
		OrgID:           caller.OrgID, // Forced to authenticated org; never trust caller-supplied orgId.
		Name:            name,
		Description:     strings.TrimSpace(req.Description),
		OwnerName:       strings.TrimSpace(req.OwnerName),
		Category:        category,
		Tenant:          strings.TrimSpace(req.Tenant),
		Visibility:      vis,
		Status:          "active",
		Availability:    "available",
		JWSVerified:     true,
		CardSHA256:      cardSHA256,
		ProtocolVersion: "1.0",
		TTLSeconds:      ttl,
		ActiveKeyID:     kid,
		PublicKey:       pubKeyB64,
		LastSeenAt:      nowStr,
		ExpiresAt:       expiresStr,
		CreatedAt:       nowStr,
		UpdatedAt:       nowStr,
		Capabilities:    caps,
		Endpoints:       endpoints,
	}

	keyRec := store.AgentKeyRecord{
		KeyID:     kid,
		AgentID:   agent.ID,
		Algorithm: crypto.AlgorithmEd25519,
		PublicKey: pubKeyB64,
		Status:    "active",
		CreatedAt: nowStr,
	}

	headerJSON, _ := json.Marshal(req.CardSignature.Header)
	if string(headerJSON) == "null" {
		headerJSON = []byte("{}")
	}
	cardRec := store.AgentCardRecord{
		AgentID:      agent.ID,
		OrgID:        caller.OrgID,
		Visibility:   vis,
		CardJSON:     string(canonicalCard),
		CardSHA256:   cardSHA256,
		JWSProtected: req.CardSignature.Protected,
		JWSSignature: req.CardSignature.Signature,
		JWSHeader:    string(headerJSON),
		JWSKeyID:     kid,
		JWSVerified:  true,
		UpdatedAt:    nowStr,
	}

	auditDetails, _ := json.Marshal(map[string]any{
		"name":       agent.Name,
		"visibility": agent.Visibility,
		"keyId":      kid,
		"cardSha256": cardSHA256,
	})
	audit := store.AuditEvent{
		ActorType:   "organization",
		ActorID:     caller.OrgID,
		OrgID:       caller.OrgID,
		Action:      "agent.register",
		TargetType:  "agent",
		TargetID:    agent.ID,
		Outcome:     "allowed",
		DetailsJSON: string(auditDetails),
		CreatedAt:   nowStr,
	}

	if err := s.db.RegisterAgentTx(ctx, req.ChallengeNonce, agent, keyRec, cardRec, audit); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.AgentRecord{}, errUnauthorized("INVALID_CHALLENGE", "Challenge nonce is missing, expired, mismatched, or already used")
		}
		if errors.Is(err, store.ErrConflict) {
			return store.AgentRecord{}, errConflict("AGENT_CONFLICT", "Agent name, public key, or endpoint already exists")
		}
		return store.AgentRecord{}, err
	}
	return agent, nil
}

func (s *Service) ListAgents(ctx context.Context, caller store.AuthIdentity, q DiscoverQuery) ([]store.AgentRecord, error) {
	return s.db.ListAgents(ctx, store.ListAgentsFilter{
		CallerOrgID: caller.OrgID,
		IsAdmin:     isAdmin(caller),
		Status:      strings.TrimSpace(q.Status),
		Category:    strings.TrimSpace(q.Category),
		Visibility:  strings.TrimSpace(q.Visibility),
		Capability:  strings.TrimSpace(q.Capability),
		Tag:         strings.TrimSpace(q.Tag),
		Query:       strings.TrimSpace(q.Query),
		Verified:    q.Verified,
		Available:   q.Available,
	})
}

func (s *Service) DiscoverAgents(ctx context.Context, caller store.AuthIdentity, q DiscoverQuery) ([]store.AgentRecord, error) {
	if q.Status == "" {
		q.Status = "active"
	}
	if q.Available == nil {
		t := true
		q.Available = &t
	}
	return s.ListAgents(ctx, caller, q)
}

func (s *Service) GetAgent(ctx context.Context, caller store.AuthIdentity, agentID string) (store.AgentRecord, error) {
	rec, err := s.db.GetAgentVisible(ctx, agentID, caller.OrgID, isAdmin(caller))
	if errors.Is(err, store.ErrNotFound) {
		return store.AgentRecord{}, errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	return rec, err
}

func (s *Service) GetAgentCard(ctx context.Context, caller store.AuthIdentity, agentID string) (AgentCardResponse, error) {
	c, err := s.db.GetAgentCardVisible(ctx, agentID, caller.OrgID, isAdmin(caller))
	if errors.Is(err, store.ErrNotFound) {
		return AgentCardResponse{}, errNotFound("AGENT_NOT_FOUND", "Agent card not found")
	}
	if err != nil {
		return AgentCardResponse{}, err
	}
	var headerMap map[string]any
	if c.JWSHeader != "" && c.JWSHeader != "{}" {
		_ = json.Unmarshal([]byte(c.JWSHeader), &headerMap)
	}
	return AgentCardResponse{
		AgentID:     c.AgentID,
		Card:        json.RawMessage(c.CardJSON),
		CardSHA256:  c.CardSHA256,
		JWSVerified: c.JWSVerified,
		JWSKeyID:    c.JWSKeyID,
		CardSignature: crypto.AgentCardSignature{
			Protected: c.JWSProtected,
			Signature: c.JWSSignature,
			Header:    headerMap,
		},
		UpdatedAt: c.UpdatedAt,
	}, nil
}

// VerifySignedAgentRequest verifies timestamp skew, key status/ownership, Ed25519 signature,
// and durable nonce replay protection (failing closed on nonce DB errors).
func (s *Service) VerifySignedAgentRequest(
	ctx context.Context,
	hdr AgentRequestHeaders,
	method, pathAndQuery, targetAgentID string,
	rawBody []byte,
	expectedOrgID string,
) (store.AgentKeyRecord, error) {
	if hdr.AgentID == "" || hdr.KeyID == "" || hdr.Timestamp == "" || hdr.Nonce == "" || hdr.Signature == "" {
		s.recordSecurity(ctx, "warn", "impersonation", expectedOrgID, hdr.AgentID, hdr.KeyID, "blocked", "MISSING_SIGNATURE_HEADERS",
			"Rejected unsigned agent request", map[string]any{"path": pathAndQuery})
		return store.AgentKeyRecord{}, errUnauthorized("MISSING_SIGNATURE_HEADERS", "TM-Agent-Id, TM-Key-Id, TM-Timestamp, TM-Nonce, and TM-Signature are required")
	}
	if _, err := crypto.ValidateTimestamp(hdr.Timestamp, s.nowFn(), DefaultClockSkew); err != nil {
		s.recordSecurity(ctx, "warn", "replay", expectedOrgID, hdr.AgentID, hdr.KeyID, "blocked", "TIMESTAMP_SKEW",
			"Rejected request with expired or skewed timestamp", map[string]any{"timestamp": hdr.Timestamp})
		return store.AgentKeyRecord{}, errUnauthorized("TIMESTAMP_SKEW", "Request timestamp outside allowed ±120s window")
	}

	keyRec, keyOrgID, agentStatus, err := s.db.GetAgentKeyByID(ctx, hdr.KeyID)
	if errors.Is(err, store.ErrNotFound) {
		s.recordSecurity(ctx, "warn", "impersonation", expectedOrgID, hdr.AgentID, hdr.KeyID, "blocked", "UNKNOWN_KEY",
			"Rejected request signed with unknown key ID", nil)
		return store.AgentKeyRecord{}, errUnauthorized("UNKNOWN_KEY", "Unknown signing key")
	}
	if err != nil {
		return store.AgentKeyRecord{}, err
	}
	if keyRec.AgentID != hdr.AgentID {
		s.recordSecurity(ctx, "critical", "impersonation", expectedOrgID, hdr.AgentID, hdr.KeyID, "blocked", "KEY_AGENT_MISMATCH",
			"Blocked key-to-agent impersonation attempt", map[string]any{"keyAgentId": keyRec.AgentID, "claimedAgentId": hdr.AgentID})
		return store.AgentKeyRecord{}, errForbidden("KEY_AGENT_MISMATCH", "Signing key does not belong to claimed agent")
	}
	if expectedOrgID != "" && keyOrgID != expectedOrgID {
		s.recordSecurity(ctx, "critical", "impersonation", expectedOrgID, hdr.AgentID, hdr.KeyID, "blocked", "ORG_AGENT_MISMATCH",
			"Blocked cross-organization agent impersonation attempt", map[string]any{"keyOrgId": keyOrgID, "callerOrgId": expectedOrgID})
		return store.AgentKeyRecord{}, errForbidden("ORG_AGENT_MISMATCH", "Agent does not belong to caller organization")
	}
	if keyRec.Status != "active" {
		s.recordSecurity(ctx, "warn", "impersonation", keyOrgID, hdr.AgentID, hdr.KeyID, "blocked", "INACTIVE_KEY",
			"Rejected request signed with rotated or revoked key", map[string]any{"keyStatus": keyRec.Status})
		return store.AgentKeyRecord{}, errUnauthorized("INACTIVE_KEY", fmt.Sprintf("Signing key is %s", keyRec.Status))
	}
	if agentStatus == "revoked" || agentStatus == "blocked" {
		return store.AgentKeyRecord{}, errForbidden("AGENT_INACTIVE", fmt.Sprintf("Agent is %s", agentStatus))
	}

	pub, err := crypto.DecodePublicKey(keyRec.PublicKey)
	if err != nil {
		return store.AgentKeyRecord{}, errUnauthorized("INVALID_PUBLIC_KEY", "Stored public key invalid")
	}
	if err := crypto.VerifyRequest(pub, hdr.Signature, method, pathAndQuery, targetAgentID, hdr.Tenant, hdr.Timestamp, hdr.Nonce, rawBody); err != nil {
		s.recordSecurity(ctx, "warn", "impersonation", keyOrgID, hdr.AgentID, hdr.KeyID, "blocked", "INVALID_SIGNATURE",
			"Rejected request with invalid Ed25519 signature", map[string]any{"path": pathAndQuery})
		return store.AgentKeyRecord{}, errUnauthorized("INVALID_SIGNATURE", "Request signature verification failed")
	}

	// Durable replay check — FAIL CLOSED on any nonce DB error!
	if s.nonces == nil {
		return store.AgentKeyRecord{}, &ServiceError{Code: "NONCE_STORE_UNAVAILABLE", Message: "Replay protection unavailable", Status: 503}
	}
	if err := s.nonces.CheckAndRecord(ctx, hdr.KeyID, hdr.Nonce, DefaultClockSkew*2); err != nil {
		if errors.Is(err, nonce.ErrReplayDetected) {
			s.recordSecurity(ctx, "warn", "replay", keyOrgID, hdr.AgentID, hdr.KeyID, "blocked", "REPLAY_DETECTED",
				"Blocked replayed signed request", map[string]any{"nonce": hdr.Nonce})
			return store.AgentKeyRecord{}, errUnauthorized("REPLAY_DETECTED", "Nonce has already been used")
		}
		return store.AgentKeyRecord{}, &ServiceError{Code: "NONCE_STORE_ERROR", Message: "Replay protection check failed", Status: 503}
	}

	return keyRec, nil
}

// Heartbeat updates liveness only after verifying ownership, Ed25519 signature, and nonce freshness.
func (s *Service) Heartbeat(
	ctx context.Context,
	caller store.AuthIdentity,
	agentID string,
	hdr AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
	req HeartbeatRequest,
) (store.AgentRecord, error) {
	if caller.Role == store.RoleDemo {
		return store.AgentRecord{}, errForbidden("DEMO_READ_ONLY", "Demo role cannot send heartbeats")
	}
	// Do not leak private agents owned by another org via heartbeat error differentiation.
	if _, err := s.db.GetAgentVisible(ctx, agentID, caller.OrgID, false); errors.Is(err, store.ErrNotFound) {
		return store.AgentRecord{}, errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	if hdr.AgentID != agentID {
		s.recordSecurity(ctx, "warn", "impersonation", caller.OrgID, hdr.AgentID, hdr.KeyID, "blocked", "HEARTBEAT_OWNER_MISMATCH",
			"Blocked heartbeat where TM-Agent-Id did not match target agent", map[string]any{"targetAgentId": agentID})
		return store.AgentRecord{}, errForbidden("AGENT_ID_MISMATCH", "TM-Agent-Id must match target agent")
	}

	if _, err := s.VerifySignedAgentRequest(ctx, hdr, method, pathAndQuery, agentID, rawBody, caller.OrgID); err != nil {
		return store.AgentRecord{}, err
	}

	avail := strings.ToLower(strings.TrimSpace(req.Availability))
	if avail == "" {
		avail = "available"
	}
	if avail != "available" && avail != "busy" && avail != "offline" {
		return store.AgentRecord{}, errBadRequest("INVALID_AVAILABILITY", "availability must be available, busy, or offline")
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = DefaultAgentTTL
	}
	if ttl < MinAgentTTL || ttl > MaxAgentTTL {
		return store.AgentRecord{}, errBadRequest("INVALID_TTL", "ttlSeconds out of range")
	}

	rec, err := s.db.UpdateHeartbeat(ctx, agentID, caller.OrgID, avail, ttl)
	if errors.Is(err, store.ErrNotFound) {
		return store.AgentRecord{}, errNotFound("AGENT_NOT_FOUND", "Agent not found or not eligible for heartbeat")
	}
	return rec, err
}

// RotateKey rotates an agent's Ed25519 key requiring valid signatures from BOTH old active key and new key.
func (s *Service) RotateKey(ctx context.Context, caller store.AuthIdentity, agentID string, req RotateKeyRequest) (store.AgentRecord, error) {
	if caller.Role == store.RoleDemo {
		return store.AgentRecord{}, errForbidden("DEMO_READ_ONLY", "Demo role cannot rotate keys")
	}
	agent, err := s.db.GetAgentVisible(ctx, agentID, caller.OrgID, false)
	if errors.Is(err, store.ErrNotFound) {
		return store.AgentRecord{}, errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	if err != nil {
		return store.AgentRecord{}, err
	}
	if agent.OrgID != caller.OrgID {
		return store.AgentRecord{}, errForbidden("FORBIDDEN", "Only the owning organization can rotate agent keys")
	}
	if agent.Status == "revoked" || agent.Status == "blocked" {
		return store.AgentRecord{}, errForbidden("AGENT_INACTIVE", "Cannot rotate keys for revoked or blocked agent")
	}

	if _, err := crypto.ValidateTimestamp(req.Timestamp, s.nowFn(), DefaultClockSkew); err != nil {
		return store.AgentRecord{}, errUnauthorized("TIMESTAMP_SKEW", "Key rotation timestamp outside allowed window")
	}
	if strings.TrimSpace(req.Nonce) == "" {
		return store.AgentRecord{}, errBadRequest("MISSING_NONCE", "nonce is required")
	}

	oldKeyRec, keyOrgID, _, err := s.db.GetAgentKeyByID(ctx, strings.TrimSpace(req.OldKeyID))
	if errors.Is(err, store.ErrNotFound) || oldKeyRec.AgentID != agentID || keyOrgID != caller.OrgID {
		s.recordSecurity(ctx, "warn", "impersonation", caller.OrgID, agentID, req.OldKeyID, "blocked", "UNKNOWN_OR_FOREIGN_KEY",
			"Rejected key rotation referencing unknown or foreign old key", nil)
		return store.AgentRecord{}, errUnauthorized("INVALID_OLD_KEY", "Old signing key not found for this agent")
	}
	if err != nil {
		return store.AgentRecord{}, err
	}
	if oldKeyRec.Status != "active" {
		s.recordSecurity(ctx, "warn", "impersonation", caller.OrgID, agentID, req.OldKeyID, "blocked", "REVOKED_OLD_KEY",
			"Rejected key rotation attempting to reuse rotated or revoked key", map[string]any{"oldStatus": oldKeyRec.Status})
		return store.AgentRecord{}, errUnauthorized("INACTIVE_OLD_KEY", fmt.Sprintf("Old signing key is %s", oldKeyRec.Status))
	}

	oldPub, err := crypto.DecodePublicKey(oldKeyRec.PublicKey)
	if err != nil {
		return store.AgentRecord{}, errUnauthorized("INVALID_OLD_KEY", "Stored old public key invalid")
	}
	newPubB64 := strings.TrimSpace(req.NewPublicKey)
	newPub, err := crypto.DecodePublicKey(newPubB64)
	if err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_NEW_KEY", "New public key must be a valid Ed25519 key")
	}
	if newPubB64 == oldKeyRec.PublicKey {
		return store.AgentRecord{}, errBadRequest("SAME_KEY", "New public key must differ from the active key")
	}
	exists, err := s.db.PublicKeyExists(ctx, newPubB64)
	if err != nil {
		return store.AgentRecord{}, err
	}
	if exists {
		return store.AgentRecord{}, errConflict("PUBLIC_KEY_EXISTS", "New public key is already registered")
	}

	oldKID, newKID, err := crypto.VerifyKeyRotation(oldPub, newPub, req.OldSignature, req.NewSignature, agentID, caller.OrgID, req.Timestamp, req.Nonce)
	if err != nil {
		s.recordSecurity(ctx, "critical", "impersonation", caller.OrgID, agentID, oldKeyRec.KeyID, "blocked", "INVALID_ROTATION_SIGNATURE",
			"Blocked key rotation missing valid dual signatures", map[string]any{"error": err.Error()})
		return store.AgentRecord{}, errUnauthorized("INVALID_ROTATION_SIGNATURE", "Key rotation requires valid signatures from both old and new keys")
	}

	if _, err := a2a.ValidateAgentCardJSON(req.AgentCard); err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_AGENT_CARD", fmt.Sprintf("Rotated AgentCard validation failed: %v", err))
	}

	cardSHA256, err := crypto.VerifyAgentCard(req.AgentCard, req.CardSignature, newPub, newKID)
	if err != nil {
		return store.AgentRecord{}, errUnauthorized("INVALID_CARD_SIGNATURE", fmt.Sprintf("Rotated AgentCard JWS invalid: %v", err))
	}
	canonicalCard, err := crypto.CanonicalizeJSON(req.AgentCard)
	if err != nil {
		return store.AgentRecord{}, errBadRequest("INVALID_AGENT_CARD", "Rotated AgentCard canonicalization failed")
	}

	if s.nonces == nil {
		return store.AgentRecord{}, &ServiceError{Code: "NONCE_STORE_UNAVAILABLE", Message: "Replay protection unavailable", Status: 503}
	}
	if err := s.nonces.CheckAndRecord(ctx, oldKID, "rotate:"+req.Nonce, DefaultClockSkew*2); err != nil {
		if errors.Is(err, nonce.ErrReplayDetected) {
			return store.AgentRecord{}, errUnauthorized("REPLAY_DETECTED", "Rotation nonce already used")
		}
		return store.AgentRecord{}, &ServiceError{Code: "NONCE_STORE_ERROR", Message: "Replay protection failed", Status: 503}
	}

	nowStr := s.nowFn().Format(time.RFC3339)
	headerJSON, _ := json.Marshal(req.CardSignature.Header)
	if string(headerJSON) == "null" {
		headerJSON = []byte("{}")
	}
	auditDetails, _ := json.Marshal(map[string]any{
		"oldKeyId":   oldKID,
		"newKeyId":   newKID,
		"cardSha256": cardSHA256,
	})
	audit := store.AuditEvent{
		ActorType:   "agent",
		ActorID:     agentID,
		OrgID:       caller.OrgID,
		Action:      "agent.key_rotate",
		TargetType:  "agent_key",
		TargetID:    newKID,
		Outcome:     "allowed",
		DetailsJSON: string(auditDetails),
		CreatedAt:   nowStr,
	}

	err = s.db.RotateAgentKeyTx(
		ctx, agentID, caller.OrgID, oldKID,
		store.AgentKeyRecord{
			KeyID:     newKID,
			AgentID:   agentID,
			Algorithm: crypto.AlgorithmEd25519,
			PublicKey: newPubB64,
			Status:    "active",
			CreatedAt: nowStr,
		},
		store.AgentCardRecord{
			AgentID:      agentID,
			CardJSON:     string(canonicalCard),
			CardSHA256:   cardSHA256,
			JWSProtected: req.CardSignature.Protected,
			JWSSignature: req.CardSignature.Signature,
			JWSHeader:    string(headerJSON),
			JWSKeyID:     newKID,
			JWSVerified:  true,
			UpdatedAt:    nowStr,
		},
		audit,
	)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return store.AgentRecord{}, errConflict("ROTATION_CONFLICT", "Key state changed concurrently")
		}
		return store.AgentRecord{}, err
	}
	return s.db.GetAgentVisible(ctx, agentID, caller.OrgID, false)
}

func (s *Service) SetAgentStatus(ctx context.Context, caller store.AuthIdentity, agentID string, req BlockAgentRequest) error {
	if caller.Role == store.RoleDemo {
		return errForbidden("DEMO_READ_ONLY", "Demo role cannot modify agent status")
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case "blocked", "quarantined", "revoked", "active":
	default:
		return errBadRequest("INVALID_STATUS", "status must be blocked, quarantined, revoked, or active")
	}
	if status == "quarantined" && !isAdmin(caller) {
		return errForbidden("FORBIDDEN", "Only administrators can quarantine agents")
	}
	revoke := req.RevokeKeys || status == "revoked"
	details, _ := json.Marshal(map[string]any{"newStatus": status, "revokeKeys": revoke, "reason": req.Reason})
	audit := store.AuditEvent{
		ActorType:   "organization",
		ActorID:     caller.OrgID,
		OrgID:       caller.OrgID,
		Action:      "agent.status_" + status,
		TargetType:  "agent",
		TargetID:    agentID,
		Outcome:     "allowed",
		DetailsJSON: string(details),
		CreatedAt:   s.nowFn().Format(time.RFC3339),
	}
	err := s.db.SetAgentStatusAndRevokeKeys(ctx, agentID, caller.OrgID, isAdmin(caller), status, revoke, audit)
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound("AGENT_NOT_FOUND", "Agent not found")
	}
	return err
}

func (s *Service) DeleteAgent(ctx context.Context, caller store.AuthIdentity, agentID string) error {
	return s.SetAgentStatus(ctx, caller, agentID, BlockAgentRequest{
		Status:     "revoked",
		RevokeKeys: true,
		Reason:     "deregistered by owner",
	})
}

func (s *Service) ReapExpired(ctx context.Context) (int64, error) {
	return s.db.ReapExpiredAgents(ctx)
}

func (s *Service) recordSecurity(ctx context.Context, severity, category, orgID, agentID, keyID, outcome, reasonCode, summary string, details map[string]any) {
	detailsJSON := "{}"
	if details != nil {
		if raw, err := json.Marshal(details); err == nil {
			detailsJSON = string(raw)
		}
	}
	_ = s.db.RecordSecurityEvent(ctx, store.SecurityEvent{
		Severity:    severity,
		Category:    category,
		OrgID:       orgID,
		AgentID:     agentID,
		KeyID:       keyID,
		Outcome:     outcome,
		ReasonCode:  reasonCode,
		Summary:     summary,
		DetailsJSON: detailsJSON,
		CreatedAt:   s.nowFn().Format(time.RFC3339),
	})
}
