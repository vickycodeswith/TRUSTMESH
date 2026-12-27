package a2a

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/crypto"
)

const (
	HubReqDomain       = "TRUSTMESH-HUB-REQ-V1"
	HeaderHubKeyID     = "TM-Hub-Key-Id"
	HeaderHubTimestamp = "TM-Hub-Timestamp"
	HeaderHubNonce     = "TM-Hub-Nonce"
	HeaderHubSignature = "TM-Hub-Signature"
	HubAuthMaxSkew     = 120 * time.Second
)

// CanonicalHubRequestString builds the deterministic signing payload for Hub-to-agent requests.
func CanonicalHubRequestString(method, pathAndQuery, targetAgentID, timestamp, nonce string, body []byte) string {
	return strings.Join([]string{
		HubReqDomain,
		strings.ToUpper(strings.TrimSpace(method)),
		pathAndQuery,
		targetAgentID,
		timestamp,
		nonce,
		crypto.HashBodySHA256(body),
	}, "\n")
}

// SignHubRequest attaches verifiable Hub Ed25519 signature headers to an outbound request.
func SignHubRequest(req *http.Request, hubKP crypto.KeyPair, targetAgentID string, body []byte) error {
	ts := time.Now().UTC().Format(time.RFC3339)
	nonce, err := crypto.RandomUUIDv4()
	if err != nil {
		return err
	}
	payload := CanonicalHubRequestString(req.Method, req.URL.RequestURI(), targetAgentID, ts, nonce, body)
	sig, err := crypto.EncodeSignature(ed25519.Sign(hubKP.PrivateKey, []byte(payload)))
	if err != nil {
		return err
	}
	req.Header.Set(HeaderHubKeyID, hubKP.KeyID)
	req.Header.Set(HeaderHubTimestamp, ts)
	req.Header.Set(HeaderHubNonce, nonce)
	req.Header.Set(HeaderHubSignature, sig)
	return nil
}

// NewHubSignatureVerifier returns an AgentServer authCheckFunc that cryptographically
// verifies Hub identity, timestamp freshness, and replay protection on inbound requests.
func NewHubSignatureVerifier(hubPub ed25519.PublicKey, expectedHubKID, targetAgentID string) func(*http.Request, []byte) *ProtocolError {
	var mu sync.Mutex
	seen := make(map[string]time.Time)

	return func(r *http.Request, rawBody []byte) *ProtocolError {
		kid := strings.TrimSpace(r.Header.Get(HeaderHubKeyID))
		ts := strings.TrimSpace(r.Header.Get(HeaderHubTimestamp))
		nonce := strings.TrimSpace(r.Header.Get(HeaderHubNonce))
		sigB64 := strings.TrimSpace(r.Header.Get(HeaderHubSignature))
		if kid == "" || ts == "" || nonce == "" || sigB64 == "" {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_AUTH_REQUIRED", Message: "missing Hub signature headers", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}
		if expectedHubKID != "" && kid != expectedHubKID {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_KEY_MISMATCH", Message: "unexpected Hub key ID", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}
		now := time.Now().UTC()
		if _, err := crypto.ValidateTimestamp(ts, now, HubAuthMaxSkew); err != nil {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_TIMESTAMP_SKEW", Message: "Hub request timestamp outside allowed window", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}
		sig, err := crypto.DecodeSignature(sigB64)
		if err != nil {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_SIGNATURE_INVALID", Message: "malformed Hub signature", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}
		payload := CanonicalHubRequestString(r.Method, r.URL.RequestURI(), targetAgentID, ts, nonce, rawBody)
		if !ed25519.Verify(hubPub, []byte(payload), sig) {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_SIGNATURE_INVALID", Message: "Hub signature verification failed", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}

		mu.Lock()
		defer mu.Unlock()
		// Bound in-memory replay map for 8 GB M2 safety.
		if len(seen) > 4096 {
			for k, exp := range seen {
				if now.After(exp) {
					delete(seen, k)
				}
			}
		}
		if exp, exists := seen[nonce]; exists && now.Before(exp) {
			return &ProtocolError{Code: CodeInvalidRequest, Reason: "HUB_REPLAY_DETECTED", Message: "Hub request nonce already used", HTTPStatus: http.StatusUnauthorized, GRPCStatus: "UNAUTHENTICATED"}
		}
		seen[nonce] = now.Add(HubAuthMaxSkew * 2)
		return nil
	}
}
