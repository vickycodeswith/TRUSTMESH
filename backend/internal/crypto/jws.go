package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var (
	ErrUnsupportedJWSAlg   = errors.New("unsupported jws algorithm (require EdDSA)")
	ErrUnsupportedCrit     = errors.New("unsupported critical jws header parameter")
	ErrInvalidJWSHeader    = errors.New("invalid jws protected header")
	ErrJWSVerificationFail = errors.New("jws signature verification failed")
)

// AgentCardSignature matches canonical A2A v1.0.1 AgentCardSignature (RFC 7515 JWS JSON).
type AgentCardSignature struct {
	Protected string         `json:"protected"`
	Signature string         `json:"signature"`
	Header    map[string]any `json:"header,omitempty"`
}

// CanonicalizeCardWithoutSignatures strips top-level "signatures" strictly and returns
// the RFC 8785 JCS canonicalized JSON bytes and its lowercase hex SHA-256 digest.
func CanonicalizeCardWithoutSignatures(cardJSON []byte) ([]byte, string, error) {
	members, err := ParseStrictJSONObject(cardJSON)
	if err != nil {
		return nil, "", fmt.Errorf("parse agent card: %w", err)
	}
	delete(members, "signatures")

	// Rebuild raw JSON object deterministically and canonicalize via JCS.
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, "", err
		}
		sb.Write(kb)
		sb.WriteByte(':')
		sb.Write(members[k])
	}
	sb.WriteByte('}')

	canonical, err := CanonicalizeJSON([]byte(sb.String()))
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

// SignAgentCard creates an RFC 7515 JWS signature (EdDSA) over the JCS-canonicalized
// AgentCard payload (excluding "signatures"), per A2A v1.0.1 §8.4.
func SignAgentCard(cardJSON []byte, kp KeyPair) (AgentCardSignature, string, error) {
	if len(kp.PrivateKey) != ed25519.PrivateKeySize || len(kp.PublicKey) != ed25519.PublicKeySize {
		return AgentCardSignature{}, "", ErrInvalidPrivateKey
	}
	derivedKID, err := KeyIDFromPublicKey(kp.PublicKey)
	if err != nil {
		return AgentCardSignature{}, "", err
	}
	if kp.KeyID != "" && kp.KeyID != derivedKID {
		return AgentCardSignature{}, "", ErrKeyMismatch
	}

	canonical, cardSHA256, err := CanonicalizeCardWithoutSignatures(cardJSON)
	if err != nil {
		return AgentCardSignature{}, "", err
	}

	headerObj := map[string]string{
		"alg": JWSAlgorithmEdDSA,
		"kid": derivedKID,
		"typ": "JOSE",
	}
	headerRaw, err := json.Marshal(headerObj)
	if err != nil {
		return AgentCardSignature{}, "", err
	}
	headerCanon, err := CanonicalizeJSON(headerRaw)
	if err != nil {
		return AgentCardSignature{}, "", err
	}

	protectedB64 := base64.RawURLEncoding.EncodeToString(headerCanon)
	payloadB64 := base64.RawURLEncoding.EncodeToString(canonical)
	signingInput := []byte(protectedB64 + "." + payloadB64)

	sigBytes := ed25519.Sign(kp.PrivateKey, signingInput)
	sigB64 := base64.RawURLEncoding.EncodeToString(sigBytes)

	return AgentCardSignature{
		Protected: protectedB64,
		Signature: sigB64,
	}, cardSHA256, nil
}

// VerifyAgentCard verifies an RFC 7515 JWS EdDSA signature against the provided Ed25519
// public key and expected key ID, returning the canonical card SHA-256 digest on success.
func VerifyAgentCard(cardJSON []byte, sig AgentCardSignature, pub ed25519.PublicKey, expectedKID string) (string, error) {
	derivedKID, err := KeyIDFromPublicKey(pub)
	if err != nil {
		return "", err
	}
	if expectedKID != "" && expectedKID != derivedKID {
		return "", ErrKeyMismatch
	}

	protectedBytes, err := base64.RawURLEncoding.Strict().DecodeString(sig.Protected)
	if err != nil {
		return "", fmt.Errorf("%w: decode protected header", ErrInvalidJWSHeader)
	}
	headerMap, err := ParseStrictJSONObject(protectedBytes)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidJWSHeader, err)
	}
	if _, hasCrit := headerMap["crit"]; hasCrit {
		return "", ErrUnsupportedCrit
	}

	algRaw, ok := headerMap["alg"]
	if !ok {
		return "", ErrUnsupportedJWSAlg
	}
	var alg string
	if err := json.Unmarshal(algRaw, &alg); err != nil || alg != JWSAlgorithmEdDSA {
		return "", ErrUnsupportedJWSAlg
	}

	kidRaw, ok := headerMap["kid"]
	if !ok {
		return "", fmt.Errorf("%w: missing kid", ErrInvalidJWSHeader)
	}
	var kid string
	if err := json.Unmarshal(kidRaw, &kid); err != nil || kid != derivedKID {
		return "", ErrKeyMismatch
	}

	sigBytes, err := DecodeSignature(sig.Signature)
	if err != nil {
		return "", ErrJWSVerificationFail
	}

	canonical, cardSHA256, err := CanonicalizeCardWithoutSignatures(cardJSON)
	if err != nil {
		return "", err
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(canonical)
	signingInput := []byte(sig.Protected + "." + payloadB64)
	if !ed25519.Verify(pub, signingInput, sigBytes) {
		return "", ErrJWSVerificationFail
	}
	return cardSHA256, nil
}
