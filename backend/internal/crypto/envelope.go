package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RequestDomain  = "TRUSTMESH-REQ-V1"
	PoPDomain      = "TRUSTMESH-POP-V1"
	RotationDomain = "TRUSTMESH-ROTATE-V1"
	DefaultMaxSkew = 120 * time.Second
)

var ErrTimestampSkew = errors.New("request timestamp outside allowed clock skew window")

// HashBodySHA256 returns the lowercase hex SHA-256 digest of raw bytes.
func HashBodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ValidateTimestamp checks RFC3339 timestamp formatting and enforces clock skew bounds.
func ValidateTimestamp(ts string, now time.Time, maxSkew time.Duration) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(ts))
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp: %w", err)
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	diff := now.UTC().Sub(parsed.UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return time.Time{}, ErrTimestampSkew
	}
	return parsed.UTC(), nil
}

// CanonicalRequestString constructs an unambiguous newline-delimited canonical signing string.
func CanonicalRequestString(method, pathAndQuery, targetAgentID, tenant, timestamp, nonce, bodySHA256 string) string {
	return strings.Join([]string{
		RequestDomain,
		strings.ToUpper(strings.TrimSpace(method)),
		pathAndQuery,
		targetAgentID,
		tenant,
		timestamp,
		nonce,
		strings.ToLower(bodySHA256),
	}, "\n")
}

// SignRequest signs a canonical HTTP request envelope using Ed25519.
func SignRequest(kp KeyPair, method, pathAndQuery, targetAgentID, tenant, timestamp, nonce string, body []byte) (string, error) {
	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return "", ErrInvalidPrivateKey
	}
	payload := CanonicalRequestString(method, pathAndQuery, targetAgentID, tenant, timestamp, nonce, HashBodySHA256(body))
	return EncodeSignature(ed25519.Sign(kp.PrivateKey, []byte(payload)))
}

// VerifyRequest verifies a canonical HTTP request envelope signature.
func VerifyRequest(pub ed25519.PublicKey, sigB64, method, pathAndQuery, targetAgentID, tenant, timestamp, nonce string, body []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	sig, err := DecodeSignature(sigB64)
	if err != nil {
		return ErrInvalidSignature
	}
	payload := CanonicalRequestString(method, pathAndQuery, targetAgentID, tenant, timestamp, nonce, HashBodySHA256(body))
	if !ed25519.Verify(pub, []byte(payload), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// CanonicalPoPString builds the Proof-of-Possession signing payload for agent registration.
func CanonicalPoPString(orgID, agentName, pubKeyB64, cardSHA256, nonce string) string {
	return strings.Join([]string{
		PoPDomain,
		orgID,
		agentName,
		pubKeyB64,
		strings.ToLower(cardSHA256),
		nonce,
	}, "\n")
}

// SignPoPChallenge signs a registration PoP challenge.
func SignPoPChallenge(kp KeyPair, orgID, agentName, cardSHA256, nonce string) (string, error) {
	pubB64, err := EncodePublicKey(kp.PublicKey)
	if err != nil {
		return "", err
	}
	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return "", ErrInvalidPrivateKey
	}
	payload := CanonicalPoPString(orgID, agentName, pubB64, cardSHA256, nonce)
	return EncodeSignature(ed25519.Sign(kp.PrivateKey, []byte(payload)))
}

// VerifyPoPChallenge verifies a registration PoP challenge signature.
func VerifyPoPChallenge(pub ed25519.PublicKey, sigB64, orgID, agentName, cardSHA256, nonce string) error {
	pubB64, err := EncodePublicKey(pub)
	if err != nil {
		return err
	}
	sig, err := DecodeSignature(sigB64)
	if err != nil {
		return ErrInvalidSignature
	}
	payload := CanonicalPoPString(orgID, agentName, pubB64, cardSHA256, nonce)
	if !ed25519.Verify(pub, []byte(payload), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// CanonicalKeyRotationString builds the dual-signed key rotation payload.
func CanonicalKeyRotationString(agentID, orgID, oldKID, newKID, newPubKeyB64, timestamp, nonce string) string {
	return strings.Join([]string{
		RotationDomain,
		agentID,
		orgID,
		oldKID,
		newKID,
		newPubKeyB64,
		timestamp,
		nonce,
	}, "\n")
}

// SignKeyRotation signs a key rotation payload with the given key pair.
func SignKeyRotation(kp KeyPair, agentID, orgID, oldKID, newKID, newPubKeyB64, timestamp, nonce string) (string, error) {
	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return "", ErrInvalidPrivateKey
	}
	payload := CanonicalKeyRotationString(agentID, orgID, oldKID, newKID, newPubKeyB64, timestamp, nonce)
	return EncodeSignature(ed25519.Sign(kp.PrivateKey, []byte(payload)))
}

// VerifyKeyRotation verifies BOTH old active key and new key signatures over the rotation payload.
func VerifyKeyRotation(oldPub, newPub ed25519.PublicKey, oldSigB64, newSigB64, agentID, orgID, timestamp, nonce string) (oldKID, newKID string, err error) {
	oldKID, err = KeyIDFromPublicKey(oldPub)
	if err != nil {
		return "", "", err
	}
	newKID, err = KeyIDFromPublicKey(newPub)
	if err != nil {
		return "", "", err
	}
	newPubB64, err := EncodePublicKey(newPub)
	if err != nil {
		return "", "", err
	}
	oldSig, err := DecodeSignature(oldSigB64)
	if err != nil {
		return "", "", fmt.Errorf("old key signature: %w", ErrInvalidSignature)
	}
	newSig, err := DecodeSignature(newSigB64)
	if err != nil {
		return "", "", fmt.Errorf("new key signature: %w", ErrInvalidSignature)
	}
	payload := []byte(CanonicalKeyRotationString(agentID, orgID, oldKID, newKID, newPubB64, timestamp, nonce))
	if !ed25519.Verify(oldPub, payload, oldSig) {
		return "", "", fmt.Errorf("old key signature: %w", ErrInvalidSignature)
	}
	if !ed25519.Verify(newPub, payload, newSig) {
		return "", "", fmt.Errorf("new key signature: %w", ErrInvalidSignature)
	}
	return oldKID, newKID, nil
}
