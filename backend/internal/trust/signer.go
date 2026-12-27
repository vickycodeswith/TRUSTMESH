package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"trustmesh/internal/crypto"
)

const (
	ReceiptDomain = "TRUSTMESH-RECEIPT-V1"
	ReviewDomain  = "TRUSTMESH-REVIEW-V1"
)

// LoadOrCreateHubKeyPair loads an existing 0600 Ed25519 hub key seed or generates one locally.
func LoadOrCreateHubKeyPair(path string) (crypto.KeyPair, error) {
	if strings.TrimSpace(path) == "" {
		return crypto.KeyPair{}, errors.New("hub key path must not be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return crypto.KeyPair{}, err
	}
	if _, err := os.Lstat(abs); err == nil {
		return crypto.LoadSeedFile(abs)
	} else if !errors.Is(err, os.ErrNotExist) {
		return crypto.KeyPair{}, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return crypto.KeyPair{}, fmt.Errorf("create hub key dir: %w", err)
	}
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return crypto.KeyPair{}, err
	}
	if err := crypto.SaveSeedFile(abs, kp.PrivateKey); err != nil {
		return crypto.KeyPair{}, err
	}
	return kp, nil
}

// CanonicalReceiptString constructs the deterministic signing input for an execution receipt.
func CanonicalReceiptString(
	receiptID, taskID, requesterAgentID, executorAgentID, callerAssignID, execAssignID,
	inputSHA256, outputSHA256, evidenceSHA256, completionStatus, verdict, completedAt string,
) string {
	return strings.Join([]string{
		ReceiptDomain,
		receiptID,
		taskID,
		requesterAgentID,
		executorAgentID,
		callerAssignID,
		execAssignID,
		strings.ToLower(inputSHA256),
		strings.ToLower(outputSHA256),
		strings.ToLower(evidenceSHA256),
		completionStatus,
		verdict,
		completedAt,
	}, "\n")
}

// HashAndSignReceipt returns the canonical receipt SHA-256 hash and Hub Ed25519 signature.
func HashAndSignReceipt(kp crypto.KeyPair, canonical string) (receiptHash, sigB64 string, err error) {
	sum := sha256.Sum256([]byte(canonical))
	receiptHash = hex.EncodeToString(sum[:])
	sigB64, err = crypto.EncodeSignature(ed25519.Sign(kp.PrivateKey, []byte(receiptHash)))
	if err != nil {
		return "", "", err
	}
	return receiptHash, sigB64, nil
}

// VerifyReceiptSignature checks the Hub Ed25519 signature over the receipt hash.
func VerifyReceiptSignature(pub ed25519.PublicKey, receiptHash, sigB64 string) error {
	sig, err := crypto.DecodeSignature(sigB64)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, []byte(receiptHash), sig) {
		return crypto.ErrInvalidSignature
	}
	return nil
}

// CanonicalReviewString builds the deterministic payload signed by the reviewer agent.
func CanonicalReviewString(taskID, receiptID, receiptHash, reviewerAgentID, subjectAgentID string, rating float64, outcomeTag, comment, timestamp, nonce string) string {
	commentSum := sha256.Sum256([]byte(comment))
	return strings.Join([]string{
		ReviewDomain,
		taskID,
		receiptID,
		strings.ToLower(receiptHash),
		reviewerAgentID,
		subjectAgentID,
		fmt.Sprintf("%.4f", rating),
		outcomeTag,
		hex.EncodeToString(commentSum[:]),
		timestamp,
		nonce,
	}, "\n")
}

// SignReview signs a review submission with the reviewer agent's Ed25519 key.
func SignReview(kp crypto.KeyPair, taskID, receiptID, receiptHash, reviewerAgentID, subjectAgentID string, rating float64, outcomeTag, comment, timestamp, nonce string) (string, error) {
	canonical := CanonicalReviewString(taskID, receiptID, receiptHash, reviewerAgentID, subjectAgentID, rating, outcomeTag, comment, timestamp, nonce)
	return crypto.EncodeSignature(ed25519.Sign(kp.PrivateKey, []byte(canonical)))
}

// VerifyReviewSignature verifies a reviewer agent's Ed25519 signature over a review payload.
func VerifyReviewSignature(pub ed25519.PublicKey, sigB64, taskID, receiptID, receiptHash, reviewerAgentID, subjectAgentID string, rating float64, outcomeTag, comment, timestamp, nonce string) error {
	sig, err := crypto.DecodeSignature(sigB64)
	if err != nil {
		return err
	}
	canonical := CanonicalReviewString(taskID, receiptID, receiptHash, reviewerAgentID, subjectAgentID, rating, outcomeTag, comment, timestamp, nonce)
	if !ed25519.Verify(pub, []byte(canonical), sig) {
		return crypto.ErrInvalidSignature
	}
	return nil
}
