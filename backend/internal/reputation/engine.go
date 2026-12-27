package reputation

import (
	"encoding/json"
	"math"
	"time"

	"trustmesh/internal/store"
	"trustmesh/internal/verifier"
)

// Trust state constants.
const (
	StateUnverified  = "UNVERIFIED"
	StateVerified    = "VERIFIED"
	StateTrusted     = "TRUSTED"
	StateRestricted  = "RESTRICTED"
	StateQuarantined = "QUARANTINED"
)

// Transparent, documented model constants.
const (
	NeutralPrior        = 0.50
	WeightIdentity      = 0.15
	WeightReliability   = 0.25
	WeightVerification  = 0.35
	WeightReview        = 0.25
	ReliabilityAlpha    = 0.25
	VerificationAlpha   = 0.30
	ReviewPriorWeight   = 3.0
	TamperPenaltyUnit   = 0.25
	TamperPenaltyMax    = 0.75
	RecoveryCreditUnit  = 0.05
	QuarantineThreshold = 0.30
	RestrictThreshold   = 0.45
	TrustedThreshold    = 0.72
	TrustedConfidence   = 0.50
	Disclaimer          = "This score summarizes recorded evidence under documented rules; it does not prove an agent is honest."
)

// ModelInfo describes the scoring formula for API transparency.
type ModelInfo struct {
	Version            string  `json:"version"`
	NeutralPrior       float64 `json:"neutralPrior"`
	WeightIdentity     float64 `json:"weightIdentity"`
	WeightReliability  float64 `json:"weightReliability"`
	WeightVerification float64 `json:"weightVerification"`
	WeightReview       float64 `json:"weightReview"`
	ReliabilityAlpha   float64 `json:"reliabilityAlpha"`
	VerificationAlpha  float64 `json:"verificationAlpha"`
	ReviewPriorWeight  float64 `json:"reviewPriorWeight"`
	TamperPenaltyUnit  float64 `json:"tamperPenaltyUnit"`
	Disclaimer         string  `json:"disclaimer"`
}

func CurrentModelInfo() ModelInfo {
	return ModelInfo{
		Version:            "trustmesh-bayesian-ewma-v1",
		NeutralPrior:       NeutralPrior,
		WeightIdentity:     WeightIdentity,
		WeightReliability:  WeightReliability,
		WeightVerification: WeightVerification,
		WeightReview:       WeightReview,
		ReliabilityAlpha:   ReliabilityAlpha,
		VerificationAlpha:  VerificationAlpha,
		ReviewPriorWeight:  ReviewPriorWeight,
		TamperPenaltyUnit:  TamperPenaltyUnit,
		Disclaimer:         Disclaimer,
	}
}

// Explanation provides human-readable reasoning behind a computed snapshot.
type Explanation struct {
	ModelVersion       string   `json:"modelVersion"`
	Formula            string   `json:"formula"`
	DistinctReviewOrgs int      `json:"distinctReviewOrgs"`
	ConsecutiveClean   int      `json:"consecutiveClean"`
	Reasons            []string `json:"reasons"`
	Disclaimer         string   `json:"disclaimer"`
}

// Compute reproduces an agent's complete reputation snapshot deterministically
// from identity status, stored evidence_records, and stored reviews.
func Compute(
	agent store.AgentRecord,
	evidence []store.EvidenceRecord,
	reviews []store.ReviewRecord,
	now time.Time,
) store.ReputationSnapshotRecord {
	hasActiveIdentity := agent.JWSVerified && agent.ActiveKeyID != "" && agent.Status != "revoked"
	identityScore := 0.0
	if hasActiveIdentity {
		identityScore = 1.0
	}

	reliability := NeutralPrior
	verification := NeutralPrior
	verifiedCount := 0
	partialCount := 0
	failedCount := 0
	tamperedCount := 0
	consecutiveClean := 0

	for _, ev := range evidence {
		switch ev.Verdict {
		case verifier.VerdictVerified:
			verifiedCount++
			consecutiveClean++
			reliability = ewma(reliability, 1.0, ReliabilityAlpha)
			verification = ewma(verification, ev.Score, VerificationAlpha)
		case verifier.VerdictPartiallyVerified:
			partialCount++
			consecutiveClean = 0
			reliability = ewma(reliability, 0.75, ReliabilityAlpha)
			verification = ewma(verification, ev.Score, VerificationAlpha)
		case verifier.VerdictFailed:
			failedCount++
			consecutiveClean = 0
			reliability = ewma(reliability, 0.0, ReliabilityAlpha)
			verification = ewma(verification, 0.0, VerificationAlpha)
		case verifier.VerdictTampered:
			tamperedCount++
			consecutiveClean = 0
			reliability = ewma(reliability, 0.0, ReliabilityAlpha)
			verification = ewma(verification, 0.0, VerificationAlpha)
		}
	}

	// Bayesian smoothed weighted average over eligible receipt-backed reviews.
	reviewNum := ReviewPriorWeight * NeutralPrior
	reviewDen := ReviewPriorWeight
	distinctOrgs := make(map[string]struct{})
	maxSybilRisk := 0.0
	for _, rev := range reviews {
		if rev.EffectiveWeight <= 0 {
			continue
		}
		reviewNum += rev.EffectiveWeight * rev.Rating
		reviewDen += rev.EffectiveWeight
		distinctOrgs[rev.ReviewerOrgID] = struct{}{}
		if rev.SybilRiskScore > maxSybilRisk {
			maxSybilRisk = rev.SybilRiskScore
		}
	}
	reviewScore := reviewNum / reviewDen

	// Tamper penalty decays only slowly with consecutive clean verified deliveries.
	tamperPenalty := 0.0
	if tamperedCount > 0 {
		rawPen := float64(tamperedCount)*TamperPenaltyUnit - float64(consecutiveClean)*RecoveryCreditUnit
		tamperPenalty = clamp(rawPen, 0.0, TamperPenaltyMax)
	}

	composite := WeightIdentity*identityScore +
		WeightReliability*reliability +
		WeightVerification*verification +
		WeightReview*reviewScore -
		tamperPenalty
	composite = round4(clamp(composite, 0.0, 1.0))

	confidence := round4(clamp(1.0-math.Exp(-float64(len(evidence)+len(distinctOrgs))/6.0), 0.0, 0.9999))

	var reasons []string
	if hasActiveIdentity {
		reasons = append(reasons, "active JWS-verified Ed25519 identity")
	} else {
		reasons = append(reasons, "identity is not actively verified")
	}
	if len(evidence) == 0 && len(reviews) == 0 {
		reasons = append(reasons, "neutral Bayesian prior applied (no verified evidence yet)")
	}
	if tamperedCount > 0 {
		reasons = append(reasons, "tampered evidence detected; severe penalty applied")
	}
	if failedCount > 0 {
		reasons = append(reasons, "failed verification outcomes lowered reliability and verification scores")
	}
	if maxSybilRisk >= 0.70 {
		reasons = append(reasons, "high Sybil/collusion risk indicators flagged on reviews")
	}

	trustState := classifyState(hasActiveIdentity, composite, confidence, tamperedCount, failedCount, maxSybilRisk)
	expl := Explanation{
		ModelVersion:       "trustmesh-bayesian-ewma-v1",
		Formula:            "clamp(0.15*I + 0.25*R_rel + 0.35*V + 0.25*S_rev - P_tamper, 0, 1)",
		DistinctReviewOrgs: len(distinctOrgs),
		ConsecutiveClean:   consecutiveClean,
		Reasons:            reasons,
		Disclaimer:         Disclaimer,
	}
	explJSON, _ := json.Marshal(expl)

	return store.ReputationSnapshotRecord{
		AgentID:           agent.ID,
		TrustScore:        composite,
		IdentityScore:     round4(identityScore),
		ReliabilityScore:  round4(reliability),
		VerificationScore: round4(verification),
		ReviewScore:       round4(reviewScore),
		TamperPenalty:     round4(tamperPenalty),
		Confidence:        confidence,
		EvidenceCount:     len(evidence),
		VerifiedCount:     verifiedCount,
		PartialCount:      partialCount,
		FailedCount:       failedCount,
		TamperedCount:     tamperedCount,
		ReviewCount:       len(reviews),
		SybilRiskScore:    round4(maxSybilRisk),
		TrustState:        trustState,
		ExplanationJSON:   string(explJSON),
		UpdatedAt:         now.UTC().Format(time.RFC3339),
	}
}

func classifyState(hasActiveIdentity bool, score, confidence float64, tamperedCount, failedCount int, sybilRisk float64) string {
	if !hasActiveIdentity {
		return StateUnverified
	}
	if tamperedCount >= 1 || score < QuarantineThreshold {
		return StateQuarantined
	}
	if score < RestrictThreshold || sybilRisk >= 0.70 || (failedCount >= 2 && score < 0.55) {
		return StateRestricted
	}
	if confidence >= TrustedConfidence && score >= TrustedThreshold {
		return StateTrusted
	}
	return StateVerified
}

func ewma(prev, sample, alpha float64) float64 {
	return (1.0-alpha)*prev + alpha*sample
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
