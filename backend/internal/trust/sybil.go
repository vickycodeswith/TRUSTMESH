package trust

import (
	"context"
	"math"
	"time"

	"trustmesh/internal/store"
)

// SybilAssessment captures transparent heuristic collusion/Sybil signals.
// These signals provide risk damping and review flags — NOT perfect Sybil resistance.
type SybilAssessment struct {
	RiskScore        float64  `json:"riskScore"`
	Flags            []string `json:"flags"`
	OrgFactor        float64  `json:"orgFactor"`
	CredFactor       float64  `json:"credFactor"`
	ReciprocalFactor float64  `json:"reciprocalFactor"`
	BurstFactor      float64  `json:"burstFactor"`
	EffectiveWeight  float64  `json:"effectiveWeight"`
}

func (s *Service) assessSybilRisk(
	ctx context.Context,
	reviewer store.AgentRecord,
	subject store.AgentRecord,
	reviewerTrustScore float64,
	now time.Time,
) (SybilAssessment, error) {
	a := SybilAssessment{
		Flags:            make([]string, 0),
		OrgFactor:        1.0,
		CredFactor:       0.25 + 0.75*math.Max(0.0, math.Min(1.0, reviewerTrustScore)),
		ReciprocalFactor: 1.0,
		BurstFactor:      1.0,
	}

	// 1. Same organization / ownership signal.
	if reviewer.OrgID == subject.OrgID {
		a.RiskScore += 0.30
		a.OrgFactor = 0.10
		a.Flags = append(a.Flags, "same_organization")
	}

	// 2. Both accounts newly created (<24h): gentle indicator, does NOT mark malicious.
	cutoff24h := now.Add(-24 * time.Hour)
	revCreated, errR := time.Parse(time.RFC3339, reviewer.CreatedAt)
	subCreated, errS := time.Parse(time.RFC3339, subject.CreatedAt)
	if errR == nil && errS == nil && revCreated.After(cutoff24h) && subCreated.After(cutoff24h) {
		a.RiskScore += 0.15
		a.Flags = append(a.Flags, "new_account_pair")
	}

	// 3. Reciprocal review pattern within 7 days.
	since7d := now.Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	recip, err := s.db.CountReciprocalReviews(ctx, reviewer.ID, subject.ID, since7d)
	if err != nil {
		return SybilAssessment{}, err
	}
	if recip > 0 {
		a.RiskScore += 0.25
		a.ReciprocalFactor = 0.50
		a.Flags = append(a.Flags, "reciprocal_review")
	}

	// 4. Concentrated / burst review activity from same reviewer org within 24h.
	since24h := cutoff24h.Format(time.RFC3339)
	recentFromOrg, err := s.db.CountOrgReviewsToSubjectSince(ctx, reviewer.OrgID, subject.ID, since24h)
	if err != nil {
		return SybilAssessment{}, err
	}
	if recentFromOrg > 0 {
		a.BurstFactor = 1.0 / (1.0 + 0.5*float64(recentFromOrg))
	}
	if recentFromOrg >= 2 {
		a.RiskScore += 0.25
		a.Flags = append(a.Flags, "burst_review_activity")
	}

	// 5. High review concentration across recent reviews for subject.
	existingReviews, err := s.db.ListReviewsBySubject(ctx, subject.ID)
	if err != nil {
		return SybilAssessment{}, err
	}
	if len(existingReviews) >= 3 {
		sameOrgCount := 1 // include this candidate review
		window := existingReviews
		if len(window) > 9 {
			window = window[len(window)-9:]
		}
		for _, r := range window {
			if r.ReviewerOrgID == reviewer.OrgID {
				sameOrgCount++
			}
		}
		if float64(sameOrgCount)/float64(len(window)+1) >= 0.60 {
			a.RiskScore += 0.25
			a.Flags = append(a.Flags, "high_org_concentration")
		}
	}

	// 6. Shared exact endpoint URL (cluster indicator).
	sharedEP, err := s.db.SharedEndpointCount(ctx, reviewer.ID, subject.ID)
	if err != nil {
		return SybilAssessment{}, err
	}
	if sharedEP > 0 {
		a.RiskScore += 0.35
		a.Flags = append(a.Flags, "shared_endpoint")
	}

	if a.RiskScore > 1.0 {
		a.RiskScore = 1.0
	}
	a.EffectiveWeight = math.Round(a.OrgFactor*a.CredFactor*a.ReciprocalFactor*a.BurstFactor*10000) / 10000
	return a, nil
}
