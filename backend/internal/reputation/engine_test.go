package reputation

import (
	"testing"
	"time"

	"trustmesh/internal/store"
	"trustmesh/internal/verifier"
)

func TestReputationPriorProgressionTamperAndReproducibility(t *testing.T) {
	now := time.Now().UTC()
	agent := store.AgentRecord{ID: "agt_1", JWSVerified: true, ActiveKeyID: "kid_1", Status: "active"}

	// Neutral prior for brand-new verified agent.
	initSnap := Compute(agent, nil, nil, now)
	if initSnap.TrustScore != 0.575 || initSnap.TrustState != StateVerified || initSnap.Confidence != 0 {
		// 0.15*1.0 + 0.25*0.5 + 0.35*0.5 + 0.25*0.5 = 0.575
		t.Fatalf("unexpected initial snapshot: %+v", initSnap)
	}

	// Unverified identity stays UNVERIFIED.
	unver := Compute(store.AgentRecord{ID: "agt_u", JWSVerified: false}, nil, nil, now)
	if unver.TrustState != StateUnverified {
		t.Fatalf("expected UNVERIFIED, got %s", unver.TrustState)
	}

	// Repeated clean verified evidence from distinct review orgs reaches TRUSTED.
	var evs []store.EvidenceRecord
	for i := 0; i < 6; i++ {
		evs = append(evs, store.EvidenceRecord{Verdict: verifier.VerdictVerified, Score: 1.0})
	}
	revs := []store.ReviewRecord{
		{ReviewerOrgID: "org_1", Rating: 1.0, EffectiveWeight: 1.0},
		{ReviewerOrgID: "org_2", Rating: 0.95, EffectiveWeight: 1.0},
	}
	trusted1 := Compute(agent, evs, revs, now)
	trusted2 := Compute(agent, evs, revs, now)
	if trusted1.TrustState != StateTrusted {
		t.Fatalf("expected TRUSTED after strong verified evidence, got %+v", trusted1)
	}
	if trusted1.TrustScore != trusted2.TrustScore || trusted1.ExplanationJSON != trusted2.ExplanationJSON {
		t.Fatalf("reputation computation must be strictly deterministic/reproducible")
	}

	// Single tampered event imposes severe penalty and QUARANTINED state.
	evsTampered := append(append([]store.EvidenceRecord{}, evs...), store.EvidenceRecord{Verdict: verifier.VerdictTampered, Score: 0.0})
	tampSnap := Compute(agent, evsTampered, revs, now)
	if tampSnap.TrustState != StateQuarantined || tampSnap.TamperPenalty <= 0 || tampSnap.TrustScore >= trusted1.TrustScore {
		t.Fatalf("expected QUARANTINED and penalty after TAMPERED verdict, got %+v", tampSnap)
	}

	// Dampened same-org spam reviews cannot heavily inflate score.
	spamRevs := make([]store.ReviewRecord, 0, 5)
	for i := 0; i < 5; i++ {
		spamRevs = append(spamRevs, store.ReviewRecord{ReviewerOrgID: "org_same", Rating: 1.0, EffectiveWeight: 0.05})
	}
	spamSnap := Compute(agent, nil, spamRevs, now)
	if spamSnap.ReviewScore > 0.55 {
		t.Fatalf("expected heavily dampened review score <= 0.55, got %.4f", spamSnap.ReviewScore)
	}
}
