package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
	"trustmesh/internal/store"
)

func TestDeterministicVerifierVerdicts(t *testing.T) {
	// 1. VERIFIED task with matching contract & self-declared artifact sha256.
	parts := []a2a.Part{a2a.TextPart(`{"summary":"ok","citations":["doc-1"]}`)}
	partsRaw, _ := json.Marshal(parts)
	partsCanon, _ := crypto.CanonicalizeJSON(partsRaw)
	sum := sha256.Sum256(partsCanon)
	goodDigest := hex.EncodeToString(sum[:])

	art := []a2a.Artifact{{
		ArtifactID: "art_1",
		Parts:      parts,
		Metadata: map[string]any{
			a2a.TrustExtensionURI: map[string]any{"sha256": goodDigest},
		},
	}}
	artJSON, _ := json.Marshal(art)
	histJSON, _ := json.Marshal([]a2a.Message{{MessageID: "m1", Role: a2a.RoleUser, Parts: []a2a.Part{a2a.TextPart("analyze")}}})
	metaJSON, _ := json.Marshal(map[string]any{
		a2a.TrustExtensionURI: map[string]any{
			"outputContract": OutputContract{
				RequireArtifact:    true,
				RequiredFields:     []string{"summary", "citations"},
				RequiredSubstrings: []string{"doc-1"},
				MinParts:           1,
			},
		},
	})

	res := Evaluate(store.TaskRecord{
		ID:            "t1",
		State:         string(a2a.TaskStateCompleted),
		ArtifactsJSON: string(artJSON),
		HistoryJSON:   string(histJSON),
		MetadataJSON:  string(metaJSON),
	})
	if res.Verdict != VerdictVerified || res.Score != 1.0 {
		t.Fatalf("expected VERIFIED 1.0, got %+v", res)
	}

	// 2. PARTIALLY_VERIFIED when one required field is missing.
	partialMeta, _ := json.Marshal(map[string]any{
		a2a.TrustExtensionURI: map[string]any{
			"outputContract": OutputContract{
				RequiredFields: []string{"summary", "citations", "riskLevel"},
			},
		},
	})
	partial := Evaluate(store.TaskRecord{
		ID:            "t2",
		State:         string(a2a.TaskStateCompleted),
		ArtifactsJSON: string(artJSON),
		HistoryJSON:   string(histJSON),
		MetadataJSON:  string(partialMeta),
	})
	if partial.Verdict != VerdictPartiallyVerified {
		t.Fatalf("expected PARTIALLY_VERIFIED, got %+v", partial)
	}

	// 3. FAILED when task is not completed or artifact missing.
	failed := Evaluate(store.TaskRecord{
		ID:            "t3",
		State:         string(a2a.TaskStateFailed),
		ArtifactsJSON: "[]",
		HistoryJSON:   string(histJSON),
		MetadataJSON:  "{}",
	})
	if failed.Verdict != VerdictFailed || failed.Score != 0.0 {
		t.Fatalf("expected FAILED 0.0, got %+v", failed)
	}

	// 4. TAMPERED when declared artifact digest disagrees with actual content.
	tamperedArt := []a2a.Artifact{{
		ArtifactID: "art_1",
		Parts:      []a2a.Part{a2a.TextPart("ALTERED CONTENT")},
		Metadata: map[string]any{
			a2a.TrustExtensionURI: map[string]any{"sha256": goodDigest},
		},
	}}
	tamperedJSON, _ := json.Marshal(tamperedArt)
	tampered := Evaluate(store.TaskRecord{
		ID:            "t4",
		State:         string(a2a.TaskStateCompleted),
		ArtifactsJSON: string(tamperedJSON),
		HistoryJSON:   string(histJSON),
		MetadataJSON:  "{}",
	})
	if tampered.Verdict != VerdictTampered || tampered.Score != 0.0 {
		t.Fatalf("expected TAMPERED 0.0, got %+v", tampered)
	}
}
