package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
	"trustmesh/internal/store"
)

const (
	VerdictVerified          = "VERIFIED"
	VerdictPartiallyVerified = "PARTIALLY_VERIFIED"
	VerdictFailed            = "FAILED"
	VerdictTampered          = "TAMPERED"
)

// OutputContract optionally carried inside task metadata["urn:trustmesh:ext:trust:v1"].outputContract.
type OutputContract struct {
	RequireArtifact      bool     `json:"requireArtifact,omitempty"`
	RequiredFields       []string `json:"requiredFields,omitempty"`
	RequiredSubstrings   []string `json:"requiredSubstrings,omitempty"`
	ExpectedOutputSHA256 string   `json:"expectedOutputSha256,omitempty"`
	MinParts             int      `json:"minParts,omitempty"`
}

// CheckResult documents a single deterministic verification check.
type CheckResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Result holds the deterministic verification verdict and reproducible hashes.
type Result struct {
	Verdict        string        `json:"verdict"`
	Score          float64       `json:"score"`
	InputSHA256    string        `json:"inputSha256"`
	OutputSHA256   string        `json:"outputSha256"`
	EvidenceSHA256 string        `json:"evidenceSha256"`
	Checks         []CheckResult `json:"checks"`
}

// Evaluate deterministically verifies a persisted A2A task without any LLM dependency.
func Evaluate(task store.TaskRecord) Result {
	inputSHA := canonicalSHA256([]byte(task.HistoryJSON))
	outputSHA := canonicalSHA256([]byte(task.ArtifactsJSON))

	contract := extractContract(task.MetadataJSON)
	var artifacts []a2a.Artifact
	_ = json.Unmarshal([]byte(task.ArtifactsJSON), &artifacts)
	var history []a2a.Message
	_ = json.Unmarshal([]byte(task.HistoryJSON), &history)

	var checks []CheckResult
	tampered := false

	// 1. Completion state check.
	completed := task.State == string(a2a.TaskStateCompleted)
	checks = append(checks, CheckResult{
		Name:   "task_completed",
		Passed: completed,
		Detail: "task state is " + task.State,
	})

	// 2. Output artifact presence check.
	requireArtifact := contract.RequireArtifact
	if !hasAnyContract(task.MetadataJSON) && completed {
		requireArtifact = true
	}
	hasArtifact := len(artifacts) > 0 && hasNonEmptyPart(artifacts)
	if requireArtifact {
		checks = append(checks, CheckResult{
			Name:   "artifacts_present",
			Passed: hasArtifact,
			Detail: "non-empty output artifact required",
		})
	} else {
		checks = append(checks, CheckResult{
			Name:   "artifacts_present",
			Passed: true,
			Detail: "artifact not strictly required by contract",
		})
	}

	// 3. Hash / integrity verification (expectedOutputSha256 & self-declared artifact digests).
	hashPassed := true
	hashDetail := "no external hash conflict detected"
	if exp := strings.ToLower(strings.TrimSpace(contract.ExpectedOutputSHA256)); exp != "" {
		if exp != outputSHA {
			hashPassed = false
			tampered = true
			hashDetail = "output SHA-256 mismatch against contract expectedOutputSha256"
		} else {
			hashDetail = "output SHA-256 matched contract expectedOutputSha256"
		}
	}
	if !tampered {
		for _, art := range artifacts {
			declared := declaredArtifactDigest(art)
			if declared == "" {
				continue
			}
			actual := canonicalSHA256(artifactContentBytes(art))
			if strings.ToLower(declared) != actual {
				hashPassed = false
				tampered = true
				hashDetail = "artifact " + art.ArtifactID + " declared digest mismatch (possible tampering)"
				break
			}
		}
	}
	checks = append(checks, CheckResult{
		Name:   "artifact_hash_match",
		Passed: hashPassed,
		Detail: hashDetail,
	})

	// 4. Acceptance criteria checks (minParts, requiredSubstrings, requiredFields).
	criteriaTotal := 0
	criteriaPassed := 0

	if contract.MinParts > 0 {
		criteriaTotal++
		partsCount := countParts(artifacts)
		ok := partsCount >= contract.MinParts
		if ok {
			criteriaPassed++
		}
		checks = append(checks, CheckResult{
			Name:   "min_parts",
			Passed: ok,
			Detail: "verified minimum artifact part count",
		})
	}

	allText := collectArtifactText(artifacts)
	for _, sub := range contract.RequiredSubstrings {
		criteriaTotal++
		ok := strings.Contains(strings.ToLower(allText), strings.ToLower(sub))
		if ok {
			criteriaPassed++
		}
		checks = append(checks, CheckResult{
			Name:   "required_substring",
			Passed: ok,
			Detail: "checked substring: " + sub,
		})
	}

	if len(contract.RequiredFields) > 0 {
		fields := collectJSONFields(artifacts)
		for _, f := range contract.RequiredFields {
			criteriaTotal++
			_, ok := fields[f]
			if ok {
				criteriaPassed++
			}
			checks = append(checks, CheckResult{
				Name:   "required_field",
				Passed: ok,
				Detail: "checked field: " + f,
			})
		}
	}

	// 5. Evidence completeness (non-empty request history for completed tasks).
	histOK := len(history) > 0
	checks = append(checks, CheckResult{
		Name:   "evidence_completeness",
		Passed: histOK,
		Detail: "persisted task history checked",
	})

	// Compute deterministic verdict.
	verdict := VerdictVerified
	score := 1.0

	switch {
	case tampered:
		verdict = VerdictTampered
		score = 0.0
	case !completed:
		verdict = VerdictFailed
		score = 0.0
	case requireArtifact && !hasArtifact:
		verdict = VerdictFailed
		score = 0.0
	case criteriaTotal > 0 && criteriaPassed == 0:
		verdict = VerdictFailed
		score = 0.0
	case criteriaTotal > 0 && criteriaPassed < criteriaTotal:
		verdict = VerdictPartiallyVerified
		ratio := float64(criteriaPassed) / float64(criteriaTotal)
		score = 0.50 + 0.35*ratio
	case !histOK:
		verdict = VerdictPartiallyVerified
		score = 0.80
	default:
		verdict = VerdictVerified
		score = 1.0
	}

	checksBytes, _ := json.Marshal(checks)
	evidenceSHA := canonicalSHA256(checksBytes)

	return Result{
		Verdict:        verdict,
		Score:          score,
		InputSHA256:    inputSHA,
		OutputSHA256:   outputSHA,
		EvidenceSHA256: evidenceSHA,
		Checks:         checks,
	}
}

func extractContract(metaJSON string) OutputContract {
	if metaJSON == "" || metaJSON == "{}" {
		return OutputContract{}
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal([]byte(metaJSON), &meta); err != nil {
		return OutputContract{}
	}
	extRaw, ok := meta[a2a.TrustExtensionURI]
	if !ok {
		return OutputContract{}
	}
	var ext struct {
		OutputContract OutputContract `json:"outputContract"`
	}
	if err := json.Unmarshal(extRaw, &ext); err != nil {
		return OutputContract{}
	}
	return ext.OutputContract
}

func hasAnyContract(metaJSON string) bool {
	if metaJSON == "" || metaJSON == "{}" {
		return false
	}
	return strings.Contains(metaJSON, `"outputContract"`)
}

func declaredArtifactDigest(art a2a.Artifact) string {
	if art.Metadata == nil {
		return ""
	}
	rawExt, ok := art.Metadata[a2a.TrustExtensionURI]
	if !ok {
		return ""
	}
	extMap, ok := rawExt.(map[string]any)
	if !ok {
		return ""
	}
	sha, _ := extMap["sha256"].(string)
	return strings.TrimSpace(sha)
}

func artifactContentBytes(art a2a.Artifact) []byte {
	raw, err := json.Marshal(art.Parts)
	if err != nil {
		return nil
	}
	if canon, err := crypto.CanonicalizeJSON(raw); err == nil {
		return canon
	}
	return raw
}

func hasNonEmptyPart(artifacts []a2a.Artifact) bool {
	for _, a := range artifacts {
		for _, p := range a.Parts {
			if p.Text != nil && strings.TrimSpace(*p.Text) != "" {
				return true
			}
			if len(p.Raw) > 0 || (p.URL != nil && *p.URL != "") || len(bytes.TrimSpace(p.Data)) > 0 {
				return true
			}
		}
	}
	return false
}

func countParts(artifacts []a2a.Artifact) int {
	n := 0
	for _, a := range artifacts {
		n += len(a.Parts)
	}
	return n
}

func collectArtifactText(artifacts []a2a.Artifact) string {
	var sb strings.Builder
	for _, a := range artifacts {
		for _, p := range a.Parts {
			if p.Text != nil {
				sb.WriteString(*p.Text)
				sb.WriteByte('\n')
			}
			if len(p.Data) > 0 {
				sb.Write(p.Data)
				sb.WriteByte('\n')
			}
		}
	}
	return sb.String()
}

func collectJSONFields(artifacts []a2a.Artifact) map[string]struct{} {
	out := make(map[string]struct{})
	for _, a := range artifacts {
		for _, p := range a.Parts {
			var obj map[string]any
			if len(p.Data) > 0 && json.Unmarshal(p.Data, &obj) == nil {
				for k := range obj {
					out[k] = struct{}{}
				}
			}
			if p.Text != nil && json.Unmarshal([]byte(*p.Text), &obj) == nil {
				for k := range obj {
					out[k] = struct{}{}
				}
			}
		}
	}
	return out
}

func canonicalSHA256(raw []byte) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:])
	}
	if canon, err := crypto.CanonicalizeJSON(raw); err == nil {
		sum := sha256.Sum256(canon)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
