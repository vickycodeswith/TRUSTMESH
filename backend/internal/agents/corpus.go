package agents

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

const DefaultCorpusID = "incident-pack-01"

type CorpusDocument struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Tags    []string `json:"tags"`
	Content string   `json:"content"`
	SHA256  string   `json:"sha256"`
}

type CorpusInfo struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	DocumentCount int    `json:"documentCount"`
}

var corpora = map[string][]CorpusDocument{
	DefaultCorpusID: buildIncidentPack(),
}

func buildIncidentPack() []CorpusDocument {
	docs := []CorpusDocument{
		{
			ID:      "INC-001",
			Title:   "API Gateway Latency Spike and Retry Storm",
			Tags:    []string{"latency", "retry", "reliability", "timeout", "gateway"},
			Content: "Unbounded client retries without jitter amplified a 400ms downstream slowdown into a 12-second outage. Bounding retries to 2 attempts with explicit timeouts reduced cascading failures by 91%.",
		},
		{
			ID:      "INC-002",
			Title:   "Cross-Tenant Authorization Bypass in Agent Directory",
			Tags:    []string{"auth", "security", "isolation", "private", "tenant"},
			Content: "A lookup endpoint checked visibility on list responses but omitted tenant scoping on detail and streaming routes. Enforcing organization isolation inside the repository SQL WHERE clause closed the leak.",
		},
		{
			ID:      "INC-003",
			Title:   "Forged Review Signals and Same-Organization Inflation",
			Tags:    []string{"trust", "review", "sybil", "reputation", "collusion"},
			Content: "Agents linked to the same organization exchanged high ratings without backing receipts. Requiring cryptographic execution receipts, unique reviewer-task bindings, and same-organization damping prevented rating inflation.",
		},
		{
			ID:      "INC-004",
			Title:   "Artifact Integrity Mismatch After Task Completion",
			Tags:    []string{"integrity", "tamper", "hash", "verification", "receipt"},
			Content: "A worker returned a completed status with modified artifact content that failed SHA-256 verification. Automated deterministic hash checks flagged the output TAMPERED and triggered quarantine and reassignment.",
		},
	}
	for i := range docs {
		sum := sha256.Sum256([]byte(docs[i].Content))
		docs[i].SHA256 = hex.EncodeToString(sum[:])
	}
	return docs
}

func ListCorpora() []CorpusInfo {
	out := make([]CorpusInfo, 0, len(corpora))
	for id, docs := range corpora {
		out = append(out, CorpusInfo{
			ID:            id,
			Title:         "Service Reliability & Trust Incidents (Offline Deterministic Corpus)",
			DocumentCount: len(docs),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SearchCorpus performs deterministic keyword matching against a bundled offline corpus.
func SearchCorpus(corpusID, query string) []CorpusDocument {
	docs, ok := corpora[corpusID]
	if !ok {
		return nil
	}
	terms := tokenize(query)
	if len(terms) == 0 {
		out := make([]CorpusDocument, len(docs))
		copy(out, docs)
		return out
	}

	type scored struct {
		doc   CorpusDocument
		score int
	}
	var matches []scored
	for _, d := range docs {
		score := 0
		hay := strings.ToLower(d.Title + " " + d.Content + " " + strings.Join(d.Tags, " "))
		for _, term := range terms {
			if strings.Contains(hay, term) {
				score++
			}
		}
		if score > 0 {
			matches = append(matches, scored{doc: d, score: score})
		}
	}
	// If query terms are overly generic, return full corpus so collaboration stays grounded.
	if len(matches) == 0 {
		out := make([]CorpusDocument, len(docs))
		copy(out, docs)
		return out
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].doc.ID < matches[j].doc.ID
	})
	out := make([]CorpusDocument, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.doc)
	}
	return out
}

func CorpusDocumentIDs(corpusID string) map[string]CorpusDocument {
	docs := corpora[corpusID]
	m := make(map[string]CorpusDocument, len(docs))
	for _, d := range docs {
		m[d.ID] = d
	}
	return m
}

func tokenize(s string) []string {
	raw := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-')
	})
	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, t := range raw {
		if len(t) < 3 {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
