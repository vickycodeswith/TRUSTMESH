package agents

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
)

type Finding struct {
	DocID   string `json:"docId"`
	Title   string `json:"title"`
	Excerpt string `json:"excerpt"`
	SHA256  string `json:"sha256"`
}

type ResearchOutput struct {
	CorpusID  string    `json:"corpusId"`
	Query     string    `json:"query"`
	Findings  []Finding `json:"findings"`
	Citations []string  `json:"citations"`
}

type WriterOutput struct {
	Title     string   `json:"title"`
	Summary   string   `json:"summary"`
	KeyRisks  []string `json:"keyRisks"`
	Citations []string `json:"citations"`
	Report    string   `json:"report"`
}

type VerificationOutput struct {
	Verdict   string   `json:"verdict"`
	Score     float64  `json:"score"`
	Citations []string `json:"citations"`
	Checks    []string `json:"checks"`
}

type ResearcherHandler struct {
	Name string
}

func (h *ResearcherHandler) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	if err := ctx.Err(); err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrUnsupportedOperation("request canceled")
	}
	input, err := extractSubtaskInput(req.Message)
	if err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrInvalidParams("invalid research input: " + err.Error())
	}
	corpusID := input.CorpusID
	if corpusID == "" {
		corpusID = DefaultCorpusID
	}
	docs := SearchCorpus(corpusID, input.Prompt)
	if len(docs) == 0 {
		return a2a.SendMessageResponse{}, a2a.ErrInvalidParams("unknown corpusId: " + corpusID)
	}
	findings := make([]Finding, 0, len(docs))
	citations := make([]string, 0, len(docs))
	for _, d := range docs {
		findings = append(findings, Finding{DocID: d.ID, Title: d.Title, Excerpt: d.Content, SHA256: d.SHA256})
		citations = append(citations, d.ID)
	}
	out := ResearchOutput{
		CorpusID:  corpusID,
		Query:     input.Prompt,
		Findings:  findings,
		Citations: citations,
	}
	return buildCompletedTask(req, h.Name, "research-findings", out)
}

func (h *ResearcherHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("use SendMessage for worker execution")
}

type WriterHandler struct {
	Name string
}

func (h *WriterHandler) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	if err := ctx.Err(); err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrUnsupportedOperation("request canceled")
	}
	input, err := extractSubtaskInput(req.Message)
	if err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrInvalidParams("invalid writer input: " + err.Error())
	}
	if len(input.Research.Findings) == 0 {
		return a2a.SendMessageResponse{}, a2a.ErrInvalidParams("writer requires non-empty research findings from previous step")
	}

	var risks []string
	var sb strings.Builder
	sb.WriteString("# " + input.Title + "\n\n")
	sb.WriteString("Request: " + input.Prompt + "\n\n## Evidence-Backed Findings\n")
	for _, f := range input.Research.Findings {
		risks = append(risks, fmt.Sprintf("[%s] %s", f.DocID, f.Title))
		sb.WriteString(fmt.Sprintf("- **%s (%s):** %s\n", f.Title, f.DocID, f.Excerpt))
	}

	summary := fmt.Sprintf("Synthesized %d verified corpus findings (%s) into a structured reliability and trust brief.",
		len(input.Research.Findings), strings.Join(input.Research.Citations, ", "))

	out := WriterOutput{
		Title:     input.Title,
		Summary:   summary,
		KeyRisks:  risks,
		Citations: input.Research.Citations,
		Report:    sb.String(),
	}
	return buildCompletedTask(req, h.Name, "evidence-report", out)
}

func (h *WriterHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("use SendMessage for worker execution")
}

type VerifierHandler struct {
	Name string
}

func (h *VerifierHandler) SendMessage(ctx context.Context, req a2a.SendMessageRequest) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	if err := ctx.Err(); err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrUnsupportedOperation("request canceled")
	}
	input, err := extractSubtaskInput(req.Message)
	if err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrInvalidParams("invalid verifier input: " + err.Error())
	}
	corpusID := input.CorpusID
	if corpusID == "" {
		corpusID = DefaultCorpusID
	}
	validDocs := CorpusDocumentIDs(corpusID)

	checks := make([]string, 0, 4)
	passed := 0
	total := 3

	if strings.TrimSpace(input.Writer.Summary) != "" && strings.TrimSpace(input.Writer.Report) != "" {
		passed++
		checks = append(checks, "report_structure: PASS")
	} else {
		checks = append(checks, "report_structure: FAIL")
	}

	validCites := make([]string, 0, len(input.Writer.Citations))
	allValid := len(input.Writer.Citations) > 0
	for _, cid := range input.Writer.Citations {
		if _, ok := validDocs[cid]; ok {
			validCites = append(validCites, cid)
		} else {
			allValid = false
		}
	}
	if allValid {
		passed++
		checks = append(checks, fmt.Sprintf("citations_verified: PASS (%d/%d)", len(validCites), len(input.Writer.Citations)))
	} else {
		checks = append(checks, fmt.Sprintf("citations_verified: FAIL (%d/%d)", len(validCites), len(input.Writer.Citations)))
	}

	// Confirm every cited ID actually appears inside the report prose.
	inProse := len(validCites) > 0
	for _, cid := range validCites {
		if !strings.Contains(input.Writer.Report, cid) {
			inProse = false
			break
		}
	}
	if inProse {
		passed++
		checks = append(checks, "citations_grounded_in_report: PASS")
	} else {
		checks = append(checks, "citations_grounded_in_report: FAIL")
	}

	verdict := "VERIFIED"
	score := 1.0
	if passed == 0 {
		verdict = "FAILED"
		score = 0.0
	} else if passed < total {
		verdict = "PARTIALLY_VERIFIED"
		score = float64(passed) / float64(total)
	}

	out := VerificationOutput{
		Verdict:   verdict,
		Score:     score,
		Citations: validCites,
		Checks:    checks,
	}
	return buildCompletedTask(req, h.Name, "verification-verdict", out)
}

func (h *VerifierHandler) SendStreamingMessage(_ context.Context, _ a2a.SendMessageRequest, _ func(a2a.StreamResponse) error) *a2a.ProtocolError {
	return a2a.ErrUnsupportedOperation("use SendMessage for worker execution")
}

// SubtaskInputPayload is the structured JSON message passed to each worker over A2A v1.0.1.
type SubtaskInputPayload struct {
	WorkflowID string         `json:"workflowId"`
	SubtaskKey string         `json:"subtaskKey"`
	Title      string         `json:"title"`
	Prompt     string         `json:"prompt"`
	CorpusID   string         `json:"corpusId"`
	Research   ResearchOutput `json:"research,omitempty"`
	Writer     WriterOutput   `json:"writer,omitempty"`
}

func extractSubtaskInput(msg a2a.Message) (SubtaskInputPayload, error) {
	var in SubtaskInputPayload
	for _, p := range msg.Parts {
		if len(p.Data) > 0 {
			if err := json.Unmarshal(p.Data, &in); err == nil {
				return in, nil
			}
		}
		if p.Text != nil && strings.TrimSpace(*p.Text) != "" {
			if err := json.Unmarshal([]byte(*p.Text), &in); err == nil {
				return in, nil
			}
		}
	}
	return SubtaskInputPayload{}, fmt.Errorf("missing JSON SubtaskInputPayload part")
}

func buildCompletedTask(req a2a.SendMessageRequest, agentName, artifactName string, payload any) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	part, err := a2a.DataPart(payload)
	if err != nil {
		return a2a.SendMessageResponse{}, a2a.ErrInternal("encode artifact failed")
	}
	parts := []a2a.Part{part}
	partsRaw, _ := json.Marshal(parts)
	canon, err := crypto.CanonicalizeJSON(partsRaw)
	if err != nil {
		canon = partsRaw
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])

	ctxID := req.Message.ContextID
	if ctxID == "" {
		ctxID = "ctx_" + req.Message.MessageID
	}
	now := time.Now().UTC().Format(time.RFC3339)
	t := &a2a.Task{
		ID:        "tsk_" + req.Message.MessageID,
		ContextID: ctxID,
		Status: a2a.TaskStatus{
			State:     a2a.TaskStateCompleted,
			Timestamp: now,
		},
		Artifacts: []a2a.Artifact{
			{
				ArtifactID: "art_" + req.Message.MessageID,
				Name:       artifactName,
				Parts:      parts,
				Metadata: map[string]any{
					a2a.TrustExtensionURI: map[string]any{
						"agent":  agentName,
						"sha256": digest,
					},
				},
			},
		},
		History: []a2a.Message{req.Message},
		Metadata: map[string]any{
			a2a.TrustExtensionURI: map[string]any{
				"agent": agentName,
			},
		},
	}
	return a2a.SendMessageResponse{Task: t}, nil
}

// BuildCanonicalWorkerCard builds a valid canonical A2A v1.0.1 AgentCard for a worker agent.
func BuildCanonicalWorkerCard(name, description, baseURL, skillID, skillName string, tags []string) a2a.AgentCard {
	streaming := false
	return a2a.AgentCard{
		Name:        name,
		Description: description,
		Version:     "1.0.0",
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: baseURL, ProtocolBinding: a2a.BindingHTTPJSON, ProtocolVersion: a2a.ProtocolVersion},
			{URL: baseURL + "/jsonrpc", ProtocolBinding: a2a.BindingJSONRPC, ProtocolVersion: a2a.ProtocolVersion},
		},
		Capabilities: a2a.AgentCapabilities{
			Streaming: &streaming,
			Extensions: []a2a.AgentExtension{
				{URI: a2a.TrustExtensionURI, Description: "TRUSTMESH verifiable receipts and integrity metadata"},
			},
		},
		DefaultInputModes:  []string{"application/json", "text/plain"},
		DefaultOutputModes: []string{"application/json", "text/plain"},
		Skills: []a2a.AgentSkill{
			{ID: skillID, Name: skillName, Description: description, Tags: tags},
		},
	}
}
