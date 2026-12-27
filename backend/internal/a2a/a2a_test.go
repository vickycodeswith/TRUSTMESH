package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func validTestCard(baseURL string) AgentCard {
	streaming := true
	return AgentCard{
		Name:        "Fixture Agent",
		Description: "Canonical A2A v1.0.1 fixture agent",
		Version:     "1.0.0",
		SupportedInterfaces: []AgentInterface{
			{URL: baseURL, ProtocolBinding: BindingHTTPJSON, ProtocolVersion: ProtocolVersion},
			{URL: baseURL + "/jsonrpc", ProtocolBinding: BindingJSONRPC, ProtocolVersion: ProtocolVersion},
		},
		Capabilities: AgentCapabilities{
			Streaming: &streaming,
			Extensions: []AgentExtension{
				{URI: TrustExtensionURI, Description: "TRUSTMESH trust extension"},
			},
		},
		DefaultInputModes:  []string{"text/plain", "application/json"},
		DefaultOutputModes: []string{"text/plain", "application/json"},
		Skills: []AgentSkill{
			{
				ID:          "fixture-skill",
				Name:        "Fixture Skill",
				Description: "Echoes structured results",
				Tags:        []string{"fixture", "echo"},
			},
		},
	}
}

func TestCanonicalAgentCardValidation(t *testing.T) {
	raw, _ := json.Marshal(validTestCard("https://agent.example"))
	card, err := ValidateAgentCardJSON(raw)
	if err != nil {
		t.Fatalf("expected valid canonical card, got %v", err)
	}
	if card.Name != "Fixture Agent" || len(card.SupportedInterfaces) != 2 {
		t.Fatalf("unexpected card: %+v", card)
	}

	// Reject legacy v0.3 fields.
	for _, legacy := range []string{
		`{"name":"A","description":"d","version":"1.0","protocolVersion":"0.3","supportedInterfaces":[{"url":"https://a.example","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}],"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"s","name":"s","description":"d","tags":["t"]}]}`,
		`{"name":"A","description":"d","version":"1.0","preferredTransport":"JSONRPC","supportedInterfaces":[{"url":"https://a.example","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}],"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"s","name":"s","description":"d","tags":["t"]}]}`,
		`{"name":"A","description":"d","version":"1.0","url":"https://a.example","supportedInterfaces":[{"url":"https://a.example","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}],"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"s","name":"s","description":"d","tags":["t"]}]}`,
	} {
		if _, err := ValidateAgentCardJSON([]byte(legacy)); err == nil {
			t.Errorf("expected legacy v0.3 AgentCard rejected: %s", legacy)
		}
	}

	// Reject missing required fields.
	if _, err := ValidateAgentCardJSON([]byte(`{"name":"OnlyName","version":"1.0.0"}`)); err == nil {
		t.Fatalf("expected incomplete AgentCard rejected")
	}
}

func TestCanonicalMessageAndPartValidation(t *testing.T) {
	hello := "hello"
	valid := SendMessageRequest{
		Message: Message{
			MessageID: "msg-1",
			Role:      RoleUser,
			Parts:     []Part{{Text: &hello}},
		},
	}
	raw, _ := json.Marshal(valid)
	if _, pErr := DecodeSendMessageRequest(raw); pErr != nil {
		t.Fatalf("expected valid SendMessageRequest, got %v", pErr)
	}

	// Reject v0.3 "kind" discriminator (unknown field).
	v03 := []byte(`{"message":{"kind":"message","messageId":"m1","role":"user","parts":[{"kind":"text","text":"hi"}]}}`)
	if _, pErr := DecodeSendMessageRequest(v03); pErr == nil {
		t.Fatalf("expected v0.3 kind/role message rejected")
	}

	// Reject ambiguous Part with both text and data.
	ambig := []byte(`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi","data":{"a":1}}]}}`)
	if _, pErr := DecodeSendMessageRequest(ambig); pErr == nil {
		t.Fatalf("expected multi-content Part rejected")
	}

	// Reject unsupported A2A-Version.
	if pErr := ValidateA2AVersion("0.3"); pErr == nil || pErr.Code != CodeVersionNotSupported {
		t.Fatalf("expected VersionNotSupportedError (-32009), got %v", pErr)
	}
	if pErr := ValidateA2AVersion("1.0"); pErr != nil {
		t.Fatalf("expected 1.0 accepted, got %v", pErr)
	}
}

type stubAgentHandler struct{}

func (stubAgentHandler) SendMessage(_ context.Context, req SendMessageRequest) (SendMessageResponse, *ProtocolError) {
	t := &Task{
		ID:        "tsk_fixture_1",
		ContextID: "ctx_fixture_1",
		Status: TaskStatus{
			State:     TaskStateCompleted,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Artifacts: []Artifact{
			{ArtifactID: "art_1", Name: "result", Parts: []Part{TextPart("done")}},
		},
		History: []Message{req.Message},
	}
	return SendMessageResponse{Task: t}, nil
}

func (stubAgentHandler) SendStreamingMessage(_ context.Context, req SendMessageRequest, emit func(StreamResponse) error) *ProtocolError {
	_ = emit(StreamResponse{
		StatusUpdate: &TaskStatusUpdateEvent{
			TaskID:    "tsk_stream_1",
			ContextID: "ctx_stream_1",
			Status:    TaskStatus{State: TaskStateWorking, Timestamp: time.Now().UTC().Format(time.RFC3339)},
		},
	})
	_ = emit(StreamResponse{
		ArtifactUpdate: &TaskArtifactUpdateEvent{
			TaskID:    "tsk_stream_1",
			ContextID: "ctx_stream_1",
			Artifact:  Artifact{ArtifactID: "art_s1", Parts: []Part{TextPart("chunk")}},
			LastChunk: true,
		},
	})
	_ = emit(StreamResponse{
		StatusUpdate: &TaskStatusUpdateEvent{
			TaskID:    "tsk_stream_1",
			ContextID: "ctx_stream_1",
			Status:    TaskStatus{State: TaskStateCompleted, Timestamp: time.Now().UTC().Format(time.RFC3339)},
		},
	})
	return nil
}

func TestAgentServerCanonicalEndpointsAndErrors(t *testing.T) {
	srv, err := NewAgentServer(validTestCard("http://127.0.0.1:8101"), stubAgentHandler{})
	if err != nil {
		t.Fatalf("NewAgentServer: %v", err)
	}

	// Well-known Agent Card
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, WellKnownAgentCardPath, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), MediaTypeA2AJSON) {
		t.Fatalf("expected 200 application/a2a+json on agent card, got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Unsupported version header returns 400 with -32009 reason.
	badVer := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	req.Header.Set(HeaderVersion, "0.3")
	srv.ServeHTTP(badVer, req)
	if badVer.Code != http.StatusBadRequest || !bytes.Contains(badVer.Body.Bytes(), []byte("VERSION_NOT_SUPPORTED")) {
		t.Fatalf("expected VERSION_NOT_SUPPORTED, got %d %s", badVer.Code, badVer.Body.String())
	}

	// POST :subscribe is rejected with 405 Method Not Allowed (canonical GET only).
	postSub := httptest.NewRecorder()
	srv.ServeHTTP(postSub, httptest.NewRequest(http.MethodPost, "/tasks/tsk_fixture_1:subscribe", nil))
	if postSub.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST :subscribe, got %d", postSub.Code)
	}

	// Push notification RPC returns -32003.
	pushRec := httptest.NewRecorder()
	pushBody := []byte(`{"jsonrpc":"2.0","id":"1","method":"CreateTaskPushNotificationConfig","params":{}}`)
	srv.ServeHTTP(pushRec, httptest.NewRequest(http.MethodPost, "/jsonrpc", bytes.NewReader(pushBody)))
	if pushRec.Code != http.StatusOK || !bytes.Contains(pushRec.Body.Bytes(), []byte(`"-32003"`)) && !bytes.Contains(pushRec.Body.Bytes(), []byte(`-32003`)) {
		t.Fatalf("expected JSON-RPC -32003, got %d %s", pushRec.Code, pushRec.Body.String())
	}

	// SSE stream parsing round-trip.
	streamRec := httptest.NewRecorder()
	msgBody, _ := json.Marshal(SendMessageRequest{Message: Message{MessageID: "m1", Role: RoleUser, Parts: []Part{TextPart("hi")}}})
	srv.ServeHTTP(streamRec, httptest.NewRequest(http.MethodPost, "/message:stream", bytes.NewReader(msgBody)))
	if streamRec.Code != http.StatusOK {
		t.Fatalf("expected 200 SSE stream, got %d", streamRec.Code)
	}
	var events []StreamResponse
	if err := ReadSSEStream(streamRec.Body, func(ev StreamResponse) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatalf("ReadSSEStream: %v", err)
	}
	if len(events) != 3 || events[2].StatusUpdate == nil || events[2].StatusUpdate.Status.State != TaskStateCompleted {
		t.Fatalf("unexpected SSE events: %+v", events)
	}
}
