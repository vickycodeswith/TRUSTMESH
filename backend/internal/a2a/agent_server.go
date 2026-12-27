package a2a

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/crypto"
)

const maxAgentBodyBytes = int64(4 << 20)

// Handler defines the domain logic implemented by a canonical A2A v1.0.1 agent.
type Handler interface {
	SendMessage(ctx context.Context, req SendMessageRequest) (SendMessageResponse, *ProtocolError)
	SendStreamingMessage(ctx context.Context, req SendMessageRequest, emit func(StreamResponse) error) *ProtocolError
}

// OptionalTaskCanceler lets an agent customize cancellation behavior.
type OptionalTaskCanceler interface {
	CancelTask(ctx context.Context, task *Task) *ProtocolError
}

// AgentServer exposes a canonical A2A v1.0.1 HTTP+JSON and JSON-RPC 2.0 server
// with an in-memory task store and live SSE subscription fan-out.
type AgentServer struct {
	card          AgentCard
	cardBytes     []byte
	handler       Handler
	mux           *http.ServeMux
	mu            sync.RWMutex
	tasks         map[string]*Task
	subscribers   map[string]map[chan StreamResponse]struct{}
	authCheckFunc func(*http.Request, []byte) *ProtocolError
}

func NewAgentServer(card AgentCard, handler Handler) (*AgentServer, error) {
	if err := ValidateAgentCard(card); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(card)
	if err != nil {
		return nil, err
	}
	s := &AgentServer{
		card:        card,
		cardBytes:   raw,
		handler:     handler,
		mux:         http.NewServeMux(),
		tasks:       make(map[string]*Task),
		subscribers: make(map[string]map[chan StreamResponse]struct{}),
	}
	s.routes()
	return s, nil
}

// SetAuthCheck attaches an optional inbound request verifier (e.g., Hub signature/token check).
func (s *AgentServer) SetAuthCheck(fn func(*http.Request, []byte) *ProtocolError) {
	s.authCheckFunc = fn
}

func (s *AgentServer) Card() AgentCard {
	return s.card
}

func (s *AgentServer) routes() {
	s.mux.HandleFunc("GET "+WellKnownAgentCardPath, s.handleAgentCard)
	s.mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", MediaTypeA2AJSON)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	s.mux.HandleFunc("POST /message:send", s.handleSendMessageHTTP)
	s.mux.HandleFunc("POST /message:stream", s.handleSendStreamingHTTP)
	s.mux.HandleFunc("GET /tasks", s.handleListTasksHTTP)
	s.mux.HandleFunc("GET /tasks/{taskAction}", s.handleGetOrSubscribeTaskHTTP)
	s.mux.HandleFunc("POST /tasks/{taskAction}", s.handleCancelTaskActionHTTP)
	s.mux.HandleFunc("GET /extendedAgentCard", func(w http.ResponseWriter, _ *http.Request) {
		WriteHTTPError(w, ErrExtendedCardNotConfigured())
	})
	s.mux.HandleFunc("POST /jsonrpc", s.handleJSONRPC)
}

// SplitTaskAction parses canonical A2A task segments such as "{id}", "{id}:cancel", "{id}:subscribe".
func SplitTaskAction(seg string) (taskID, action string) {
	if strings.HasSuffix(seg, ":cancel") {
		return strings.TrimSuffix(seg, ":cancel"), "cancel"
	}
	if strings.HasSuffix(seg, ":subscribe") {
		return strings.TrimSuffix(seg, ":subscribe"), "subscribe"
	}
	return seg, ""
}

func (s *AgentServer) handleGetOrSubscribeTaskHTTP(w http.ResponseWriter, r *http.Request) {
	taskID, action := SplitTaskAction(r.PathValue("taskAction"))
	switch action {
	case "":
		s.handleGetTaskByID(w, r, taskID)
	case "subscribe":
		s.handleSubscribeTaskByID(w, r, taskID)
	default:
		WriteHTTPError(w, ErrMethodNotFound(r.URL.Path))
	}
}

func (s *AgentServer) handleCancelTaskActionHTTP(w http.ResponseWriter, r *http.Request) {
	taskID, action := SplitTaskAction(r.PathValue("taskAction"))
	if action == "subscribe" {
		w.Header().Set("Allow", http.MethodGet)
		WriteHTTPError(w, &ProtocolError{Code: CodeInvalidRequest, Reason: "METHOD_NOT_ALLOWED", Message: "SubscribeToTask requires canonical GET", HTTPStatus: http.StatusMethodNotAllowed, GRPCStatus: "INVALID_ARGUMENT"})
		return
	}
	if action != "cancel" || taskID == "" {
		WriteHTTPError(w, ErrMethodNotFound(r.URL.Path))
		return
	}
	s.handleCancelTaskByID(w, r, taskID)
}

func (s *AgentServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != WellKnownAgentCardPath && r.URL.Path != "/health" {
		if pErr := ValidateA2AVersion(r.Header.Get(HeaderVersion)); pErr != nil {
			WriteHTTPError(w, pErr)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *AgentServer) handleAgentCard(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.cardBytes)
}

// StoreTask saves a deep-copied snapshot of task and notifies live SSE subscribers.
func (s *AgentServer) StoreTask(t *Task) {
	if t == nil {
		return
	}
	clone := cloneTask(t)
	s.mu.Lock()
	s.tasks[t.ID] = clone
	subs := make([]chan StreamResponse, 0, len(s.subscribers[t.ID]))
	for ch := range s.subscribers[t.ID] {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	ev := StreamResponse{
		StatusUpdate: &TaskStatusUpdateEvent{
			TaskID:    clone.ID,
			ContextID: clone.ContextID,
			Status:    clone.Status,
		},
	}
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
	if clone.Status.State.IsTerminal() {
		s.closeSubscribers(clone.ID)
	}
}

// PublishEvent fans out a StreamResponse event to active subscribers for taskID.
func (s *AgentServer) PublishEvent(taskID string, ev StreamResponse) {
	if ev.Task != nil {
		s.mu.Lock()
		s.tasks[ev.Task.ID] = cloneTask(ev.Task)
		s.mu.Unlock()
	}
	s.mu.RLock()
	subs := make([]chan StreamResponse, 0, len(s.subscribers[taskID]))
	for ch := range s.subscribers[taskID] {
		subs = append(subs, ch)
	}
	s.mu.RUnlock()

	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
	if ev.StatusUpdate != nil && ev.StatusUpdate.Status.State.IsTerminal() {
		s.closeSubscribers(taskID)
	}
}

func (s *AgentServer) closeSubscribers(taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subscribers[taskID] {
		close(ch)
	}
	delete(s.subscribers, taskID)
}

func (s *AgentServer) subscribe(taskID string) (chan StreamResponse, func()) {
	ch := make(chan StreamResponse, 16)
	s.mu.Lock()
	if s.subscribers[taskID] == nil {
		s.subscribers[taskID] = make(map[chan StreamResponse]struct{})
	}
	s.subscribers[taskID][ch] = struct{}{}
	s.mu.Unlock()
	unsub := func() {
		s.mu.Lock()
		if m, ok := s.subscribers[taskID]; ok {
			if _, exists := m[ch]; exists {
				delete(m, ch)
				close(ch)
			}
			if len(m) == 0 {
				delete(s.subscribers, taskID)
			}
		}
		s.mu.Unlock()
	}
	return ch, unsub
}

func (s *AgentServer) handleSendMessageHTTP(w http.ResponseWriter, r *http.Request) {
	raw, pErr := s.readAndAuthorize(w, r)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	req, pErr := DecodeSendMessageRequest(raw)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	resp, pErr := s.handler.SendMessage(r.Context(), req)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	if resp.Task != nil {
		s.StoreTask(resp.Task)
	}
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *AgentServer) handleSendStreamingHTTP(w http.ResponseWriter, r *http.Request) {
	raw, pErr := s.readAndAuthorize(w, r)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	req, pErr := DecodeSendMessageRequest(raw)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	sse, err := NewSSEWriter(w)
	if err != nil {
		WriteHTTPError(w, ErrUnsupportedOperation("streaming unavailable"))
		return
	}
	if pErr := s.handler.SendStreamingMessage(r.Context(), req, func(ev StreamResponse) error {
		if ev.Task != nil {
			s.StoreTask(ev.Task)
		} else if ev.StatusUpdate != nil {
			s.PublishEvent(ev.StatusUpdate.TaskID, ev)
		} else if ev.ArtifactUpdate != nil {
			s.PublishEvent(ev.ArtifactUpdate.TaskID, ev)
		}
		return sse.WriteEvent(ev)
	}); pErr != nil {
		_ = sse.WriteEvent(StreamResponse{
			StatusUpdate: &TaskStatusUpdateEvent{
				Status: TaskStatus{
					State:     TaskStateFailed,
					Message:   &Message{MessageID: newID("msg"), Role: RoleAgent, Parts: []Part{TextPart(pErr.Message)}},
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				},
			},
		})
	}
}

func (s *AgentServer) handleGetTaskByID(w http.ResponseWriter, r *http.Request, id string) {
	if _, pErr := s.readAndAuthorize(w, r); pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	task, ok := s.getTask(id)
	if !ok {
		WriteHTTPError(w, ErrTaskNotFound("task not found: "+id))
		return
	}
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	_ = json.NewEncoder(w).Encode(task)
}

func (s *AgentServer) handleListTasksHTTP(w http.ResponseWriter, r *http.Request) {
	if _, pErr := s.readAndAuthorize(w, r); pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	contextID := r.URL.Query().Get("contextId")
	statusFilter := TaskState(r.URL.Query().Get("status"))
	pageSize := 50
	if ps := r.URL.Query().Get("pageSize"); ps != "" {
		if v, err := strconv.Atoi(ps); err == nil && v >= 1 && v <= 100 {
			pageSize = v
		}
	}
	resp := s.listTasks(contextID, statusFilter, pageSize)
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *AgentServer) handleCancelTaskByID(w http.ResponseWriter, r *http.Request, id string) {
	if _, pErr := s.readAndAuthorize(w, r); pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	task, pErr := s.cancelTask(r.Context(), id)
	if pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	_ = json.NewEncoder(w).Encode(task)
}

func (s *AgentServer) handleSubscribeTaskByID(w http.ResponseWriter, r *http.Request, id string) {
	if _, pErr := s.readAndAuthorize(w, r); pErr != nil {
		WriteHTTPError(w, pErr)
		return
	}
	task, ok := s.getTask(id)
	if !ok {
		WriteHTTPError(w, ErrTaskNotFound("task not found: "+id))
		return
	}
	if task.Status.State.IsTerminal() {
		WriteHTTPError(w, ErrUnsupportedOperation("cannot subscribe to terminal task"))
		return
	}
	sse, err := NewSSEWriter(w)
	if err != nil {
		WriteHTTPError(w, ErrUnsupportedOperation("streaming unavailable"))
		return
	}
	ch, unsub := s.subscribe(id)
	defer unsub()

	// Send current snapshot first.
	if err := sse.WriteEvent(StreamResponse{Task: task}); err != nil {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if err := sse.WriteEvent(ev); err != nil {
				return
			}
		}
	}
}

func (s *AgentServer) handleJSONRPC(w http.ResponseWriter, r *http.Request) {
	raw, pErr := s.readAndAuthorize(w, r)
	if pErr != nil {
		WriteJSONRPCError(w, nil, pErr)
		return
	}
	rpcReq, pErr := ParseJSONRPCRequest(raw)
	if pErr != nil {
		WriteJSONRPCError(w, nil, pErr)
		return
	}
	switch rpcReq.Method {
	case MethodSendMessage:
		req, pErr := DecodeSendMessageRequest(rpcReq.Params)
		if pErr != nil {
			WriteJSONRPCError(w, rpcReq.ID, pErr)
			return
		}
		resp, pErr := s.handler.SendMessage(r.Context(), req)
		if pErr != nil {
			WriteJSONRPCError(w, rpcReq.ID, pErr)
			return
		}
		if resp.Task != nil {
			s.StoreTask(resp.Task)
		}
		WriteJSONRPCResult(w, rpcReq.ID, resp)

	case MethodGetTask:
		var req GetTaskRequest
		if pErr := DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
			WriteJSONRPCError(w, rpcReq.ID, pErr)
			return
		}
		task, ok := s.getTask(req.ID)
		if !ok {
			WriteJSONRPCError(w, rpcReq.ID, ErrTaskNotFound("task not found: "+req.ID))
			return
		}
		WriteJSONRPCResult(w, rpcReq.ID, task)

	case MethodListTasks:
		var req ListTasksRequest
		if len(rpcReq.Params) > 0 {
			if pErr := DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
				WriteJSONRPCError(w, rpcReq.ID, pErr)
				return
			}
		}
		pageSize := 50
		if req.PageSize != nil && *req.PageSize >= 1 && *req.PageSize <= 100 {
			pageSize = *req.PageSize
		}
		WriteJSONRPCResult(w, rpcReq.ID, s.listTasks(req.ContextID, req.Status, pageSize))

	case MethodCancelTask:
		var req CancelTaskRequest
		if pErr := DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
			WriteJSONRPCError(w, rpcReq.ID, pErr)
			return
		}
		task, pErr := s.cancelTask(r.Context(), req.ID)
		if pErr != nil {
			WriteJSONRPCError(w, rpcReq.ID, pErr)
			return
		}
		WriteJSONRPCResult(w, rpcReq.ID, task)

	case MethodGetExtendedAgentCard:
		WriteJSONRPCError(w, rpcReq.ID, ErrExtendedCardNotConfigured())

	case MethodCreatePushConfig, MethodGetPushConfig, MethodListPushConfigs, MethodDeletePushConfig:
		WriteJSONRPCError(w, rpcReq.ID, ErrPushNotificationNotSupported())

	case MethodSendStreamingMessage, MethodSubscribeToTask:
		WriteJSONRPCError(w, rpcReq.ID, ErrUnsupportedOperation("use HTTP+JSON SSE binding for streaming"))

	default:
		WriteJSONRPCError(w, rpcReq.ID, ErrMethodNotFound(rpcReq.Method))
	}
}

func (s *AgentServer) getTask(id string) (*Task, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[id]
	if !ok {
		return nil, false
	}
	return cloneTask(t), true
}

func (s *AgentServer) listTasks(contextID string, state TaskState, pageSize int) ListTasksResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Task, 0)
	for _, t := range s.tasks {
		if contextID != "" && t.ContextID != contextID {
			continue
		}
		if state != "" && t.Status.State != state {
			continue
		}
		out = append(out, *cloneTask(t))
	}
	total := len(out)
	if len(out) > pageSize {
		out = out[:pageSize]
	}
	return ListTasksResponse{
		Tasks:         out,
		NextPageToken: "",
		PageSize:      pageSize,
		TotalSize:     total,
	}
}

func (s *AgentServer) cancelTask(ctx context.Context, id string) (*Task, *ProtocolError) {
	s.mu.Lock()
	existing, ok := s.tasks[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrTaskNotFound("task not found: " + id)
	}
	if existing.Status.State.IsTerminal() {
		s.mu.Unlock()
		return nil, ErrTaskNotCancelable("task is already in terminal state " + string(existing.Status.State))
	}
	copyTask := cloneTask(existing)
	s.mu.Unlock()

	if c, ok := s.handler.(OptionalTaskCanceler); ok {
		if pErr := c.CancelTask(ctx, copyTask); pErr != nil {
			return nil, pErr
		}
	}
	copyTask.Status = TaskStatus{
		State:     TaskStateCanceled,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	s.StoreTask(copyTask)
	return copyTask, nil
}

func (s *AgentServer) readAndAuthorize(w http.ResponseWriter, r *http.Request) ([]byte, *ProtocolError) {
	var raw []byte
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxAgentBodyBytes)
		var err error
		raw, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, ErrInvalidRequest("request body unreadable or exceeds limit")
		}
	}
	if s.authCheckFunc != nil {
		if pErr := s.authCheckFunc(r, raw); pErr != nil {
			return nil, pErr
		}
	}
	return raw, nil
}

func cloneTask(t *Task) *Task {
	raw, _ := json.Marshal(t)
	var out Task
	_ = json.Unmarshal(raw, &out)
	return &out
}

func newID(prefix string) string {
	h, err := crypto.RandomTokenHex(8)
	if err != nil {
		return prefix + "_fallback"
	}
	return prefix + "_" + h
}
