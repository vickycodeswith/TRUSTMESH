package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"trustmesh/internal/a2a"
	"trustmesh/internal/store"
)

func (s *Server) registerA2ARoutes(mux *http.ServeMux) {
	// Canonical A2A v1.0.1 proxied endpoints.
	mux.HandleFunc("GET /a2a/{agentId}/.well-known/agent-card.json", s.requireAuth(s.handleA2AAgentCard))
	mux.HandleFunc("POST /a2a/{agentId}/message:send", s.requireAuth(s.handleA2ASendMessage))
	mux.HandleFunc("POST /a2a/{agentId}/message:stream", s.requireAuth(s.handleA2ASendStreaming))
	mux.HandleFunc("GET /a2a/{agentId}/tasks", s.requireAuth(s.handleA2AListTasks))
	mux.HandleFunc("GET /a2a/{agentId}/tasks/{taskAction}", s.requireAuth(s.handleA2AGetOrSubscribeTask))
	mux.HandleFunc("POST /a2a/{agentId}/tasks/{taskAction}", s.requireAuth(s.handleA2ACancelTaskAction))
	mux.HandleFunc("GET /a2a/{agentId}/extendedAgentCard", s.requireAuth(func(w http.ResponseWriter, r *http.Request, _ store.AuthIdentity) {
		if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
			a2a.WriteHTTPError(w, pErr)
			return
		}
		a2a.WriteHTTPError(w, a2a.ErrExtendedCardNotConfigured())
	}))
	mux.HandleFunc("POST /a2a/{agentId}/jsonrpc", s.requireAuth(s.handleA2AJSONRPC))

	// TrustMesh read endpoints for tasks & timelines (M2 scope).
	mux.HandleFunc("GET /tm/v1/tasks", s.requireAuth(s.handleTMListTasks))
	mux.HandleFunc("GET /tm/v1/tasks/{id}", s.requireAuth(s.handleTMGetTask))
	mux.HandleFunc("GET /tm/v1/tasks/{id}/events", s.requireAuth(s.handleTMTaskEvents))
}

func (s *Server) handleA2AAgentCard(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.router == nil {
		a2a.WriteHTTPError(w, a2a.ErrInternal("a2a router not configured"))
		return
	}
	cardJSON, pErr := s.router.ResolveVisibleAgentCard(r.Context(), caller, r.PathValue("agentId"))
	if pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	w.Header().Set("Content-Type", a2a.MediaTypeA2AJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(cardJSON)
}

func (s *Server) handleA2ASendMessage(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	raw, err := readRawLimited(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		a2a.WriteHTTPError(w, a2a.ErrInvalidRequest("request body unreadable or exceeds limit"))
		return
	}
	resp, pErr := s.router.SendMessage(r.Context(), caller, r.PathValue("agentId"), extractAgentHeaders(r), r.Method, r.URL.RequestURI(), raw)
	if pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	w.Header().Set("Content-Type", a2a.MediaTypeA2AJSON)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleA2ASendStreaming(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	raw, err := readRawLimited(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		a2a.WriteHTTPError(w, a2a.ErrInvalidRequest("request body unreadable or exceeds limit"))
		return
	}
	var sse *a2a.SSEWriter
	pErr := s.router.SendStreamingMessage(r.Context(), caller, r.PathValue("agentId"), extractAgentHeaders(r), r.Method, r.URL.RequestURI(), raw, func(ev a2a.StreamResponse) error {
		if sse == nil {
			var sErr error
			sse, sErr = a2a.NewSSEWriter(w)
			if sErr != nil {
				return sErr
			}
		}
		return sse.WriteEvent(ev)
	})
	if pErr != nil && sse == nil {
		a2a.WriteHTTPError(w, pErr)
	}
}

func (s *Server) handleA2AListTasks(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	q := r.URL.Query()
	ps, _ := strconv.Atoi(q.Get("pageSize"))
	resp, pErr := s.router.ListTasks(r.Context(), caller, r.PathValue("agentId"), q.Get("contextId"), q.Get("status"), ps)
	if pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	w.Header().Set("Content-Type", a2a.MediaTypeA2AJSON)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleA2AGetOrSubscribeTask(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	agentID := r.PathValue("agentId")
	taskID, action := a2a.SplitTaskAction(r.PathValue("taskAction"))
	switch action {
	case "":
		task, pErr := s.router.GetTask(r.Context(), caller, agentID, taskID)
		if pErr != nil {
			a2a.WriteHTTPError(w, pErr)
			return
		}
		w.Header().Set("Content-Type", a2a.MediaTypeA2AJSON)
		_ = json.NewEncoder(w).Encode(task)
	case "subscribe":
		snapshot, ch, unsub, pErr := s.router.SubscribeToTask(r.Context(), caller, agentID, taskID)
		if pErr != nil {
			a2a.WriteHTTPError(w, pErr)
			return
		}
		defer unsub()
		sse, err := a2a.NewSSEWriter(w)
		if err != nil {
			a2a.WriteHTTPError(w, a2a.ErrUnsupportedOperation("streaming unavailable"))
			return
		}
		if err := sse.WriteEvent(a2a.StreamResponse{Task: &snapshot}); err != nil {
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
	default:
		a2a.WriteHTTPError(w, a2a.ErrMethodNotFound(r.URL.Path))
	}
}

func (s *Server) handleA2ACancelTaskAction(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	taskID, action := a2a.SplitTaskAction(r.PathValue("taskAction"))
	if action == "subscribe" {
		w.Header().Set("Allow", http.MethodGet)
		a2a.WriteHTTPError(w, &a2a.ProtocolError{
			Code:       a2a.CodeInvalidRequest,
			Reason:     "METHOD_NOT_ALLOWED",
			Message:    "SubscribeToTask requires canonical GET",
			HTTPStatus: http.StatusMethodNotAllowed,
			GRPCStatus: "INVALID_ARGUMENT",
		})
		return
	}
	if action != "cancel" || taskID == "" {
		a2a.WriteHTTPError(w, a2a.ErrMethodNotFound(r.URL.Path))
		return
	}
	raw, err := readRawLimited(w, r, maxSmallBodyBytes)
	if err != nil {
		a2a.WriteHTTPError(w, a2a.ErrInvalidRequest("request body unreadable"))
		return
	}
	task, pErr := s.router.CancelTask(r.Context(), caller, r.PathValue("agentId"), taskID, extractAgentHeaders(r), r.Method, r.URL.RequestURI(), raw)
	if pErr != nil {
		a2a.WriteHTTPError(w, pErr)
		return
	}
	w.Header().Set("Content-Type", a2a.MediaTypeA2AJSON)
	_ = json.NewEncoder(w).Encode(task)
}

func (s *Server) handleA2AJSONRPC(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if pErr := a2a.ValidateA2AVersion(r.Header.Get(a2a.HeaderVersion)); pErr != nil {
		a2a.WriteJSONRPCError(w, nil, pErr)
		return
	}
	raw, err := readRawLimited(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		a2a.WriteJSONRPCError(w, nil, a2a.ErrInvalidRequest("request body unreadable or exceeds limit"))
		return
	}
	result, rpcID, pErr := s.router.HandleJSONRPC(r.Context(), caller, r.PathValue("agentId"), extractAgentHeaders(r), r.Method, r.URL.RequestURI(), raw)
	if pErr != nil {
		a2a.WriteJSONRPCError(w, rpcID, pErr)
		return
	}
	a2a.WriteJSONRPCResult(w, rpcID, result)
}

func (s *Server) handleTMListTasks(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	tasks, total, err := s.router.ListTaskRecords(r.Context(), caller, strings.TrimSpace(q.Get("contextId")), strings.TrimSpace(q.Get("status")), limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks, "total": total})
}

func (s *Server) handleTMGetTask(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	rec, assignments, err := s.router.GetTaskAny(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "TASK_NOT_FOUND", "Task not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": rec, "assignments": assignments})
}

func (s *Server) handleTMTaskEvents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	taskID := r.PathValue("id")
	events, err := s.router.ListTaskEvents(r.Context(), caller, taskID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "TASK_NOT_FOUND", "Task not found")
		return
	}
	if strings.EqualFold(r.URL.Query().Get("stream"), "true") {
		snapshot, ch, unsub, pErr := s.router.SubscribeToTask(r.Context(), caller, "", taskID)
		if pErr != nil {
			// If terminal, emit persisted events cleanly and close SSE.
			sse, sErr := a2a.NewSSEWriter(w)
			if sErr != nil {
				writeError(w, r, http.StatusBadRequest, "STREAM_UNAVAILABLE", "Streaming unavailable")
				return
			}
			for _, ev := range events {
				_ = sse.WriteRawData([]byte(ev.PayloadJSON))
			}
			return
		}
		defer unsub()
		sse, sErr := a2a.NewSSEWriter(w)
		if sErr != nil {
			writeError(w, r, http.StatusBadRequest, "STREAM_UNAVAILABLE", "Streaming unavailable")
			return
		}
		if err := sse.WriteEvent(a2a.StreamResponse{Task: &snapshot}); err != nil {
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
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
