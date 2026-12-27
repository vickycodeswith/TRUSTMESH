package api

import (
	"errors"
	"net/http"
	"strconv"

	"trustmesh/internal/agents"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/store"
)

func (s *Server) registerWorkflowRoutes(mux *http.ServeMux) {
	// Public Hub Ed25519 identity (keyId + publicKey only; never private key).
	mux.HandleFunc("GET /tm/v1/hub/identity", s.handleHubIdentity)
	mux.HandleFunc("GET /tm/v1/corpora", s.requireAuth(s.handleListCorpora))

	// Orchestrated workflows & human controls.
	mux.HandleFunc("POST /tm/v1/workflows", s.requireAuth(s.handleCreateWorkflow))
	mux.HandleFunc("GET /tm/v1/workflows", s.requireAuth(s.handleListWorkflows))
	mux.HandleFunc("GET /tm/v1/workflows/{id}", s.requireAuth(s.handleGetWorkflow))
	mux.HandleFunc("GET /tm/v1/workflows/{id}/events", s.requireAuth(s.handleGetWorkflowEvents))
	mux.HandleFunc("POST /tm/v1/workflows/{id}/pause", s.requireAuth(s.handlePauseWorkflow))
	mux.HandleFunc("POST /tm/v1/workflows/{id}/resume", s.requireAuth(s.handleResumeWorkflow))
	mux.HandleFunc("POST /tm/v1/workflows/{id}/cancel", s.requireAuth(s.handleCancelWorkflow))
}

func (s *Server) handleHubIdentity(w http.ResponseWriter, r *http.Request) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "HUB_IDENTITY_UNAVAILABLE", "Hub signing identity not configured")
		return
	}
	writeJSON(w, http.StatusOK, s.trust.HubPublicKeyInfo())
}

func (s *Server) handleListCorpora(w http.ResponseWriter, _ *http.Request, _ store.AuthIdentity) {
	writeJSON(w, http.StatusOK, map[string]any{"corpora": agents.ListCorpora()})
}

func (s *Server) handleCreateWorkflow(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	var req orchestrator.CreateWorkflowRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	detail, err := s.orch.CreateAndStart(r.Context(), caller, req)
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, detail)
}

func (s *Server) handleListWorkflows(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.orch.ListWorkflows(r.Context(), caller, limit)
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workflows": list})
}

func (s *Server) handleGetWorkflow(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	detail, err := s.orch.GetDetail(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleGetWorkflowEvents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	detail, err := s.orch.GetDetail(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": detail.Events})
}

func (s *Server) handlePauseWorkflow(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	detail, err := s.orch.Pause(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleResumeWorkflow(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	detail, err := s.orch.Resume(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleCancelWorkflow(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.orch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "ORCHESTRATOR_UNAVAILABLE", "Orchestrator not configured")
		return
	}
	detail, err := s.orch.Cancel(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeOrchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) writeOrchError(w http.ResponseWriter, r *http.Request, err error) {
	var oErr *orchestrator.ServiceError
	if errors.As(err, &oErr) {
		writeError(w, r, oErr.Status, oErr.Code, oErr.Message)
		return
	}
	s.logger.Error("internal orchestrator error", "path", r.URL.Path, "error", err)
	writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
}
