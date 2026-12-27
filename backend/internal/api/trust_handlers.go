package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"trustmesh/internal/reputation"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

func (s *Server) registerTrustRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /tm/v1/tasks/{id}/receipts", s.requireAuth(s.handleGetTaskReceipts))
	mux.HandleFunc("POST /tm/v1/tasks/{id}/receipts", s.requireAuth(s.handleIssueTaskReceipt))
	mux.HandleFunc("GET /tm/v1/trust", s.requireAuth(s.handleTrustOverview))
	mux.HandleFunc("GET /tm/v1/trust/agents/{id}", s.requireAuth(s.handleGetAgentTrust))
	mux.HandleFunc("GET /tm/v1/trust/agents/{id}/recompute", s.requireAuth(s.handleRecomputeAgentTrust))
	mux.HandleFunc("POST /tm/v1/trust/agents/{id}/recover", s.requireAuth(s.handleRecoverAgent))
	mux.HandleFunc("POST /tm/v1/trust/reviews", s.requireAuth(s.handleSubmitReview))
	mux.HandleFunc("GET /tm/v1/trust/reviews", s.requireAuth(s.handleListReviews))
	mux.HandleFunc("GET /tm/v1/trust/events", s.requireAuth(s.handleListReputationEvents))
}

func (s *Server) handleGetTaskReceipts(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	bundle, err := s.trust.GetReceiptBundle(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

// handleIssueTaskReceipt idempotently generates a deterministic receipt strictly from persisted task state.
// Request body is ignored so clients cannot submit fabricated claims or verdicts.
func (s *Server) handleIssueTaskReceipt(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if caller.Role == store.RoleDemo {
		writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", "Demo role cannot trigger receipt issuance")
		return
	}
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	taskID := r.PathValue("id")
	// Verify caller org participates in task (or is admin).
	if _, err := s.db.GetTaskVisible(r.Context(), taskID, caller.OrgID, caller.Role == store.RoleAdmin); err != nil {
		writeError(w, r, http.StatusNotFound, "TASK_NOT_FOUND", "Task not found")
		return
	}
	bundle, err := s.trust.IssueReceiptAndVerify(r.Context(), taskID)
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleTrustOverview(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	snaps, err := s.db.ListReputationSnapshotsVisible(r.Context(), caller.OrgID, caller.Role == store.RoleAdmin)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	stateCounts := map[string]int{
		reputation.StateUnverified:  0,
		reputation.StateVerified:    0,
		reputation.StateTrusted:     0,
		reputation.StateRestricted:  0,
		reputation.StateQuarantined: 0,
	}
	quarantined := make([]store.ReputationSnapshotRecord, 0)
	for _, snap := range snaps {
		stateCounts[snap.TrustState]++
		if snap.TrustState == reputation.StateQuarantined {
			quarantined = append(quarantined, snap)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"model":       reputation.CurrentModelInfo(),
		"hubKey":      s.trust.HubPublicKeyInfo(),
		"stateCounts": stateCounts,
		"snapshots":   snaps,
		"quarantined": quarantined,
	})
}

func (s *Server) handleGetAgentTrust(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	detail, err := s.trust.GetAgentTrustDetail(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleRecomputeAgentTrust(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	detail, err := s.trust.GetAgentTrustDetail(r.Context(), caller, r.PathValue("id"))
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agentId":         detail.Snapshot.AgentID,
		"recomputedMatch": detail.RecomputedMatch,
		"snapshot":        detail.Snapshot,
		"explanation":     detail.Explanation,
	})
}

type recoverAgentRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) handleRecoverAgent(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	var req recoverAgentRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	snap, err := s.trust.RecoverQuarantinedAgent(r.Context(), caller, r.PathValue("id"), req.Reason)
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovered": true, "snapshot": snap})
}

func (s *Server) handleSubmitReview(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if s.trust == nil {
		writeError(w, r, http.StatusServiceUnavailable, "TRUST_UNAVAILABLE", "Trust engine not configured")
		return
	}
	var req trust.SubmitReviewRequest
	if _, err := readJSONLimited(w, r, maxSmallBodyBytes, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid request body")
		return
	}
	rev, err := s.trust.SubmitReview(r.Context(), caller, req)
	if err != nil {
		s.writeTrustError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, rev)
}

func (s *Server) handleListReviews(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := s.db.ListReviewsVisible(r.Context(), caller.OrgID, caller.Role == store.RoleAdmin, strings.TrimSpace(r.URL.Query().Get("subjectAgentId")), limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reviews": revs})
}

func (s *Server) handleListReputationEvents(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.db.ListReputationEventsVisible(r.Context(), caller.OrgID, caller.Role == store.RoleAdmin, strings.TrimSpace(r.URL.Query().Get("agentId")), limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) writeTrustError(w http.ResponseWriter, r *http.Request, err error) {
	var tErr *trust.ServiceError
	if errors.As(err, &tErr) {
		writeError(w, r, tErr.Status, tErr.Code, tErr.Message)
		return
	}
	s.logger.Error("internal trust error", "path", r.URL.Path, "error", err)
	writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
}
