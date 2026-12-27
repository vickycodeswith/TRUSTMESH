package api

import (
	"errors"
	"net/http"

	"trustmesh/internal/demo"
	"trustmesh/internal/store"
)

// registerDemoRoutes mounts:
//   - GET /tm/v1/demo/{status,runs,runs/{id}} when TM_DEMO_MODE=true OR TM_DEPLOYMENT_MODE=public-readonly.
//   - POST /tm/v1/demo/attacks/{kind} and POST /tm/v1/demo/reset ONLY when TM_DEMO_MODE=true (local mode).
//
// When neither is enabled, none of these routes are registered (404).
func (s *Server) registerDemoRoutes(mux *http.ServeMux) {
	if !s.cfg.DemoMode && !s.cfg.IsPublicReadOnly() {
		return
	}
	mux.HandleFunc("GET /tm/v1/demo/status", s.requireAuth(s.handleDemoStatus))
	mux.HandleFunc("GET /tm/v1/demo/runs", s.requireAuth(s.handleDemoListRuns))
	mux.HandleFunc("GET /tm/v1/demo/runs/{id}", s.requireAuth(s.handleDemoGetRun))
	if s.cfg.DemoMode && !s.cfg.IsPublicReadOnly() {
		mux.HandleFunc("POST /tm/v1/demo/attacks/{kind}", s.requireAuth(s.handleDemoRunAttack))
		mux.HandleFunc("POST /tm/v1/demo/reset", s.requireAuth(s.handleDemoReset))
	}
}

func (s *Server) authorizeDemoRead(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) bool {
	if (!s.cfg.DemoMode && !s.cfg.IsPublicReadOnly()) || s.sim == nil {
		writeError(w, r, http.StatusNotFound, "SIMULATOR_DISABLED", "Attack simulator evidence is not enabled")
		return false
	}
	if caller.Role != store.RoleAdmin && caller.Role != store.RoleDemo {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Admin or read-only demo role required to inspect simulator runs")
		return false
	}
	return true
}

func (s *Server) authorizeDemoWrite(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) bool {
	if s.cfg.IsPublicReadOnly() || !s.cfg.DemoMode || s.sim == nil {
		writeError(w, r, http.StatusNotFound, "SIMULATOR_DISABLED", "Attack simulator mutations require local TM_DEMO_MODE=true")
		return false
	}
	if caller.Role == store.RoleDemo {
		writeError(w, r, http.StatusForbidden, "DEMO_READ_ONLY", "Demo role is read-only and cannot execute attacks or reset state")
		return false
	}
	if caller.Role != store.RoleAdmin {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Admin role required to execute simulator operations")
		return false
	}
	return true
}

func (s *Server) handleDemoStatus(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if !s.authorizeDemoRead(w, r, caller) {
		return
	}
	writeJSON(w, http.StatusOK, s.sim.Status())
}

func (s *Server) handleDemoListRuns(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if !s.authorizeDemoRead(w, r, caller) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": s.sim.ListRuns()})
}

func (s *Server) handleDemoGetRun(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if !s.authorizeDemoRead(w, r, caller) {
		return
	}
	run, ok := s.sim.GetRun(r.PathValue("id"))
	if !ok {
		writeError(w, r, http.StatusNotFound, "RUN_NOT_FOUND", "Simulator run not found")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleDemoRunAttack(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if !s.authorizeDemoWrite(w, r, caller) {
		return
	}
	run, err := s.sim.RunAttack(r.Context(), caller, r.PathValue("kind"))
	if err != nil {
		s.writeDemoError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleDemoReset(w http.ResponseWriter, r *http.Request, caller store.AuthIdentity) {
	if !s.authorizeDemoWrite(w, r, caller) {
		return
	}
	res, err := s.sim.Reset(r.Context(), caller)
	if err != nil {
		s.writeDemoError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) writeDemoError(w http.ResponseWriter, r *http.Request, err error) {
	var dErr *demo.ServiceError
	if errors.As(err, &dErr) {
		writeError(w, r, dErr.Status, dErr.Code, dErr.Message)
		return
	}
	s.logger.Error("internal simulator error", "path", r.URL.Path, "error", err)
	writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
}
