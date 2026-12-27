package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"trustmesh/internal/config"
	"trustmesh/internal/store"
)

type Server struct {
	cfg    config.Config
	db     *store.DB
	logger *slog.Logger
	mux    *http.ServeMux
}

type HealthResponse struct {
	Status          string             `json:"status"`
	Service         string             `json:"service"`
	ProtocolVersion string             `json:"protocolVersion"`
	Milestone       string             `json:"milestone"`
	DemoMode        bool               `json:"demoMode"`
	Timestamp       string             `json:"timestamp"`
	DB              store.HealthStatus `json:"db"`
}

func NewServer(cfg config.Config, db *store.DB, logger *slog.Logger) *Server {
	s := &Server{
		cfg:    cfg,
		db:     db,
		logger: logger,
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /tm/v1/health", s.handleHealth)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	dbStatus, err := s.db.HealthCheck(ctx)
	statusText := "ok"
	httpCode := http.StatusOK
	if err != nil || !dbStatus.OK {
		statusText = "degraded"
		httpCode = http.StatusServiceUnavailable
		if err != nil {
			s.logger.Error("database health check failed", "error", err)
		}
	}

	resp := HealthResponse{
		Status:          statusText,
		Service:         "trustmesh-hub",
		ProtocolVersion: config.ProtocolVersion,
		Milestone:       "M0",
		DemoMode:        s.cfg.DemoMode,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		DB:              dbStatus,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(httpCode)
	_ = json.NewEncoder(w).Encode(resp)
}
