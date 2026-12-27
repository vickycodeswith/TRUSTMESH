package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"trustmesh/internal/config"
	"trustmesh/internal/store"
)

func TestHealthEndpoint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "trustmesh.db")
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{DemoMode: true}
	srv := NewServer(cfg, db, logger)

	req := httptest.NewRequest(http.MethodGet, "/tm/v1/health", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff header, got %q", got)
	}

	var body HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if body.Status != "ok" || body.Service != "trustmesh-hub" || body.ProtocolVersion != "1.0.1" {
		t.Fatalf("unexpected health body: %+v", body)
	}
	if !body.DB.OK || body.DB.Driver != "sqlite" || body.DB.SchemaVersion != store.BootstrapVersion {
		t.Fatalf("unexpected db health: %+v", body.DB)
	}

	postReq := httptest.NewRequest(http.MethodPost, "/tm/v1/health", nil)
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed on POST, got %d", postRec.Code)
	}
}
