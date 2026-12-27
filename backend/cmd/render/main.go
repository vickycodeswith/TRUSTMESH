package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"trustmesh/internal/api"
	"trustmesh/internal/bootstrap"
	"trustmesh/internal/config"
	"trustmesh/internal/security"
)

func main() {
	// Render entrypoint strictly forces public-readonly mode (never local TM_DEMO_MODE=true).
	if os.Getenv("TM_DEPLOYMENT_MODE") == "" {
		_ = os.Setenv("TM_DEPLOYMENT_MODE", config.DeploymentPublicReadOnly)
	}
	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid production configuration", "error", err)
		os.Exit(1)
	}
	if !cfg.IsPublicReadOnly() {
		slog.Error("cmd/render requires TM_DEPLOYMENT_MODE=public-readonly")
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Complete the entire idempotent bootstrap BEFORE exposing the public HTTP listener.
	rt, err := bootstrap.StartPublicDemo(shutdownCtx, cfg, logger)
	if err != nil {
		logger.Error("production bootstrap failed; refusing to open public listener", "error", err)
		os.Exit(1)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(ctx)
	}()

	limiter := security.NewRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, 4096)
	handler := api.NewServer(cfg, rt.DB, rt.Nonces, rt.Registry, rt.Router, limiter, logger)
	handler.SetTrustService(rt.Trust)
	handler.SetOrchestrator(rt.Orch)
	handler.SetSimulator(rt.Sim)
	handler.SetJudgeSession(rt.DemoOrg, rt.JudgeToken)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info(
			"trustmesh public-readonly hub listening",
			"addr", cfg.Addr,
			"protocolVersion", config.ProtocolVersion,
			"deploymentMode", cfg.DeploymentMode,
			"cookieSecure", cfg.CookieSecure,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("public http server failed", "error", err)
			os.Exit(1)
		}
	case <-shutdownCtx.Done():
		logger.Info("gracefully shutting down trustmesh public-readonly service")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			logger.Error("http shutdown error", "error", err)
		}
	}
}
