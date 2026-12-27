package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"trustmesh/internal/api"
	"trustmesh/internal/config"
	"trustmesh/internal/demo"
	"trustmesh/internal/nonce"
	"trustmesh/internal/orchestrator"
	"trustmesh/internal/registry"
	"trustmesh/internal/router"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.LogLevel,
	}))

	initCtx, initCancel := context.WithTimeout(context.Background(), 5*time.Second)
	db, err := store.Open(initCtx, cfg.DBPath)
	initCancel()
	if err != nil {
		logger.Error("failed to initialize sqlite database", "path", cfg.DBPath, "error", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			logger.Error("failed to close sqlite database", "error", closeErr)
		}
	}()

	// Fail closed if the durable nonce replay database cannot be verified or opened.
	nonceCtx, nonceCancel := context.WithTimeout(context.Background(), 5*time.Second)
	nonceStore, err := nonce.Open(nonceCtx, cfg.NonceDBPath, cfg.DBPath)
	nonceCancel()
	if err != nil {
		logger.Error("failed to initialize nonce replay database", "path", cfg.NonceDBPath, "error", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := nonceStore.Close(); closeErr != nil {
			logger.Error("failed to close nonce replay database", "error", closeErr)
		}
	}()

	dbHealth, err := db.HealthCheck(context.Background())
	if err != nil || !dbHealth.OK {
		logger.Error("sqlite initialization check failed", "status", dbHealth, "error", err)
		os.Exit(1)
	}

	hubKP, err := trust.LoadOrCreateHubKeyPair(cfg.HubKeyPath)
	if err != nil {
		logger.Error("failed to load or initialize hub signing key", "path", cfg.HubKeyPath, "error", err)
		os.Exit(1)
	}
	defer hubKP.Zero()

	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	validator := security.NewEndpointValidator(cfg.AllowLoopback, cfg.AllowedLoopbackPorts)
	limiter := security.NewRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, 4096)
	reg := registry.NewService(db, nonceStore, validator)
	trustSvc := trust.NewService(db, nonceStore, hubKP)
	rtr := router.NewService(db, reg, validator)
	rtr.SetTrustService(trustSvc)
	rtr.SetHubSigner(hubKP)
	orch := orchestrator.NewService(shutdownCtx, db, reg, rtr, trustSvc)
	orch.SetKeysDir(filepath.Dir(cfg.HubKeyPath))
	sim := demo.NewSimulator(cfg.DemoMode, db, reg, rtr, trustSvc, orch, validator, hubKP)
	defer sim.Shutdown()

	handler := api.NewServer(cfg, db, nonceStore, reg, rtr, limiter, logger)
	handler.SetTrustService(trustSvc)
	handler.SetOrchestrator(orch)
	handler.SetSimulator(sim)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-shutdownCtx.Done():
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
				if _, err := reg.ReapExpired(ctx); err != nil && !errors.Is(err, context.Canceled) {
					logger.Warn("agent TTL reaper error", "error", err)
				}
				if _, err := nonceStore.Cleanup(ctx); err != nil && !errors.Is(err, context.Canceled) {
					logger.Warn("nonce cleanup error", "error", err)
				}
				cancel()
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info(
			"trustmesh hub listening",
			"addr", cfg.Addr,
			"protocolVersion", config.ProtocolVersion,
			"milestone", "M6",
			"demoMode", cfg.DemoMode,
			"allowLoopback", cfg.AllowLoopback,
			"dbDriver", dbHealth.Driver,
			"dbJournalMode", dbHealth.JournalMode,
			"foreignKeys", dbHealth.ForeignKeys,
			"schemaVersion", dbHealth.SchemaVersion,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stop()
		wg.Wait()
		if err != nil {
			logger.Error("http server failed", "error", err)
			os.Exit(1)
		}
	case <-shutdownCtx.Done():
		logger.Info("shutting down trustmesh hub")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
		wg.Wait()
		orch.Wait()
	}
}
