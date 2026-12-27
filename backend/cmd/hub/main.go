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
	"trustmesh/internal/config"
	"trustmesh/internal/store"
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

	dbHealth, err := db.HealthCheck(context.Background())
	if err != nil || !dbHealth.OK {
		logger.Error("sqlite initialization check failed", "status", dbHealth, "error", err)
		os.Exit(1)
	}

	handler := api.NewServer(cfg, db, logger)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info(
			"trustmesh hub listening",
			"addr", cfg.Addr,
			"protocolVersion", config.ProtocolVersion,
			"milestone", "M0",
			"dbDriver", dbHealth.Driver,
			"dbJournalMode", dbHealth.JournalMode,
			"schemaVersion", dbHealth.SchemaVersion,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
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
	}
}
