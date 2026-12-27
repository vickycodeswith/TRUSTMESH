package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

const (
	DefaultAddr         = "127.0.0.1:8080"
	DefaultDBPath       = "./data/trustmesh.db"
	DefaultNonceDBPath  = "./data/nonces.db"
	DefaultMaxBodyBytes = int64(4 << 20)
	DefaultLLMProvider  = "none"
	ProtocolVersion     = "1.0.1"
)

type Config struct {
	Addr          string
	DBPath        string
	NonceDBPath   string
	DemoMode      bool
	AllowLoopback bool
	MaxBodyBytes  int64
	LLMProvider   string
	LogLevel      slog.Level
}

func Load() (Config, error) {
	cfg := Config{
		Addr:          envOrDefault("TM_ADDR", DefaultAddr),
		DBPath:        envOrDefault("TM_DB_PATH", DefaultDBPath),
		NonceDBPath:   envOrDefault("TM_NONCE_DB_PATH", DefaultNonceDBPath),
		DemoMode:      envBool("TM_DEMO_MODE", false),
		AllowLoopback: envBool("TM_ALLOW_LOOPBACK", false),
		MaxBodyBytes:  DefaultMaxBodyBytes,
		LLMProvider:   envOrDefault("TM_LLM_PROVIDER", DefaultLLMProvider),
		LogLevel:      parseLogLevel(envOrDefault("TM_LOG_LEVEL", "info")),
	}

	if raw := strings.TrimSpace(os.Getenv("TM_MAX_BODY_BYTES")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid TM_MAX_BODY_BYTES %q: must be a positive integer", raw)
		}
		cfg.MaxBodyBytes = v
	}

	if strings.TrimSpace(cfg.Addr) == "" {
		return Config{}, fmt.Errorf("TM_ADDR must not be empty")
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		return Config{}, fmt.Errorf("TM_DB_PATH must not be empty")
	}
	if cfg.LLMProvider != "none" && cfg.LLMProvider != "" {
		return Config{}, fmt.Errorf("TM_LLM_PROVIDER=%q is not enabled in M0 (must be \"none\")", cfg.LLMProvider)
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return b
}

func parseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
