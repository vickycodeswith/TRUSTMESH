package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	DefaultAddr         = "127.0.0.1:8080"
	DefaultDBPath       = "./data/trustmesh.db"
	DefaultNonceDBPath  = "./data/nonces.db"
	DefaultHubKeyPath   = "./data/keys/hub.seed"
	DefaultMaxBodyBytes = int64(4 << 20)
	DefaultLLMProvider  = "none"
	DefaultRateLimitRPS = 25.0
	DefaultRateBurst    = 50
	ProtocolVersion     = "1.0.1"
)

type Config struct {
	Addr                 string
	DBPath               string
	NonceDBPath          string
	HubKeyPath           string
	DemoMode             bool
	AllowLoopback        bool
	AllowedLoopbackPorts []int
	MaxBodyBytes         int64
	RateLimitRPS         float64
	RateLimitBurst       int
	LLMProvider          string
	LogLevel             slog.Level
}

func Load() (Config, error) {
	cfg := Config{
		Addr:                 envOrDefault("TM_ADDR", DefaultAddr),
		DBPath:               envOrDefault("TM_DB_PATH", DefaultDBPath),
		NonceDBPath:          envOrDefault("TM_NONCE_DB_PATH", DefaultNonceDBPath),
		HubKeyPath:           envOrDefault("TM_HUB_KEY_PATH", DefaultHubKeyPath),
		DemoMode:             envBool("TM_DEMO_MODE", false),
		AllowLoopback:        envBool("TM_ALLOW_LOOPBACK", false),
		AllowedLoopbackPorts: defaultLoopbackPorts(),
		MaxBodyBytes:         DefaultMaxBodyBytes,
		RateLimitRPS:         DefaultRateLimitRPS,
		RateLimitBurst:       DefaultRateBurst,
		LLMProvider:          envOrDefault("TM_LLM_PROVIDER", DefaultLLMProvider),
		LogLevel:             parseLogLevel(envOrDefault("TM_LOG_LEVEL", "info")),
	}

	if raw := strings.TrimSpace(os.Getenv("TM_MAX_BODY_BYTES")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid TM_MAX_BODY_BYTES %q: must be a positive integer", raw)
		}
		cfg.MaxBodyBytes = v
	}

	if raw := strings.TrimSpace(os.Getenv("TM_RATE_LIMIT_RPS")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid TM_RATE_LIMIT_RPS %q: must be a positive number", raw)
		}
		cfg.RateLimitRPS = v
	}

	if raw := strings.TrimSpace(os.Getenv("TM_RATE_LIMIT_BURST")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid TM_RATE_LIMIT_BURST %q: must be a positive integer", raw)
		}
		cfg.RateLimitBurst = v
	}

	if raw := strings.TrimSpace(os.Getenv("TM_ALLOWED_LOOPBACK_PORTS")); raw != "" {
		ports, err := parsePortList(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TM_ALLOWED_LOOPBACK_PORTS %q: %w", raw, err)
		}
		cfg.AllowedLoopbackPorts = ports
	}

	if strings.TrimSpace(cfg.Addr) == "" {
		return Config{}, fmt.Errorf("TM_ADDR must not be empty")
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		return Config{}, fmt.Errorf("TM_DB_PATH must not be empty")
	}
	if strings.TrimSpace(cfg.NonceDBPath) == "" {
		return Config{}, fmt.Errorf("TM_NONCE_DB_PATH must not be empty")
	}
	if cfg.LLMProvider != "none" && cfg.LLMProvider != "" {
		return Config{}, fmt.Errorf("TM_LLM_PROVIDER=%q is not enabled in M1 (must be \"none\")", cfg.LLMProvider)
	}
	if cfg.DemoMode && !isLoopbackListenAddr(cfg.Addr) {
		return Config{}, fmt.Errorf("TM_DEMO_MODE=true requires loopback TM_ADDR (got %q)", cfg.Addr)
	}

	return cfg, nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func defaultLoopbackPorts() []int {
	ports := make([]int, 0, 99)
	for p := 8101; p <= 8199; p++ {
		ports = append(ports, p)
	}
	return ports
}

func parsePortList(raw string) ([]int, error) {
	var ports []int
	for _, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if startStr, endStr, isRange := strings.Cut(token, "-"); isRange {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			p, err := strconv.Atoi(token)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", token)
			}
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("at least one port is required")
	}
	return ports, nil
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
