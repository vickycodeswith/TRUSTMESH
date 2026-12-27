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
	DefaultAddr              = "127.0.0.1:8080"
	DefaultDBPath            = "./data/trustmesh.db"
	DefaultNonceDBPath       = "./data/nonces.db"
	DefaultHubKeyPath        = "./data/keys/hub.seed"
	DefaultMaxBodyBytes      = int64(4 << 20)
	DefaultLLMProvider       = "none"
	DefaultRateLimitRPS      = 25.0
	DefaultRateBurst         = 50
	ProtocolVersion          = "1.0.1"
	DeploymentLocal          = "local"
	DeploymentPublicReadOnly = "public-readonly"
)

type Config struct {
	DeploymentMode       string
	Addr                 string
	DBPath               string
	NonceDBPath          string
	HubKeyPath           string
	HubSeedHex           string // Optional 64-hex Ed25519 seed for stable ephemeral-host identity; never logged.
	JudgeAccessCode      string // Optional passcode for POST /tm/v1/judge/session; never logged.
	CookieSecure         bool
	DemoMode             bool
	AllowLoopback        bool
	AllowedLoopbackPorts []int
	SeedDemoData         bool
	MaxBodyBytes         int64
	RateLimitRPS         float64
	RateLimitBurst       int
	LLMProvider          string
	LogLevel             slog.Level
}

// IsPublicReadOnly reports whether the service is running in Render-safe public read-only judge mode.
func (c Config) IsPublicReadOnly() bool {
	return c.DeploymentMode == DeploymentPublicReadOnly
}

func Load() (Config, error) {
	mode := strings.ToLower(envOrDefault("TM_DEPLOYMENT_MODE", DeploymentLocal))
	if mode != DeploymentLocal && mode != DeploymentPublicReadOnly {
		return Config{}, fmt.Errorf("invalid TM_DEPLOYMENT_MODE %q: must be %q or %q", mode, DeploymentLocal, DeploymentPublicReadOnly)
	}

	defaultAddr := DefaultAddr
	if mode == DeploymentPublicReadOnly {
		if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
			if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
				return Config{}, fmt.Errorf("invalid PORT %q: must be 1-65535", port)
			}
			defaultAddr = "0.0.0.0:" + port
		} else {
			defaultAddr = "0.0.0.0:10000"
		}
	}

	cfg := Config{
		DeploymentMode:       mode,
		Addr:                 envOrDefault("TM_ADDR", defaultAddr),
		DBPath:               envOrDefault("TM_DB_PATH", DefaultDBPath),
		NonceDBPath:          envOrDefault("TM_NONCE_DB_PATH", DefaultNonceDBPath),
		HubKeyPath:           envOrDefault("TM_HUB_KEY_PATH", DefaultHubKeyPath),
		HubSeedHex:           strings.TrimSpace(os.Getenv("TM_HUB_SEED_HEX")),
		JudgeAccessCode:      strings.TrimSpace(os.Getenv("TM_JUDGE_ACCESS_CODE")),
		CookieSecure:         envBool("TM_COOKIE_SECURE", mode == DeploymentPublicReadOnly),
		DemoMode:             envBool("TM_DEMO_MODE", false),
		AllowLoopback:        envBool("TM_ALLOW_LOOPBACK", mode == DeploymentPublicReadOnly),
		AllowedLoopbackPorts: defaultLoopbackPorts(),
		SeedDemoData:         envBool("TM_SEED_DEMO_DATA", mode == DeploymentPublicReadOnly),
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
	if cfg.IsPublicReadOnly() {
		if cfg.DemoMode {
			return Config{}, fmt.Errorf("TM_DEMO_MODE=true is forbidden when TM_DEPLOYMENT_MODE=%q", DeploymentPublicReadOnly)
		}
		if !cfg.CookieSecure {
			return Config{}, fmt.Errorf("TM_COOKIE_SECURE must be true when TM_DEPLOYMENT_MODE=%q", DeploymentPublicReadOnly)
		}
		if len(cfg.AllowedLoopbackPorts) == 0 {
			return Config{}, fmt.Errorf("TM_ALLOWED_LOOPBACK_PORTS must not be empty in %q mode", DeploymentPublicReadOnly)
		}
		if cfg.HubSeedHex != "" && len(cfg.HubSeedHex) != 64 {
			return Config{}, fmt.Errorf("TM_HUB_SEED_HEX must be exactly 64 hex characters (32 bytes)")
		}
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
