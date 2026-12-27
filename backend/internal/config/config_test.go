package config

import (
	"testing"
)

func TestLoadDemoModeLoopbackEnforcement(t *testing.T) {
	t.Run("rejects_non_loopback_addrs_in_demo_mode", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0:8080", "192.168.1.5:8080", "10.0.0.2:8080", "[::]:8080", ":8080", "invalid"} {
			t.Setenv("TM_DEMO_MODE", "true")
			t.Setenv("TM_ADDR", addr)
			t.Setenv("TM_LLM_PROVIDER", "none")
			if _, err := Load(); err == nil {
				t.Errorf("expected error for TM_DEMO_MODE=true with TM_ADDR=%q, got nil", addr)
			}
		}
	})

	t.Run("allows_loopback_addrs_in_demo_mode", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080", "127.0.0.2:9090"} {
			t.Setenv("TM_DEMO_MODE", "true")
			t.Setenv("TM_ADDR", addr)
			t.Setenv("TM_LLM_PROVIDER", "none")
			cfg, err := Load()
			if err != nil {
				t.Errorf("expected success for TM_DEMO_MODE=true with TM_ADDR=%q, got %v", addr, err)
				continue
			}
			if !cfg.DemoMode || cfg.Addr != addr {
				t.Errorf("unexpected cfg: %+v", cfg)
			}
		}
	})

	t.Run("allows_non_loopback_when_demo_mode_false", func(t *testing.T) {
		t.Setenv("TM_DEMO_MODE", "false")
		t.Setenv("TM_ADDR", "0.0.0.0:8080")
		t.Setenv("TM_LLM_PROVIDER", "none")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("expected success with TM_DEMO_MODE=false, got %v", err)
		}
		if cfg.DemoMode {
			t.Fatalf("expected DemoMode=false")
		}
	})

	t.Run("rejects_invalid_numeric_and_llm_settings", func(t *testing.T) {
		t.Setenv("TM_DEMO_MODE", "false")
		t.Setenv("TM_ADDR", "127.0.0.1:8080")

		t.Setenv("TM_LLM_PROVIDER", "openai")
		if _, err := Load(); err == nil {
			t.Errorf("expected error when TM_LLM_PROVIDER=openai in M1")
		}
		t.Setenv("TM_LLM_PROVIDER", "none")

		t.Setenv("TM_MAX_BODY_BYTES", "-1")
		if _, err := Load(); err == nil {
			t.Errorf("expected error for negative TM_MAX_BODY_BYTES")
		}
		t.Setenv("TM_MAX_BODY_BYTES", "1024")

		t.Setenv("TM_RATE_LIMIT_RPS", "0")
		if _, err := Load(); err == nil {
			t.Errorf("expected error for zero TM_RATE_LIMIT_RPS")
		}
		t.Setenv("TM_RATE_LIMIT_RPS", "10")

		t.Setenv("TM_ALLOWED_LOOPBACK_PORTS", "8200-8100")
		if _, err := Load(); err == nil {
			t.Errorf("expected error for inverted port range")
		}
		t.Setenv("TM_ALLOWED_LOOPBACK_PORTS", "8101-8103,8199")
		cfg, err := Load()
		if err != nil || len(cfg.AllowedLoopbackPorts) != 4 {
			t.Fatalf("expected 4 parsed loopback ports, got %v (err=%v)", cfg.AllowedLoopbackPorts, err)
		}
	})
}
