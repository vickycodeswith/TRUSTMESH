package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stubResolver struct {
	fn func(host string) ([]netip.Addr, error)
}

func (r stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r.fn(host)
}

func TestSSRFValidationMatrix(t *testing.T) {
	v := NewEndpointValidator(false, nil)
	v.Resolver = stubResolver{fn: func(host string) ([]netip.Addr, error) {
		switch host {
		case "public.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		case "rebind-private.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.12")}, nil
		default:
			return nil, context.DeadlineExceeded
		}
	}}

	blocked := []string{
		"file:///etc/passwd",
		"ftp://public.example/a",
		"http://user:pass@public.example/",
		"http://127.0.0.1:8080/",
		"http://[::1]:8080/",
		"http://[::ffff:127.0.0.1]:8080/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.5.5/",
		"http://192.168.1.1/",
		"http://[fc00::1]/",
		"http://[fe80::1]/",
		"http://224.0.0.1/",
		"http://0.0.0.0/",
		"http://metadata.google.internal/",
		"http://svc.internal/",
		"http://printer.local/",
		"http://rebind-private.example/",
		"http://localhost:8101/",
	}
	for _, raw := range blocked {
		if _, _, err := v.ValidateURL(context.Background(), raw); err == nil {
			t.Errorf("expected SSRF block for %q, got nil", raw)
		}
	}

	if _, _, err := v.ValidateURL(context.Background(), "https://public.example/agent"); err != nil {
		t.Fatalf("expected public URL allowed, got %v", err)
	}

	// Loopback allowlist permits ONLY specified ports.
	devValidator := NewEndpointValidator(true, []int{8101, 8102})
	if _, _, err := devValidator.ValidateURL(context.Background(), "http://127.0.0.1:8101"); err != nil {
		t.Fatalf("expected allowlisted loopback port 8101 permitted, got %v", err)
	}
	if _, _, err := devValidator.ValidateURL(context.Background(), "http://127.0.0.1:8080"); err == nil {
		t.Fatalf("expected non-allowlisted loopback port 8080 blocked")
	}
	if _, _, err := devValidator.ValidateURL(context.Background(), "http://169.254.169.254/"); err == nil {
		t.Fatalf("expected metadata IP blocked even when AllowLoopback=true")
	}
}

func TestSSRFDNSRebindingAndRedirectBlocked(t *testing.T) {
	var calls atomic.Int32
	v := NewEndpointValidator(false, nil)
	v.Resolver = stubResolver{fn: func(host string) ([]netip.Addr, error) {
		n := calls.Add(1)
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		// Second lookup rebinds to cloud metadata IP!
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}}

	if _, _, err := v.ValidateURL(context.Background(), "http://evil-rebind.example/"); err != nil {
		t.Fatalf("initial validation should pass: %v", err)
	}
	client := v.SafeHTTPClient(2 * time.Second)
	if _, err := client.Get("http://evil-rebind.example/"); err == nil || !strings.Contains(err.Error(), "forbidden destination ip") {
		t.Fatalf("expected DNS rebinding blocked on dial, got %v", err)
	}

	// Redirect SSRF test: allowlisted loopback server redirects to non-allowlisted 169.254.169.254.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirectSrv.Close()

	// Allow only redirectSrv's port.
	parts := strings.Split(redirectSrv.URL, ":")
	port := 0
	for _, ch := range parts[len(parts)-1] {
		port = port*10 + int(ch-'0')
	}
	rv := NewEndpointValidator(true, []int{port})
	rc := rv.SafeHTTPClient(2 * time.Second)
	if _, err := rc.Get(redirectSrv.URL); err == nil || !strings.Contains(err.Error(), "redirect blocked") {
		t.Fatalf("expected redirect SSRF blocked, got %v", err)
	}
}

func TestRateLimiterAndRedact(t *testing.T) {
	rl := NewRateLimiter(1, 2, 2)
	if !rl.Allow("a") || !rl.Allow("a") {
		t.Fatalf("first two tokens should pass")
	}
	if rl.Allow("a") {
		t.Fatalf("third immediate request should be rate limited")
	}
	// Eviction cap test
	_ = rl.Allow("b")
	_ = rl.Allow("c")

	red := RedactMap(map[string]string{
		"Authorization": "Bearer secret",
		"TM-Signature":  "abc",
		"X-Request-Id":  "req_1",
	})
	if red["Authorization"] != "[REDACTED]" || red["TM-Signature"] != "[REDACTED]" || red["X-Request-Id"] != "req_1" {
		t.Fatalf("unexpected redaction result: %+v", red)
	}
}
