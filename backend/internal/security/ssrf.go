package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidURL         = errors.New("invalid endpoint url")
	ErrForbiddenScheme    = errors.New("forbidden url scheme (require http or https)")
	ErrForbiddenHost      = errors.New("forbidden endpoint host")
	ErrForbiddenIP        = errors.New("forbidden destination ip address")
	ErrLoopbackNotAllowed = errors.New("loopback endpoint not permitted")
	ErrTooManyRedirects   = errors.New("too many redirects")
)

// Resolver abstracts DNS lookup for deterministic testing of DNS rebinding attacks.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// EndpointValidator enforces SSRF defenses on URLs, resolved IPs (IPv4 & IPv6),
// DNS rebinding (by dialing the validated literal IP directly), and HTTP redirects.
type EndpointValidator struct {
	AllowLoopback        bool
	mu                   sync.RWMutex
	AllowedLoopbackPorts map[int]struct{}
	Resolver             Resolver
	MaxRedirects         int
}

// AddLoopbackPort temporarily allowlists a local port (effective only when AllowLoopback=true).
func (v *EndpointValidator) AddLoopbackPort(port int) {
	if !v.AllowLoopback || port < 1 || port > 65535 {
		return
	}
	v.mu.Lock()
	if v.AllowedLoopbackPorts == nil {
		v.AllowedLoopbackPorts = make(map[int]struct{})
	}
	v.AllowedLoopbackPorts[port] = struct{}{}
	v.mu.Unlock()
}

// RemoveLoopbackPort removes a previously allowlisted local port.
func (v *EndpointValidator) RemoveLoopbackPort(port int) {
	v.mu.Lock()
	delete(v.AllowedLoopbackPorts, port)
	v.mu.Unlock()
}

func (v *EndpointValidator) isLoopbackPortAllowed(port int) bool {
	v.mu.RLock()
	_, ok := v.AllowedLoopbackPorts[port]
	v.mu.RUnlock()
	return ok
}

// NewEndpointValidator builds an SSRF validator.
func NewEndpointValidator(allowLoopback bool, allowedPorts []int) *EndpointValidator {
	portSet := make(map[int]struct{}, len(allowedPorts))
	for _, p := range allowedPorts {
		if p > 0 && p <= 65535 {
			portSet[p] = struct{}{}
		}
	}
	return &EndpointValidator{
		AllowLoopback:        allowLoopback,
		AllowedLoopbackPorts: portSet,
		Resolver:             net.DefaultResolver,
		MaxRedirects:         5,
	}
}

var blockedPrefixes = mustParsePrefixes([]string{
	// IPv4 non-public / special-use ranges (RFC 6890)
	"0.0.0.0/8",       // unspecified / "this" network
	"10.0.0.0/8",      // RFC1918 private
	"100.64.0.0/10",   // CGNAT / shared address space
	"127.0.0.0/8",     // loopback (handled separately if AllowLoopback)
	"169.254.0.0/16",  // link-local & cloud metadata
	"172.16.0.0/12",   // RFC1918 private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.168.0.0/16",  // RFC1918 private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved
	"255.255.255.255/32",

	// IPv6 non-public / special-use ranges
	"::/128",         // unspecified
	"::1/128",        // loopback (handled separately if AllowLoopback)
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use
	"100::/64",       // discard-only
	"2001::/32",      // Teredo
	"2001:2::/48",    // benchmarking
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"fc00::/7",       // unique local address
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
})

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		out = append(out, netip.MustParsePrefix(raw))
	}
	return out
}

var blockedHostnames = map[string]struct{}{
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"metadata.azure.com":       {},
	"instance-data":            {},
	"kubernetes.default":       {},
	"kubernetes.default.svc":   {},
	"host.docker.internal":     {},
	"gateway.docker.internal":  {},
}

// ValidateURL parses and validates the endpoint URL, hostname, port, and currently resolved IPs.
func (v *EndpointValidator) ValidateURL(ctx context.Context, rawURL string) (*url.URL, []netip.Addr, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, nil, ErrInvalidURL
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, nil, fmt.Errorf("%w: %q", ErrForbiddenScheme, parsed.Scheme)
	}
	if parsed.User != nil {
		return nil, nil, fmt.Errorf("%w: embedded userinfo forbidden", ErrInvalidURL)
	}
	if parsed.Fragment != "" {
		return nil, nil, fmt.Errorf("%w: url fragment forbidden", ErrInvalidURL)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return nil, nil, fmt.Errorf("%w: missing hostname", ErrInvalidURL)
	}
	port, err := effectivePort(parsed, scheme)
	if err != nil {
		return nil, nil, err
	}
	if err := v.validateHostname(host); err != nil {
		return nil, nil, err
	}
	ips, err := v.resolveAndValidateIPs(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}
	return parsed, ips, nil
}

func effectivePort(u *url.URL, scheme string) (int, error) {
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return 0, fmt.Errorf("%w: invalid port %q", ErrInvalidURL, pStr)
		}
		return p, nil
	}
	if scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

func (v *EndpointValidator) validateHostname(host string) error {
	if _, blocked := blockedHostnames[host]; blocked {
		return fmt.Errorf("%w: %q", ErrForbiddenHost, host)
	}
	if strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".arpa") {
		return fmt.Errorf("%w: %q", ErrForbiddenHost, host)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if !v.AllowLoopback {
			return fmt.Errorf("%w: %q", ErrLoopbackNotAllowed, host)
		}
	}
	return nil
}

func (v *EndpointValidator) resolveAndValidateIPs(ctx context.Context, host string, port int) ([]netip.Addr, error) {
	var candidates []netip.Addr
	if addr, err := netip.ParseAddr(host); err == nil {
		candidates = []netip.Addr{addr}
	} else {
		resolver := v.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%w: dns lookup failed for %q", ErrForbiddenHost, host)
		}
		candidates = ips
	}

	validated := make([]netip.Addr, 0, len(candidates))
	for _, raw := range candidates {
		addr := raw.Unmap() // unwrap ::ffff:a.b.c.d into IPv4 so IPv4 rules always apply
		if !addr.IsValid() || addr.Zone() != "" {
			return nil, fmt.Errorf("%w: invalid or zoned ip %q", ErrForbiddenIP, raw.String())
		}
		if addr.IsLoopback() {
			if !v.AllowLoopback {
				return nil, fmt.Errorf("%w: %s", ErrLoopbackNotAllowed, addr.String())
			}
			if !v.isLoopbackPortAllowed(port) {
				return nil, fmt.Errorf("%w: loopback port %d not in allowlist", ErrForbiddenIP, port)
			}
			validated = append(validated, addr)
			continue
		}
		for _, pfx := range blockedPrefixes {
			if pfx.Contains(addr) {
				return nil, fmt.Errorf("%w: %s matched %s", ErrForbiddenIP, addr.String(), pfx.String())
			}
		}
		if !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("%w: %s is not global unicast", ErrForbiddenIP, addr.String())
		}
		validated = append(validated, addr)
	}
	return validated, nil
}

// SafeHTTPClient returns an http.Client that:
// 1. Resolves and validates every IP right before dialing, then dials the literal IP directly (prevents DNS rebinding).
// 2. Revalidates every HTTP redirect destination (prevents redirect-based SSRF).
func (v *EndpointValidator) SafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		Proxy:                 nil, // never honor ambient HTTP_PROXY for SSRF-guarded calls
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("%w: invalid dial port %q", ErrInvalidURL, portStr)
			}
			hostLower := strings.ToLower(strings.TrimSuffix(host, "."))
			if err := v.validateHostname(hostLower); err != nil {
				return nil, err
			}
			ips, err := v.resolveAndValidateIPs(ctx, hostLower, port)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				literal := net.JoinHostPort(ip.String(), portStr)
				conn, err := dialer.DialContext(ctx, network, literal)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}

	maxRedirects := v.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 5
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return ErrTooManyRedirects
			}
			if _, _, err := v.ValidateURL(req.Context(), req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
}
