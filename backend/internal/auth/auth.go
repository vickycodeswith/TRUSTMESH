package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"trustmesh/internal/crypto"
	"trustmesh/internal/store"
)

const (
	APIKeyPrefix      = "tm_"
	DemoSessionCookie = "tm_session"
)

var (
	ErrMissingAuth        = errors.New("missing authentication credentials")
	ErrQueryAuthForbidden = errors.New("api keys in query parameters are forbidden")
	ErrInvalidCredentials = errors.New("invalid or revoked credentials")
	ErrForbidden          = errors.New("insufficient permissions")
	ErrDemoReadOnly       = errors.New("demo role is read-only")
)

type ctxKey string

const identityKey ctxKey = "tm_auth_identity"

// GeneratedAPIKey contains the one-time plaintext token alongside its hashed DB record.
type GeneratedAPIKey struct {
	Plaintext string
	Record    store.APIKeyRecord
}

// GenerateAPIKey creates a new cryptographically random API key and its SHA-256 hash record.
func GenerateAPIKey(orgID, label, role string) (GeneratedAPIKey, error) {
	hexPart, err := crypto.RandomTokenHex(32)
	if err != nil {
		return GeneratedAPIKey{}, err
	}
	keyIDHex, err := crypto.RandomTokenHex(12)
	if err != nil {
		return GeneratedAPIKey{}, err
	}
	plain := APIKeyPrefix + hexPart
	prefix := plain[:12]
	return GeneratedAPIKey{
		Plaintext: plain,
		Record: store.APIKeyRecord{
			ID:        "key_" + keyIDHex,
			OrgID:     orgID,
			KeyPrefix: prefix,
			KeyHash:   HashAPIKey(plain),
			Label:     label,
			Role:      role,
		},
	}, nil
}

// HashAPIKey returns the SHA-256 hex digest used for storage and lookup.
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IdentityFromContext returns the authenticated caller identity attached by Authenticator.
func IdentityFromContext(ctx context.Context) (store.AuthIdentity, bool) {
	id, ok := ctx.Value(identityKey).(store.AuthIdentity)
	return id, ok
}

// WithIdentity attaches an authenticated identity to ctx (also useful in unit tests).
func WithIdentity(ctx context.Context, id store.AuthIdentity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// SetDemoSessionCookie sets a hardened read-only HttpOnly session cookie for demo/judge access.
func SetDemoSessionCookie(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     DemoSessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   3600,
	})
}

// ClearDemoSessionCookie expires the read-only demo session cookie immediately.
func ClearDemoSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     DemoSessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}

// Authenticator verifies Bearer API keys (and read-only demo session cookies when demoMode is enabled).
type Authenticator struct {
	db       *store.DB
	demoMode bool
}

func NewAuthenticator(db *store.DB, demoMode bool) *Authenticator {
	return &Authenticator{db: db, demoMode: demoMode}
}

// ExtractAndVerify rejects query-string tokens, verifies hashed credentials against SQLite,
// and enforces that cookie auth only works for demo-role read-only requests when demoMode=true.
func (a *Authenticator) ExtractAndVerify(r *http.Request) (store.AuthIdentity, error) {
	q := r.URL.Query()
	if q.Has("api_key") || q.Has("token") || q.Has("access_token") {
		return store.AuthIdentity{}, ErrQueryAuthForbidden
	}

	var token string
	fromCookie := false

	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz != "" {
		scheme, cred, ok := strings.Cut(authz, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(cred) == "" {
			return store.AuthIdentity{}, ErrInvalidCredentials
		}
		token = strings.TrimSpace(cred)
	} else if a.demoMode {
		if c, err := r.Cookie(DemoSessionCookie); err == nil && strings.TrimSpace(c.Value) != "" {
			token = strings.TrimSpace(c.Value)
			fromCookie = true
		}
	}

	if token == "" {
		return store.AuthIdentity{}, ErrMissingAuth
	}
	if !strings.HasPrefix(token, APIKeyPrefix) {
		return store.AuthIdentity{}, ErrInvalidCredentials
	}

	id, err := a.db.LookupActiveAPIKeyByHash(r.Context(), HashAPIKey(token))
	if err != nil {
		return store.AuthIdentity{}, ErrInvalidCredentials
	}
	id.IsCookie = fromCookie
	if fromCookie && id.Role != store.RoleDemo {
		// Session cookies are strictly limited to local read-only demo identities.
		return store.AuthIdentity{}, ErrForbidden
	}
	if id.Role == store.RoleDemo && r.Method != http.MethodGet && r.Method != http.MethodHead {
		return store.AuthIdentity{}, ErrDemoReadOnly
	}
	return id, nil
}
