package security

import "strings"

var sensitiveFragments = []string{
	"authorization",
	"cookie",
	"api_key",
	"apikey",
	"private_key",
	"privatekey",
	"secret",
	"password",
	"tm-signature",
	"seed",
	"token",
}

// IsSensitiveKey reports whether a header or JSON key likely contains secret material.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, frag := range sensitiveFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// RedactMap returns a shallow copy of m with values of sensitive keys replaced by "[REDACTED]".
func RedactMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			out[k] = "[REDACTED]"
		} else {
			out[k] = v
		}
	}
	return out
}
