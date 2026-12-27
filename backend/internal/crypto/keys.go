package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const (
	// AlgorithmEd25519 is the canonical key algorithm identifier.
	AlgorithmEd25519 = "Ed25519"
	// JWSAlgorithmEdDSA is the RFC 7515 / RFC 8037 algorithm name for Ed25519 JWS.
	JWSAlgorithmEdDSA = "EdDSA"
)

var (
	ErrInvalidPublicKey  = errors.New("invalid ed25519 public key")
	ErrInvalidPrivateKey = errors.New("invalid ed25519 private key")
	ErrInvalidSignature  = errors.New("invalid ed25519 signature")
	ErrKeyMismatch       = errors.New("key id does not match public key")
)

// KeyPair represents an Ed25519 signing identity.
type KeyPair struct {
	KeyID      string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// GenerateKeyPair creates a fresh cryptographically random Ed25519 key pair.
func GenerateKeyPair() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate ed25519 key pair: %w", err)
	}
	kid, err := KeyIDFromPublicKey(pub)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		KeyID:      kid,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// KeyIDFromPublicKey returns a stable 128-bit base64url key fingerprint (kid).
func KeyIDFromPublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", ErrInvalidPublicKey
	}
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

// EncodePublicKey encodes an Ed25519 public key using unpadded base64url.
func EncodePublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", ErrInvalidPublicKey
	}
	return base64.RawURLEncoding.EncodeToString(pub), nil
}

// DecodePublicKey strictly decodes an unpadded base64url Ed25519 public key.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return ed25519.PublicKey(raw), nil
}

// EncodeSignature encodes a 64-byte Ed25519 signature using unpadded base64url.
func EncodeSignature(sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", ErrInvalidSignature
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// DecodeSignature strictly decodes a 64-byte unpadded base64url Ed25519 signature.
func DecodeSignature(encoded string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}
	return raw, nil
}

// FromSeed builds a KeyPair from a 32-byte Ed25519 seed without panicking on bad lengths.
func FromSeed(seed []byte) (KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return KeyPair{}, ErrInvalidPrivateKey
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	kid, err := KeyIDFromPublicKey(pub)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		KeyID:      kid,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// Zero clears private key bytes from memory when the key pair is no longer needed.
func (kp *KeyPair) Zero() {
	if kp == nil {
		return
	}
	for i := range kp.PrivateKey {
		kp.PrivateKey[i] = 0
	}
}

// SaveSeedFile writes an Ed25519 private key seed to path with mode 0600, refusing symlinks.
func SaveSeedFile(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	encoded := base64.RawURLEncoding.EncodeToString(priv.Seed()) + "\n"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("open seed file: %w", err)
	}
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		return fmt.Errorf("write seed file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync seed file: %w", err)
	}
	return f.Close()
}

// LoadSeedFile reads an Ed25519 seed from a regular file (mode checked, symlinks refused).
func LoadSeedFile(path string) (KeyPair, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return KeyPair{}, fmt.Errorf("stat seed file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return KeyPair{}, fmt.Errorf("seed file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return KeyPair{}, fmt.Errorf("seed file permissions %04o are too permissive (require 0600)", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return KeyPair{}, fmt.Errorf("read seed file: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	seed, err := base64.RawURLEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return KeyPair{}, ErrInvalidPrivateKey
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	return FromSeed(seed)
}

// RandomTokenHex generates n random bytes formatted as lowercase hex.
func RandomTokenHex(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("random byte length must be positive")
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(buf)*2)
	for i, b := range buf {
		out[i*2] = hexDigits[b>>4]
		out[i*2+1] = hexDigits[b&0x0f]
	}
	return string(out), nil
}

// RandomUUIDv4 returns a cryptographically random RFC 4122 UUID v4 string.
func RandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
