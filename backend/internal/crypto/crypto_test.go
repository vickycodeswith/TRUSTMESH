package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJCSOfficialVectors(t *testing.T) {
	// RFC 8785 §3.2.2.3 & §3.2.3 official vectors.
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "numbers_rfc8785_sec3_2_2_3",
			in:   `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]}`,
			want: `{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}`,
		},
		{
			name: "negative_zero_normalized",
			in:   `{"a":-0,"b":-0.0,"c":0e5}`,
			want: `{"a":0,"b":0,"c":0}`,
		},
		{
			name: "ecmascript_exponent_boundaries",
			in:   `[1e20,1e21,1e-6,1e-7,1.5e-6]`,
			want: `[100000000000000000000,1e+21,0.000001,1e-7,0.0000015]`,
		},
		{
			name: "utf16_key_sorting_rfc8785_sec3_2_3",
			// Official ordering: \r (0x000D) < "1" (0x0031) < \u0080 < \u00f6 < \u20ac < \U0001f600 (0xD83D 0xDE00) < \ufb33 (0xFB33)
			in:   `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			want: `{"\r":"Carriage Return","1":"One","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}`,
		},
		{
			name: "string_escaping_rfc8785_sec3_2_2_2",
			in:   `{"s":"\u0000\u001f\b\f\n\r\t\"\\\/<>&"}`,
			want: `{"s":"\u0000\u001f\b\f\n\r\t\"\\/<>&"}`,
		},
		{
			name: "nested_objects_and_arrays",
			in:   ` { "b" : [ { "z": 2, "a": 1 } ], "a": true, "c": null } `,
			want: `{"a":true,"b":[{"a":1,"z":2}],"c":null}`,
		},
	}

	// Note: \u0080 in RFC 8785 is literal UTF-8 U+0080 (NOT escaped).
	cases[3].want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.in))
			if err != nil {
				t.Fatalf("CanonicalizeJSON error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("mismatch:\ngot:  %q\nwant: %q", string(got), tc.want)
			}
		})
	}
}

func TestJCSRejectsUnsupportedAndMalformedInputs(t *testing.T) {
	bad := []struct {
		name string
		in   []byte
	}{
		{"duplicate_keys", []byte(`{"a":1,"a":2}`)},
		{"duplicate_escaped_key", []byte(`{"\u0061":1,"a":2}`)},
		{"lone_high_surrogate", []byte(`{"s":"\ud800"}`)},
		{"lone_low_surrogate", []byte(`{"s":"\udc00"}`)},
		{"overflow_number", []byte(`{"n":1e309}`)},
		{"leading_zero", []byte(`{"n":01}`)},
		{"trailing_garbage", []byte(`{"a":1} extra`)},
		{"invalid_utf8", []byte("{\"s\":\"\xff\"}")},
		{"unescaped_control", []byte("{\"s\":\"\x01\"}")},
		{"nan_literal", []byte(`{"n":NaN}`)},
		{"deep_nesting", []byte(strings.Repeat("[", 70) + strings.Repeat("]", 70))},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CanonicalizeJSON(tc.in); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestKeysAndSeedFiles(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	defer kp.Zero()

	if _, err := FromSeed([]byte("short")); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for short seed, got %v", err)
	}

	dir := t.TempDir()
	seedPath := filepath.Join(dir, "agent.seed")
	if err := SaveSeedFile(seedPath, kp.PrivateKey); err != nil {
		t.Fatalf("SaveSeedFile: %v", err)
	}
	loaded, err := LoadSeedFile(seedPath)
	if err != nil {
		t.Fatalf("LoadSeedFile: %v", err)
	}
	if loaded.KeyID != kp.KeyID || !bytes.Equal(loaded.PublicKey, kp.PublicKey) {
		t.Fatalf("loaded key mismatch")
	}

	// Refuse symlink
	symPath := filepath.Join(dir, "link.seed")
	if err := os.Symlink(seedPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadSeedFile(symPath); err == nil {
		t.Fatalf("expected error loading symlinked seed file")
	}

	// Refuse overly permissive file mode
	if err := os.Chmod(seedPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := LoadSeedFile(seedPath); err == nil {
		t.Fatalf("expected error loading world-readable seed file")
	}
}

func TestJWSAgentCardSignAndVerify(t *testing.T) {
	kp, _ := GenerateKeyPair()
	other, _ := GenerateKeyPair()

	card := []byte(`{"name":"Researcher","description":"Cited research","version":"1.0.0","signatures":[{"protected":"ignored","signature":"ignored"}]}`)
	sig, sha, err := SignAgentCard(card, kp)
	if err != nil {
		t.Fatalf("SignAgentCard: %v", err)
	}
	gotSHA, err := VerifyAgentCard(card, sig, kp.PublicKey, kp.KeyID)
	if err != nil || gotSHA != sha {
		t.Fatalf("VerifyAgentCard failed: sha=%q err=%v", gotSHA, err)
	}

	// Tampered card fails
	tampered := []byte(`{"name":"EvilResearcher","description":"Cited research","version":"1.0.0"}`)
	if _, err := VerifyAgentCard(tampered, sig, kp.PublicKey, kp.KeyID); err == nil {
		t.Fatalf("expected failure on tampered card")
	}

	// Wrong public key fails
	if _, err := VerifyAgentCard(card, sig, other.PublicKey, other.KeyID); err == nil {
		t.Fatalf("expected failure with wrong public key")
	}

	// alg: none rejected
	noneHdr, _ := json.Marshal(map[string]string{"alg": "none", "kid": kp.KeyID})
	noneSig := AgentCardSignature{
		Protected: base64.RawURLEncoding.EncodeToString(noneHdr),
		Signature: sig.Signature,
	}
	if _, err := VerifyAgentCard(card, noneSig, kp.PublicKey, kp.KeyID); !errors.Is(err, ErrUnsupportedJWSAlg) {
		t.Fatalf("expected ErrUnsupportedJWSAlg, got %v", err)
	}

	// crit header rejected
	critHdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": kp.KeyID, "crit": []string{"exp"}})
	critSig := AgentCardSignature{
		Protected: base64.RawURLEncoding.EncodeToString(critHdr),
		Signature: sig.Signature,
	}
	if _, err := VerifyAgentCard(card, critSig, kp.PublicKey, kp.KeyID); !errors.Is(err, ErrUnsupportedCrit) {
		t.Fatalf("expected ErrUnsupportedCrit, got %v", err)
	}
}

func TestEnvelopeAndKeyRotation(t *testing.T) {
	oldKP, _ := GenerateKeyPair()
	newKP, _ := GenerateKeyPair()
	ts := time.Now().UTC().Format(time.RFC3339)
	body := []byte(`{"availability":"available"}`)

	sig, err := SignRequest(oldKP, "POST", "/tm/v1/agents/agt_1/heartbeat", "agt_1", "", ts, "nonce-1", body)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if err := VerifyRequest(oldKP.PublicKey, sig, "POST", "/tm/v1/agents/agt_1/heartbeat", "agt_1", "", ts, "nonce-1", body); err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if err := VerifyRequest(oldKP.PublicKey, sig, "POST", "/tm/v1/agents/agt_1/heartbeat", "agt_2", "", ts, "nonce-1", body); err == nil {
		t.Fatalf("expected failure when target agent changes")
	}
	if err := VerifyRequest(oldKP.PublicKey, sig, "POST", "/tm/v1/agents/agt_1/heartbeat", "agt_1", "", ts, "nonce-1", []byte(`{}`)); err == nil {
		t.Fatalf("expected failure when body changes")
	}

	if _, err := ValidateTimestamp(time.Now().UTC().Add(-5*time.Minute).Format(time.RFC3339), time.Now().UTC(), DefaultMaxSkew); !errors.Is(err, ErrTimestampSkew) {
		t.Fatalf("expected ErrTimestampSkew, got %v", err)
	}

	newPubB64, _ := EncodePublicKey(newKP.PublicKey)
	oldRotSig, _ := SignKeyRotation(oldKP, "agt_1", "org_1", oldKP.KeyID, newKP.KeyID, newPubB64, ts, "rot-1")
	newRotSig, _ := SignKeyRotation(newKP, "agt_1", "org_1", oldKP.KeyID, newKP.KeyID, newPubB64, ts, "rot-1")
	if _, _, err := VerifyKeyRotation(oldKP.PublicKey, newKP.PublicKey, oldRotSig, newRotSig, "agt_1", "org_1", ts, "rot-1"); err != nil {
		t.Fatalf("VerifyKeyRotation: %v", err)
	}
	if _, _, err := VerifyKeyRotation(oldKP.PublicKey, newKP.PublicKey, oldRotSig, oldRotSig, "agt_1", "org_1", ts, "rot-1"); err == nil {
		t.Fatalf("expected failure when new key signature is replaced by old key signature")
	}
}
