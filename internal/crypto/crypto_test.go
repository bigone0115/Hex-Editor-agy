package crypto

import (
	"bytes"
	"testing"
)

func TestSymmetricAndCompressionPipelines(t *testing.T) {
	plain := []byte("AGY-HEX v3.1 Crypto Pipeline Test Payload 0123456789!")
	key16 := []byte("0123456789ABCDEF")
	key32 := []byte("0123456789ABCDEF0123456789ABCDEF")
	iv16 := []byte("FEDCBA9876543210")
	nonce12 := []byte("123456789012")

	cases := []struct {
		alg Algorithm
		key []byte
		iv  []byte
	}{
		{AlgAES_CBC, key16, iv16},
		{AlgAES_CTR, key16, iv16},
		{AlgAES_ECB, key16, nil},
		{AlgAES_GCM, key32, nonce12},
		{AlgRC4, []byte("secret-rc4-key"), nil},
		{AlgChaCha20, key32, nonce12},
		{AlgZlib, nil, nil},
		{AlgGzip, nil, nil},
		{AlgDeflate, nil, nil},
		{AlgBase64, nil, nil},
		{AlgXOR, []byte{0x5A, 0xA5}, nil},
	}

	for _, tc := range cases {
		enc, err := Transform(tc.alg, false, plain, tc.key, tc.iv)
		if err != nil {
			t.Fatalf("%s encrypt failed: %v", tc.alg, err)
		}
		dec, err := Transform(tc.alg, true, enc, tc.key, tc.iv)
		if err != nil {
			t.Fatalf("%s decrypt failed: %v", tc.alg, err)
		}
		if !bytes.Equal(dec, plain) {
			t.Fatalf("%s round-trip mismatch: got %q want %q", tc.alg, string(dec), string(plain))
		}
	}
}

func TestParseKeyOrIV(t *testing.T) {
	b, err := ParseKeyOrIV("0x41 42 43")
	if err != nil || string(b) != "ABC" {
		t.Fatalf("ParseKeyOrIV 0x failed: %q (%v)", string(b), err)
	}
	b2, err := ParseKeyOrIV("hex:DEADBEEF")
	if err != nil || len(b2) != 4 || b2[0] != 0xDE || b2[3] != 0xEF {
		t.Fatalf("ParseKeyOrIV hex: failed: %x (%v)", b2, err)
	}
	b3, err := ParseKeyOrIV("plainkey")
	if err != nil || string(b3) != "plainkey" {
		t.Fatalf("ParseKeyOrIV plain failed: %q (%v)", string(b3), err)
	}
}

func TestBruteForceXOR(t *testing.T) {
	msg := []byte("AGY-HEX Secret Diagnostic Message: The quick brown fox jumps over the lazy dog!")
	enc := make([]byte, len(msg))
	const secretKey byte = 0x5A
	for i, b := range msg {
		enc[i] = b ^ secretKey
	}

	cands := BruteForceXOR(enc, 5)
	if len(cands) != 5 {
		t.Fatalf("expected 5 candidates, got %d", len(cands))
	}
	if cands[0].Key != secretKey {
		t.Fatalf("expected top XOR key 0x%02X, got 0x%02X (preview=%q)", secretKey, cands[0].Key, cands[0].Preview)
	}
	if !bytes.Equal(cands[0].Decoded, msg) {
		t.Fatalf("decoded payload mismatch")
	}
}

func TestPhase4CryptoFixes(t *testing.T) {
	// 1. Empty "hex:" or "0x" must return error
	for _, raw := range []string{"hex:", "0x", "HEX:   ", "0X -- "} {
		if _, err := ParseKeyOrIV(raw); err == nil {
			t.Errorf("expected error for empty hex key %q", raw)
		}
	}

	// 2. BruteForceXOR topN > 256 clamps to 256 (not 12) and breaks ties deterministically
	allZero := bytes.Repeat([]byte{0x00}, 64)
	cands := BruteForceXOR(allZero, 300)
	if len(cands) != 256 {
		t.Fatalf("expected topN=300 clamped to 256, got %d", len(cands))
	}
	// Uniform 0-entropy output ("eeee...") must be penalized below varied English plaintext
	sUniform, _, _ := scorePlaintext(bytes.Repeat([]byte{'e'}, 64))
	sEnglish, _, _ := scorePlaintext([]byte("The quick brown fox jumps over the lazy dog in the forest today."))
	if sUniform >= sEnglish {
		t.Errorf("0-entropy single-char run (%.2f) should score lower than English prose (%.2f)", sUniform, sEnglish)
	}
}
