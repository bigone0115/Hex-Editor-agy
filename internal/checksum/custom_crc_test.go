package checksum

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"hash/crc64"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestTrackB5CustomCRCAndCRC64AndSHA256(t *testing.T) {
	checkVal := []byte("123456789")

	// 1. Custom Rocksoft CRC-32/ISO-HDLC must match stdlib crc32.ChecksumIEEE (0xCBF43926)
	alg32, err := NewCustomCRCAlgorithm(CustomCRCParams{
		Width: 32, Poly: 0x04C11DB7, Init: 0xFFFFFFFF, XorOut: 0xFFFFFFFF, RefIn: true, RefOut: true,
	})
	if err != nil {
		t.Fatalf("NewCustomCRCAlgorithm CRC-32 failed: %v", err)
	}
	h32 := alg32.NewHash()
	h32.Write(checkVal)
	got32 := binary.BigEndian.Uint32(h32.Sum(nil))
	want32 := crc32.ChecksumIEEE(checkVal)
	if got32 != want32 || got32 != 0xCBF43926 {
		t.Fatalf("Custom CRC-32 mismatch: got 0x%08X want 0x%08X", got32, want32)
	}

	// 2. Custom CRC-8/SMBUS (poly=0x07, init=0, xorout=0, refin=false, refout=false -> 0xF4 on "123456789")
	alg8, err := NewCustomCRCAlgorithm(CustomCRCParams{
		Width: 8, Poly: 0x07, Init: 0, XorOut: 0, RefIn: false, RefOut: false,
	})
	if err != nil {
		t.Fatalf("NewCustomCRCAlgorithm CRC-8 failed: %v", err)
	}
	h8 := alg8.NewHash()
	h8.Write(checkVal)
	if sum := h8.Sum(nil); len(sum) != 1 || sum[0] != 0xF4 {
		t.Fatalf("Custom CRC-8/SMBUS mismatch: got %X want F4", sum)
	}

	// 3. Custom CRC-16/XMODEM (poly=0x1021, init=0x0000, xorout=0x0000 -> 0x31C3 on "123456789")
	alg16, err := NewCustomCRCAlgorithm(CustomCRCParams{
		Width: 16, Poly: 0x1021, Init: 0, XorOut: 0, RefIn: false, RefOut: false,
	})
	if err != nil {
		t.Fatalf("NewCustomCRCAlgorithm CRC-16 failed: %v", err)
	}
	h16 := alg16.NewHash()
	h16.Write(checkVal)
	if got16 := binary.BigEndian.Uint16(h16.Sum(nil)); got16 != 0x31C3 {
		t.Fatalf("Custom CRC-16/XMODEM mismatch: got 0x%04X want 0x31C3", got16)
	}

	// 4. Built-in CRC-64/ECMA + SHA-256 declarative repair (verify SHA-256 is NOT byte-reversed in LE mode!)
	payload := []byte("AGY_CRYPTO_PAYLOAD_2026")
	raw := make([]byte, len(payload)+8+32)
	copy(raw[0:], payload)
	buf := buffer.New(raw, "")

	specs := []ChecksumSpec{
		{
			TemplateName:  "T",
			Path:          "T.crc64",
			AlgorithmName: "crc64-ecma",
			FieldOffset:   int64(len(payload)),
			FieldLength:   8,
			BigEndian:     false,
			RangeOffset:   0,
			RangeLength:   int64(len(payload)),
		},
		{
			TemplateName:  "T",
			Path:          "T.sha256",
			AlgorithmName: "sha256",
			FieldOffset:   int64(len(payload) + 8),
			FieldLength:   32,
			BigEndian:     false, // Even with template LE, SHA-256 digest order must be preserved!
			RangeOffset:   0,
			RangeLength:   int64(len(payload)),
		},
	}
	entries := EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if len(entries) != 2 || entries[0].Status != StatusMismatch || entries[1].Status != StatusMismatch {
		t.Fatalf("expected 2 repairable mismatches, got %+v", entries)
	}
	if _, err := ApplyRepairs(buf, entries, []bool{true, true}); err != nil {
		t.Fatalf("ApplyRepairs CRC64+SHA256 failed: %v", err)
	}
	wantCRC64 := crc64.Checksum(payload, crc64.MakeTable(crc64.ECMA))
	if got64 := binary.LittleEndian.Uint64(buf.GetSlice(len(payload), 8)); got64 != wantCRC64 {
		t.Fatalf("CRC-64/ECMA LE repair mismatch: got 0x%016X want 0x%016X", got64, wantCRC64)
	}
	wantSHA := sha256.Sum256(payload)
	if gotSHA := buf.GetSlice(len(payload)+8, 32); !bytes.Equal(gotSHA, wantSHA[:]) {
		t.Fatalf("SHA-256 digest mismatch (possible unwanted byte-reversal): got %X want %X", gotSHA, wantSHA)
	}

	// Invalid width/poly rejection
	if _, err := NewCustomCRCAlgorithm(CustomCRCParams{Width: 12, Poly: 0x123}); err == nil {
		t.Fatal("expected unsupported CRC width 12 to fail")
	}
	if _, err := NewCustomCRCAlgorithm(CustomCRCParams{Width: 16, Poly: 0}); err == nil {
		t.Fatal("expected zero poly to fail")
	}
}
