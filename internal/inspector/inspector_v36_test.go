package inspector

import (
	"bytes"
	"strings"
	"testing"
)

func findRowByID(rows []Row, id string) (Row, bool) {
	for _, r := range rows {
		if r.TypeID == id {
			return r, true
		}
	}
	return Row{}, false
}

func TestForensicInspectorRoundTrip(t *testing.T) {
	// 1. Windows FILETIME round-trip
	ftBytes, err := EncodeValue("filetime64", "2026-05-15 12:30:45 UTC", true)
	if err != nil || len(ftBytes) != 8 {
		t.Fatalf("EncodeValue(filetime64) failed: %v", err)
	}
	padded := append(append([]byte(nil), ftBytes...), make([]byte, 8)...)
	rows := DecodeAt(padded, 0, true)
	if r, ok := findRowByID(rows, "filetime64"); !ok || r.ValueStr != "2026-05-15 12:30:45 UTC" {
		t.Fatalf("filetime64 decode mismatch: %+v", r)
	}

	// 2. Unix64 milliseconds round-trip
	u64Bytes, err := EncodeValue("unix64", "2026-05-15 12:30:45.250 UTC (ms)", true)
	if err != nil {
		t.Fatalf("EncodeValue(unix64 ms) failed: %v", err)
	}
	rows = DecodeAt(append(u64Bytes, make([]byte, 8)...), 0, true)
	if r, ok := findRowByID(rows, "unix64"); !ok || !strings.Contains(r.ValueStr, "2026-05-15 12:30:45.250 UTC (ms)") {
		t.Fatalf("unix64 ms decode mismatch: %+v", r)
	}

	// 3. IPv4 round-trip & IPv6 rejection
	ipBytes, err := EncodeValue("ipv4", "192.168.10.42", true)
	if err != nil || !bytes.Equal(ipBytes, []byte{192, 168, 10, 42}) {
		t.Fatalf("EncodeValue(ipv4) mismatch: %v / %v", ipBytes, err)
	}
	if _, err := EncodeValue("ipv4", "::1", true); err == nil {
		t.Fatal("expected IPv6 literal to be rejected by ipv4 encoder")
	}

	// 4. GUID Mixed-Endian (LE) vs RFC 4122 (BE) round-trip
	wantGUID := "{00112233-4455-6677-8899-AABBCCDDEEFF}"
	guidLE, err := EncodeValue("guid", wantGUID, true)
	if err != nil {
		t.Fatalf("EncodeValue(guid LE) failed: %v", err)
	}
	// Mixed-endian first 4 bytes of 00112233 must be 33 22 11 00
	if !bytes.Equal(guidLE[:4], []byte{0x33, 0x22, 0x11, 0x00}) {
		t.Fatalf("expected mixed-endian Data1 33 22 11 00, got % X", guidLE[:4])
	}
	rows = DecodeAt(guidLE, 0, true)
	if r, ok := findRowByID(rows, "guid"); !ok || r.ValueStr != wantGUID {
		t.Fatalf("GUID LE decode mismatch: got %q, want %q", r.ValueStr, wantGUID)
	}
}
