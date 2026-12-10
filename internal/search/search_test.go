package search

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestWildcardHexSearch(t *testing.T) {
	payload := []byte{0x00, 0x41, 0x47, 0x59, 0x01, 0x99, 0x41, 0x47, 0x59, 0x02, 0x00}
	matches, err := SearchHexPattern(payload, "41 47 59 ??", 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(matches) != 2 || matches[0].Offset != 1 || matches[1].Offset != 6 {
		t.Fatalf("unexpected matches: %+v", matches)
	}
}

func TestExtractStrings(t *testing.T) {
	demo := buffer.CreateDemoFirmware("")
	strs := ExtractStrings(demo.Bytes(), 6, 500)
	foundASCII, foundUTF16 := false, false
	for _, s := range strs {
		if strings.Contains(s.Text, "AGY-HEX") {
			foundASCII = true
		}
		if strings.Contains(s.Text, "SN-2026-AGY") && s.Encoding == "UTF-16LE" {
			foundUTF16 = true
		}
	}
	if !foundASCII || !foundUTF16 {
		t.Fatalf("expected both ASCII (%v) and UTF-16LE (%v) strings", foundASCII, foundUTF16)
	}
}

func TestSearchTextCaseInsensitiveBinaryOffsets(t *testing.T) {
	// Include UTF-8 bytes whose Unicode lowercase changes byte length:
	// 0xC4 0xB0 (U+0130 'İ', 2B -> 3B) and 0xE2 0x84 0xAA (Kelvin 'K', 3B -> 1B).
	payload := []byte{
		0xC4, 0xB0, 0xC4, 0xB0, 0xE2, 0x84, 0xAA, 0x00,
		'H', 'e', 'L', 'L', 'o', 0xFF,
	}
	matches := SearchText(payload, "hello", false, 10)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(matches), matches)
	}
	if matches[0].Offset != 8 || matches[0].Length != 5 {
		t.Fatalf("expected exact byte offset 8 len 5, got offset %d len %d", matches[0].Offset, matches[0].Length)
	}
}

func TestSearchHexPatternReaderBoundary(t *testing.T) {
	// Place target across 256 KB chunk boundary
	size := 256*1024 + 64
	raw := make([]byte, size)
	boundaryOff := 256*1024 - 2
	copy(raw[boundaryOff:], []byte{0xDE, 0xAD, 0xBE, 0xEF})

	matches, err := SearchHexPatternReader(bytes.NewReader(raw), size, "DE ?? BE EF", 10)
	if err != nil {
		t.Fatalf("SearchHexPatternReader failed: %v", err)
	}
	if len(matches) != 1 || matches[0].Offset != boundaryOff {
		t.Fatalf("expected match at boundary offset %d, got %+v", boundaryOff, matches)
	}
}

type failingReaderAt struct {
	data []byte
}

func (f failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n := copy(p, f.data[off:])
	return n, errors.New("simulated disk read error")
}

func TestPhase4SearchFixes(t *testing.T) {
	// 1. ParseHexPattern must reject empty / "0x" / ",,," / mid-token "A0xB"
	for _, bad := range []string{"", "   ", ",,,", "0x", "0x 0x", "A0xB"} {
		if _, err := ParseHexPattern(bad); err == nil {
			t.Errorf("expected ParseHexPattern(%q) to fail", bad)
		}
	}
	if toks, err := ParseHexPattern("0x41 0x42"); err != nil || len(toks) != 2 || toks[0].Value != 0x41 || toks[1].Value != 0x42 {
		t.Errorf("expected valid 0x prefix parse, got %+v (%v)", toks, err)
	}

	// 2. Dense ASCII strings must NOT starve earlier UTF-16LE strings
	var payload bytes.Buffer
	// Put a UTF-16LE string at offset 0
	for _, ch := range "UTF16_EARLY" {
		payload.WriteByte(byte(ch))
		payload.WriteByte(0)
	}
	payload.Write([]byte{0, 0})
	// Followed by 50 ASCII strings
	for i := 0; i < 50; i++ {
		payload.WriteString("ASCII_ITEM")
		payload.WriteByte(0)
	}
	strs := ExtractStrings(payload.Bytes(), 4, 10)
	if len(strs) == 0 || strs[0].Encoding != "UTF-16LE" || strs[0].Text != "UTF16_EARLY" {
		t.Fatalf("UTF-16LE at offset 0 was starved by ASCII strings: got %+v", strs)
	}

	// 3. Long string (> 4096 B overlap) crossing 256 KB chunk boundary must not be truncated
	bigSize := 256*1024 + 8192
	big := make([]byte, bigSize)
	startOff := 256*1024 - 100
	longStr := strings.Repeat("Z", 6000)
	copy(big[startOff:], longStr)
	ext := ExtractStringsReader(bytes.NewReader(big), bigSize, 6, 100)
	foundLong := false
	for _, s := range ext {
		if s.Offset == startOff && s.Encoding == "ASCII" {
			foundLong = true
			if s.Length != 6000 || len(s.Text) != 6000 {
				t.Fatalf("long boundary string truncated: got len=%d want 6000", s.Length)
			}
		}
	}
	if !foundLong {
		t.Fatalf("expected long boundary string at offset %d", startOff)
	}

	// 4. SearchHexPatternReader must propagate non-EOF I/O errors even after partial read
	if _, err := SearchHexPatternReader(failingReaderAt{data: []byte{0xAA, 0xBB, 0xCC, 0xDD}}, 4, "AA BB", 10); err == nil {
		t.Error("expected SearchHexPatternReader to propagate non-EOF ReadAt error")
	}
}

func TestTrackA5SearchRegexReader(t *testing.T) {
	// 1. Basic regex + case-insensitive matching
	sample := []byte("prefix https://Example.COM/api/v1 mid http://10.0.0.1:8080/x suffix")
	matches, err := SearchRegex(sample, `https?://[a-z0-9.:/-]+`, false, 20)
	if err != nil {
		t.Fatalf("SearchRegex failed: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("expected 2 regex matches, got %d: %+v", len(matches), matches)
	}
	if matches[0].Offset != 7 || matches[0].Length != len("https://Example.COM/api/v1") {
		t.Fatalf("unexpected first match: %+v", matches[0])
	}

	// 2. Cross-1MiB chunk boundary match with no duplicates
	size := 1024*1024 + 4096
	raw := make([]byte, size)
	boundaryOff := 1024*1024 - 6
	token := "AGY_REGEX_9942"
	copy(raw[boundaryOff:], token)
	copy(raw[boundaryOff+128:], "AGY_REGEX_0001")

	m2, err := SearchRegexReader(bytes.NewReader(raw), size, `AGY_REGEX_[0-9]{4}`, true, 20)
	if err != nil {
		t.Fatalf("SearchRegexReader boundary failed: %v", err)
	}
	if len(m2) != 2 || m2[0].Offset != boundaryOff || m2[0].Length != len(token) || m2[1].Offset != boundaryOff+128 {
		t.Fatalf("unexpected boundary regex matches: %+v", m2)
	}

	// 3. Zero-length regex must terminate safely without infinite loop
	if _, err := SearchRegex([]byte("abcd"), `a*`, true, 10); err != nil {
		t.Fatalf("zero-length regex failed: %v", err)
	}

	// 4. Invalid regex and empty pattern must return errors
	if _, err := SearchRegex([]byte("abcd"), `[unclosed`, true, 10); err == nil {
		t.Error("expected compile error for invalid regex")
	}
	if _, err := SearchRegex([]byte("abcd"), "   ", true, 10); err == nil {
		t.Error("expected error for empty regex")
	}

	// 5. Non-EOF ReadAt error must propagate
	if _, err := SearchRegexReader(failingReaderAt{data: []byte("AGY_1234")}, 8, `AGY_\d+`, true, 10); err == nil {
		t.Error("expected SearchRegexReader to propagate non-EOF ReadAt error")
	}
}
