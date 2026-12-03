package search

import (
	"bytes"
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
