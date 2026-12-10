package inspector

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func TestDecodeAndEncode(t *testing.T) {
	buf := make([]byte, 8)
	v := int32(-123456)
	binary.LittleEndian.PutUint32(buf[:4], uint32(v))

	rows := DecodeAt(buf, 0, true)
	found := false
	for _, r := range rows {
		if r.TypeID == "int32" {
			found = true
			if r.ValueStr != "-123456" {
				t.Fatalf("got int32=%s, want -123456", r.ValueStr)
			}
		}
	}
	if !found {
		t.Fatal("int32 row not found")
	}

	encLE, err := EncodeValue("uint16", "0x1234", true)
	if err != nil || !bytes.Equal(encLE, []byte{0x34, 0x12}) {
		t.Fatalf("unexpected LE uint16 encoding: %v (%v)", encLE, err)
	}

	encBE, err := EncodeValue("uint16", "0x1234", false)
	if err != nil || !bytes.Equal(encBE, []byte{0x12, 0x34}) {
		t.Fatalf("unexpected BE uint16 encoding: %v (%v)", encBE, err)
	}

	// Float64 precision & 0B prefix & valid U+FFFD
	f64Buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(f64Buf, math.Float64bits(3.141592653589793))
	fRows := DecodeAt(f64Buf, 0, true)
	for _, r := range fRows {
		if r.TypeID == "float64" && !strings.HasPrefix(r.ValueStr, "3.1415926535") {
			t.Errorf("float64 precision truncated: got %s", r.ValueStr)
		}
	}
	if b8, err := EncodeValue("binary8", "0B10100101", true); err != nil || len(b8) != 1 || b8[0] != 0xA5 {
		t.Errorf("0B binary8 encode failed: %v (%v)", b8, err)
	}
	fffdRows := DecodeAt([]byte{0xEF, 0xBF, 0xBD}, 0, true)
	for _, r := range fffdRows {
		if r.TypeID == "utf8" && (strings.Contains(r.ValueStr, "Invalid") || r.ByteSize != 3) {
			t.Errorf("valid U+FFFD should decode with size 3, got %+v", r)
		}
	}
}

func TestPhase4InspectorFixes(t *testing.T) {
	// 1. UTF-16 surrogate pair (U+1F600 😀 = 0xD83D 0xDE00) & lone surrogate
	surPair := []byte{0x3D, 0xD8, 0x00, 0xDE}
	rows := DecodeAt(surPair, 0, true)
	for _, r := range rows {
		if r.TypeID == "utf16" {
			if r.ByteSize != 4 || !strings.Contains(r.ValueStr, "U+1F600") {
				t.Errorf("expected 4-byte surrogate pair U+1F600, got %+v", r)
			}
		}
	}
	lone := []byte{0x3D, 0xD8, 0x41, 0x00}
	for _, r := range DecodeAt(lone, 0, true) {
		if r.TypeID == "utf16" {
			if r.ByteSize != 2 || !strings.Contains(r.ValueStr, "Lone Surrogate") {
				t.Errorf("expected Lone Surrogate label, got %+v", r)
			}
		}
	}

	// 2. Float64 exact round-trip (1.0000000000000002 -> prec=-1 preserves exact bits)
	origF64 := 1.0000000000000002
	fb := make([]byte, 8)
	binary.LittleEndian.PutUint64(fb, math.Float64bits(origF64))
	var fStr string
	for _, r := range DecodeAt(fb, 0, true) {
		if r.TypeID == "float64" {
			fStr = r.ValueStr
		}
	}
	encF, err := EncodeValue("float64", fStr, true)
	if err != nil || !bytes.Equal(encF, fb) {
		t.Errorf("float64 round-trip lost precision: str=%q got=%x want=%x (%v)", fStr, encF, fb, err)
	}

	// 3. Negative unix64 & (ms) round-trip
	negTS := make([]byte, 8)
	negSec := int64(-86400)
	binary.LittleEndian.PutUint64(negTS, uint64(negSec))
	for _, r := range DecodeAt(negTS, 0, true) {
		if r.TypeID == "unix64" && !strings.Contains(r.ValueStr, "1969-12-31 00:00:00 UTC") {
			t.Errorf("negative unix64 decode failed: %q", r.ValueStr)
		}
	}
	msVal := int64(1700000000123)
	msBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(msBuf, uint64(msVal))
	var msStr string
	for _, r := range DecodeAt(msBuf, 0, true) {
		if r.TypeID == "unix64" {
			msStr = r.ValueStr
		}
	}
	encMS, err := EncodeValue("unix64", msStr, true)
	if err != nil || !bytes.Equal(encMS, msBuf) {
		t.Errorf("unix64 (ms) round-trip failed: str=%q err=%v", msStr, err)
	}

	// 4. DOS calendar validation (2025-02-31 must be invalid)
	// date: year=45 (2025), month=2, day=31 -> (45<<9)|(2<<5)|31
	badDOSDate := uint16((45 << 9) | (2 << 5) | 31)
	dosBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(dosBuf, uint32(badDOSDate)<<16)
	for _, r := range DecodeAt(dosBuf, 0, true) {
		if r.TypeID == "dos32" && r.ValueStr != "Invalid DOS Date/Time" {
			t.Errorf("Feb 31 should be Invalid DOS Date/Time, got %q", r.ValueStr)
		}
	}

	// 5. Leading zero must parse as decimal, not octal ("08" -> 8, "010" -> 10)
	if b, err := EncodeValue("uint8", "08", true); err != nil || len(b) != 1 || b[0] != 8 {
		t.Errorf("leading zero '08' should parse as 8, got %v (%v)", b, err)
	}
	if b, err := EncodeValue("int16", "010", true); err != nil || binary.LittleEndian.Uint16(b) != 10 {
		t.Errorf("leading zero '010' should parse as 10, got %v (%v)", b, err)
	}
	if b, err := EncodeValue("uint8", "0o10", true); err != nil || b[0] != 8 {
		t.Errorf("explicit octal '0o10' should parse as 8, got %v (%v)", b, err)
	}
}
