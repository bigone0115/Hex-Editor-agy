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
