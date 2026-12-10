package inspector

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func findRow(rows []Row, id string) (Row, bool) {
	for _, r := range rows {
		if r.TypeID == id {
			return r, true
		}
	}
	return Row{}, false
}

func TestTrackC6ExtendedCommercialInspectorTypes(t *testing.T) {
	// 1. float16 (1.5 = 0x3E00) & bfloat16 (2.0 = 0x4000) round-trip
	f16Bytes, err := EncodeValue("float16", "1.5", true)
	if err != nil || !bytes.Equal(f16Bytes, []byte{0x00, 0x3E}) {
		t.Fatalf("float16 encode 1.5 failed: %X err=%v", f16Bytes, err)
	}
	rows := DecodeAt(f16Bytes, 0, true)
	if r, ok := findRow(rows, "float16"); !ok || r.ValueStr != "1.5" {
		t.Fatalf("float16 decode mismatch: %+v", r)
	}

	bfBytes, err := EncodeValue("bfloat16", "2", true)
	if err != nil || !bytes.Equal(bfBytes, []byte{0x00, 0x40}) {
		t.Fatalf("bfloat16 encode 2 failed: %X err=%v", bfBytes, err)
	}
	if r, ok := findRow(DecodeAt(bfBytes, 0, true), "bfloat16"); !ok || r.ValueStr != "2" {
		t.Fatalf("bfloat16 decode mismatch: %+v", r)
	}

	// 2. ULEB128 (624485 -> E5 8E 26) & SLEB128 (-123456 -> C0 BB 78)
	uEnc, err := EncodeValue("uleb128", "624485", true)
	if err != nil || !bytes.Equal(uEnc, []byte{0xE5, 0x8E, 0x26}) {
		t.Fatalf("ULEB128 encode 624485 failed: %X err=%v", uEnc, err)
	}
	if r, ok := findRow(DecodeAt(uEnc, 0, true), "uleb128"); !ok || r.ValueStr != "624485" || r.ByteSize != 3 {
		t.Fatalf("ULEB128 decode mismatch: %+v", r)
	}

	sEnc, err := EncodeValue("sleb128", "-123456", true)
	if err != nil || !bytes.Equal(sEnc, []byte{0xC0, 0xBB, 0x78}) {
		t.Fatalf("SLEB128 encode -123456 failed: %X err=%v", sEnc, err)
	}
	if r, ok := findRow(DecodeAt(sEnc, 0, true), "sleb128"); !ok || r.ValueStr != "-123456" || r.ByteSize != 3 {
		t.Fatalf("SLEB128 decode mismatch: %+v", r)
	}

	// 3. IPv6 round-trip
	v6Enc, err := EncodeValue("ipv6", "2001:db8::1", true)
	if err != nil || len(v6Enc) != 16 {
		t.Fatalf("IPv6 encode failed: %X err=%v", v6Enc, err)
	}
	if r, ok := findRow(DecodeAt(v6Enc, 0, true), "ipv6"); !ok || r.ValueStr != "2001:db8::1" {
		t.Fatalf("IPv6 decode mismatch: %+v", r)
	}

	// 4. OLE Automation Date (45292.0 = 2024-01-01 00:00:00 UTC)
	var oleBuf [8]byte
	binary.LittleEndian.PutUint64(oleBuf[:], math.Float64bits(45292.0))
	if r, ok := findRow(DecodeAt(oleBuf[:], 0, true), "oledate64"); !ok || !strings.HasPrefix(r.ValueStr, "2024-01-01") {
		t.Fatalf("OLE Date decode mismatch: %+v", r)
	}

	// 5. Mac HFS+ (0xE1D90000 > 2020) & Bit Flags (0xA5 = b7|b5|b2|b0)
	if r, ok := findRow(DecodeAt([]byte{0xA5}, 0, true), "bitflags8"); !ok || r.ValueStr != "b7|b5|b2|b0" {
		t.Fatalf("Bit Flags decode mismatch: %+v", r)
	}
	var hfsBuf [4]byte
	binary.LittleEndian.PutUint32(hfsBuf[:], 2082844800+1704067200) // 2024-01-01 00:00:00 UTC
	if r, ok := findRow(DecodeAt(hfsBuf[:], 0, true), "machfs32"); !ok || !strings.HasPrefix(r.ValueStr, "2024-01-01") {
		t.Fatalf("Mac HFS+ decode mismatch: %+v", r)
	}
}
