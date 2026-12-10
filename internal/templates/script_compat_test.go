package templates

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestTrackD5HexPatRealWorldCompatibility(t *testing.T) {
	// Construct a realistic mini-binary:
	// 0x00: "MZ" (2B) + pad (2B) + e_lfanew = 0x20 (u32 LE)
	// 0x20: "PE\x00\x00" (4B) + union(u32 raw / u16 lo, u16 hi) = 0x11223344 (BE via #pragma + le override!)
	// 0x28: TLV records until EOF: [type=1, len=3, "ABC"], [type=2, len=2, "XY"]
	raw := make([]byte, 0x33)
	copy(raw[0x00:0x02], []byte("MZ"))
	binary.LittleEndian.PutUint32(raw[0x04:0x08], 0x20)
	copy(raw[0x20:0x24], []byte("PE\x00\x00"))
	binary.BigEndian.PutUint32(raw[0x24:0x28], 0x11223344)
	// TLV 1 at 0x28 (len 3 -> 5 bytes total: 0x28..0x2C)
	raw[0x28] = 1
	raw[0x29] = 3
	copy(raw[0x2A:0x2D], []byte("ABC"))
	// TLV 2 at 0x2D (len 2 -> 4 bytes total: 0x2D..0x30) + trailing 2B pad
	raw[0x2D] = 2
	raw[0x2E] = 2
	copy(raw[0x2F:0x31], []byte("XY"))
	raw[0x31] = 0
	raw[0x32] = 0

	script := `
#pragma endian big
import std.mem;

using DWORD = u32;
typedef u16 WORD;

union DualView {
    DWORD full_be;
    le WORD low_le;
};

struct MiniPE {
    char sig[4];
    DualView dual;
};

struct TLV {
    u8 tag;
    u8 sz;
    char val[sz];
};

char dos_magic[2] @ 0x00;
le DWORD pe_off @ 0x04;
MiniPE pe @ pe_off;

while ($ + 2 <= sizeof($) && u8_at($) != 0) {
    TLV rec;
}
`
	_, fields, err := ParseScriptTemplate(script, raw)
	if err != nil {
		t.Fatalf("ParseScriptTemplate failed: %v", err)
	}

	byName := make(map[string]Field)
	var tlvVals []string
	for _, f := range fields {
		byName[f.Name] = f
		if f.Name == "val" {
			tlvVals = append(tlvVals, f.ValueStr)
		}
	}

	if f, ok := byName["dos_magic"]; !ok || f.Offset != 0 || !strings.Contains(f.ValueStr, "MZ") {
		t.Fatalf("unexpected dos_magic field: %+v", f)
	}
	if f, ok := byName["pe"]; !ok || f.Offset != 0x20 || f.Size != 8 {
		t.Fatalf("expected MiniPE at @ 0x20 with size 8, got %+v", f)
	}
	if f, ok := byName["full_be"]; !ok || f.Offset != 0x24 || !strings.Contains(f.ValueStr, "0x11223344") {
		t.Fatalf("expected union full_be == 0x11223344 at 0x24, got %+v", f)
	}
	if f, ok := byName["low_le"]; !ok || f.Offset != 0x24 || !strings.Contains(f.ValueStr, "0x2211") {
		t.Fatalf("expected union low_le == 0x2211 (LE of 11 22) at same offset 0x24, got %+v", f)
	}
	if len(tlvVals) != 2 || !strings.Contains(tlvVals[0], "ABC") || !strings.Contains(tlvVals[1], "XY") {
		t.Fatalf("expected 2 TLV values [ABC, XY] from while($ < sizeof($)), got %+v", tlvVals)
	}

	// Verify bitwise operators in script expressions
	bitScript := `
let mask = (0xF0 | 0x05) & 0xFF;
let shifted = (1 << 4) ^ 0x03;
if (mask == 0xF5 && shifted == 0x13) {
    u8 ok_byte @ 0x00;
}
`
	_, bFields, err := ParseScriptTemplate(bitScript, raw)
	if err != nil {
		t.Fatalf("bitwise script failed: %v", err)
	}
	foundOK := false
	for _, f := range bFields {
		if f.Name == "ok_byte" {
			foundOK = true
		}
	}
	if !foundOK {
		t.Fatalf("expected ok_byte parsed when bitwise expression evaluates true, got %+v", bFields)
	}
}
