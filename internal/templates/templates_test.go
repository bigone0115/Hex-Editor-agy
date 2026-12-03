package templates

import (
	"encoding/binary"
	"testing"
)

func TestParsePNGChunks(t *testing.T) {
	// Minimal PNG: 8-byte signature + IHDR chunk (13 bytes data) + IEND chunk (0 bytes data)
	buf := make([]byte, 0, 64)
	buf = append(buf, 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A)
	// IHDR chunk
	ihdrLen := make([]byte, 4)
	binary.BigEndian.PutUint32(ihdrLen, 13)
	buf = append(buf, ihdrLen...)
	buf = append(buf, 'I', 'H', 'D', 'R')
	ihdrData := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdrData[0:4], 1920)
	binary.BigEndian.PutUint32(ihdrData[4:8], 1080)
	ihdrData[8] = 8
	ihdrData[9] = 6
	buf = append(buf, ihdrData...)
	buf = append(buf, 0x00, 0x00, 0x00, 0x00) // CRC
	// IEND chunk
	buf = append(buf, 0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82)

	fields := ParseBuffer(buf)
	if len(fields) < 5 {
		t.Fatalf("expected PNG chunks and IHDR fields, got %d fields", len(fields))
	}
	foundIEND := false
	for _, f := range fields {
		if f.Name == "CHUNK 'IEND'" {
			foundIEND = true
		}
	}
	if !foundIEND {
		t.Errorf("expected CHUNK 'IEND' in parsed PNG fields")
	}
}

func TestParseCustomJSONTemplate(t *testing.T) {
	tplJSON := []byte(`{
		"name": "Test Packet",
		"endian": "le",
		"fields": [
			{"name": "Magic", "offset": 0, "type": "ascii", "length": 4},
			{"name": "Version", "offset": 4, "type": "uint16"},
			{"name": "Length", "offset": 6, "type": "uint32"}
		]
	}`)
	data := []byte{'A', 'G', 'Y', '!', 0x02, 0x00, 0x40, 0x01, 0x00, 0x00}
	name, fields, err := ParseCustomJSONTemplate(tplJSON, data)
	if err != nil {
		t.Fatalf("ParseCustomJSONTemplate failed: %v", err)
	}
	if name != "Test Packet" {
		t.Errorf("template name: got %s, want Test Packet", name)
	}
	if len(fields) != 4 { // 1 root + 3 fields
		t.Fatalf("expected 4 fields, got %d", len(fields))
	}
	if fields[1].Name != "Magic" || fields[1].Size != 4 {
		t.Errorf("Magic field: got %+v", fields[1])
	}
	if fields[2].Name != "Version" || fields[2].Size != 2 {
		t.Errorf("Version field: got %+v", fields[2])
	}
}

func TestParseDynamicScriptTemplate(t *testing.T) {
	script := `
		name "TLV Dynamic Stream";
		endian little;
		u16 count;
		if (count == 2) {
			for (let i = 0; i < count; i = i + 1) {
				u8 tag;
				u8 vlen;
				bytes[vlen] payload;
			}
		}
	`
	// count=2, item0: tag=0xA1, len=2, payload=DE AD; item1: tag=0xB2, len=3, payload=11 22 33
	data := []byte{0x02, 0x00, 0xA1, 0x02, 0xDE, 0xAD, 0xB2, 0x03, 0x11, 0x22, 0x33}
	name, fields, err := ParseTemplateAuto([]byte(script), data)
	if err != nil {
		t.Fatalf("ParseTemplateAuto(script) failed: %v", err)
	}
	if name != "TLV Dynamic Stream" {
		t.Errorf("got name %q, want TLV Dynamic Stream", name)
	}
	// 1 root + 1 count + 2*(tag + vlen + payload) = 8 fields
	if len(fields) != 8 {
		t.Fatalf("expected 8 parsed fields, got %d: %+v", len(fields), fields)
	}
	if fields[7].Name != "payload" || fields[7].Size != 3 || fields[7].Offset != 8 {
		t.Errorf("last payload field mismatch: %+v", fields[7])
	}
}

func TestScriptEngineSafetyAndErrorHandling(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04}

	// 1. Division by zero returns error
	if _, _, err := ParseScriptTemplate("let x = 10 / 0;", data); err == nil {
		t.Errorf("expected error for division by zero")
	}
	// 2. MinInt64 / -1 returns error instead of panicking
	if _, _, err := ParseScriptTemplate("let x = (-9223372036854775807 - 1) / -1;", data); err == nil {
		t.Errorf("expected error for MinInt64 / -1 overflow")
	}
	// 3. Unclosed block comment returns error
	if _, _, err := ParseScriptTemplate("/* unclosed comment", data); err == nil {
		t.Errorf("expected error for unclosed block comment")
	}
	// 4. Huge array length, u32_at offset, and skip must clamp safely without panicking
	hugeScript := `
		let v = u32_at(9223372036854775807);
		bytes[9223372036854775807] all_rest;
		skip(9223372036854775807);
	`
	if _, fields, err := ParseScriptTemplate(hugeScript, data); err != nil {
		t.Fatalf("expected huge clamped script to succeed safely, got error: %v", err)
	} else if len(fields) != 2 || fields[1].Size != 4 {
		t.Fatalf("expected clamped field size 4, got %+v", fields)
	}
	// 5. Deep expression nesting returns error instead of stack overflow
	deep := "let x = "
	for i := 0; i < 80; i++ {
		deep += "("
	}
	deep += "1"
	for i := 0; i < 80; i++ {
		deep += ")"
	}
	deep += ";"
	if _, _, err := ParseScriptTemplate(deep, data); err == nil {
		t.Errorf("expected error for deeply nested expression")
	}
}
