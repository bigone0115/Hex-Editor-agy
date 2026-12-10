package templates

import (
	"strings"
	"testing"
)

func TestBuiltinPresetWASM(t *testing.T) {
	// \x00asm v1 + Type section(1, len=4) + Custom section(0, name="demo")
	wasm := []byte{
		0x00, 'a', 's', 'm',
		0x01, 0x00, 0x00, 0x00,
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section (1 entry)
		0x00, 0x06, 0x04, 'd', 'e', 'm', 'o', 0xFF, // Custom section "demo"
	}
	fields := ParseBuffer(wasm)
	if len(fields) < 5 || fields[0].Name != "WASM_MODULE" {
		t.Fatalf("expected WASM_MODULE fields, got %+v", fields)
	}
	var sawType, sawCustom bool
	for _, f := range fields {
		if strings.Contains(f.Name, "Type") {
			sawType = true
		}
		if strings.Contains(f.Name, "Custom") && strings.Contains(f.ValueStr, `"demo"`) {
			sawCustom = true
		}
	}
	if !sawType || !sawCustom {
		t.Fatalf("expected Type & Custom 'demo' WASM sections, got %+v", fields)
	}
}

func TestBuiltinPresetASN1DER(t *testing.T) {
	// SEQUENCE { OID(2.5.4.3 = commonName), UTF8String("AGY-HEX") }
	// OID 2.5.4.3 -> 06 03 55 04 03
	// UTF8String "AGY-HEX" -> 0C 07 'A','G','Y','-','H','E','X'
	der := []byte{
		0x30, 0x0E,
		0x06, 0x03, 0x55, 0x04, 0x03,
		0x0C, 0x07, 'A', 'G', 'Y', '-', 'H', 'E', 'X',
	}
	fields := ParseBuffer(der)
	if len(fields) < 4 || fields[0].Name != "ASN1_DER_TREE" {
		t.Fatalf("expected ASN1_DER_TREE auto-detected, got %+v", fields)
	}
	var sawCN, sawStr bool
	for _, f := range fields {
		if f.Name == "OID" && strings.Contains(f.ValueStr, "commonName") {
			sawCN = true
		}
		if f.Name == "STRING" && strings.Contains(f.ValueStr, "AGY-HEX") {
			sawStr = true
		}
	}
	if !sawCN || !sawStr {
		t.Fatalf("expected CN OID and AGY-HEX string, got %+v", fields)
	}
}

func TestProtobufWireDecoder(t *testing.T) {
	// field 1 (varint = 150 -> 0x08 0x96 0x01)
	// field 2 (string = "hello" -> 0x12 0x05 'h','e','l','l','o')
	// field 3 (nested message { field 1 varint = 42 } -> 0x1A 0x02 0x08 0x2A)
	pb := []byte{
		0x08, 0x96, 0x01,
		0x12, 0x05, 'h', 'e', 'l', 'l', 'o',
		0x1A, 0x02, 0x08, 0x2A,
	}
	fields, ok := ParseBuiltinNamedPreset("protobuf", pb)
	if !ok || len(fields) < 5 {
		t.Fatalf("expected decoded protobuf fields >= 5, got ok=%v fields=%+v", ok, fields)
	}
	var saw150, sawHello, sawNested bool
	for _, f := range fields {
		if f.Name == "field_1" && strings.Contains(f.ValueStr, "150") {
			saw150 = true
		}
		if f.Name == "field_2" && strings.Contains(f.ValueStr, `"hello"`) {
			sawHello = true
		}
		if f.Name == "field_3" && strings.Contains(f.TypeName, "message") {
			sawNested = true
		}
	}
	if !saw150 || !sawHello || !sawNested {
		t.Fatalf("expected varint 150, string 'hello', and nested message, got %+v", fields)
	}
}
