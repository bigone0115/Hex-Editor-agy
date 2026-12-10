package templates

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
)

func buildValidTestPNG(width, height uint32) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})

	writeChunk := func(typ string, payload []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
		out.Write(lenBuf[:])
		out.WriteString(typ)
		out.Write(payload)
		h := crc32.NewIEEE()
		h.Write([]byte(typ))
		h.Write(payload)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], h.Sum32())
		out.Write(crcBuf[:])
	}

	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // RGB
	writeChunk("IHDR", ihdr)
	writeChunk("IEND", nil)
	return out.Bytes()
}

func buildValidTestPE() []byte {
	raw := make([]byte, 512)
	copy(raw[0:2], "MZ")
	binary.LittleEndian.PutUint32(raw[60:64], 0x80)
	copy(raw[0x80:0x84], "PE\x00\x00")
	binary.LittleEndian.PutUint16(raw[0x84:0x86], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(raw[0x86:0x88], 1)      // 1 section
	binary.LittleEndian.PutUint32(raw[0x88:0x8C], 0x65000000)
	binary.LittleEndian.PutUint16(raw[0x94:0x96], 0xF0) // SizeOfOptionalHeader (PE32+)
	binary.LittleEndian.PutUint16(raw[0x96:0x98], 0x0022)
	optOff := 0x98
	binary.LittleEndian.PutUint16(raw[optOff:optOff+2], 0x20B) // PE32+
	binary.LittleEndian.PutUint32(raw[optOff+16:optOff+20], 0x1000)

	buf := buffer.New(raw, "")
	rep := checksum.Inspect(buf, int64(buf.Len()))
	if len(rep.Entries) == 1 && rep.Entries[0].CanRepair {
		_, _ = checksum.ApplyRepairs(buf, rep.Entries, []bool{true})
	}
	return buf.Bytes()
}

func TestTrackB1InlineEditPNGAutoChecksumAndSingleUndo(t *testing.T) {
	pngRaw := buildValidTestPNG(64, 48)
	buf := buffer.New(pngRaw, "")

	fields := ParseBuffer(buf.Bytes())
	var widthField Field
	found := false
	for _, f := range fields {
		if f.Name == "width" {
			widthField = f
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected PNG IHDR width field")
	}

	curText, info := FormatFieldForEdit(widthField, buf.GetSlice(widthField.Offset, widthField.Size))
	if !info.Editable || !info.BigEndian || curText != "64" {
		t.Fatalf("unexpected FormatFieldForEdit result: text=%q info=%+v", curText, info)
	}

	encoded, err := EncodeFieldValue(widthField, "320")
	if err != nil {
		t.Fatalf("EncodeFieldValue failed: %v", err)
	}
	if binary.BigEndian.Uint32(encoded) != 320 {
		t.Fatalf("expected Big-Endian 320, got %X", encoded)
	}

	repaired, skipped, applied, err := checksum.ApplyEditWithCascade(
		buf,
		[]buffer.PatchOp{{Offset: widthField.Offset, Data: encoded}},
		nil,
		checksum.DefaultInspectOptions(),
		"Inline Edit PNG width",
	)
	if err != nil || !applied {
		t.Fatalf("ApplyEditWithCascade failed: applied=%v err=%v", applied, err)
	}
	if len(repaired) != 1 || len(skipped) != 0 {
		t.Fatalf("expected 1 PNG CRC repaired, got repaired=%v skipped=%v", repaired, skipped)
	}

	// Verify both width and IHDR CRC-32 are valid after edit
	if gotW := binary.BigEndian.Uint32(buf.GetSlice(16, 4)); gotW != 320 {
		t.Fatalf("width not updated: got %d", gotW)
	}
	afterRep := checksum.Inspect(buf, int64(buf.Len()))
	for _, e := range afterRep.Entries {
		if e.Status != checksum.StatusOK {
			t.Fatalf("expected all PNG checksums OK after auto-cascade, got %+v", e)
		}
	}

	// Single Undo must revert BOTH width and IHDR CRC-32 atomically
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("expected single Undo to succeed")
	}
	if !bytes.Equal(buf.Bytes(), pngRaw) {
		t.Fatal("single Undo did not restore exact original PNG bytes (width + CRC)")
	}
}

func TestTrackB1InlineEditPEAndCustomBEJSONCascade(t *testing.T) {
	// 1. PE TimeDateStamp LE edit -> OptionalHeader.CheckSum auto-repair
	peRaw := buildValidTestPE()
	peBuf := buffer.New(peRaw, "")
	peFields := ParseBuffer(peBuf.Bytes())
	var tsField Field
	for _, f := range peFields {
		if f.Name == "TimeDateStamp" {
			tsField = f
			break
		}
	}
	encTS, err := EncodeFieldValue(tsField, "0x67001234")
	if err != nil {
		t.Fatalf("EncodeFieldValue PE TimeDateStamp failed: %v", err)
	}
	repaired, _, applied, err := checksum.ApplyEditWithCascade(
		peBuf,
		[]buffer.PatchOp{{Offset: tsField.Offset, Data: encTS}},
		nil,
		checksum.DefaultInspectOptions(),
		"Inline Edit PE TimeDateStamp",
	)
	if err != nil || !applied || len(repaired) != 1 {
		t.Fatalf("expected PE checksum auto-repair, applied=%v repaired=%v err=%v", applied, repaired, err)
	}
	peAfter := checksum.Inspect(peBuf, int64(peBuf.Len()))
	if len(peAfter.Entries) != 1 || peAfter.Entries[0].Status != checksum.StatusOK {
		t.Fatalf("expected PE CheckSum OK after inline edit, got %+v", peAfter.Entries)
	}
	if _, _, ok := peBuf.Undo(); !ok || !bytes.Equal(peBuf.Bytes(), peRaw) {
		t.Fatal("single Undo did not restore original PE bytes")
	}

	// 2. Custom Big-Endian JSON template with nested inner + outer DAG checksums
	tplJSON := []byte(`{
		"name": "BE_NESTED_PKT",
		"endian": "be",
		"fields": [
			{"name": "version", "type": "uint16", "offset": 0},
			{"name": "tag", "type": "ascii", "offset": 2, "length": 4},
			{"name": "inner_crc", "type": "uint32", "offset": 6},
			{"name": "outer_crc", "type": "uint32", "offset": 10}
		],
		"checksums": [
			{"field": "inner_crc", "algorithm": "crc32", "start": 0, "length": 6, "exclude_self": true},
			{"field": "outer_crc", "algorithm": "crc32", "start": 0, "length": 10, "exclude_self": true}
		]
	}`)
	pkt := make([]byte, 14)
	binary.BigEndian.PutUint16(pkt[0:2], 1)
	copy(pkt[2:6], "TEST")
	pktBuf := buffer.New(pkt, "")
	_, fields, specs, err := ParseTemplateAutoWithChecksums(tplJSON, pktBuf.Bytes(), int64(pktBuf.Len()))
	if err != nil || len(specs) != 2 {
		t.Fatalf("ParseTemplateAutoWithChecksums failed: specs=%d err=%v", len(specs), err)
	}

	// Verify BE tagging on custom JSON numeric field
	var verField, tagField Field
	for _, f := range fields {
		if f.Name == "version" {
			verField = f
		}
		if f.Name == "tag" {
			tagField = f
		}
	}
	if info := InspectFieldEditability(verField); !info.Editable || !info.BigEndian {
		t.Fatalf("expected Big-Endian editable uint16 for custom BE JSON field, got %+v (type=%q)", info, verField.TypeName)
	}

	encVer, err := EncodeFieldValue(verField, "2026")
	if err != nil {
		t.Fatalf("EncodeFieldValue version failed: %v", err)
	}
	rep2, _, ok2, err := checksum.ApplyEditWithCascade(
		pktBuf,
		[]buffer.PatchOp{{Offset: verField.Offset, Data: encVer}},
		specs,
		checksum.DefaultInspectOptions(),
		"Inline Edit BE Packet Version",
	)
	if err != nil || !ok2 || len(rep2) != 2 {
		t.Fatalf("expected 2 cascaded DAG template checksums repaired, ok=%v repaired=%v err=%v", ok2, rep2, err)
	}
	// Both inner_crc and outer_crc must now evaluate StatusOK
	entriesAfter := checksum.EvaluateTemplateSpecs(pktBuf, int64(pktBuf.Len()), specs)
	for _, e := range entriesAfter {
		if e.Status != checksum.StatusOK {
			t.Fatalf("expected %s StatusOK after DAG inline cascade, got %+v", e.Path, e)
		}
	}

	// ASCII field edit pads shorter strings with NUL and rejects overflow
	encTag, err := EncodeFieldValue(tagField, "OK")
	if err != nil || !bytes.Equal(encTag, []byte{'O', 'K', 0, 0}) {
		t.Fatalf("expected NUL-padded ASCII 'OK\\x00\\x00', got %x err=%v", encTag, err)
	}
	if _, err := EncodeFieldValue(tagField, "TOO_LONG"); err == nil {
		t.Fatal("expected error for ASCII string exceeding field length")
	}

	// Out-of-range integer & ReadOnly buffer checks
	if _, err := EncodeFieldValue(verField, "70000"); err == nil {
		t.Fatal("expected uint16 overflow rejection")
	}
	pktBuf.ReadOnly = true
	if _, _, _, err := checksum.ApplyEditWithCascade(pktBuf, []buffer.PatchOp{{Offset: 0, Data: []byte{0, 2}}}, specs, checksum.DefaultInspectOptions(), "ro"); err == nil {
		t.Fatal("expected ReadOnly buffer rejection")
	}
}
