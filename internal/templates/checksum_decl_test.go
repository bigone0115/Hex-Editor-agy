package templates

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
)

func TestExistingTemplatesBackwardCompatibility(t *testing.T) {
	jsonRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "sample_template.json"))
	if err != nil {
		t.Fatalf("read sample_template.json: %v", err)
	}
	scriptRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "sample_script.hexpat"))
	if err != nil {
		t.Fatalf("read sample_script.hexpat: %v", err)
	}
	demo := buffer.CreateDemoFirmware("")
	head := demo.GetSlice(0, demo.Len())

	_, fieldsJ, specsJ, err := ParseTemplateAutoWithChecksums(jsonRaw, head, int64(len(head)))
	if err != nil || len(fieldsJ) == 0 || len(specsJ) != 0 {
		t.Fatalf("legacy JSON template broken: fields=%d specs=%d err=%v", len(fieldsJ), len(specsJ), err)
	}
	_, fieldsS, specsS, err := ParseTemplateAutoWithChecksums(scriptRaw, head, int64(len(head)))
	if err != nil || len(fieldsS) == 0 || len(specsS) != 0 {
		t.Fatalf("legacy .hexpat template broken: fields=%d specs=%d err=%v", len(fieldsS), len(specsS), err)
	}
}

func TestJSONSampleChecksumDynamicRangeReadOnlyAndUndoRedo(t *testing.T) {
	tplRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "sample_checksum_template.json"))
	if err != nil {
		t.Fatalf("read sample_checksum_template.json: %v", err)
	}

	// Layout: magic(4) + payload_len(4)=6 + header_crc(4)=0 + footer_crc16(2)=0 + payload(6) = 20 bytes
	raw := make([]byte, 20)
	copy(raw[0:4], []byte("PKT1"))
	binary.LittleEndian.PutUint32(raw[4:8], 6)
	copy(raw[14:20], []byte("HELLO!"))

	buf := buffer.New(raw, "")
	_, _, specs, err := ParseTemplateAutoWithChecksums(tplRaw, buf.GetSlice(0, buf.Len()), int64(buf.Len()))
	if err != nil || len(specs) != 2 {
		t.Fatalf("expected 2 JSON checksum specs, got %d (err=%v)", len(specs), err)
	}

	entries := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	// Entry 0: header_crc (repairable mismatch)
	if entries[0].Status != checksum.StatusMismatch || !entries[0].CanRepair {
		t.Fatalf("expected entry[0] repairable mismatch, got %+v", entries[0])
	}
	// Entry 1: footer_crc16 (readonly -> mismatch but CanRepair=false)
	if entries[1].Status != checksum.StatusMismatch || entries[1].CanRepair {
		t.Fatalf("expected entry[1] readonly blocked mismatch, got %+v", entries[1])
	}

	// Apply repair for entry 0 only (even if user passed true for both, readonly blocks entry 1)
	applied, err := checksum.ApplyRepairs(buf, entries, []bool{true, true})
	if err != nil || applied != 1 {
		t.Fatalf("expected 1 repair applied, got %d (err=%v)", applied, err)
	}
	after := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if after[0].Status != checksum.StatusOK {
		t.Fatalf("expected entry[0] OK after repair, got %+v", after[0])
	}

	// Undo & Redo
	if _, _, ok := buf.Undo(); !ok {
		t.Fatalf("Undo failed")
	}
	undone := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if undone[0].Status != checksum.StatusMismatch {
		t.Fatalf("expected entry[0] MISMATCH after Undo, got %+v", undone[0])
	}
	if _, _, ok := buf.Redo(); !ok {
		t.Fatalf("Redo failed")
	}
	redone := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if redone[0].Status != checksum.StatusOK {
		t.Fatalf("expected entry[0] OK after Redo, got %+v", redone[0])
	}
}

func TestHexpatSampleChecksumEndianAndExcludeSelfPolicy(t *testing.T) {
	scriptRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "sample_checksum_script.hexpat"))
	if err != nil {
		t.Fatalf("read sample_checksum_script.hexpat: %v", err)
	}

	// Layout: magic(4) + payload_len(4)=8 + packet_crc32(4)=0 + payload(8) = 20 bytes
	raw := make([]byte, 20)
	copy(raw[0:4], []byte("AGY!"))
	binary.LittleEndian.PutUint32(raw[4:8], 8)
	copy(raw[12:20], []byte("12345678"))

	buf := buffer.New(raw, "")
	_, _, specs, err := ParseTemplateAutoWithChecksums(scriptRaw, buf.GetSlice(0, buf.Len()), int64(buf.Len()))
	if err != nil || len(specs) != 1 {
		t.Fatalf("expected 1 hexpat checksum spec, got %d (err=%v)", len(specs), err)
	}

	entries := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if len(entries) != 1 || entries[0].Status != checksum.StatusMismatch || !entries[0].CanRepair {
		t.Fatalf("expected repairable mismatch from hexpat, got %+v", entries)
	}
	if _, err := checksum.ApplyRepairs(buf, entries, []bool{true}); err != nil {
		t.Fatalf("ApplyRepairs failed: %v", err)
	}
	if fixed := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs); fixed[0].Status != checksum.StatusOK {
		t.Fatalf("expected OK after hexpat repair, got %+v", fixed[0])
	}

	// Test Big-Endian + CRC-32C + missing exclude_self policy rejection
	beScript := `
		name "BE_TEST";
		endian big;
		u32 crc_be;
		bytes[8] body;
		checksum(crc_be, "CRC-32C", start=4, end=12, endian="big");
	`
	beRaw := make([]byte, 12)
	copy(beRaw[4:12], []byte("ABCDEFGH"))
	beBuf := buffer.New(beRaw, "")
	_, _, beSpecs, err := ParseTemplateAutoWithChecksums([]byte(beScript), beRaw, 12)
	if err != nil || len(beSpecs) != 1 || !beSpecs[0].BigEndian {
		t.Fatalf("expected 1 BE CRC-32C spec, got %+v (err=%v)", beSpecs, err)
	}
	beEnt := checksum.EvaluateTemplateSpecs(beBuf, 12, beSpecs)
	if !beEnt[0].CanRepair {
		t.Fatalf("expected non-overlapping BE CRC-32C to be repairable, got %+v", beEnt[0])
	}

	// Overlapping range WITHOUT explicit exclude_self must be rejected as ERROR
	ambigScript := `
		name "AMBIG_SELF";
		endian little;
		u32 crc_field;
		bytes[4] body;
		checksum(crc_field, "Adler-32", start=0, length=8);
	`
	_, _, ambSpecs, err := ParseTemplateAutoWithChecksums([]byte(ambigScript), make([]byte, 8), 8)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	ambEnt := checksum.EvaluateTemplateSpecs(buffer.New(make([]byte, 8), ""), 8, ambSpecs)
	if ambEnt[0].Status != checksum.StatusError || ambEnt[0].CanRepair {
		t.Fatalf("expected ERROR for missing exclude_self on overlapping range, got %+v", ambEnt[0])
	}
}

func TestInvalidChecksumDeclarationsOverflowAndCycles(t *testing.T) {
	invRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "sample_checksum_invalid.json"))
	if err != nil {
		t.Fatalf("read sample_checksum_invalid.json: %v", err)
	}
	data := make([]byte, 16)
	_, _, specs, err := ParseTemplateAutoWithChecksums(invRaw, data, int64(len(data)))
	if err != nil || len(specs) != 5 {
		t.Fatalf("expected 5 diagnostic specs (non-fatal), got %d (err=%v)", len(specs), err)
	}
	entries := checksum.EvaluateTemplateSpecs(buffer.New(data, ""), int64(len(data)), specs)
	for i, e := range entries {
		if e.CanRepair || (e.Status != checksum.StatusError && e.Status != checksum.StatusUnsupported) {
			t.Fatalf("expected invalid spec[%d] blocked, got %+v", i, e)
		}
	}

	// Integer overflow & negative length in .hexpat expressions
	ovScript := `
		name "OVERFLOW_TEST";
		endian little;
		u32 crc;
		checksum(crc, "CRC-32", start=0, length=9223372036854775800 + 100, exclude_self=true);
		checksum(crc, "CRC-32", start=4, end=2, exclude_self=true);
	`
	_, _, ovSpecs, err := ParseTemplateAutoWithChecksums([]byte(ovScript), data, int64(len(data)))
	if err != nil || len(ovSpecs) != 2 {
		t.Fatalf("expected 2 non-fatal overflow/neg specs, got %d (err=%v)", len(ovSpecs), err)
	}
	ovEnt := checksum.EvaluateTemplateSpecs(buffer.New(data, ""), int64(len(data)), ovSpecs)
	for i, e := range ovEnt {
		if e.Status != checksum.StatusError || e.CanRepair {
			t.Fatalf("expected ERROR for overflow/neg spec[%d], got %+v", i, e)
		}
	}
}

func TestTemplateChecksumLargePieceTableZeroMaterialization(t *testing.T) {
	const bigSize = 8*1024*1024 + 4096 // > 8 MB
	raw := make([]byte, bigSize)
	copy(raw[0:4], []byte("BIG!"))
	buf := buffer.NewPieceTableBuffer(raw, "")

	tpl := `
		name "LARGE_STREAM_CRC";
		endian little;
		char[4] magic;
		u32 file_crc;
		checksum(file_crc, "CRC-32", start=0, length=size(), exclude_self=true, label="전체 8MB+ 스트리밍 CRC");
	`
	// Only read 64KB header for template parsing, pass full file size for size()
	head := buf.GetSlice(0, 64*1024)
	_, _, specs, err := ParseTemplateAutoWithChecksums([]byte(tpl), head, int64(buf.Len()))
	if err != nil || len(specs) != 1 {
		t.Fatalf("parse large template failed: specs=%d err=%v", len(specs), err)
	}
	entries := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if len(entries) != 1 || !entries[0].CanRepair {
		t.Fatalf("expected repairable mismatch on large Piece Table, got %+v", entries)
	}
	if _, err := checksum.ApplyRepairs(buf, entries, []bool{true}); err != nil {
		t.Fatalf("ApplyRepairs on large Piece Table failed: %v", err)
	}
	if fixed := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs); fixed[0].Status != checksum.StatusOK {
		t.Fatalf("expected OK after large Piece Table repair, got %+v", fixed[0])
	}
	if buf.MaterializeCount() != 0 {
		t.Fatalf("expected 0 full buffer materializations on 8MB+ template checksum, got %d", buf.MaterializeCount())
	}
}
