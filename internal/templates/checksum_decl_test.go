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

func TestPhase5TemplateScriptAndPEFixes(t *testing.T) {
	// 1. Script VM: UTF-8 BOM, leading-zero decimal "08", else if, nested repeat _i,
	//    short-circuit &&/||, type-safe "" == 123, numeric array u32[2], EOF truncation in while(!eof())
	script := "\xEF\xBB\xBF" + `
		name "VM_EDGE_TEST";
		endian little;
		u32[2] nums;
		let dec08 = 08;
		let sc1 = 0 && (1 / 0);
		let sc2 = 1 || (1 / 0);
		let badEq = "" == 123;
		let branch = 0;
		if (dec08 == 7) {
			branch = 1;
		} else if (dec08 == 8 && sc1 == 0 && sc2 == 1 && badEq == 0) {
			branch = 2;
		} else {
			branch = 3;
		}
		let outerSum = 0;
		repeat(3) {
			repeat(2) {
				let tmp = _i;
			}
			outerSum = outerSum + _i;
		}
		while (!eof()) {
			u32 trailing_word;
		}
		if (branch == 2 && outerSum == 3) {
			seek(0);
			u8 ok_marker;
		}
	`
	// 10 bytes: 2*u32 (8B) + 2 leftover bytes (truncated u32 at EOF must terminate while(!eof()) cleanly!)
	raw := []byte{1, 0, 0, 0, 2, 0, 0, 0, 0xAA, 0xBB}
	_, fields, err := ParseScriptTemplate(script, raw)
	if err != nil {
		t.Fatalf("ParseScriptTemplate failed: %v", err)
	}
	foundArr, foundOK := false, false
	for _, f := range fields {
		if f.Name == "nums" && f.Size == 8 && f.TypeName == "u32[2]" {
			foundArr = true
		}
		if f.Name == "ok_marker" {
			foundOK = true
		}
	}
	if !foundArr || !foundOK {
		t.Fatalf("expected u32[2] array (%v) and ok_marker (%v); fields=%+v", foundArr, foundOK, fields)
	}

	// 2. Undefined function in script must return error
	if _, _, err := ParseScriptTemplate(`let x = no_such_fn(1);`, raw); err == nil {
		t.Error("expected error for undefined function call in script")
	}

	// 3. Loop running exactly 2048 iterations must succeed (no off-by-one)
	loop2048 := `let c = 0; while (c < 2048) { c = c + 1; }`
	if _, _, err := ParseScriptTemplate(loop2048, raw); err != nil {
		t.Errorf("exact 2048-iteration while loop should succeed, got: %v", err)
	}

	// 4. JSON template: 8MB+ footer field beyond 64KB header slice + "eof - 4" + strict undefined var
	jsonFooter := `{
		"name": "FOOTER_CRC_TEST",
		"endian": "le",
		"fields": [
			{ "name": "magic", "type": "ascii", "offset": 0, "length": 4 },
			{ "name": "footer_crc", "type": "uint32", "offset": 8388604 }
		],
		"checksums": [
			{ "field": "footer_crc", "algorithm": "CRC-32", "start": 0, "end": "eof - 4", "exclude_self": true },
			{ "field": "footer_crc", "algorithm": "CRC-32", "start": 0, "length": "typo_var + 4", "exclude_self": true }
		]
	}`
	head64K := make([]byte, 64*1024)
	copy(head64K[:4], "BIG!")
	_, _, specs, err := ParseTemplateAutoWithChecksums([]byte(jsonFooter), head64K, 8388608)
	if err != nil || len(specs) != 2 {
		t.Fatalf("expected 2 footer specs, got %d (err=%v)", len(specs), err)
	}
	if specs[0].DeclError != "" || specs[0].FieldOffset != 8388604 || specs[0].RangeLength != 8388604 {
		t.Fatalf("unexpected footer checksum spec[0]: %+v", specs[0])
	}
	if specs[1].DeclError == "" {
		t.Fatalf("expected DeclError for undefined variable 'typo_var' in spec[1], got %+v", specs[1])
	}

	// 5. PE RVAToFileOffset(0, ...) == false and off == fileSize == false
	tbl := &PEImportTable{
		SizeOfHeaders: 0x400,
		Sections: []PESectionInfo{
			{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x400, RawSize: 0x200},
		},
	}
	if _, ok := tbl.RVAToFileOffset(0, 0x1000); ok {
		t.Error("RVAToFileOffset(0) must return false")
	}
	if _, ok := tbl.RVAToFileOffset(0x1100, 0x500); ok {
		t.Error("RVAToFileOffset with off == fileSize must return false")
	}

	// 6. Registry Hive HCELL_NIL (0xFFFFFFFF) & ELF64 64-byte header size
	reg := make([]byte, 64)
	copy(reg[0:4], "regf")
	binary.LittleEndian.PutUint32(reg[36:40], 0xFFFFFFFF)
	regFields := ParseBuffer(reg)
	foundNil := false
	for _, f := range regFields {
		if f.Name == "root_cell_offset" && f.ValueStr == "0xFFFFFFFF (HCELL_NIL / Unset)" {
			foundNil = true
		}
	}
	if !foundNil {
		t.Errorf("expected HCELL_NIL label for 0xFFFFFFFF root_cell_offset, got %+v", regFields)
	}

	elf64 := make([]byte, 64)
	copy(elf64[0:4], []byte{0x7F, 'E', 'L', 'F'})
	elf64[4] = 2
	elf64[5] = 1
	elfFields := ParseBuffer(elf64)
	if len(elfFields) == 0 || elfFields[0].Size != 64 {
		t.Errorf("expected ELF64 header size 64, got %+v", elfFields)
	}
}
