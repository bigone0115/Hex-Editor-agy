package checksum

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func buildTestPNG(chunks [][2]string) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	for _, ch := range chunks {
		cType := []byte(ch[0])
		cData := []byte(ch[1])
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(cData)))
		out.Write(lenBuf[:])
		out.Write(cType)
		out.Write(cData)
		h := crc32.NewIEEE()
		h.Write(cType)
		h.Write(cData)
		out.Write(h.Sum(nil))
	}
	return out.Bytes()
}

func buildMinimalPE(size int, setValidChecksum bool) ([]byte, int) {
	if size < 512 {
		size = 512
	}
	raw := make([]byte, size)
	copy(raw[0:2], []byte("MZ"))
	lfanew := 0x80
	binary.LittleEndian.PutUint32(raw[60:64], uint32(lfanew))
	copy(raw[lfanew:lfanew+4], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(raw[lfanew+4:lfanew+6], 0x8664)  // AMD64
	binary.LittleEndian.PutUint16(raw[lfanew+6:lfanew+8], 1)       // 1 section
	binary.LittleEndian.PutUint16(raw[lfanew+20:lfanew+22], 0x00F0) // SizeOfOptionalHeader = 240
	optOff := lfanew + 24
	binary.LittleEndian.PutUint16(raw[optOff:optOff+2], 0x020B)       // PE32+
	binary.LittleEndian.PutUint32(raw[optOff+16:optOff+20], 0x00001000) // EntryPoint
	binary.LittleEndian.PutUint32(raw[optOff+56:optOff+60], 0x00004000) // SizeOfImage
	csumOff := optOff + 64
	if setValidChecksum {
		v, _ := computePECheckSumStreaming(bytes.NewReader(raw), int64(len(raw)), int64(csumOff))
		binary.LittleEndian.PutUint32(raw[csumOff:csumOff+4], v)
	}
	return raw, csumOff
}

func buildZIPSingleEntry(name string, payload []byte, method uint16, flags uint16, corruptCRC bool) []byte {
	var comp []byte
	if method == 8 {
		var cb bytes.Buffer
		fw, _ := flate.NewWriter(&cb, flate.DefaultCompression)
		_, _ = fw.Write(payload)
		_ = fw.Close()
		comp = cb.Bytes()
	} else {
		comp = payload
	}
	crc := crc32.ChecksumIEEE(payload)
	if corruptCRC {
		crc ^= 0xDEADBEEF
	}
	var out bytes.Buffer
	// Local File Header
	out.Write([]byte{'P', 'K', 0x03, 0x04})
	binary.Write(&out, binary.LittleEndian, uint16(20))
	binary.Write(&out, binary.LittleEndian, flags)
	binary.Write(&out, binary.LittleEndian, method)
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, crc)
	binary.Write(&out, binary.LittleEndian, uint32(len(comp)))
	binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	binary.Write(&out, binary.LittleEndian, uint16(len(name)))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteString(name)
	out.Write(comp)

	// Central Directory File Header
	cdStart := out.Len()
	out.Write([]byte{'P', 'K', 0x01, 0x02})
	binary.Write(&out, binary.LittleEndian, uint16(20))
	binary.Write(&out, binary.LittleEndian, uint16(20))
	binary.Write(&out, binary.LittleEndian, flags)
	binary.Write(&out, binary.LittleEndian, method)
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, crc)
	binary.Write(&out, binary.LittleEndian, uint32(len(comp)))
	binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	binary.Write(&out, binary.LittleEndian, uint16(len(name)))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	out.WriteString(name)
	cdSize := out.Len() - cdStart

	// EOCD
	out.Write([]byte{'P', 'K', 0x05, 0x06})
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(1))
	binary.Write(&out, binary.LittleEndian, uint16(1))
	binary.Write(&out, binary.LittleEndian, uint32(cdSize))
	binary.Write(&out, binary.LittleEndian, uint32(cdStart))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	return out.Bytes()
}

func TestPNGChecksumInspectRepairAndSingleUndoRedo(t *testing.T) {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], 16)
	binary.BigEndian.PutUint32(ihdr[4:8], 16)
	ihdr[8] = 8
	ihdr[9] = 6

	pngRaw := buildTestPNG([][2]string{
		{"IHDR", string(ihdr)},
		{"tEXt", "Author\x00AGY"},
		{"IEND", ""},
	})

	buf := buffer.New(pngRaw, "")
	// 1. Valid PNG -> all OK
	rep := Inspect(buf, int64(buf.Len()))
	if rep.Format != "PNG" || len(rep.Entries) != 3 {
		t.Fatalf("expected 3 PNG entries, got %+v", rep)
	}
	for _, e := range rep.Entries {
		if e.Status != StatusOK {
			t.Fatalf("expected OK for %s, got %s (%s)", e.Path, e.Status, e.Reason)
		}
	}

	// 2. Corrupt 2 chunks' payloads (IHDR width & tEXt byte) -> 2 MISMATCH + 1 OK
	buf.WriteByte(19, 32, "change width")
	buf.WriteByte(int(rep.Entries[1].RangeOffset)+5, 'X', "change tEXt")

	repBad := Inspect(buf, int64(buf.Len()))
	if repBad.Entries[0].Status != StatusMismatch || repBad.Entries[1].Status != StatusMismatch || repBad.Entries[2].Status != StatusOK {
		t.Fatalf("expected 2 MISMATCH + 1 OK, got %+v", repBad.Entries)
	}

	// 3. Apply both repairs in ONE atomic Undo step
	sel := []bool{true, true, false}
	n, err := ApplyRepairs(buf, repBad.Entries, sel)
	if err != nil || n != 2 {
		t.Fatalf("ApplyRepairs failed: n=%d err=%v", n, err)
	}

	repFixed := Inspect(buf, int64(buf.Len()))
	for _, e := range repFixed.Entries {
		if e.Status != StatusOK {
			t.Fatalf("expected OK after repair for %s, got %s", e.Path, e.Status)
		}
	}

	// 4. Single Undo must revert BOTH repaired CRCs at once
	if _, _, ok := buf.Undo(); !ok {
		t.Fatalf("expected Undo to succeed")
	}
	repUndone := Inspect(buf, int64(buf.Len()))
	if repUndone.Entries[0].Status != StatusMismatch || repUndone.Entries[1].Status != StatusMismatch {
		t.Fatalf("single Undo should revert both CRCs, got %+v", repUndone.Entries)
	}

	// 5. Single Redo must restore BOTH repaired CRCs at once
	if _, _, ok := buf.Redo(); !ok {
		t.Fatalf("expected Redo to succeed")
	}
	repRedone := Inspect(buf, int64(buf.Len()))
	for _, e := range repRedone.Entries {
		if e.Status != StatusOK {
			t.Fatalf("expected OK after Redo for %s, got %s", e.Path, e.Status)
		}
	}
}

func TestPEChecksumNormalCorruptAndRepair(t *testing.T) {
	raw, csumOff := buildMinimalPE(1024, true)
	buf := buffer.New(raw, "")

	rep := Inspect(buf, int64(buf.Len()))
	if rep.Format != "PE" || len(rep.Entries) != 1 || rep.Entries[0].Status != StatusOK {
		t.Fatalf("expected valid PE checksum, got %+v", rep)
	}

	// Mutate a byte in the PE body
	buf.WriteByte(512, 0x90, "patch body")
	repBad := Inspect(buf, int64(buf.Len()))
	if len(repBad.Entries) != 1 || repBad.Entries[0].Status != StatusMismatch || !repBad.Entries[0].CanRepair {
		t.Fatalf("expected repairable PE mismatch, got %+v", repBad)
	}
	if repBad.Entries[0].FieldOffset != int64(csumOff) || !repBad.Entries[0].ExcludeSelf {
		t.Fatalf("unexpected PE checksum metadata: %+v", repBad.Entries[0])
	}

	if _, err := ApplyRepairs(buf, repBad.Entries, []bool{true}); err != nil {
		t.Fatalf("PE repair failed: %v", err)
	}
	repFixed := Inspect(buf, int64(buf.Len()))
	if repFixed.Entries[0].Status != StatusOK {
		t.Fatalf("expected PE OK after repair, got %+v", repFixed.Entries[0])
	}
}

func TestZIPChecksumStoreDeflateAndUnsupportedGuards(t *testing.T) {
	// 1. Store (method 0) corrupted -> repairable
	zStore := buildZIPSingleEntry("a.txt", []byte("hello zip store"), 0, 0, true)
	bufStore := buffer.New(zStore, "")
	rep := Inspect(bufStore, int64(bufStore.Len()))
	if len(rep.Entries) != 1 || rep.Entries[0].Status != StatusMismatch || !rep.Entries[0].CanRepair {
		t.Fatalf("expected repairable ZIP store mismatch, got %+v", rep)
	}
	if _, err := ApplyRepairs(bufStore, rep.Entries, []bool{true}); err != nil {
		t.Fatalf("ZIP store repair failed: %v", err)
	}
	if rep2 := Inspect(bufStore, int64(bufStore.Len())); rep2.Entries[0].Status != StatusOK {
		t.Fatalf("expected ZIP store OK after repair, got %+v", rep2.Entries[0])
	}

	// 2. Deflate (method 8) corrupted header CRC -> decompressible -> repairable
	zDeflate := buildZIPSingleEntry("b.txt", []byte("hello zip deflate compression payload 12345"), 8, 0, true)
	bufDef := buffer.New(zDeflate, "")
	repDef := Inspect(bufDef, int64(bufDef.Len()))
	if len(repDef.Entries) != 1 || repDef.Entries[0].Status != StatusMismatch || !repDef.Entries[0].CanRepair {
		t.Fatalf("expected repairable ZIP deflate mismatch, got %+v", repDef)
	}

	// 3. Encrypted ZIP (flag bit 0) -> UNSUPPORTED, CanRepair=false
	zEnc := buildZIPSingleEntry("secret.txt", []byte("enc"), 0, 0x0001, true)
	repEnc := Inspect(bytes.NewReader(zEnc), int64(len(zEnc)))
	if len(repEnc.Entries) != 1 || repEnc.Entries[0].Status != StatusUnsupported || repEnc.Entries[0].CanRepair {
		t.Fatalf("expected encrypted ZIP to be UNSUPPORTED and non-repairable, got %+v", repEnc)
	}

	// 4. Unsupported compression method (e.g. 99) -> UNSUPPORTED, CanRepair=false
	zUnsup := buildZIPSingleEntry("x.bin", []byte("raw"), 99, 0, true)
	repUnsup := Inspect(bytes.NewReader(zUnsup), int64(len(zUnsup)))
	if len(repUnsup.Entries) != 1 || repUnsup.Entries[0].Status != StatusUnsupported || repUnsup.Entries[0].CanRepair {
		t.Fatalf("expected unsupported method to block repair, got %+v", repUnsup)
	}
}

type failingReaderAt struct{}

func (failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return 0, errors.New("simulated I/O read error")
}

func TestMalformedTruncatedOverflowAndReadErrorSafety(t *testing.T) {
	// 1. Truncated PNG
	truncPNG := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}
	rep1 := Inspect(bytes.NewReader(truncPNG), int64(len(truncPNG)))
	if len(rep1.Entries) == 0 || rep1.Entries[0].Status != StatusError {
		t.Fatalf("expected ERROR for truncated PNG, got %+v", rep1)
	}

	// 2. Malicious huge chunk length (0xFFFFFFFF)
	badLenPNG := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 'I', 'H', 'D', 'R', 0, 0, 0, 0}
	rep2 := Inspect(bytes.NewReader(badLenPNG), int64(len(badLenPNG)))
	if len(rep2.Entries) == 0 || rep2.Entries[0].Status != StatusError {
		t.Fatalf("expected ERROR for malicious PNG length, got %+v", rep2)
	}

	// 3. PE with e_lfanew overflow
	badPE := make([]byte, 128)
	copy(badPE[0:2], []byte("MZ"))
	binary.LittleEndian.PutUint32(badPE[60:64], 0x7FFFFFF0)
	rep3 := Inspect(bytes.NewReader(badPE), int64(len(badPE)))
	if len(rep3.Entries) == 0 || rep3.Entries[0].Status != StatusError {
		t.Fatalf("expected ERROR for PE e_lfanew overflow, got %+v", rep3)
	}

	// 4. Failing ReaderAt
	rep4 := Inspect(failingReaderAt{}, 1024)
	if len(rep4.Warnings) == 0 {
		t.Fatalf("expected warning on ReaderAt failure")
	}

	// 5. Generic EvaluateSpec with ExcludeSelf & CRC-16/Adler-32/CRC-32C
	data := []byte{0x10, 0x20, 0x00, 0x00, 0x30, 0x40}
	e := EvaluateSpec(bytes.NewReader(data), int64(len(data)), ChecksumSpec{
		Path:          "Custom.CRC16",
		AlgorithmName: "CRC-16/CCITT-FALSE",
		FieldOffset:   2,
		FieldLength:   2,
		BigEndian:     true,
		RangeOffset:   0,
		RangeLength:   6,
		ExcludeSelf:   true,
	})
	if e.Status != StatusMismatch || !e.CanRepair || len(e.ExpectedBytes) != 2 {
		t.Fatalf("unexpected EvaluateSpec result: %+v", e)
	}
}

func TestLargePieceTableZeroMaterialization(t *testing.T) {
	const bigSize = 8*1024*1024 + 4096 // > 8 MB
	raw, _ := buildMinimalPE(bigSize, false)
	buf := buffer.NewPieceTableBuffer(raw, "")

	rep := Inspect(buf, int64(buf.Len()))
	if rep.Format != "PE" || len(rep.Entries) != 1 || !rep.Entries[0].CanRepair {
		t.Fatalf("expected PE mismatch on large Piece Table, got %+v", rep)
	}
	if _, err := ApplyRepairs(buf, rep.Entries, []bool{true}); err != nil {
		t.Fatalf("ApplyRepairs on large Piece Table failed: %v", err)
	}
	rep2 := Inspect(buf, int64(buf.Len()))
	if rep2.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after large Piece Table repair, got %+v", rep2.Entries[0])
	}
	if buf.MaterializeCount() != 0 {
		t.Fatalf("expected 0 full materializations on 8MB+ Piece Table checksum inspect/repair, got %d", buf.MaterializeCount())
	}
}

func TestPhase5ChecksumFixes(t *testing.T) {
	// 1. CRC-16/IBM (ARC, init 0x0000) vs CRC-16/MODBUS (init 0xFFFF) must differ
	algIBM, ok1 := LookupAlgorithm("CRC16_IBM")
	algMod, ok2 := LookupAlgorithm("CRC16_MODBUS")
	if !ok1 || !ok2 {
		t.Fatal("expected both CRC16_IBM and CRC16_MODBUS registered")
	}
	h1 := algIBM.NewHash()
	_, _ = h1.Write([]byte("123456789"))
	h2 := algMod.NewHash()
	_, _ = h2.Write([]byte("123456789"))
	if bytes.Equal(h1.Sum(nil), h2.Sum(nil)) {
		t.Fatalf("CRC16_IBM and CRC16_MODBUS should not produce identical digests: %x", h1.Sum(nil))
	}
	// Standard check values for "123456789": ARC=0xBB3D, MODBUS=0x4B37
	if binary.BigEndian.Uint16(h1.Sum(nil)) != 0xBB3D {
		t.Errorf("CRC-16/IBM(ARC) check value mismatch: got 0x%04X want 0xBB3D", binary.BigEndian.Uint16(h1.Sum(nil)))
	}
	if binary.BigEndian.Uint16(h2.Sum(nil)) != 0x4B37 {
		t.Errorf("CRC-16/MODBUS check value mismatch: got 0x%04X want 0x4B37", binary.BigEndian.Uint16(h2.Sum(nil)))
	}

	// 2. Self-inclusive (exclude_self=false) overlapping checksum must block auto-repair
	raw := []byte{0x01, 0x02, 0x00, 0x00, 0x03, 0x04}
	selfInc := EvaluateSpec(bytes.NewReader(raw), int64(len(raw)), ChecksumSpec{
		TemplateName:        "T",
		Path:                "T.self_inc",
		AlgorithmName:       "CRC-16/CCITT-FALSE",
		FieldOffset:         2,
		FieldLength:         2,
		BigEndian:           true,
		RangeOffset:         0,
		RangeLength:         6,
		ExcludeSelf:         false,
		ExcludeSelfExplicit: true,
	})
	if selfInc.Status != StatusMismatch || selfInc.CanRepair {
		t.Fatalf("self-inclusive overlapping checksum must not be repairable: %+v", selfInc)
	}

	// 3. DAG nested checksums: outer + inner can now be repaired in ONE atomic topological batch!
	pkt := make([]byte, 16)
	copy(pkt[0:4], []byte("DATA"))
	buf := buffer.New(pkt, "")
	dagSpecs := []ChecksumSpec{
		{
			TemplateName: "NESTED", Path: "NESTED.outer", AlgorithmName: "CRC-32",
			FieldOffset: 12, FieldLength: 4, RangeOffset: 0, RangeLength: 12, ExcludeSelf: true, ExcludeSelfExplicit: true,
		},
		{
			TemplateName: "NESTED", Path: "NESTED.inner", AlgorithmName: "CRC-32",
			FieldOffset: 8, FieldLength: 4, RangeOffset: 0, RangeLength: 8, ExcludeSelf: true, ExcludeSelfExplicit: true,
		},
	}
	ent1 := EvaluateTemplateSpecs(buf, int64(buf.Len()), dagSpecs)
	if !ent1[0].CanRepair || !ent1[1].CanRepair {
		t.Fatalf("expected both DAG entries repairable via topological cascade, got outer=%+v inner=%+v", ent1[0], ent1[1])
	}
	if applied, err := ApplyRepairs(buf, ent1, []bool{true, true}); err != nil || applied != 2 {
		t.Fatalf("one-shot DAG topological repair failed: applied=%d err=%v", applied, err)
	}
	ent2 := EvaluateTemplateSpecs(buf, int64(buf.Len()), dagSpecs)
	if ent2[0].Status != StatusOK || ent2[1].Status != StatusOK {
		t.Fatalf("expected both OK after one-shot DAG repair, got outer=%+v inner=%+v", ent2[0], ent2[1])
	}
	// Single Undo must revert both outer & inner together
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("expected single Undo to succeed")
	}
	entUndo := EvaluateTemplateSpecs(buf, int64(buf.Len()), dagSpecs)
	if entUndo[0].Status != StatusMismatch || entUndo[1].Status != StatusMismatch {
		t.Fatalf("expected both MISMATCH after single Undo, got %+v", entUndo)
	}

	// 4. Tarjan SCC cycle detection: 0->1->2->0 is cyclic, 3->0 is acyclic
	cyc := detectCycles(4, [][]int{{1}, {2}, {0}, {0}})
	if !cyc[0] || !cyc[1] || !cyc[2] || cyc[3] {
		t.Fatalf("Tarjan SCC cycle detection wrong: %v", cyc)
	}

	// 5. BuildPatchOps all-or-nothing validation for multi-target entries
	badMulti := Entry{
		Status: StatusMismatch, CanRepair: true, ExpectedBytes: []byte{1, 2, 3, 4},
		Targets: []FieldTarget{
			{Label: "LFH", Offset: 10, Length: 4},
			{Label: "CD", Offset: -1, Length: 4}, // invalid!
		},
	}
	if ops := BuildPatchOps([]Entry{badMulti}, []bool{true}); len(ops) != 0 {
		t.Fatalf("expected 0 ops when any target is invalid, got %d", len(ops))
	}

	// 6. Empty ZIP (PK\x05\x06) recognized cleanly as ZIP
	emptyZIP := make([]byte, 22)
	copy(emptyZIP[0:4], []byte{'P', 'K', 0x05, 0x06})
	repEmpty := Inspect(bytes.NewReader(emptyZIP), int64(len(emptyZIP)))
	if repEmpty.Format != "ZIP" {
		t.Fatalf("expected empty ZIP recognized as ZIP, got %q", repEmpty.Format)
	}

	// 7. PNG missing IEND emits truncation warning
	ihdr := make([]byte, 13)
	noIEND := buildTestPNG([][2]string{{"IHDR", string(ihdr)}})
	repNoIEND := Inspect(bytes.NewReader(noIEND), int64(len(noIEND)))
	if len(repNoIEND.Warnings) == 0 {
		t.Fatalf("expected warning for PNG missing IEND chunk")
	}

	// 8. Corrupted Deflate stream reports StatusError (not StatusUnsupported)
	badDef := buildCustomZIP([]zipBuildEntry{{name: "corrupt.bin", payload: []byte("hello deflate stream payload"), method: 8}}, false, 0)
	// Corrupt compressed payload bytes right after LFH (30 + len("corrupt.bin") = 41)
	badDef[41] ^= 0xFF
	badDef[42] ^= 0xFF
	repBadDef := Inspect(bytes.NewReader(badDef), int64(len(badDef)))
	if len(repBadDef.Entries) != 1 || repBadDef.Entries[0].Status != StatusError {
		t.Fatalf("expected StatusError on corrupted Deflate stream, got %+v", repBadDef.Entries)
	}

	// 9. LFH vs CD Bit 3 Data Descriptor mismatch blocked
	ddZip := buildCustomZIP([]zipBuildEntry{{name: "m.txt", payload: []byte("abc"), method: 0, useDD: true, ddWithSig: true}}, false, 0)
	ddZip[6] &^= 0x08 // clear Bit 3 in LFH while CD still has Bit 3 set
	repBit3 := Inspect(bytes.NewReader(ddZip), int64(len(ddZip)))
	if len(repBit3.Entries) != 1 || repBit3.Entries[0].Status != StatusError || repBit3.Entries[0].CanRepair {
		t.Fatalf("expected Bit 3 mismatch blocked as StatusError, got %+v", repBit3.Entries)
	}
}

func TestTrackA1DAGTopologicalCascadeRepair(t *testing.T) {
	// 1. 3-level deep DAG (level3 -> level2 -> level1) on an 8MB+ Piece Table (zero materialization!)
	const bigSz = 8*1024*1024 + 64
	raw := make([]byte, bigSz)
	copy(raw[0:8], []byte("AGY_DAG!"))
	buf := buffer.NewPieceTableBuffer(raw, "")

	specs := []ChecksumSpec{
		// Deliberately listed in reverse order (outer -> middle -> inner)
		{
			TemplateName: "DEEP", Path: "DEEP.level3_outer", AlgorithmName: "CRC-32",
			FieldOffset: bigSz - 4, FieldLength: 4, BigEndian: true,
			RangeOffset: 0, RangeLength: bigSz - 4, ExcludeSelf: true, ExcludeSelfExplicit: true,
		},
		{
			TemplateName: "DEEP", Path: "DEEP.level2_mid", AlgorithmName: "CRC-32C",
			FieldOffset: bigSz - 8, FieldLength: 4, BigEndian: false,
			RangeOffset: 0, RangeLength: bigSz - 8, ExcludeSelf: true, ExcludeSelfExplicit: true,
		},
		{
			TemplateName: "DEEP", Path: "DEEP.level1_inner", AlgorithmName: "CRC-16/CCITT-FALSE",
			FieldOffset: bigSz - 10, FieldLength: 2, BigEndian: true,
			RangeOffset: 0, RangeLength: bigSz - 10, ExcludeSelf: true, ExcludeSelfExplicit: true,
		},
	}

	ent := EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	for i, e := range ent {
		if e.Status != StatusMismatch || !e.CanRepair {
			t.Fatalf("entry[%d] expected repairable mismatch, got %+v", i, e)
		}
	}
	applied, err := ApplyRepairs(buf, ent, []bool{true, true, true})
	if err != nil || applied != 3 {
		t.Fatalf("3-level DAG cascade repair failed: applied=%d err=%v", applied, err)
	}
	if buf.MaterializeCount() != 0 {
		t.Fatalf("expected 0 full materializations on 8MB+ Piece Table DAG repair, got %d", buf.MaterializeCount())
	}

	after := EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	for i, e := range after {
		if e.Status != StatusOK {
			t.Fatalf("entry[%d] (%s) expected StatusOK after 1-shot cascade repair, got %+v", i, e.Path, e)
		}
	}

	// Single Undo + Redo must atomically revert and restore all 3 levels
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("Undo failed")
	}
	afterUndo := EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if afterUndo[0].Status != StatusMismatch || afterUndo[1].Status != StatusMismatch || afterUndo[2].Status != StatusMismatch {
		t.Fatalf("expected all 3 levels reverted after single Undo, got %+v", afterUndo)
	}
	if _, _, ok := buf.Redo(); !ok {
		t.Fatal("Redo failed")
	}
	afterRedo := EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
	if afterRedo[0].Status != StatusOK || afterRedo[1].Status != StatusOK || afterRedo[2].Status != StatusOK {
		t.Fatalf("expected all 3 levels restored after single Redo, got %+v", afterRedo)
	}

	// 2. Built-in PE checksum + inner template checksum repaired together in 1 shot
	peRaw, _ := buildMinimalPE(1024, false)
	peBuf := buffer.New(peRaw, "")
	peRep := Inspect(peBuf, int64(peBuf.Len()))
	innerSpec := ChecksumSpec{
		TemplateName: "EMBED", Path: "EMBED.tail_crc", AlgorithmName: "CRC-32",
		FieldOffset: 1020, FieldLength: 4, BigEndian: true,
		RangeOffset: 900, RangeLength: 120, ExcludeSelf: true, ExcludeSelfExplicit: true,
	}
	innerEnt := EvaluateTemplateSpecs(peBuf, int64(peBuf.Len()), []ChecksumSpec{innerSpec})
	combined := append(peRep.Entries, innerEnt...)
	if applied, err := ApplyRepairs(peBuf, combined, []bool{true, true}); err != nil || applied != 2 {
		t.Fatalf("combined PE + inner template DAG repair failed: applied=%d err=%v", applied, err)
	}
	if peRep2 := Inspect(peBuf, int64(peBuf.Len())); peRep2.Entries[0].Status != StatusOK {
		t.Fatalf("PE checksum expected StatusOK after cascading over inner template fix, got %+v", peRep2.Entries[0])
	}
	if inner2 := EvaluateTemplateSpecs(peBuf, int64(peBuf.Len()), []ChecksumSpec{innerSpec}); inner2[0].Status != StatusOK {
		t.Fatalf("inner template checksum expected StatusOK, got %+v", inner2[0])
	}

	// 3. Cycle among selected manual entries must still be blocked
	cycEntries := []Entry{
		{Path: "A", Status: StatusMismatch, CanRepair: true, FieldOffset: 0, FieldLength: 4, RangeOffset: 4, RangeLength: 4, ExpectedBytes: []byte{1, 2, 3, 4}},
		{Path: "B", Status: StatusMismatch, CanRepair: true, FieldOffset: 4, FieldLength: 4, RangeOffset: 0, RangeLength: 4, ExpectedBytes: []byte{5, 6, 7, 8}},
	}
	if _, err := ApplyRepairs(buffer.New(make([]byte, 16), ""), cycEntries, []bool{true, true}); err == nil {
		t.Fatal("expected cycle among selected entries to fail")
	}
}
