package checksum

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"hex_editor_agy/internal/buffer"
)

type zipBuildEntry struct {
	name       string
	payload    []byte
	method     uint16
	flags      uint16
	useDD      bool
	ddWithSig  bool
	useZIP64   bool
	lfhCRCOvr  *uint32
	cdCRCOvr   *uint32
	ddCRCOvr   *uint32
	cdNameOvr  string
}

func buildCustomZIP(entries []zipBuildEntry, useZIP64EOCD bool, diskNum uint16) []byte {
	var out bytes.Buffer
	type cdMeta struct {
		lhOff      uint64
		flags      uint16
		method     uint16
		crc        uint32
		compSize   uint64
		uncompSize uint64
		name       string
		useZIP64   bool
	}
	metas := make([]cdMeta, 0, len(entries))

	for _, e := range entries {
		lhOff := uint64(out.Len())
		var comp []byte
		if e.method == 8 {
			var cb bytes.Buffer
			fw, _ := flate.NewWriter(&cb, flate.DefaultCompression)
			_, _ = fw.Write(e.payload)
			_ = fw.Close()
			comp = cb.Bytes()
		} else {
			comp = e.payload
		}
		realCRC := crc32.ChecksumIEEE(e.payload)
		flags := e.flags
		if e.useDD {
			flags |= 0x0008
		}

		lfhCRC := realCRC
		lfhComp := uint32(len(comp))
		lfhUncomp := uint32(len(e.payload))
		if e.useDD {
			lfhCRC = 0
			lfhComp = 0
			lfhUncomp = 0
		}
		if e.lfhCRCOvr != nil {
			lfhCRC = *e.lfhCRCOvr
		}

		var lfhExtra []byte
		if e.useZIP64 && !e.useDD {
			lfhComp = 0xFFFFFFFF
			lfhUncomp = 0xFFFFFFFF
			var ex bytes.Buffer
			binary.Write(&ex, binary.LittleEndian, uint16(0x0001))
			binary.Write(&ex, binary.LittleEndian, uint16(16))
			binary.Write(&ex, binary.LittleEndian, uint64(len(e.payload)))
			binary.Write(&ex, binary.LittleEndian, uint64(len(comp)))
			lfhExtra = ex.Bytes()
		}

		out.Write([]byte{'P', 'K', 0x03, 0x04})
		binary.Write(&out, binary.LittleEndian, uint16(45))
		binary.Write(&out, binary.LittleEndian, flags)
		binary.Write(&out, binary.LittleEndian, e.method)
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, lfhCRC)
		binary.Write(&out, binary.LittleEndian, lfhComp)
		binary.Write(&out, binary.LittleEndian, lfhUncomp)
		binary.Write(&out, binary.LittleEndian, uint16(len(e.name)))
		binary.Write(&out, binary.LittleEndian, uint16(len(lfhExtra)))
		out.WriteString(e.name)
		out.Write(lfhExtra)
		out.Write(comp)

		if e.useDD {
			ddCRC := realCRC
			if e.ddCRCOvr != nil {
				ddCRC = *e.ddCRCOvr
			}
			if e.ddWithSig {
				out.Write([]byte{'P', 'K', 0x07, 0x08})
			}
			binary.Write(&out, binary.LittleEndian, ddCRC)
			if e.useZIP64 {
				binary.Write(&out, binary.LittleEndian, uint64(len(comp)))
				binary.Write(&out, binary.LittleEndian, uint64(len(e.payload)))
			} else {
				binary.Write(&out, binary.LittleEndian, uint32(len(comp)))
				binary.Write(&out, binary.LittleEndian, uint32(len(e.payload)))
			}
		}

		cdCRC := realCRC
		if e.cdCRCOvr != nil {
			cdCRC = *e.cdCRCOvr
		}
		cdName := e.name
		if e.cdNameOvr != "" {
			cdName = e.cdNameOvr
		}
		metas = append(metas, cdMeta{
			lhOff:      lhOff,
			flags:      flags,
			method:     e.method,
			crc:        cdCRC,
			compSize:   uint64(len(comp)),
			uncompSize: uint64(len(e.payload)),
			name:       cdName,
			useZIP64:   e.useZIP64,
		})
	}

	cdStart := uint64(out.Len())
	for _, m := range metas {
		var cdExtra []byte
		cdComp32 := uint32(m.compSize)
		cdUncomp32 := uint32(m.uncompSize)
		cdLHOff32 := uint32(m.lhOff)
		if m.useZIP64 {
			cdComp32 = 0xFFFFFFFF
			cdUncomp32 = 0xFFFFFFFF
			cdLHOff32 = 0xFFFFFFFF
			var ex bytes.Buffer
			binary.Write(&ex, binary.LittleEndian, uint16(0x0001))
			binary.Write(&ex, binary.LittleEndian, uint16(24))
			binary.Write(&ex, binary.LittleEndian, m.uncompSize)
			binary.Write(&ex, binary.LittleEndian, m.compSize)
			binary.Write(&ex, binary.LittleEndian, m.lhOff)
			cdExtra = ex.Bytes()
		}

		out.Write([]byte{'P', 'K', 0x01, 0x02})
		binary.Write(&out, binary.LittleEndian, uint16(45))
		binary.Write(&out, binary.LittleEndian, uint16(45))
		binary.Write(&out, binary.LittleEndian, m.flags)
		binary.Write(&out, binary.LittleEndian, m.method)
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, m.crc)
		binary.Write(&out, binary.LittleEndian, cdComp32)
		binary.Write(&out, binary.LittleEndian, cdUncomp32)
		binary.Write(&out, binary.LittleEndian, uint16(len(m.name)))
		binary.Write(&out, binary.LittleEndian, uint16(len(cdExtra)))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint32(0))
		binary.Write(&out, binary.LittleEndian, cdLHOff32)
		out.WriteString(m.name)
		out.Write(cdExtra)
	}
	cdSize := uint64(out.Len()) - cdStart

	if useZIP64EOCD {
		z64Off := uint64(out.Len())
		out.Write([]byte{'P', 'K', 0x06, 0x06})
		binary.Write(&out, binary.LittleEndian, uint64(44))
		binary.Write(&out, binary.LittleEndian, uint16(45))
		binary.Write(&out, binary.LittleEndian, uint16(45))
		binary.Write(&out, binary.LittleEndian, uint32(diskNum))
		binary.Write(&out, binary.LittleEndian, uint32(0))
		binary.Write(&out, binary.LittleEndian, uint64(len(metas)))
		binary.Write(&out, binary.LittleEndian, uint64(len(metas)))
		binary.Write(&out, binary.LittleEndian, cdSize)
		binary.Write(&out, binary.LittleEndian, cdStart)

		// ZIP64 EOCD Locator
		out.Write([]byte{'P', 'K', 0x06, 0x07})
		binary.Write(&out, binary.LittleEndian, uint32(diskNum))
		binary.Write(&out, binary.LittleEndian, z64Off)
		binary.Write(&out, binary.LittleEndian, uint32(1))

		// Standard EOCD with sentinels
		out.Write([]byte{'P', 'K', 0x05, 0x06})
		binary.Write(&out, binary.LittleEndian, uint16(0xFFFF))
		binary.Write(&out, binary.LittleEndian, uint16(0xFFFF))
		binary.Write(&out, binary.LittleEndian, uint16(0xFFFF))
		binary.Write(&out, binary.LittleEndian, uint16(0xFFFF))
		binary.Write(&out, binary.LittleEndian, uint32(0xFFFFFFFF))
		binary.Write(&out, binary.LittleEndian, uint32(0xFFFFFFFF))
		binary.Write(&out, binary.LittleEndian, uint16(0))
	} else {
		out.Write([]byte{'P', 'K', 0x05, 0x06})
		binary.Write(&out, binary.LittleEndian, diskNum)
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(len(metas)))
		binary.Write(&out, binary.LittleEndian, uint16(len(metas)))
		binary.Write(&out, binary.LittleEndian, uint32(cdSize))
		binary.Write(&out, binary.LittleEndian, uint32(cdStart))
		binary.Write(&out, binary.LittleEndian, uint16(0))
	}
	return out.Bytes()
}

func TestZIPNormalAndLFHvsCDMismatchRepairUndoRedo(t *testing.T) {
	// 1. Valid normal ZIP with Store + Deflate
	validRaw := buildCustomZIP([]zipBuildEntry{
		{name: "store.txt", payload: []byte("plain store payload"), method: 0},
		{name: "deflate.txt", payload: []byte("compressed deflate payload repeated repeated repeated"), method: 8},
	}, false, 0)
	rep := Inspect(bytes.NewReader(validRaw), int64(len(validRaw)))
	if rep.Format != "ZIP" || len(rep.Entries) != 2 {
		t.Fatalf("expected 2 ZIP entries, got %+v", rep)
	}
	for _, e := range rep.Entries {
		if e.Status != StatusOK {
			t.Fatalf("expected OK for %s, got %s (%s)", e.Path, e.Status, e.Reason)
		}
	}

	// 2. LFH CRC != CD CRC -> detects mismatch, repairs both in 1 Undo step, re-inspects cleanly
	badLFH := uint32(0x11223344)
	badCD := uint32(0x55667788)
	mismatchRaw := buildCustomZIP([]zipBuildEntry{
		{name: "sync.bin", payload: []byte("synchronized crc check"), method: 0, lfhCRCOvr: &badLFH, cdCRCOvr: &badCD},
	}, false, 0)

	buf := buffer.New(mismatchRaw, "")
	repBad := Inspect(buf, int64(buf.Len()))
	if len(repBad.Entries) != 1 || repBad.Entries[0].Status != StatusMismatch || len(repBad.Entries[0].Targets) != 2 {
		t.Fatalf("expected 1 mismatch with 2 targets (LFH+CD), got %+v", repBad.Entries)
	}

	if _, err := ApplyRepairs(buf, repBad.Entries, []bool{true}); err != nil {
		t.Fatalf("ApplyRepairs failed: %v", err)
	}
	repFixed := Inspect(buf, int64(buf.Len()))
	if repFixed.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after repair, got %+v", repFixed.Entries[0])
	}

	// Single Undo reverts BOTH LFH & CD CRCs
	if _, _, ok := buf.Undo(); !ok {
		t.Fatalf("Undo failed")
	}
	repUndone := Inspect(buf, int64(buf.Len()))
	if repUndone.Entries[0].Status != StatusMismatch || len(repUndone.Entries[0].Targets) != 2 {
		t.Fatalf("expected both LFH & CD reverted on single Undo, got %+v", repUndone.Entries[0])
	}

	// Single Redo restores BOTH
	if _, _, ok := buf.Redo(); !ok {
		t.Fatalf("Redo failed")
	}
	if repRedone := Inspect(buf, int64(buf.Len())); repRedone.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after Redo, got %+v", repRedone.Entries[0])
	}
}

func TestZIPDataDescriptorSignedUnsignedAndZIP64(t *testing.T) {
	badCRC := uint32(0xDEADCAFE)

	// 1. Bit 3 Data Descriptor WITH signature (PK\x07\x08) + Deflate
	ddSigned := buildCustomZIP([]zipBuildEntry{
		{name: "dd_signed.txt", payload: []byte("data descriptor signed deflate"), method: 8, useDD: true, ddWithSig: true, ddCRCOvr: &badCRC, cdCRCOvr: &badCRC},
	}, false, 0)
	buf1 := buffer.New(ddSigned, "")
	r1 := Inspect(buf1, int64(buf1.Len()))
	if len(r1.Entries) != 1 || r1.Entries[0].Status != StatusMismatch || !r1.Entries[0].CanRepair || len(r1.Entries[0].Targets) != 2 {
		t.Fatalf("expected signed DD + CD repairable mismatch, got %+v", r1.Entries)
	}
	if _, err := ApplyRepairs(buf1, r1.Entries, []bool{true}); err != nil {
		t.Fatalf("repair signed DD failed: %v", err)
	}
	if r1After := Inspect(buf1, int64(buf1.Len())); r1After.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after signed DD repair, got %+v", r1After.Entries[0])
	}

	// 2. Bit 3 Data Descriptor WITHOUT signature (12B) + Store
	ddUnsigned := buildCustomZIP([]zipBuildEntry{
		{name: "dd_unsigned.txt", payload: []byte("data descriptor unsigned store"), method: 0, useDD: true, ddWithSig: false, ddCRCOvr: &badCRC, cdCRCOvr: &badCRC},
	}, false, 0)
	buf2 := buffer.New(ddUnsigned, "")
	r2 := Inspect(buf2, int64(buf2.Len()))
	if len(r2.Entries) != 1 || r2.Entries[0].Status != StatusMismatch || !r2.Entries[0].CanRepair || len(r2.Entries[0].Targets) != 2 {
		t.Fatalf("expected unsigned DD + CD repairable mismatch, got %+v", r2.Entries)
	}
	if _, err := ApplyRepairs(buf2, r2.Entries, []bool{true}); err != nil {
		t.Fatalf("repair unsigned DD failed: %v", err)
	}
	if r2After := Inspect(buf2, int64(buf2.Len())); r2After.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after unsigned DD repair, got %+v", r2After.Entries[0])
	}

	// 3. ZIP64 EOCD + ZIP64 Extra Field + ZIP64 Data Descriptor (24B signed)
	z64 := buildCustomZIP([]zipBuildEntry{
		{name: "big64.bin", payload: []byte("zip64 metadata and zip64 data descriptor test"), method: 8, useDD: true, ddWithSig: true, useZIP64: true, ddCRCOvr: &badCRC, cdCRCOvr: &badCRC},
	}, true, 0)
	buf3 := buffer.New(z64, "")
	r3 := Inspect(buf3, int64(buf3.Len()))
	if r3.Format != "ZIP64" || len(r3.Entries) != 1 || r3.Entries[0].Status != StatusMismatch || !r3.Entries[0].CanRepair {
		t.Fatalf("expected repairable ZIP64 mismatch, got %+v", r3)
	}
	if _, err := ApplyRepairs(buf3, r3.Entries, []bool{true}); err != nil {
		t.Fatalf("repair ZIP64 failed: %v", err)
	}
	if r3After := Inspect(buf3, int64(buf3.Len())); r3After.Entries[0].Status != StatusOK {
		t.Fatalf("expected OK after ZIP64 repair, got %+v", r3After.Entries[0])
	}
}

func TestZIPUnsafeAndMalformedGuards(t *testing.T) {
	// 1. Split / Multi-disk ZIP blocked
	splitZip := buildCustomZIP([]zipBuildEntry{
		{name: "part.bin", payload: []byte("part1"), method: 0},
	}, false, 1)
	rSplit := Inspect(bytes.NewReader(splitZip), int64(len(splitZip)))
	if len(rSplit.Entries) != 1 || rSplit.Entries[0].Status != StatusUnsupported || rSplit.Entries[0].CanRepair {
		t.Fatalf("expected split ZIP to be blocked, got %+v", rSplit)
	}

	// 2. Duplicate filenames blocked
	dupZip := buildCustomZIP([]zipBuildEntry{
		{name: "dup.txt", payload: []byte("one"), method: 0},
		{name: "./dup.txt", payload: []byte("two"), method: 0},
	}, false, 0)
	rDup := Inspect(bytes.NewReader(dupZip), int64(len(dupZip)))
	if len(rDup.Entries) != 2 || rDup.Entries[0].CanRepair || rDup.Entries[1].CanRepair || rDup.Entries[0].Status != StatusUnsupported {
		t.Fatalf("expected duplicate filenames to be blocked, got %+v", rDup.Entries)
	}

	// 3. Truncated EOCD blocked
	trunc := buildCustomZIP([]zipBuildEntry{{name: "a.txt", payload: []byte("abc"), method: 0}}, false, 0)
	trunc = trunc[:len(trunc)-10]
	rTrunc := Inspect(bytes.NewReader(trunc), int64(len(trunc)))
	if len(rTrunc.Entries) != 1 || rTrunc.Entries[0].Status != StatusError || rTrunc.Entries[0].CanRepair {
		t.Fatalf("expected truncated EOCD to return ERROR, got %+v", rTrunc)
	}

	// 4. Mismatched CD vs LFH filename blocked
	badDir := buildCustomZIP([]zipBuildEntry{
		{name: "local.txt", cdNameOvr: "central.txt", payload: []byte("mismatch"), method: 0},
	}, false, 0)
	rBadDir := Inspect(bytes.NewReader(badDir), int64(len(badDir)))
	if len(rBadDir.Entries) != 1 || rBadDir.Entries[0].Status != StatusError || rBadDir.Entries[0].CanRepair {
		t.Fatalf("expected mismatched LFH/CD directory to return ERROR, got %+v", rBadDir)
	}
}

func TestZIPConfiguredLimitsAndSnapshotImmutability(t *testing.T) {
	// 1. Output size limit enforcement (2 MiB payload blocked when limit is 1 MiB, allowed at 4 MiB)
	twoMiB := make([]byte, 2*1024*1024)
	var x uint32 = 0x12345678
	for i := range twoMiB {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		twoMiB[i] = byte(x)
	}
	zBig := buildCustomZIP([]zipBuildEntry{
		{name: "big.bin", payload: twoMiB, method: 8},
	}, false, 0)

	opts1MiB, err := ValidateZIPLimits(1, 100)
	if err != nil {
		t.Fatalf("ValidateZIPLimits(1, 100) failed: %v", err)
	}
	repBlocked := InspectWithOptions(bytes.NewReader(zBig), int64(len(zBig)), opts1MiB)
	if len(repBlocked.Entries) != 1 || repBlocked.Entries[0].Status != StatusUnsupported || repBlocked.Entries[0].CanRepair {
		t.Fatalf("expected 2 MiB entry blocked under 1 MiB limit, got %+v", repBlocked.Entries)
	}
	if !bytes.Contains([]byte(repBlocked.Entries[0].Reason), []byte("최대 출력 크기 1 MiB 초과")) {
		t.Fatalf("expected explicit MiB limit reason, got %q", repBlocked.Entries[0].Reason)
	}

	opts4MiB, _ := ValidateZIPLimits(4, 100)
	repAllowed := InspectWithOptions(bytes.NewReader(zBig), int64(len(zBig)), opts4MiB)
	if len(repAllowed.Entries) != 1 || repAllowed.Entries[0].Status != StatusOK {
		t.Fatalf("expected 2 MiB entry OK under 4 MiB limit, got %+v", repAllowed.Entries)
	}

	// 2. Compression ratio limit enforcement (64 KiB zeros compresses to ~70 B -> ratio ~900:1)
	zeros := make([]byte, 64*1024)
	zBomb := buildCustomZIP([]zipBuildEntry{
		{name: "zeros.bin", payload: zeros, method: 8},
	}, false, 0)

	optsRatio20, _ := ValidateZIPLimits(32, 20)
	repRatio := InspectWithOptions(bytes.NewReader(zBomb), int64(len(zBomb)), optsRatio20)
	if len(repRatio.Entries) != 1 || repRatio.Entries[0].Status != StatusUnsupported || repRatio.Entries[0].CanRepair {
		t.Fatalf("expected high-ratio entry blocked under 20:1, got %+v", repRatio.Entries)
	}
	if !bytes.Contains([]byte(repRatio.Entries[0].Reason), []byte("압축비 20:1 초과")) {
		t.Fatalf("expected explicit ratio limit reason, got %q", repRatio.Entries[0].Reason)
	}

	// 3. Unsupported compression methods (BZip2=12, LZMA=14, Zstd=93) remain strictly blocked
	for _, m := range []uint16{12, 14, 93} {
		zM := buildCustomZIP([]zipBuildEntry{{name: "m.bin", payload: []byte("abc"), method: m}}, false, 0)
		rm := Inspect(bytes.NewReader(zM), int64(len(zM)))
		if len(rm.Entries) != 1 || rm.Entries[0].Status != StatusUnsupported || rm.Entries[0].CanRepair {
			t.Fatalf("expected method %d blocked as UNSUPPORTED, got %+v", m, rm.Entries)
		}
	}
}
