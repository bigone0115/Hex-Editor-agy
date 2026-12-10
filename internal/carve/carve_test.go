package carve

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hex_editor_agy/internal/analyzer"
)

func makeTestPNG() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	addChunk := func(typ string, data []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(data)))
		buf.Write(l[:])
		buf.WriteString(typ)
		buf.Write(data)
		h := crc32.NewIEEE()
		_, _ = h.Write([]byte(typ))
		_, _ = h.Write(data)
		buf.Write(h.Sum(nil))
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], 4)
	binary.BigEndian.PutUint32(ihdr[4:8], 4)
	ihdr[8] = 8
	addChunk("IHDR", ihdr)
	addChunk("IEND", nil)
	return buf.Bytes()
}

func makeTestJPEG() []byte {
	// Minimal SOI + APP0 + SOS + entropy + EOI
	return []byte{
		0xFF, 0xD8,
		0xFF, 0xE0, 0x00, 0x08, 'J', 'F', 'I', 'F', 0x00, 0x01,
		0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00,
		0x12, 0x34, 0xFF, 0x00, 0x56,
		0xFF, 0xD9,
	}
}

func makeTestBMP() []byte {
	b := make([]byte, 64)
	b[0], b[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(b[2:6], 64)
	binary.LittleEndian.PutUint32(b[10:14], 54)
	binary.LittleEndian.PutUint32(b[14:18], 40)
	binary.LittleEndian.PutUint32(b[18:22], 2)
	binary.LittleEndian.PutUint32(b[22:26], 2)
	binary.LittleEndian.PutUint16(b[26:28], 1)
	binary.LittleEndian.PutUint16(b[28:30], 24)
	return b
}

func makeTestSquashFS() []byte {
	sb := make([]byte, 128)
	copy(sb[0:4], []byte("hsqs"))
	binary.LittleEndian.PutUint32(sb[12:16], 131072) // block_size = 128KB
	binary.LittleEndian.PutUint16(sb[28:30], 4)      // s_major = 4
	binary.LittleEndian.PutUint16(sb[30:32], 0)      // s_minor = 0
	binary.LittleEndian.PutUint64(sb[40:48], 128)    // bytes_used = 128
	return sb
}

func makeTestZIP(entries map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, _ := zw.Create(name)
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func makeTestGzip(payload []byte) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(payload)
	_ = gw.Close()
	return buf.Bytes()
}

func makeTestZlib(payload []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	return buf.Bytes()
}

func TestCarveConcatenatedSyntheticFirmware(t *testing.T) {
	var fw bytes.Buffer
	// 1. Header padding
	fw.Write(bytes.Repeat([]byte{0x00}, 32))
	pngOff := int64(fw.Len())
	pngRaw := makeTestPNG()
	fw.Write(pngRaw)

	fw.Write(bytes.Repeat([]byte{0xAA}, 16))
	jpgOff := int64(fw.Len())
	jpgRaw := makeTestJPEG()
	fw.Write(jpgRaw)

	fw.Write(bytes.Repeat([]byte{0x00}, 16))
	bmpOff := int64(fw.Len())
	bmpRaw := makeTestBMP()
	fw.Write(bmpRaw)

	fw.Write(bytes.Repeat([]byte{0x00}, 16))
	sqOff := int64(fw.Len())
	sqRaw := makeTestSquashFS()
	fw.Write(sqRaw)

	fw.Write(bytes.Repeat([]byte{0x00}, 16))
	zlOff := int64(fw.Len())
	zlRaw := makeTestZlib([]byte("AGY-HEX embedded zlib payload"))
	fw.Write(zlRaw)

	fw.Write(bytes.Repeat([]byte{0x00}, 16))
	sevenZOff := int64(fw.Len())
	fw.Write([]byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0x11, 0x22})

	data := fw.Bytes()
	rep := Scan(bytes.NewReader(data), int64(len(data)), DefaultOptions())

	found := map[string]Result{}
	for _, r := range rep.Results {
		found[r.Format] = r
	}

	if r, ok := found["PNG"]; !ok || r.Offset != pngOff || r.Length != int64(len(pngRaw)) || !r.LengthConfirmed {
		t.Fatalf("PNG mismatch: %+v (want off=%d len=%d)", r, pngOff, len(pngRaw))
	}
	if r, ok := found["JPEG"]; !ok || r.Offset != jpgOff || r.Length != int64(len(jpgRaw)) || !r.LengthConfirmed {
		t.Fatalf("JPEG mismatch: %+v (want off=%d len=%d)", r, jpgOff, len(jpgRaw))
	}
	if r, ok := found["BMP"]; !ok || r.Offset != bmpOff || r.Length != int64(len(bmpRaw)) || !r.LengthConfirmed {
		t.Fatalf("BMP mismatch: %+v (want off=%d len=%d)", r, bmpOff, len(bmpRaw))
	}
	if r, ok := found["SQUASHFS"]; !ok || r.Offset != sqOff || r.Length != int64(len(sqRaw)) || !r.LengthConfirmed {
		t.Fatalf("SquashFS mismatch: %+v (want off=%d len=%d)", r, sqOff, len(sqRaw))
	}
	if r, ok := found["ZLIB"]; !ok || r.Offset != zlOff || r.Length != int64(len(zlRaw)) || !r.LengthConfirmed {
		t.Fatalf("ZLIB mismatch: %+v (want off=%d len=%d)", r, zlOff, len(zlRaw))
	}
	if r, ok := found["7Z"]; !ok || r.Offset != sevenZOff || r.LengthConfirmed || r.Length != 10 {
		t.Fatalf("7Z unconfirmed mismatch: %+v", r)
	}

	// Verify ExtractAllToDir writes atomically
	outDir := filepath.Join(t.TempDir(), "carved")
	cnt, err := ExtractAllToDir(bytes.NewReader(data), int64(len(data)), rep, outDir, DefaultOptions())
	if err != nil || cnt < 6 {
		t.Fatalf("ExtractAllToDir failed: cnt=%d err=%v", cnt, err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != cnt {
		t.Fatalf("expected %d extracted files, got %d (err=%v)", cnt, len(entries), err)
	}
}

func TestCarveNestedZipInGzipAndExtractItem(t *testing.T) {
	innerPNG := makeTestPNG()
	innerZIP := makeTestZIP(map[string][]byte{
		"logo.png": innerPNG,
	})
	outerGzip := makeTestGzip(innerZIP)

	var blob bytes.Buffer
	blob.Write(bytes.Repeat([]byte{0x00}, 64))
	blob.Write(outerGzip)
	data := blob.Bytes()

	opts := DefaultOptions()
	rep := Scan(bytes.NewReader(data), int64(len(data)), opts)
	flat := FlattenResults(rep.Results)

	var foundGzip, foundZIP, foundZipEntry, foundInnerPNG *Result
	for i := range flat {
		it := &flat[i]
		switch {
		case it.Format == "GZIP" && it.Depth == 0:
			foundGzip = it
		case it.Format == "ZIP" && it.Depth == 1:
			foundZIP = it
		case it.Format == "ZIP_ENTRY" && it.Depth == 2:
			foundZipEntry = it
		case it.Format == "PNG" && it.Depth == 3:
			foundInnerPNG = it
		}
	}
	if foundGzip == nil || foundZIP == nil || foundZipEntry == nil || foundInnerPNG == nil {
		t.Fatalf("expected full recursive chain GZIP->ZIP->ZIP_ENTRY->PNG, got %+v", flat)
	}

	extracted, err := ExtractItem(bytes.NewReader(data), int64(len(data)), *foundInnerPNG, opts)
	if err != nil || !bytes.Equal(extracted, innerPNG) {
		t.Fatalf("ExtractItem nested PNG mismatch: len=%d err=%v", len(extracted), err)
	}
}

func TestCarveTruncatedAndZipBombSafety(t *testing.T) {
	// 1. Truncated PNG followed by valid BMP -> PNG length bounded to BMP offset
	truncPNG := makeTestPNG()[:20]
	bmp := makeTestBMP()
	combined := append(append([]byte(nil), truncPNG...), bmp...)
	rep := Scan(bytes.NewReader(combined), int64(len(combined)), DefaultOptions())
	if len(rep.Results) < 2 {
		t.Fatalf("expected 2 results (trunc PNG + BMP), got %+v", rep.Results)
	}
	if rep.Results[0].Format != "PNG" || rep.Results[0].LengthConfirmed || rep.Results[0].Length != int64(len(truncPNG)) {
		t.Fatalf("expected truncated PNG bounded to %d, got %+v", len(truncPNG), rep.Results[0])
	}

	// 2. Zip bomb (2 MiB of zeros compressed to ~2 KB -> ratio ~1000:1 > 50:1 limit)
	zeros := make([]byte, 2*1024*1024)
	bomb := makeTestZIP(map[string][]byte{"bomb.bin": zeros})
	opts := DefaultOptions()
	opts.MaxDecompBytes = 1 * 1024 * 1024
	opts.MaxCompRatio = 50
	bombRep := Scan(bytes.NewReader(bomb), int64(len(bomb)), opts)
	if len(bombRep.Warnings) == 0 {
		t.Fatalf("expected zip-bomb warning when ratio/size exceeds limits")
	}
	if bombRep.TotalExtracted > opts.MaxDecompBytes {
		t.Fatalf("zip-bomb extracted %d > cap %d", bombRep.TotalExtracted, opts.MaxDecompBytes)
	}
}

func TestDetectHighEntropySpans(t *testing.T) {
	// Low entropy (4KB zeros) + High entropy (8KB LCG pseudo-random) + Low entropy (4KB zeros)
	buf := make([]byte, 16*1024)
	var seed uint32 = 0x12345678
	for i := 4096; i < 12288; i++ {
		seed = 1664525*seed + 1013904223
		buf[i] = byte(seed >> 16)
	}
	spans := DetectHighEntropySpans(bytes.NewReader(buf), int64(len(buf)), DefaultOptions())
	if len(spans) != 1 {
		t.Fatalf("expected 1 high-entropy span, got %+v", spans)
	}
	if spans[0].Offset != 4096 || spans[0].Length != 8192 || spans[0].Entropy <= 7.5 {
		t.Fatalf("unexpected high-entropy span: %+v", spans[0])
	}
}

func TestPhase6CarveFixes(t *testing.T) {
	// 1. No silent 4096-candidate truncation: >5000 fake MZ bytes before a real PNG must still carve the PNG.
	t.Run("SinglePassNoSilent4096Truncation", func(t *testing.T) {
		var blob bytes.Buffer
		for i := 0; i < 5000; i++ {
			blob.Write([]byte{'M', 'Z', 0xFF, 0xFF})
		}
		pngOff := int64(blob.Len())
		pngRaw := makeTestPNG()
		blob.Write(pngRaw)
		data := blob.Bytes()

		rep := Scan(bytes.NewReader(data), int64(len(data)), DefaultOptions())
		foundPNG := false
		for _, r := range rep.Results {
			if r.Format == "PNG" && r.Offset == pngOff && r.Length == int64(len(pngRaw)) && r.LengthConfirmed {
				foundPNG = true
			}
		}
		if !foundPNG {
			t.Fatalf("expected PNG at 0x%X after 5000 bogus MZ headers to be carved, got %d results (warnings=%v)", pngOff, len(rep.Results), rep.Warnings)
		}
	})

	// 2. ZIP bomb cumulative budget deduction & GZIP high-ratio single-pass (no double decompression)
	t.Run("BombDefensesAndNoDoubleDecomp", func(t *testing.T) {
		// 2a. Multi-entry ZIP bomb: blocked entries must charge TotalExtracted so MaxTotalBytes caps total work.
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		zeros512K := make([]byte, 512*1024)
		for i := 0; i < 10; i++ {
			w, _ := zw.Create(string(rune('a'+i)) + ".bin")
			_, _ = w.Write(zeros512K)
		}
		_ = zw.Close()
		opts := DefaultOptions()
		opts.MaxDecompBytes = 1 * 1024 * 1024
		opts.MaxTotalBytes = 128 * 1024 // tight budget
		opts.MaxCompRatio = 50
		rep := Scan(bytes.NewReader(zbuf.Bytes()), int64(zbuf.Len()), opts)
		if rep.TotalExtracted == 0 {
			t.Fatalf("expected blocked ZIP bomb entries to deduct from TotalExtracted")
		}
		if rep.TotalExtracted > opts.MaxTotalBytes {
			t.Fatalf("TotalExtracted %d exceeded MaxTotalBytes %d", rep.TotalExtracted, opts.MaxTotalBytes)
		}

		// 2b. High-ratio GZIP (32 KiB zeros): must warn once and NOT double-decompress in recurseCompressed.
		gzBomb := makeTestGzip(make([]byte, 32*1024))
		gzOpts := DefaultOptions()
		gzOpts.MaxCompRatio = 50
		gzRep := Scan(bytes.NewReader(gzBomb), int64(len(gzBomb)), gzOpts)
		if len(gzRep.Warnings) != 1 {
			t.Fatalf("expected exactly 1 high-ratio GZIP warning (no duplicate recurse warning), got %d: %v", len(gzRep.Warnings), gzRep.Warnings)
		}
		if len(gzRep.Results) != 1 || len(gzRep.Results[0].Children) != 0 {
			t.Fatalf("expected high-ratio GZIP not to recurse, got %+v", gzRep.Results)
		}

		// 2c. Multi-MB GZIP bomb aborted early via countingReader ratio cutoff.
		bigGzBomb := makeTestGzip(make([]byte, 2*1024*1024))
		bigRep := Scan(bytes.NewReader(bigGzBomb), int64(len(bigGzBomb)), gzOpts)
		if len(bigRep.Warnings) == 0 {
			t.Fatalf("expected early ratio warning on 2 MiB GZIP bomb")
		}
	})

	// 3. determineZIPLength must NOT falsely terminate on a Stored inner empty ZIP (PK\x05\x06)
	t.Run("ZIPStoredEmptyZIPAndDuplicateNames", func(t *testing.T) {
		var emptyZIP bytes.Buffer
		ew := zip.NewWriter(&emptyZIP)
		_ = ew.Close()

		var outer bytes.Buffer
		ow := zip.NewWriter(&outer)
		// Store empty ZIP uncompressed (Store) so its raw PK\x05\x06 sits inside outer ZIP!
		hdr0 := &zip.FileHeader{Name: "empty.zip", Method: zip.Store}
		w0, _ := ow.CreateHeader(hdr0)
		_, _ = w0.Write(emptyZIP.Bytes())

		// Also test duplicate entry names!
		w1, _ := ow.Create("dup.bin")
		_, _ = w1.Write([]byte("FIRST_DUP_CONTENT"))
		w2, _ := ow.Create("dup.bin")
		_, _ = w2.Write([]byte("SECOND_DUP_CONTENT"))
		_ = ow.Close()

		raw := outer.Bytes()
		rep := Scan(bytes.NewReader(raw), int64(len(raw)), DefaultOptions())
		if len(rep.Results) != 1 || rep.Results[0].Format != "ZIP" || !rep.Results[0].LengthConfirmed || rep.Results[0].Length != int64(len(raw)) {
			t.Fatalf("outer ZIP mis-sized (likely false empty-ZIP EOCD match): got %+v, want len=%d", rep.Results, len(raw))
		}

		var dupNodes []Result
		for _, ch := range rep.Results[0].Children {
			if ch.Format == "ZIP_ENTRY" && strings.HasSuffix(ch.SourcePath, "dup.bin") {
				dupNodes = append(dupNodes, ch)
			}
		}
		if len(dupNodes) != 2 {
			t.Fatalf("expected 2 duplicate ZIP_ENTRY nodes, got %d", len(dupNodes))
		}
		b1, err1 := ExtractItem(bytes.NewReader(raw), int64(len(raw)), dupNodes[0], DefaultOptions())
		b2, err2 := ExtractItem(bytes.NewReader(raw), int64(len(raw)), dupNodes[1], DefaultOptions())
		if err1 != nil || err2 != nil || string(b1) != "FIRST_DUP_CONTENT" || string(b2) != "SECOND_DUP_CONTENT" {
			t.Fatalf("duplicate entry extraction mismatch: (%q, %v) / (%q, %v)", b1, err1, b2, err2)
		}
	})

	// 4. LZMA 4~32 KiB dictionary headers detected
	t.Run("LZMASmallDictionaries", func(t *testing.T) {
		for _, dictSz := range []uint32{4096, 8192, 16384, 32768} {
			hdr := make([]byte, 32)
			hdr[0] = 0x5D
			binary.LittleEndian.PutUint32(hdr[1:5], dictSz)
			binary.LittleEndian.PutUint64(hdr[5:13], 1024)
			rep := Scan(bytes.NewReader(hdr), int64(len(hdr)), DefaultOptions())
			if len(rep.Results) != 1 || rep.Results[0].Format != "LZMA" {
				t.Fatalf("expected LZMA with dict=%d to be detected, got %+v", dictSz, rep.Results)
			}
		}
	})

	// 5. Truncated PE & ELF sections must mark LengthConfirmed=false
	t.Run("TruncatedPEAndELFUnconfirmed", func(t *testing.T) {
		// Minimal PE32 with 1 section claiming rawPtr=0x200, rawSz=0x1000, but file ends at 0x300
		pe := make([]byte, 0x300)
		pe[0], pe[1] = 'M', 'Z'
		binary.LittleEndian.PutUint32(pe[60:64], 0x80)
		copy(pe[0x80:], []byte{'P', 'E', 0, 0})
		binary.LittleEndian.PutUint16(pe[0x80+6:0x80+8], 1)     // NumberOfSections
		binary.LittleEndian.PutUint16(pe[0x80+20:0x80+22], 224) // SizeOfOptionalHeader
		binary.LittleEndian.PutUint16(pe[0x80+24:0x80+26], 0x10B)
		secOff := 0x80 + 24 + 224
		copy(pe[secOff:], ".text")
		binary.LittleEndian.PutUint32(pe[secOff+16:secOff+20], 0x1000) // SizeOfRawData > EOF
		binary.LittleEndian.PutUint32(pe[secOff+20:secOff+24], 0x200)
		peRep := Scan(bytes.NewReader(pe), int64(len(pe)), DefaultOptions())
		if len(peRep.Results) != 1 || peRep.Results[0].Format != "PE" || peRep.Results[0].LengthConfirmed {
			t.Fatalf("expected truncated PE to have LengthConfirmed=false, got %+v", peRep.Results)
		}

		// Minimal ELF64 with 1 section claiming sOff=0x200, sSz=0x2000, but file ends at 0x300
		elf := make([]byte, 0x300)
		copy(elf[0:4], []byte{0x7F, 'E', 'L', 'F'})
		elf[4] = 2 // 64-bit
		elf[5] = 1 // LE
		binary.LittleEndian.PutUint64(elf[40:48], 0x100) // e_shoff
		binary.LittleEndian.PutUint16(elf[58:60], 64)    // e_shentsize
		binary.LittleEndian.PutUint16(elf[60:62], 1)     // e_shnum
		binary.LittleEndian.PutUint32(elf[0x100+4:0x100+8], 1)
		binary.LittleEndian.PutUint64(elf[0x100+24:0x100+32], 0x200)
		binary.LittleEndian.PutUint64(elf[0x100+32:0x100+40], 0x2000) // > EOF
		elfRep := Scan(bytes.NewReader(elf), int64(len(elf)), DefaultOptions())
		if len(elfRep.Results) != 1 || elfRep.Results[0].Format != "ELF" || elfRep.Results[0].LengthConfirmed {
			t.Fatalf("expected truncated ELF to have LengthConfirmed=false, got %+v", elfRep.Results)
		}
	})

	// 6. PDF non-greedy scan (stops before embedded PNG even if later %%EOF exists; supports incremental update)
	t.Run("PDFNonGreedyAndIncrementalUpdate", func(t *testing.T) {
		pdf1 := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
		pngRaw := makeTestPNG()
		tailJunk := []byte("\nsome text %%EOF\n")
		var blob bytes.Buffer
		blob.Write(pdf1)
		blob.Write(bytes.Repeat([]byte{0x00}, 64))
		pngOff := int64(blob.Len())
		blob.Write(pngRaw)
		blob.Write(tailJunk)

		rep := Scan(bytes.NewReader(blob.Bytes()), int64(blob.Len()), DefaultOptions())
		if len(rep.Results) < 2 {
			t.Fatalf("expected PDF + PNG carved separately, got %+v", rep.Results)
		}
		if rep.Results[0].Format != "PDF" || rep.Results[0].Length != int64(len(pdf1)) {
			t.Fatalf("PDF greedily swallowed trailing data: got len=%d, want %d", rep.Results[0].Length, len(pdf1))
		}
		if rep.Results[1].Format != "PNG" || rep.Results[1].Offset != pngOff {
			t.Fatalf("expected PNG at 0x%X, got %+v", pngOff, rep.Results[1])
		}

		// Incremental-update PDF must capture both revisions
		incPDF := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n2 0 obj\n<<>>\nendobj\n%%EOF\n")
		incRep := Scan(bytes.NewReader(incPDF), int64(len(incPDF)), DefaultOptions())
		if len(incRep.Results) != 1 || !incRep.Results[0].LengthConfirmed || incRep.Results[0].Length != int64(len(incPDF)) {
			t.Fatalf("incremental PDF length mismatch: got %+v, want %d", incRep.Results, len(incPDF))
		}
	})

	// 7. EVTX Dirty flag, BMP DIB validation, NaN EntropyThreshold, weighted entropy, extension sanitization
	t.Run("EVTXDirtyBMPDIBEntropyAndExtSanitize", func(t *testing.T) {
		// EVTX with Dirty bit (0x01 at offset 120) must NOT confirm stale numChunks
		evtx := make([]byte, 80*1024)
		copy(evtx[0:8], []byte("ElfFile\x00"))
		binary.LittleEndian.PutUint16(evtx[38:40], 3)
		binary.LittleEndian.PutUint16(evtx[40:42], 4096)
		binary.LittleEndian.PutUint16(evtx[42:44], 1)
		binary.LittleEndian.PutUint32(evtx[120:124], 1) // ELF_LOGFILE_HEADER_DIRTY
		evRep := Scan(bytes.NewReader(evtx), int64(len(evtx)), DefaultOptions())
		if len(evRep.Results) != 1 || evRep.Results[0].Format != "EVTX" || evRep.Results[0].LengthConfirmed {
			t.Fatalf("expected Dirty EVTX to have LengthConfirmed=false, got %+v", evRep.Results)
		}

		// BMP with invalid width=0 or bfOffBits < 14+dibSize must be rejected
		badBMP := makeTestBMP()
		binary.LittleEndian.PutUint32(badBMP[18:22], 0) // width=0
		if r := Scan(bytes.NewReader(badBMP), int64(len(badBMP)), DefaultOptions()); len(r.Results) != 0 {
			t.Fatalf("expected BMP with width=0 to be rejected, got %+v", r.Results)
		}
		badBMP2 := makeTestBMP()
		binary.LittleEndian.PutUint32(badBMP2[14:18], 124) // V5 DIB requires bfOffBits >= 138
		if r := Scan(bytes.NewReader(badBMP2), int64(len(badBMP2)), DefaultOptions()); len(r.Results) != 0 {
			t.Fatalf("expected BMP with bfOffBits < 14+dibSize to be rejected, got %+v", r.Results)
		}

		// NaN EntropyThreshold must be sanitized back to default
		nanOpts := DefaultOptions()
		nanOpts.EntropyThreshold = math.NaN()
		san := SanitizeOptions(nanOpts)
		if math.IsNaN(san.EntropyThreshold) || san.EntropyThreshold != DefaultEntropyThreshold {
			t.Fatalf("expected NaN EntropyThreshold sanitized to %v, got %v", DefaultEntropyThreshold, san.EntropyThreshold)
		}

		// Weighted entropy: 4 full 1024B windows (~7.79) + 1 trailing 256B window (exact 8.0 via 0x00..0xFF)
		buf := make([]byte, 4*1024+256)
		var seed uint32 = 0xCAFEBABE
		for i := 0; i < 4*1024; i++ {
			seed = 1664525*seed + 1013904223
			buf[i] = byte(seed >> 16)
		}
		for i := 0; i < 256; i++ {
			buf[4*1024+i] = byte(i) // exact entropy = 8.0 bits/byte
		}
		spans := DetectHighEntropySpans(bytes.NewReader(buf), int64(len(buf)), DefaultOptions())
		if len(spans) != 1 || spans[0].Length != int64(len(buf)) {
			t.Fatalf("expected 1 weighted entropy span of len %d, got %+v", len(buf), spans)
		}
		// Compute expected byte-weighted entropy vs unweighted to verify weighting
		eFull := 0.0
		for w := 0; w < 4; w++ {
			eFull += analyzer.ShannonEntropy(buf[w*1024 : (w+1)*1024])
		}
		wantWeighted := (eFull*1024 + 8.0*256) / float64(len(buf))
		if math.Abs(spans[0].Entropy-wantWeighted) > 1e-6 {
			t.Fatalf("expected byte-weighted entropy %.6f, got %.6f", wantWeighted, spans[0].Entropy)
		}

		// Extension sanitization
		for _, badExt := range []string{"", ".", "..", ".a/b", ".txt ", ".a\x00b", ".veryLongExtensionName"} {
			if got := sanitizeExtension(badExt); got != ".bin" {
				t.Fatalf("sanitizeExtension(%q) = %q, want .bin", badExt, got)
			}
		}
		if got := sanitizeExtension(".png"); got != ".png" {
			t.Fatalf("sanitizeExtension(.png) = %q, want .png", got)
		}
	})
}
