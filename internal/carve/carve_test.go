package carve

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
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
