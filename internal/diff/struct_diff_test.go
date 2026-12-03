package diff

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"hex_editor_agy/internal/buffer"
)

type testPESec struct {
	name    string
	vsize   uint32
	vaddr   uint32
	rawSize uint32
	rawPtr  uint32
	chars   uint32
}

func buildTestPEForDiff(size int, sizeOfImage, checkSum uint32, secs []testPESec) []byte {
	if size < 1024 {
		size = 1024
	}
	raw := make([]byte, size)
	copy(raw[0:2], []byte("MZ"))
	lfanew := 0x80
	binary.LittleEndian.PutUint32(raw[60:64], uint32(lfanew))
	copy(raw[lfanew:lfanew+4], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(raw[lfanew+4:lfanew+6], 0x8664)
	binary.LittleEndian.PutUint16(raw[lfanew+6:lfanew+8], uint16(len(secs)))
	binary.LittleEndian.PutUint16(raw[lfanew+20:lfanew+22], 0x00F0)
	optOff := lfanew + 24
	binary.LittleEndian.PutUint16(raw[optOff:optOff+2], 0x020B)
	binary.LittleEndian.PutUint32(raw[optOff+16:optOff+20], 0x1000)
	binary.LittleEndian.PutUint32(raw[optOff+56:optOff+60], sizeOfImage)
	binary.LittleEndian.PutUint32(raw[optOff+64:optOff+68], checkSum)

	secOff := optOff + 0x00F0
	for i, s := range secs {
		so := secOff + i*40
		copy(raw[so:so+8], []byte(s.name))
		binary.LittleEndian.PutUint32(raw[so+8:so+12], s.vsize)
		binary.LittleEndian.PutUint32(raw[so+12:so+16], s.vaddr)
		binary.LittleEndian.PutUint32(raw[so+16:so+20], s.rawSize)
		binary.LittleEndian.PutUint32(raw[so+20:so+24], s.rawPtr)
		binary.LittleEndian.PutUint32(raw[so+36:so+40], s.chars)
	}
	return raw
}

func buildTestPNGForDiff(chunks [][2]string) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	for _, ch := range chunks {
		cType := []byte(ch[0])
		cData := []byte(ch[1])
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(cData)))
		out.Write(lb[:])
		out.Write(cType)
		out.Write(cData)
		h := crc32.NewIEEE()
		h.Write(cType)
		h.Write(cData)
		out.Write(h.Sum(nil))
	}
	return out.Bytes()
}

func makeIHDR(w, h uint32) string {
	b := make([]byte, 13)
	binary.BigEndian.PutUint32(b[0:4], w)
	binary.BigEndian.PutUint32(b[4:8], h)
	b[8] = 8
	b[9] = 6
	return string(b)
}

func TestStructDiffIdenticalAndPaddingOnlyDiff(t *testing.T) {
	secs := []testPESec{{".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020}}
	pe1 := buildTestPEForDiff(1024, 0x4000, 0x12345678, secs)
	pe2 := append([]byte(nil), pe1...)

	// 1. Identical PE -> 0 structure diffs
	resSame := CompareStructures(bytes.NewReader(pe1), int64(len(pe1)), bytes.NewReader(pe2), int64(len(pe2)))
	if !resSame.Supported || resSame.Fallback || len(resSame.Entries) != 0 {
		t.Fatalf("expected 0 struct diffs for identical PE, got %+v", resSame)
	}

	// 2. Same PE structure, only raw padding byte at 0x3F0 changed -> 0 struct diffs, raw byte diff > 0
	pe2[0x3F0] = 0xAA
	resPad := CompareStructures(bytes.NewReader(pe1), int64(len(pe1)), bytes.NewReader(pe2), int64(len(pe2)))
	if !resPad.Supported || len(resPad.Entries) != 0 {
		t.Fatalf("expected 0 struct diffs when only padding differs, got %+v", resPad.Entries)
	}
	rawDiffs := Compare(pe1, pe2, 100)
	if len(rawDiffs) == 0 {
		t.Fatalf("expected raw byte diff to detect padding difference")
	}
}

func TestStructDiffPEChangesAndSectionNameMatching(t *testing.T) {
	pe1 := buildTestPEForDiff(1024, 0x4000, 0x11111111, []testPESec{
		{".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020},
		{".rdata", 0x80, 0x2000, 0x100, 0x400, 0x40000040},
	})
	pe2 := buildTestPEForDiff(1024, 0x5000, 0x22222222, []testPESec{
		{".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020},
		{".data", 0x80, 0x2000, 0x100, 0x400, 0xC0000040}, // renamed/replaced section
	})

	res := CompareStructures(bytes.NewReader(pe1), int64(len(pe1)), bytes.NewReader(pe2), int64(len(pe2)))
	if !res.Supported || res.Fallback {
		t.Fatalf("expected supported PE struct diff, got %+v", res)
	}

	seen := make(map[string]ChangeKind)
	for _, e := range res.Entries {
		seen[e.Path] = e.Kind
	}
	if seen["PE.OptionalHeader.SizeOfImage"] != ChangeValueChanged {
		t.Fatalf("expected SizeOfImage VALUE_CHANGED, got %+v", seen)
	}
	if seen["PE.OptionalHeader.CheckSum"] != ChangeValueChanged {
		t.Fatalf("expected CheckSum VALUE_CHANGED, got %+v", seen)
	}
	if seen["PE.Section[.rdata].Header"] != ChangeRemoved {
		t.Fatalf("expected .rdata REMOVED, got %+v", seen)
	}
	if seen["PE.Section[.data].Header"] != ChangeAdded {
		t.Fatalf("expected .data ADDED, got %+v", seen)
	}

	// Verify reverse offset -> path mapping
	csumOff := int64(0x80 + 24 + 64)
	if gotPath := FindPathAtOffset(res.LeftNodes, csumOff); gotPath != "PE.OptionalHeader.CheckSum" {
		t.Fatalf("FindPathAtOffset(0x%X) = %q, want PE.OptionalHeader.CheckSum", csumOff, gotPath)
	}
}

func TestStructDiffPNGIHDRChunkInsertAndCRC(t *testing.T) {
	p1 := buildTestPNGForDiff([][2]string{
		{"IHDR", makeIHDR(64, 64)},
		{"IDAT", "PIXELDATA"},
		{"IEND", ""},
	})
	p2 := buildTestPNGForDiff([][2]string{
		{"IHDR", makeIHDR(128, 64)}, // Width changed
		{"tEXt", "Comment\x00New"},  // Inserted chunk before IDAT
		{"IDAT", "PIXELDATA"},       // Same content, shifted offset -> MOVED!
		{"IEND", ""},                // Shifted offset -> MOVED!
	})

	res := CompareStructures(bytes.NewReader(p1), int64(len(p1)), bytes.NewReader(p2), int64(len(p2)))
	if !res.Supported || res.Format != "PNG" {
		t.Fatalf("expected PNG struct diff, got %+v", res)
	}

	var foundWidth, foundTextAdded, foundIDATMoved bool
	for _, e := range res.Entries {
		if e.Path == "PNG.IHDR.Width" && e.Kind == ChangeValueChanged {
			foundWidth = true
			if e.LeftOffset != 16 || e.RightOffset != 16 || e.LeftLength != 4 {
				t.Fatalf("unexpected IHDR.Width byte range: %+v", e)
			}
		}
		if e.Kind == ChangeAdded && e.RightLength == int64(len("Comment\x00New")) {
			foundTextAdded = true
		}
		if e.Kind == ChangeMoved && e.LeftLength == int64(len("PIXELDATA")) {
			foundIDATMoved = true
		}
	}
	if !foundWidth || !foundTextAdded || !foundIDATMoved {
		t.Fatalf("expected width change=%v, tEXt added=%v, IDAT moved=%v; entries=%+v", foundWidth, foundTextAdded, foundIDATMoved, res.Entries)
	}
}

func TestStructDiffFallbackOnMismatchOrTruncated(t *testing.T) {
	pe := buildTestPEForDiff(512, 0x1000, 0, nil)
	png := buildTestPNGForDiff([][2]string{{"IHDR", makeIHDR(8, 8)}, {"IEND", ""}})

	// Different formats -> safe fallback
	resDiffFmt := CompareStructures(bytes.NewReader(pe), int64(len(pe)), bytes.NewReader(png), int64(len(png)))
	if !resDiffFmt.Fallback || resDiffFmt.Supported {
		t.Fatalf("expected fallback for PE vs PNG, got %+v", resDiffFmt)
	}

	// Truncated PE -> safe fallback without panic
	trunc := []byte("MZ\x00\x01\x02")
	resTrunc := CompareStructures(bytes.NewReader(trunc), int64(len(trunc)), bytes.NewReader(trunc), int64(len(trunc)))
	if !resTrunc.Fallback {
		t.Fatalf("expected fallback for truncated PE, got %+v", resTrunc)
	}
}

func TestStructDiffLargePieceTableAndManyChunksZeroMaterialization(t *testing.T) {
	// 1. 8MB+ Piece Table PE comparison must NOT materialize full buffer
	const bigSize = 8*1024*1024 + 4096
	peA := buildTestPEForDiff(bigSize, 0x4000, 0x100, []testPESec{{".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020}})
	peB := buildTestPEForDiff(bigSize, 0x8000, 0x200, []testPESec{{".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020}})
	bufA := buffer.NewPieceTableBuffer(peA, "")
	bufB := buffer.NewPieceTableBuffer(peB, "")

	res := CompareStructures(bufA, int64(bufA.Len()), bufB, int64(bufB.Len()))
	if !res.Supported || len(res.Entries) < 2 {
		t.Fatalf("expected PE diffs on large buffers, got %+v", res)
	}
	if bufA.MaterializeCount() != 0 || bufB.MaterializeCount() != 0 {
		t.Fatalf("expected 0 materializations on 8MB+ Piece Table StructDiff, got A=%d B=%d", bufA.MaterializeCount(), bufB.MaterializeCount())
	}

	// 2. Many repeated PNG chunks (250 chunks)
	chunks := make([][2]string, 0, 252)
	chunks = append(chunks, [2]string{"IHDR", makeIHDR(10, 10)})
	for i := 0; i < 250; i++ {
		chunks = append(chunks, [2]string{"IDAT", "0123456789ABCDEF"})
	}
	chunks = append(chunks, [2]string{"IEND", ""})
	p1 := buildTestPNGForDiff(chunks)
	chunks[125][1] = "0123456789ABCDXX"
	p2 := buildTestPNGForDiff(chunks)

	resMany := CompareStructures(bytes.NewReader(p1), int64(len(p1)), bytes.NewReader(p2), int64(len(p2)))
	if !resMany.Supported || len(resMany.Entries) != 2 { // 1 Data diff + 1 CRC diff for chunk 125
		t.Fatalf("expected exactly 2 diffs (Data+CRC) for single modified chunk among 250, got %d: %+v", len(resMany.Entries), resMany.Entries)
	}
}
