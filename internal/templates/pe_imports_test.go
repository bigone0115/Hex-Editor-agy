package templates

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildSyntheticPEWithImports builds a valid minimal PE32+ binary containing a Rich Header,
// standard ILT/IAT imports (named + ordinal), and delay-load imports.
func buildSyntheticPEWithImports() []byte {
	buf := make([]byte, 0x1400)
	buf[0], buf[1] = 'M', 'Z'

	// Rich Header at 0x80..0xA0 with XOR key 0x11223344
	const xorKey uint32 = 0x11223344
	putRich := func(off int, v uint32) {
		binary.LittleEndian.PutUint32(buf[off:off+4], v^xorKey)
	}
	putRich(0x80, 0x536E6144) // "DanS"
	putRich(0x84, 0)
	putRich(0x88, 0)
	putRich(0x8C, 0)
	putRich(0x90, (0x0104<<16)|31000) // ProdID=0x0104, Build=31000
	putRich(0x94, 5)                  // Count=5
	copy(buf[0x98:0x9C], []byte("Rich"))
	binary.LittleEndian.PutUint32(buf[0x9C:0xA0], xorKey)

	// e_lfanew = 0xC0
	const lfanew = 0xC0
	binary.LittleEndian.PutUint32(buf[60:64], lfanew)
	copy(buf[lfanew:lfanew+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[lfanew+4:lfanew+6], 0x8664)
	binary.LittleEndian.PutUint16(buf[lfanew+6:lfanew+8], 1)     // 1 section
	binary.LittleEndian.PutUint32(buf[lfanew+8:lfanew+12], 1700000000)
	binary.LittleEndian.PutUint16(buf[lfanew+20:lfanew+22], 0xF0) // OptionalHeader size

	opt := lfanew + 24
	binary.LittleEndian.PutUint16(buf[opt:opt+2], 0x20B) // PE32+
	binary.LittleEndian.PutUint32(buf[opt+16:opt+20], 0x1000)
	binary.LittleEndian.PutUint64(buf[opt+24:opt+32], 0x140000000)
	binary.LittleEndian.PutUint32(buf[opt+108:opt+112], 16) // NumberOfRvaAndSizes

	// DataDirectory[1] = Import Directory at RVA 0x1000
	binary.LittleEndian.PutUint32(buf[opt+112+8:opt+112+12], 0x1000)
	binary.LittleEndian.PutUint32(buf[opt+112+12:opt+112+16], 40)
	// DataDirectory[13] = Delay Import Directory at RVA 0x1200
	binary.LittleEndian.PutUint32(buf[opt+112+13*8:opt+112+13*8+4], 0x1200)
	binary.LittleEndian.PutUint32(buf[opt+112+13*8+4:opt+112+13*8+8], 64)

	// Section 0: .rdata -> VA 0x1000, Raw 0x400, Size 0x1000
	sec := opt + 0xF0
	copy(buf[sec:sec+8], []byte(".rdata\x00\x00"))
	binary.LittleEndian.PutUint32(buf[sec+8:sec+12], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec+12:sec+16], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec+16:sec+20], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec+20:sec+24], 0x400)
	binary.LittleEndian.PutUint32(buf[sec+36:sec+40], 0x40000040)

	// Section raw base = 0x400 (maps RVA 0x1000 -> file 0x400)
	// Standard Import Descriptor at file 0x400 (RVA 0x1000)
	binary.LittleEndian.PutUint32(buf[0x400:0x404], 0x1040) // OriginalFirstThunk (ILT)
	binary.LittleEndian.PutUint32(buf[0x40C:0x410], 0x1080) // Name RVA ("KERNEL32.dll")
	binary.LittleEndian.PutUint32(buf[0x410:0x414], 0x1040) // FirstThunk

	// ILT at file 0x440 (RVA 0x1040): 1 named + 1 ordinal + terminator
	binary.LittleEndian.PutUint64(buf[0x440:0x448], 0x10A0)            // ByName RVA
	binary.LittleEndian.PutUint64(buf[0x448:0x450], (1<<63)|42)        // Ordinal #42
	binary.LittleEndian.PutUint64(buf[0x450:0x458], 0)                 // End

	copy(buf[0x480:], []byte("KERNEL32.dll\x00"))
	binary.LittleEndian.PutUint16(buf[0x4A0:0x4A2], 7) // Hint
	copy(buf[0x4A2:], []byte("VirtualAllocEx\x00"))

	// Delay-Load Descriptor at file 0x600 (RVA 0x1200)
	binary.LittleEndian.PutUint32(buf[0x600:0x604], 1)      // grAttrs = 1 (RVA-based)
	binary.LittleEndian.PutUint32(buf[0x604:0x608], 0x1260) // szName ("WINHTTP.dll")
	binary.LittleEndian.PutUint32(buf[0x60C:0x610], 0x1280) // pIAT
	binary.LittleEndian.PutUint32(buf[0x610:0x614], 0x1280) // pINT
	copy(buf[0x660:], []byte("WINHTTP.dll\x00"))
	binary.LittleEndian.PutUint64(buf[0x680:0x688], 0x12A0)
	copy(buf[0x6A2:], []byte("WinHttpOpen\x00"))

	return buf
}

func TestParsePEImportsAndRichHeader(t *testing.T) {
	pe := buildSyntheticPEWithImports()
	r := bytes.NewReader(pe)

	tbl, err := ParsePEImports(r, int64(len(pe)))
	if err != nil {
		t.Fatalf("ParsePEImports failed: %v", err)
	}
	if !tbl.Is64 || tbl.TotalImports != 3 || len(tbl.DLLs) != 2 {
		t.Fatalf("unexpected PE import summary: is64=%v total=%d dlls=%d", tbl.Is64, tbl.TotalImports, len(tbl.DLLs))
	}
	if tbl.DLLs[0].Name != "KERNEL32.dll" || tbl.DLLs[0].DelayLoad {
		t.Fatalf("unexpected DLL[0]: %+v", tbl.DLLs[0])
	}
	if len(tbl.DLLs[0].Functions) != 2 || tbl.DLLs[0].Functions[0].Name != "VirtualAllocEx" || !tbl.DLLs[0].Functions[1].IsOrdinal || tbl.DLLs[0].Functions[1].Ordinal != 42 {
		t.Fatalf("unexpected KERNEL32 functions: %+v", tbl.DLLs[0].Functions)
	}
	if tbl.DLLs[1].Name != "WINHTTP.dll" || !tbl.DLLs[1].DelayLoad || len(tbl.DLLs[1].Functions) != 1 || tbl.DLLs[1].Functions[0].Name != "WinHttpOpen" {
		t.Fatalf("unexpected delay-load DLL[1]: %+v", tbl.DLLs[1])
	}

	rh, err := ParsePERichHeader(r, int64(len(pe)))
	if err != nil {
		t.Fatalf("ParsePERichHeader failed: %v", err)
	}
	if !rh.Found || rh.XORKey != 0x11223344 || len(rh.Entries) != 1 {
		t.Fatalf("unexpected Rich Header: %+v", rh)
	}
	if rh.Entries[0].ProdID != 0x0104 || rh.Entries[0].BuildID != 31000 || rh.Entries[0].Count != 5 {
		t.Fatalf("unexpected Rich entry: %+v", rh.Entries[0])
	}
}
