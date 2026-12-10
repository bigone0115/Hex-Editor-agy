package xref

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTrackB3XRefRawX86CallAndLeaRipString(t *testing.T) {
	raw := make([]byte, 0x300)
	// Place target function at 0x100
	copy(raw[0x100:], []byte{0x55, 0x48, 0x89, 0xE5, 0xC3})
	// Place target string at 0x200
	copy(raw[0x200:], "AGY_SECRET_ENDPOINT\x00")

	// At 0x40: LEA RAX, [RIP + disp32] -> 0x200 (instr end = 0x47, disp = 0x200 - 0x47 = 0x1B9)
	raw[0x40] = 0x48
	raw[0x41] = 0x8D
	raw[0x42] = 0x05
	binary.LittleEndian.PutUint32(raw[0x43:0x47], uint32(0x200-0x47))

	// At 0x50: CALL rel32 -> 0x100 (instr end = 0x55, rel = 0x100 - 0x55 = 0xAB)
	raw[0x50] = 0xE8
	binary.LittleEndian.PutUint32(raw[0x51:0x55], uint32(0x100-0x55))

	idx := BuildIndex(bytes.NewReader(raw), int64(len(raw)))
	if idx == nil {
		t.Fatal("expected non-nil XREF index")
	}

	// 1. String XREF via LEA_RIP should be automatically indexed
	foundStrRef := false
	for _, ref := range idx.Refs {
		if ref.FromOffset == 0x40 && ref.ToOffset == 0x200 && ref.Kind == "LEA_RIP" {
			foundStrRef = true
		}
	}
	if !foundStrRef {
		t.Fatalf("expected LEA_RIP string XREF 0x40 -> 0x200, got refs=%+v", idx.Refs)
	}

	// 2. Arbitrary offset lookup (cursor at 0x100) must find CALL from 0x50
	funcRefs := idx.FindRefsToOffset(bytes.NewReader(raw), int64(len(raw)), 0x100)
	if len(funcRefs) != 1 || funcRefs[0].FromOffset != 0x50 || funcRefs[0].Kind != "CALL" {
		t.Fatalf("expected CALL XREF 0x50 -> 0x100, got %+v", funcRefs)
	}
}

func TestTrackB3XRefPE64ExportsAndCodeRefs(t *testing.T) {
	// Build minimal valid PE32+ with .text (RVA 0x1000, Raw 0x200) and .rdata (RVA 0x2000, Raw 0x400)
	raw := make([]byte, 0x600)
	copy(raw[0:2], "MZ")
	binary.LittleEndian.PutUint32(raw[60:64], 0x80)
	copy(raw[0x80:0x84], "PE\x00\x00")
	binary.LittleEndian.PutUint16(raw[0x84:0x86], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(raw[0x86:0x88], 2)      // 2 sections
	binary.LittleEndian.PutUint16(raw[0x94:0x96], 0xF0)   // OptionalHeader size

	opt := 0x98
	binary.LittleEndian.PutUint16(raw[opt:opt+2], 0x20B)            // PE32+
	binary.LittleEndian.PutUint32(raw[opt+16:opt+20], 0x1000)       // AddressOfEntryPoint = RVA 0x1000
	binary.LittleEndian.PutUint64(raw[opt+24:opt+32], 0x140000000)  // ImageBase
	binary.LittleEndian.PutUint32(raw[opt+108:opt+112], 16)         // NumberOfRvaAndSizes

	// Section headers at 0x98 + 0xF0 = 0x188
	sec0 := 0x188
	copy(raw[sec0:sec0+8], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(raw[sec0+8:sec0+12], 0x200)       // VirtualSize
	binary.LittleEndian.PutUint32(raw[sec0+12:sec0+16], 0x1000)     // VirtualAddress
	binary.LittleEndian.PutUint32(raw[sec0+16:sec0+20], 0x200)      // SizeOfRawData
	binary.LittleEndian.PutUint32(raw[sec0+20:sec0+24], 0x200)      // PointerToRawData
	binary.LittleEndian.PutUint32(raw[sec0+36:sec0+40], 0x60000020) // CODE | EXEC | READ

	sec1 := sec0 + 40
	copy(raw[sec1:sec1+8], ".rdata\x00\x00")
	binary.LittleEndian.PutUint32(raw[sec1+8:sec1+12], 0x200)
	binary.LittleEndian.PutUint32(raw[sec1+12:sec1+16], 0x2000)
	binary.LittleEndian.PutUint32(raw[sec1+16:sec1+20], 0x200)
	binary.LittleEndian.PutUint32(raw[sec1+20:sec1+24], 0x400)
	binary.LittleEndian.PutUint32(raw[sec1+36:sec1+40], 0x40000040) // INITIALIZED_DATA | READ

	// Put string in .rdata at raw 0x420 -> RVA 0x2020 -> VA 0x140002020
	copy(raw[0x420:], "C2_BEACON_KEY\x00")

	// In .text at raw 0x210 (VA 0x140001010):
	// LEA RCX, [RIP + disp32] -> VA 0x140002020 (next VA = 0x140001017, disp = 0x1009)
	raw[0x210] = 0x48
	raw[0x211] = 0x8D
	raw[0x212] = 0x0D // reg=RCX, rm=RIP-rel
	binary.LittleEndian.PutUint32(raw[0x213:0x217], uint32(0x1009))

	// At raw 0x220 (VA 0x140001020): CALL EntryPoint (VA 0x140001000 -> rel = -0x25)
	raw[0x220] = 0xE8
	relNeg := int32(-0x25)
	binary.LittleEndian.PutUint32(raw[0x221:0x225], uint32(relNeg))

	idx := BuildIndex(bytes.NewReader(raw), int64(len(raw)))
	if idx.Format != "PE32+" || idx.Arch != "x86-64" {
		t.Fatalf("expected PE32+/x86-64, got %s/%s", idx.Format, idx.Arch)
	}

	gotLea, gotCall := false, false
	for _, ref := range idx.Refs {
		if ref.Kind == "LEA_RIP" && ref.FromOffset == 0x210 && ref.ToOffset == 0x420 {
			gotLea = true
		}
		if ref.Kind == "CALL" && ref.FromOffset == 0x220 && ref.ToOffset == 0x200 && ref.TargetName == "EntryPoint" {
			gotCall = true
		}
	}
	if !gotLea || !gotCall {
		t.Fatalf("expected both LEA_RIP (%v) and CALL EntryPoint (%v), got refs=%+v", gotLea, gotCall, idx.Refs)
	}
}

func TestTrackB3XRefELF64FuncAndARM64AdrpAdd(t *testing.T) {
	// Minimal ELF64 Little-Endian ARM64 binary with .text (offset 0x100, VA 0x400100) + .rodata (offset 0x200, VA 0x400200)
	// + .symtab + .strtab + .shstrtab
	raw := make([]byte, 0x600)
	copy(raw[0:4], []byte{0x7F, 'E', 'L', 'F'})
	raw[4] = 2 // 64-bit
	raw[5] = 1 // LE
	raw[6] = 1
	binary.LittleEndian.PutUint16(raw[18:20], 183)      // EM_AARCH64
	binary.LittleEndian.PutUint64(raw[24:32], 0x400100) // e_entry
	binary.LittleEndian.PutUint64(raw[40:48], 0x400)    // e_shoff
	binary.LittleEndian.PutUint16(raw[58:60], 64)       // e_shentsize
	binary.LittleEndian.PutUint16(raw[60:62], 6)        // e_shnum
	binary.LittleEndian.PutUint16(raw[62:64], 5)        // e_shstrndx = 5

	// Put string at .rodata 0x240 (VA 0x400240)
	copy(raw[0x240:], "ARM64_AUTH_OK\x00")
	// At .text 0x100 (VA 0x400100): ADRP x0, #0 (page 0x400000) + ADD x0, x0, #0x240
	binary.LittleEndian.PutUint32(raw[0x100:0x104], 0x90000000)               // adrp x0, 0x400000
	binary.LittleEndian.PutUint32(raw[0x104:0x108], 0x91000000|(0x240<<10))   // add x0, x0, #0x240
	// At .text 0x110 (VA 0x400110): BL +0x10 -> 0x400120 (verify_license)
	binary.LittleEndian.PutUint32(raw[0x110:0x114], 0x94000004)

	// .shstrtab at 0x380
	shstr := "\x00.text\x00.rodata\x00.symtab\x00.strtab\x00.shstrtab\x00"
	copy(raw[0x380:], shstr)
	// .strtab at 0x340
	strtab := "\x00verify_license\x00"
	copy(raw[0x340:], strtab)
	// .symtab at 0x300 (2 entries * 24 bytes: null + verify_license @ 0x400120)
	sym1 := 0x300 + 24
	binary.LittleEndian.PutUint32(raw[sym1:sym1+4], 1)          // st_name = "verify_license"
	raw[sym1+4] = 0x12                                          // STB_GLOBAL | STT_FUNC
	binary.LittleEndian.PutUint64(raw[sym1+8:sym1+16], 0x400120) // st_value
	binary.LittleEndian.PutUint64(raw[sym1+16:sym1+24], 16)

	writeShdr := func(idx int, nameIdx, shType uint32, flags, addr, off, sz uint64, link uint32, entsz uint64) {
		p := 0x400 + idx*64
		binary.LittleEndian.PutUint32(raw[p:p+4], nameIdx)
		binary.LittleEndian.PutUint32(raw[p+4:p+8], shType)
		binary.LittleEndian.PutUint64(raw[p+8:p+16], flags)
		binary.LittleEndian.PutUint64(raw[p+16:p+24], addr)
		binary.LittleEndian.PutUint64(raw[p+24:p+32], off)
		binary.LittleEndian.PutUint64(raw[p+32:p+40], sz)
		binary.LittleEndian.PutUint32(raw[p+40:p+44], link)
		binary.LittleEndian.PutUint64(raw[p+56:p+64], entsz)
	}
	writeShdr(1, 1, 1, 0x6, 0x400100, 0x100, 0x80, 0, 0)  // .text
	writeShdr(2, 7, 1, 0x2, 0x400200, 0x200, 0x80, 0, 0)  // .rodata
	writeShdr(3, 15, 2, 0, 0, 0x300, 48, 4, 24)           // .symtab -> link=4 (.strtab)
	writeShdr(4, 23, 3, 0, 0, 0x340, uint64(len(strtab)), 0, 0)
	writeShdr(5, 31, 3, 0, 0, 0x380, uint64(len(shstr)), 0, 0)

	idx := BuildIndex(bytes.NewReader(raw), int64(len(raw)))
	if idx.Format != "ELF64" || idx.Arch != "ARM64" {
		t.Fatalf("expected ELF64/ARM64, got %s/%s", idx.Format, idx.Arch)
	}
	gotAdrp, gotBL := false, false
	for _, ref := range idx.Refs {
		if ref.Kind == "ADRP_ADD" && ref.FromOffset == 0x100 && ref.ToOffset == 0x240 {
			gotAdrp = true
		}
		if ref.Kind == "BL" && ref.FromOffset == 0x110 && ref.TargetName == "verify_license" {
			gotBL = true
		}
	}
	if !gotAdrp || !gotBL {
		t.Fatalf("expected ADRP_ADD (%v) and BL verify_license (%v), got refs=%+v syms=%+v", gotAdrp, gotBL, idx.Refs, idx.Symbols)
	}
}
