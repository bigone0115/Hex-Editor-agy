package diff

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

type testZIPItem struct {
	name    string
	payload []byte
	useDD   bool
}

func buildSimpleZIPForDiff(items []testZIPItem) []byte {
	var out bytes.Buffer
	type meta struct {
		lhOff uint32
		crc   uint32
		sz    uint32
		flags uint16
		name  string
	}
	var metas []meta
	for _, it := range items {
		lhOff := uint32(out.Len())
		crc := crc32.ChecksumIEEE(it.payload)
		flags := uint16(0)
		lfhCRC, lfhSz := crc, uint32(len(it.payload))
		if it.useDD {
			flags |= 0x0008
			lfhCRC, lfhSz = 0, 0
		}
		out.Write([]byte{'P', 'K', 0x03, 0x04})
		binary.Write(&out, binary.LittleEndian, uint16(20))
		binary.Write(&out, binary.LittleEndian, flags)
		binary.Write(&out, binary.LittleEndian, uint16(0)) // Store
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, lfhCRC)
		binary.Write(&out, binary.LittleEndian, lfhSz)
		binary.Write(&out, binary.LittleEndian, lfhSz)
		binary.Write(&out, binary.LittleEndian, uint16(len(it.name)))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		out.WriteString(it.name)
		out.Write(it.payload)
		if it.useDD {
			out.Write([]byte{'P', 'K', 0x07, 0x08})
			binary.Write(&out, binary.LittleEndian, crc)
			binary.Write(&out, binary.LittleEndian, uint32(len(it.payload)))
			binary.Write(&out, binary.LittleEndian, uint32(len(it.payload)))
		}
		metas = append(metas, meta{lhOff: lhOff, crc: crc, sz: uint32(len(it.payload)), flags: flags, name: it.name})
	}
	cdStart := uint32(out.Len())
	for _, m := range metas {
		out.Write([]byte{'P', 'K', 0x01, 0x02})
		binary.Write(&out, binary.LittleEndian, uint16(20))
		binary.Write(&out, binary.LittleEndian, uint16(20))
		binary.Write(&out, binary.LittleEndian, m.flags)
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, m.crc)
		binary.Write(&out, binary.LittleEndian, m.sz)
		binary.Write(&out, binary.LittleEndian, m.sz)
		binary.Write(&out, binary.LittleEndian, uint16(len(m.name)))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint16(0))
		binary.Write(&out, binary.LittleEndian, uint32(0))
		binary.Write(&out, binary.LittleEndian, m.lhOff)
		out.WriteString(m.name)
	}
	cdSize := uint32(out.Len()) - cdStart
	out.Write([]byte{'P', 'K', 0x05, 0x06})
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(len(metas)))
	binary.Write(&out, binary.LittleEndian, uint16(len(metas)))
	binary.Write(&out, binary.LittleEndian, cdSize)
	binary.Write(&out, binary.LittleEndian, cdStart)
	binary.Write(&out, binary.LittleEndian, uint16(0))
	return out.Bytes()
}

type testELFSec struct {
	name   string
	shType uint32
	addr   uint64
	off    uint64
	size   uint64
}

func buildTestELF(is64 bool, bigEnd bool, entry uint64, secs []testELFSec, corruptShstr bool) []byte {
	var bo binary.ByteOrder = binary.LittleEndian
	dataEnc := byte(1)
	if bigEnd {
		bo = binary.BigEndian
		dataEnc = 2
	}
	class := byte(1)
	hdrSz, phSz, shSz := 52, 32, 40
	if is64 {
		class = 2
		hdrSz, phSz, shSz = 64, 56, 64
	}

	// Build .shstrtab
	var strTab bytes.Buffer
	strTab.WriteByte(0)
	nameOffs := make([]uint32, len(secs))
	for i, s := range secs {
		nameOffs[i] = uint32(strTab.Len())
		strTab.WriteString(s.name)
		strTab.WriteByte(0)
	}
	shstrNameOff := uint32(strTab.Len())
	strTab.WriteString(".shstrtab")
	strTab.WriteByte(0)

	phOff := uint64(hdrSz)
	strTabOff := phOff + uint64(phSz)
	shOff := strTabOff + uint64(strTab.Len())
	totalSecs := len(secs) + 1 // + .shstrtab
	totalSize := int(shOff) + totalSecs*shSz

	raw := make([]byte, totalSize)
	copy(raw[0:4], []byte{0x7F, 'E', 'L', 'F'})
	raw[4] = class
	raw[5] = dataEnc
	raw[6] = 1

	bo.PutUint16(raw[16:18], 2)    // ET_EXEC
	bo.PutUint16(raw[18:20], 0x3E) // x86-64
	bo.PutUint32(raw[20:24], 1)

	shstrNdx := uint16(len(secs))
	if corruptShstr {
		shstrNdx = 99 // out-of-range shstrndx
	}

	if is64 {
		bo.PutUint64(raw[24:32], entry)
		bo.PutUint64(raw[32:40], phOff)
		bo.PutUint64(raw[40:48], shOff)
		bo.PutUint16(raw[52:54], uint16(hdrSz))
		bo.PutUint16(raw[54:56], uint16(phSz))
		bo.PutUint16(raw[56:58], 1)
		bo.PutUint16(raw[58:60], uint16(shSz))
		bo.PutUint16(raw[60:62], uint16(totalSecs))
		bo.PutUint16(raw[62:64], shstrNdx)
		// 1 Program Header (PT_LOAD)
		bo.PutUint32(raw[phOff:phOff+4], 1)
		bo.PutUint32(raw[phOff+4:phOff+8], 5) // R|X
		bo.PutUint64(raw[phOff+16:phOff+24], 0x400000)
	} else {
		bo.PutUint32(raw[24:28], uint32(entry))
		bo.PutUint32(raw[28:32], uint32(phOff))
		bo.PutUint32(raw[32:36], uint32(shOff))
		bo.PutUint16(raw[40:42], uint16(hdrSz))
		bo.PutUint16(raw[42:44], uint16(phSz))
		bo.PutUint16(raw[44:46], 1)
		bo.PutUint16(raw[46:48], uint16(shSz))
		bo.PutUint16(raw[48:50], uint16(totalSecs))
		bo.PutUint16(raw[50:52], shstrNdx)
		// 1 Program Header (PT_LOAD)
		bo.PutUint32(raw[phOff:phOff+4], 1)
		bo.PutUint32(raw[phOff+8:phOff+12], 0x08048000)
		bo.PutUint32(raw[phOff+24:phOff+28], 5)
	}

	copy(raw[strTabOff:strTabOff+uint64(strTab.Len())], strTab.Bytes())

	writeSH := func(idx int, nOff, typ uint32, addr, off, sz uint64) {
		so := int(shOff) + idx*shSz
		bo.PutUint32(raw[so:so+4], nOff)
		bo.PutUint32(raw[so+4:so+8], typ)
		if is64 {
			bo.PutUint64(raw[so+16:so+24], addr)
			bo.PutUint64(raw[so+24:so+32], off)
			bo.PutUint64(raw[so+32:so+40], sz)
		} else {
			bo.PutUint32(raw[so+12:so+16], uint32(addr))
			bo.PutUint32(raw[so+16:so+20], uint32(off))
			bo.PutUint32(raw[so+20:so+24], uint32(sz))
		}
	}
	for i, s := range secs {
		writeSH(i, nameOffs[i], s.shType, s.addr, s.off, s.size)
	}
	writeSH(len(secs), shstrNameOff, 3, 0, strTabOff, uint64(strTab.Len()))
	return raw
}

func TestStructDiffZIPMatchingAddRemoveCRCAndFallback(t *testing.T) {
	z1 := buildSimpleZIPForDiff([]testZIPItem{
		{name: "./dir/keep.txt", payload: []byte("same data"), useDD: true},
		{name: "removed.txt", payload: []byte("bye")},
		{name: "mod.txt", payload: []byte("old_v1")},
	})
	z2 := buildSimpleZIPForDiff([]testZIPItem{
		{name: "dir\\keep.txt", payload: []byte("same data"), useDD: true}, // normalized path matches!
		{name: "mod.txt", payload: []byte("new_v2")},                       // CRC + data changed
		{name: "added.txt", payload: []byte("hello new")},                  // added
	})

	res := CompareStructures(bytes.NewReader(z1), int64(len(z1)), bytes.NewReader(z2), int64(len(z2)))
	if !res.Supported || res.Format != "ZIP" {
		t.Fatalf("expected ZIP struct diff, got %+v", res)
	}

	seen := make(map[string]ChangeKind)
	for _, e := range res.Entries {
		seen[e.Path] = e.Kind
	}
	if seen["ZIP.Entry[removed.txt].CD.CRC32"] != ChangeRemoved {
		t.Fatalf("expected removed.txt REMOVED, got %+v", seen)
	}
	if seen["ZIP.Entry[added.txt].CD.CRC32"] != ChangeAdded {
		t.Fatalf("expected added.txt ADDED, got %+v", seen)
	}
	if seen["ZIP.Entry[mod.txt].CD.CRC32"] != ChangeValueChanged {
		t.Fatalf("expected mod.txt CRC VALUE_CHANGED, got %+v", seen)
	}
	if kind, ok := seen["ZIP.Entry[dir/keep.txt].CD.CRC32"]; ok && kind != ChangeMoved {
		t.Fatalf("expected normalized dir/keep.txt CRC to match (unchanged or moved only), got %v", kind)
	}

	// Truncated ZIP -> safe raw Diff fallback
	trunc := z1[:len(z1)-12]
	resTrunc := CompareStructures(bytes.NewReader(trunc), int64(len(trunc)), bytes.NewReader(trunc), int64(len(trunc)))
	if !resTrunc.Fallback {
		t.Fatalf("expected fallback for truncated ZIP EOCD, got %+v", resTrunc)
	}
}

func TestStructDiffELF64LE_ELF32BE_AndCorruptShstrtab(t *testing.T) {
	// 1. ELF64 Little-Endian: entry + section size + section added/removed
	e1 := buildTestELF(true, false, 0x401000, []testELFSec{
		{".text", 1, 0x401000, 0x100, 0x200},
		{".rodata", 1, 0x402000, 0x300, 0x100},
	}, false)
	e2 := buildTestELF(true, false, 0x401080, []testELFSec{
		{".text", 1, 0x401000, 0x100, 0x240},
		{".data", 1, 0x403000, 0x300, 0x100},
	}, false)

	res := CompareStructures(bytes.NewReader(e1), int64(len(e1)), bytes.NewReader(e2), int64(len(e2)))
	if !res.Supported || res.Format != "ELF" {
		t.Fatalf("expected ELF struct diff, got %+v", res)
	}
	seen := make(map[string]ChangeKind)
	for _, e := range res.Entries {
		seen[e.Path] = e.Kind
	}
	if seen["ELF.Header.Entry"] != ChangeValueChanged {
		t.Fatalf("expected ELF.Header.Entry changed, got %+v", seen)
	}
	if seen["ELF.Section[.text].Size"] != ChangeValueChanged {
		t.Fatalf("expected .text Size changed, got %+v", seen)
	}
	if seen["ELF.Section[.rodata].Header"] != ChangeRemoved {
		t.Fatalf("expected .rodata REMOVED, got %+v", seen)
	}
	if seen["ELF.Section[.data].Header"] != ChangeAdded {
		t.Fatalf("expected .data ADDED, got %+v", seen)
	}

	// 2. ELF32 Big-Endian
	be1 := buildTestELF(false, true, 0x08048000, []testELFSec{{".text", 1, 0x08048000, 0x80, 0x100}}, false)
	be2 := buildTestELF(false, true, 0x08048040, []testELFSec{{".text", 1, 0x08048000, 0x80, 0x100}}, false)
	resBE := CompareStructures(bytes.NewReader(be1), int64(len(be1)), bytes.NewReader(be2), int64(len(be2)))
	if !resBE.Supported || resBE.Format != "ELF" || len(resBE.Entries) == 0 {
		t.Fatalf("expected ELF32 BE struct diff, got %+v", resBE)
	}

	// 3. Corrupted .shstrtab -> index fallback + Partial=true without panic
	badStr1 := buildTestELF(true, false, 0x401000, []testELFSec{{".text", 1, 0x401000, 0x100, 0x200}}, true)
	badStr2 := buildTestELF(true, false, 0x401000, []testELFSec{{".text", 1, 0x401000, 0x100, 0x300}}, true)
	resPart := CompareStructures(bytes.NewReader(badStr1), int64(len(badStr1)), bytes.NewReader(badStr2), int64(len(badStr2)))
	if !resPart.Supported || !resPart.Partial || len(resPart.Entries) == 0 {
		t.Fatalf("expected partial ELF diff with index fallback, got %+v", resPart)
	}
}
