package diff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

type testSymDef struct {
	name  string
	val   uint64
	size  uint64
	info  byte
	other byte
	shndx uint16
}

type testRelDef struct {
	offset uint64
	symIdx uint64
	rType  uint64
	addend int64
}

type elfFullSpec struct {
	is64          bool
	bigEnd        bool
	symSecName    string // ".symtab" or ".dynsym"
	symSecType    uint32 // shtSymtab or shtDynsym
	syms          []testSymDef
	relSecName    string // ".rel.text" or ".rela.dyn"
	relSecType    uint32 // shtRel or shtRela
	rels          []testRelDef
	badStrLink    bool
	badSymEntSize bool
	truncSymBytes int
}

func buildFullTestELF(sp elfFullSpec) []byte {
	var bo binary.ByteOrder = binary.LittleEndian
	dataEnc := byte(1)
	if sp.bigEnd {
		bo = binary.BigEndian
		dataEnc = 2
	}
	class := byte(1)
	hdrSz, shSz, symEntSz := 52, 40, 16
	if sp.is64 {
		class = 2
		hdrSz, shSz, symEntSz = 64, 64, 24
	}
	relEntSz := 8
	if sp.is64 {
		if sp.relSecType == shtRela {
			relEntSz = 24
		} else {
			relEntSz = 16
		}
	} else if sp.relSecType == shtRela {
		relEntSz = 12
	}

	// Build .shstrtab
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	addShStr := func(s string) uint32 {
		o := uint32(shstr.Len())
		shstr.WriteString(s)
		shstr.WriteByte(0)
		return o
	}
	nText := addShStr(".text")
	nStr := addShStr(".strtab")
	nSym := addShStr(sp.symSecName)
	nRel := addShStr(sp.relSecName)
	nShstr := addShStr(".shstrtab")

	// Build .strtab
	var strtab bytes.Buffer
	strtab.WriteByte(0)
	symNameOffs := make([]uint32, len(sp.syms))
	for i, s := range sp.syms {
		if s.name != "" {
			symNameOffs[i] = uint32(strtab.Len())
			strtab.WriteString(s.name)
			strtab.WriteByte(0)
		}
	}

	// Build symbol table bytes
	var symBytes bytes.Buffer
	ent := make([]byte, symEntSz)
	for i, s := range sp.syms {
		for k := range ent {
			ent[k] = 0
		}
		if sp.is64 {
			bo.PutUint32(ent[0:4], symNameOffs[i])
			ent[4] = s.info
			ent[5] = s.other
			bo.PutUint16(ent[6:8], s.shndx)
			bo.PutUint64(ent[8:16], s.val)
			bo.PutUint64(ent[16:24], s.size)
		} else {
			bo.PutUint32(ent[0:4], symNameOffs[i])
			bo.PutUint32(ent[4:8], uint32(s.val))
			bo.PutUint32(ent[8:12], uint32(s.size))
			ent[12] = s.info
			ent[13] = s.other
			bo.PutUint16(ent[14:16], s.shndx)
		}
		symBytes.Write(ent)
	}
	if sp.truncSymBytes > 0 {
		symBytes.Write(make([]byte, sp.truncSymBytes))
	}

	// Build relocation table bytes
	var relBytes bytes.Buffer
	rEnt := make([]byte, relEntSz)
	for _, rl := range sp.rels {
		for k := range rEnt {
			rEnt[k] = 0
		}
		if sp.is64 {
			bo.PutUint64(rEnt[0:8], rl.offset)
			bo.PutUint64(rEnt[8:16], (rl.symIdx<<32)|(rl.rType&0xFFFFFFFF))
			if sp.relSecType == shtRela {
				bo.PutUint64(rEnt[16:24], uint64(rl.addend))
			}
		} else {
			bo.PutUint32(rEnt[0:4], uint32(rl.offset))
			bo.PutUint32(rEnt[4:8], uint32((rl.symIdx<<8)|(rl.rType&0xFF)))
			if sp.relSecType == shtRela {
				bo.PutUint32(rEnt[8:12], uint32(int32(rl.addend)))
			}
		}
		relBytes.Write(rEnt)
	}

	// Assemble file layout: Header | .text (16B) | .strtab | symtab | reltab | .shstrtab | SectionHeaders(6)
	var out bytes.Buffer
	out.Write(make([]byte, hdrSz))
	textOff := uint64(out.Len())
	out.Write(make([]byte, 16))
	strOff := uint64(out.Len())
	out.Write(strtab.Bytes())
	symOff := uint64(out.Len())
	out.Write(symBytes.Bytes())
	relOff := uint64(out.Len())
	out.Write(relBytes.Bytes())
	shstrOff := uint64(out.Len())
	out.Write(shstr.Bytes())
	shOff := uint64(out.Len())

	// 6 sections: 0=NULL, 1=.text, 2=.strtab, 3=symtab, 4=reltab, 5=.shstrtab
	out.Write(make([]byte, 6*shSz))
	raw := out.Bytes()

	copy(raw[0:4], []byte{0x7F, 'E', 'L', 'F'})
	raw[4] = class
	raw[5] = dataEnc
	raw[6] = 1
	bo.PutUint16(raw[16:18], 2)
	bo.PutUint16(raw[18:20], 0x3E)
	if sp.is64 {
		bo.PutUint64(raw[40:48], shOff)
		bo.PutUint16(raw[52:54], uint16(hdrSz))
		bo.PutUint16(raw[58:60], uint16(shSz))
		bo.PutUint16(raw[60:62], 6)
		bo.PutUint16(raw[62:64], 5)
	} else {
		bo.PutUint32(raw[32:36], uint32(shOff))
		bo.PutUint16(raw[40:42], uint16(hdrSz))
		bo.PutUint16(raw[46:48], uint16(shSz))
		bo.PutUint16(raw[48:50], 6)
		bo.PutUint16(raw[50:52], 5)
	}

	writeSH := func(idx int, nameOff, typ uint32, off, sz uint64, link, info uint32, esz uint64) {
		so := int(shOff) + idx*shSz
		bo.PutUint32(raw[so:so+4], nameOff)
		bo.PutUint32(raw[so+4:so+8], typ)
		if sp.is64 {
			bo.PutUint64(raw[so+24:so+32], off)
			bo.PutUint64(raw[so+32:so+40], sz)
			bo.PutUint32(raw[so+40:so+44], link)
			bo.PutUint32(raw[so+44:so+48], info)
			bo.PutUint64(raw[so+56:so+64], esz)
		} else {
			bo.PutUint32(raw[so+16:so+20], uint32(off))
			bo.PutUint32(raw[so+20:so+24], uint32(sz))
			bo.PutUint32(raw[so+24:so+28], link)
			bo.PutUint32(raw[so+28:so+32], info)
			bo.PutUint32(raw[so+36:so+40], uint32(esz))
		}
	}

	symLink := uint32(2)
	if sp.badStrLink {
		symLink = 99
	}
	actualSymEntSz := uint64(symEntSz)
	if sp.badSymEntSize {
		actualSymEntSz = 4
	}

	writeSH(1, nText, 1, textOff, 16, 0, 0, 0)
	writeSH(2, nStr, 3, strOff, uint64(strtab.Len()), 0, 0, 0)
	writeSH(3, nSym, sp.symSecType, symOff, uint64(symBytes.Len()), symLink, 0, actualSymEntSz)
	writeSH(4, nRel, sp.relSecType, relOff, uint64(relBytes.Len()), 3, 1, uint64(relEntSz))
	writeSH(5, nShstr, 3, shstrOff, uint64(shstr.Len()), 0, 0, 0)
	return raw
}

func TestELFSymbolsAndRelocs_ELF64LE_ELF32LE_ELF64BE(t *testing.T) {
	// 1. ELF64 LE: .dynsym (including duplicate symbol names) + .rela.dyn (Addend change)
	specA := elfFullSpec{
		is64: true, bigEnd: false,
		symSecName: ".dynsym", symSecType: shtDynsym,
		syms: []testSymDef{
			{name: "", val: 0, size: 0, info: 0, shndx: 0},
			{name: "malloc", val: 0x1000, size: 64, info: (1 << 4) | 2, other: 0, shndx: 1},
			{name: "malloc", val: 0x2000, size: 32, info: (2 << 4) | 2, other: 2, shndx: 1}, // duplicate #2
		},
		relSecName: ".rela.dyn", relSecType: shtRela,
		rels: []testRelDef{
			{offset: 0x3000, symIdx: 1, rType: 7, addend: 16},
		},
	}
	specB := specA
	specB.syms = []testSymDef{
		{name: "", val: 0, size: 0, info: 0, shndx: 0},
		{name: "malloc", val: 0x1040, size: 64, info: (1 << 4) | 2, other: 0, shndx: 1},   // Value changed on #1
		{name: "malloc", val: 0x2000, size: 128, info: (2 << 4) | 2, other: 2, shndx: 1},  // Size changed on #2
	}
	specB.rels = []testRelDef{
		{offset: 0x3000, symIdx: 1, rType: 7, addend: -32}, // RELA Addend changed
	}

	eA := buildFullTestELF(specA)
	eB := buildFullTestELF(specB)
	res := CompareStructures(bytes.NewReader(eA), int64(len(eA)), bytes.NewReader(eB), int64(len(eB)))
	if !res.Supported || res.Format != "ELF" {
		t.Fatalf("expected ELF struct diff, got %+v", res)
	}
	seen := make(map[string]StructDiffEntry)
	for _, e := range res.Entries {
		seen[e.Path] = e
	}
	if e, ok := seen[`ELF.Sections[".dynsym"].Symbols["malloc"#1].Value`]; !ok || e.Kind != ChangeValueChanged || e.LeftLength != 8 || e.LeftOffset <= 0 {
		t.Fatalf("expected malloc#1.Value change with exact 8B range, got %+v", e)
	}
	if e, ok := seen[`ELF.Sections[".dynsym"].Symbols["malloc"#2].Size`]; !ok || e.Kind != ChangeValueChanged {
		t.Fatalf("expected malloc#2.Size change, got %+v", e)
	}
	if e, ok := seen[`ELF.Sections[".rela.dyn"].Relocs[".text@0x3000:type=7"#1].Addend`]; !ok || e.Kind != ChangeValueChanged || e.LeftLength != 8 {
		t.Fatalf("expected RELA Addend change, got %+v", e)
	}

	// 2. ELF32 LE: .symtab + SHT_REL (must NOT emit .Addend!)
	spec32A := elfFullSpec{
		is64: false, bigEnd: false,
		symSecName: ".symtab", symSecType: shtSymtab,
		syms:       []testSymDef{{name: "init_fn", val: 0x8048100, size: 16, info: (1 << 4) | 2, shndx: 1}},
		relSecName: ".rel.text", relSecType: shtRel,
		rels:       []testRelDef{{offset: 0x10, symIdx: 0, rType: 2}},
	}
	spec32B := spec32A
	spec32B.syms = []testSymDef{{name: "init_fn", val: 0x8048200, size: 16, info: (1 << 4) | 2, shndx: 1}}
	e32A := buildFullTestELF(spec32A)
	e32B := buildFullTestELF(spec32B)
	res32 := CompareStructures(bytes.NewReader(e32A), int64(len(e32A)), bytes.NewReader(e32B), int64(len(e32B)))
	if !res32.Supported {
		t.Fatalf("expected ELF32 LE diff, got %+v", res32)
	}
	for _, n := range res32.LeftNodes {
		if bytes.Contains([]byte(n.Path), []byte(".Addend")) {
			t.Fatalf("SHT_REL must not emit Addend node, got %s", n.Path)
		}
	}

	// 3. ELF64 Big-Endian
	specBEA := specA
	specBEA.bigEnd = true
	specBEB := specB
	specBEB.bigEnd = true
	eBEA := buildFullTestELF(specBEA)
	eBEB := buildFullTestELF(specBEB)
	resBE := CompareStructures(bytes.NewReader(eBEA), int64(len(eBEA)), bytes.NewReader(eBEB), int64(len(eBEB)))
	if !resBE.Supported || len(resBE.Entries) < 3 {
		t.Fatalf("expected ELF64 BE symbol/reloc diffs, got %+v", resBE)
	}
}

func TestELFSymbolsCorruptStrtabTruncatedAndLargeTableCap(t *testing.T) {
	// 1. Missing/bad sh_link string table + truncated trailing bytes -> index fallback + Partial=true
	spA := elfFullSpec{
		is64: true, bigEnd: false,
		symSecName: ".symtab", symSecType: shtSymtab,
		syms:          []testSymDef{{name: "foo", val: 0x100, size: 8, info: 0x12, shndx: 1}},
		relSecName:    ".rela.text", relSecType: shtRela,
		badStrLink:    true,
		truncSymBytes: 5,
	}
	spB := spA
	spB.syms = []testSymDef{{name: "foo", val: 0x200, size: 8, info: 0x12, shndx: 1}}
	a := buildFullTestELF(spA)
	b := buildFullTestELF(spB)
	res := CompareStructures(bytes.NewReader(a), int64(len(a)), bytes.NewReader(b), int64(len(b)))
	if !res.Supported || !res.Partial || len(res.Warnings) == 0 {
		t.Fatalf("expected partial ELF diff with warnings, got %+v", res)
	}
	foundIdxPath := false
	for _, e := range res.Entries {
		if e.Path == `ELF.Sections[".symtab"].Symbols[index=0].Value` {
			foundIdxPath = true
		}
	}
	if !foundIdxPath {
		t.Fatalf("expected index-based fallback symbol path, got %+v", res.Entries)
	}

	// 2. Bad sh_entsize -> safely skipped with warning, no panic
	spBadEnt := spA
	spBadEnt.badSymEntSize = true
	badRaw := buildFullTestELF(spBadEnt)
	resBad := CompareStructures(bytes.NewReader(badRaw), int64(len(badRaw)), bytes.NewReader(badRaw), int64(len(badRaw)))
	if !resBad.Supported || !resBad.Partial {
		t.Fatalf("expected graceful partial skip on bad sh_entsize, got %+v", resBad)
	}

	// 3. Large symbol table (2300 symbols > 2048 cap) -> capped cleanly & responsive
	bigSyms := make([]testSymDef, 2300)
	for i := range bigSyms {
		bigSyms[i] = testSymDef{name: fmt.Sprintf("sym_%d", i), val: uint64(0x1000 + i*4), size: 4, info: 0x12, shndx: 1}
	}
	spBigA := elfFullSpec{is64: true, symSecName: ".symtab", symSecType: shtSymtab, syms: bigSyms, relSecName: ".rela.text", relSecType: shtRela}
	bigSymsB := append([]testSymDef(nil), bigSyms...)
	bigSymsB[100].val = 0x99999
	spBigB := spBigA
	spBigB.syms = bigSymsB

	rawBigA := buildFullTestELF(spBigA)
	rawBigB := buildFullTestELF(spBigB)
	resBig := CompareStructures(bytes.NewReader(rawBigA), int64(len(rawBigA)), bytes.NewReader(rawBigB), int64(len(rawBigB)))
	if !resBig.Supported || !resBig.Partial || len(resBig.Entries) == 0 {
		t.Fatalf("expected bounded partial diff on 2300-symbol ELF, got supported=%v partial=%v entries=%d", resBig.Supported, resBig.Partial, len(resBig.Entries))
	}

	// 4. Malformed giant sh_entsize (e.g. 100 GB with size=0) must NOT allocate sh_entsize bytes / OOM
	secs := []elfSecMeta{
		{index: 0, name: ".symtab", shType: shtSymtab, offset: 0, size: 0, link: 0, entSize: 100 * 1024 * 1024 * 1024},
		{index: 1, name: ".rela.text", shType: shtRela, offset: 0, size: 0, link: 0, entSize: 100 * 1024 * 1024 * 1024},
	}
	nodes, _, _ := extractELFSymbolsAndRelocs(bytes.NewReader(make([]byte, 64)), 64, true, binary.LittleEndian, secs)
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes for empty giant-entsize sections, got %d", len(nodes))
	}
}
