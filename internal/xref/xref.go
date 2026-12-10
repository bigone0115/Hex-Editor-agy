package xref

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"

	"hex_editor_agy/internal/demangle"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/templates"
)

const (
	maxCodeScanBytes = 16 * 1024 * 1024 // 16 MiB cap for code XREF scanning
	maxRawScanBytes  = 4 * 1024 * 1024  // 4 MiB cap for raw/unknown binary XREF scanning
	maxXRefResults   = 4096
	maxSymbols       = 4096
	maxELFStrTab     = 2 * 1024 * 1024
)

// Symbol represents an addressable function, import, export, entry point, or string target.
type Symbol struct {
	Name          string `json:"name"`
	DemangledName string `json:"demangled_name,omitempty"`
	Kind          string `json:"kind"` // ENTRY, PE_EXPORT, PE_IMPORT, ELF_FUNC, ELF_SYM, STRING
	FileOffset    int64  `json:"file_offset"`
	VA            uint64 `json:"va"`
	Size          int64  `json:"size"`
	Section       string `json:"section,omitempty"`
}

// Reference represents a cross-reference from an instruction at FromOffset/FromVA to a target.
type Reference struct {
	FromOffset int64  `json:"from_offset"`
	FromVA     uint64 `json:"from_va"`
	ToOffset   int64  `json:"to_offset"`
	ToVA       uint64 `json:"to_va"`
	Kind       string `json:"kind"` // CALL, JMP, LEA_RIP, CALL_IAT, JMP_IAT, PUSH_IMM, BL, B, ADRP_ADD
	TargetName string `json:"target_name"`
	Detail     string `json:"detail"`
}

type sectionSpan struct {
	name    string
	fileOff int64
	rawSize int64
	va      uint64
	vSize   uint64
	exec    bool
}

// Index stores extracted symbols, executable sections, and discovered cross-references.
type Index struct {
	Format    string      `json:"format"`
	Arch      string      `json:"arch"`
	ImageBase uint64      `json:"image_base"`
	Symbols   []Symbol    `json:"symbols"`
	Refs      []Reference `json:"refs"`
	Warnings  []string    `json:"warnings,omitempty"`

	sections []sectionSpan
}

// BuildIndex parses PE/ELF/raw headers, extracts symbols & strings, and scans executable
// sections to build a cross-reference index without materializing large files into memory.
func BuildIndex(r io.ReaderAt, size int64) *Index {
	idx := &Index{
		Format: "RAW",
		Arch:   "x86-64",
	}
	if r == nil || size <= 0 {
		return idx
	}

	var magic [8]byte
	n, _ := r.ReadAt(magic[:], 0)
	head := magic[:n]

	switch {
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		idx.buildPE(r, size)
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7F, 'E', 'L', 'F'}):
		idx.buildELF(r, size)
	default:
		idx.buildRaw(r, size)
	}

	// Add extracted strings (capped) as symbol targets so LEA/PUSH/ADRP string XREFs resolve cleanly
	strLimit := int(size)
	if strLimit > maxRawScanBytes {
		strLimit = maxRawScanBytes
	}
	strs := search.ExtractStringsReader(r, strLimit, 5, 512)
	for _, s := range strs {
		if len(idx.Symbols) >= maxSymbols {
			break
		}
		va, ok := idx.FileOffsetToVA(int64(s.Offset))
		if !ok {
			if idx.Format == "RAW" {
				va = uint64(s.Offset)
			} else {
				continue
			}
		}
		label := s.Text
		if len(label) > 48 {
			label = label[:45] + "..."
		}
		idx.Symbols = append(idx.Symbols, Symbol{
			Name:       fmt.Sprintf("%q", label),
			Kind:       "STRING",
			FileOffset: int64(s.Offset),
			VA:         va,
			Size:       int64(s.Length),
			Section:    idx.sectionNameAtOffset(int64(s.Offset)),
		})
	}

	// Demangle C++ (Itanium/MSVC) & Rust symbols automatically for human-readable navigation
	for i := range idx.Symbols {
		if idx.Symbols[i].Kind != "STRING" {
			if d := demangle.Demangle(idx.Symbols[i].Name); d != idx.Symbols[i].Name {
				idx.Symbols[i].DemangledName = d
			}
		}
	}

	// Build target VA lookup table
	targetByVA := make(map[uint64]Symbol, len(idx.Symbols))
	for _, sym := range idx.Symbols {
		if sym.VA == 0 && idx.Format != "RAW" {
			continue
		}
		// Prefer non-string named symbols over string symbols when sharing an address
		if prev, exists := targetByVA[sym.VA]; !exists || prev.Kind == "STRING" {
			targetByVA[sym.VA] = sym
		}
	}

	// Scan executable sections for code-to-symbol / code-to-string XREFs
	idx.scanCodeSections(r, size, targetByVA)

	sort.Slice(idx.Symbols, func(i, j int) bool {
		if idx.Symbols[i].FileOffset != idx.Symbols[j].FileOffset {
			return idx.Symbols[i].FileOffset < idx.Symbols[j].FileOffset
		}
		return idx.Symbols[i].Name < idx.Symbols[j].Name
	})
	sort.Slice(idx.Refs, func(i, j int) bool {
		if idx.Refs[i].FromOffset != idx.Refs[j].FromOffset {
			return idx.Refs[i].FromOffset < idx.Refs[j].FromOffset
		}
		return idx.Refs[i].ToVA < idx.Refs[j].ToVA
	})
	return idx
}

// FileOffsetToVA translates a raw file offset to its mapped Virtual Address.
func (idx *Index) FileOffsetToVA(off int64) (uint64, bool) {
	if idx == nil || off < 0 {
		return 0, false
	}
	if len(idx.sections) == 0 {
		return uint64(off), true
	}
	for _, s := range idx.sections {
		if s.rawSize > 0 && off >= s.fileOff && off < s.fileOff+s.rawSize {
			return s.va + uint64(off-s.fileOff), true
		}
	}
	return 0, false
}

// VAToFileOffset translates a Virtual Address to its raw file offset.
func (idx *Index) VAToFileOffset(va uint64) (int64, bool) {
	if idx == nil {
		return 0, false
	}
	if len(idx.sections) == 0 {
		return int64(va), true
	}
	for _, s := range idx.sections {
		span := s.vSize
		if uint64(s.rawSize) > span {
			span = uint64(s.rawSize)
		}
		if span == 0 {
			continue
		}
		if va >= s.va && va-s.va < span {
			delta := va - s.va
			if delta < uint64(s.rawSize) {
				return s.fileOff + int64(delta), true
			}
			return -1, false
		}
	}
	return -1, false
}

func (idx *Index) sectionNameAtOffset(off int64) string {
	for _, s := range idx.sections {
		if off >= s.fileOff && off < s.fileOff+s.rawSize {
			return s.name
		}
	}
	return ""
}

// RefsToSymbol returns all references targeting sym (matching VA or FileOffset).
func (idx *Index) RefsToSymbol(sym Symbol) []Reference {
	if idx == nil {
		return nil
	}
	var out []Reference
	for _, ref := range idx.Refs {
		if (sym.VA != 0 && ref.ToVA == sym.VA) || (sym.FileOffset >= 0 && ref.ToOffset == sym.FileOffset) {
			out = append(out, ref)
		}
	}
	return out
}

// FindRefsToOffset scans executable sections for any instruction directly referencing targetFileOff
// (useful when the user selects any arbitrary offset or string in the Hex Canvas).
func (idx *Index) FindRefsToOffset(r io.ReaderAt, size int64, targetFileOff int64) []Reference {
	if idx == nil || r == nil || targetFileOff < 0 || targetFileOff >= size {
		return nil
	}
	targetVA, ok := idx.FileOffsetToVA(targetFileOff)
	if !ok {
		return nil
	}
	// First check already-indexed refs
	var existing []Reference
	for _, ref := range idx.Refs {
		if ref.ToVA == targetVA || ref.ToOffset == targetFileOff {
			existing = append(existing, ref)
		}
	}
	if len(existing) > 0 {
		return existing
	}
	// Run targeted scan specifically for targetVA
	singleMap := map[uint64]Symbol{
		targetVA: {
			Name:       fmt.Sprintf("off_0x%X", targetFileOff),
			Kind:       "CURSOR",
			FileOffset: targetFileOff,
			VA:         targetVA,
		},
	}
	tmp := &Index{
		Format:    idx.Format,
		Arch:      idx.Arch,
		ImageBase: idx.ImageBase,
		sections:  idx.sections,
	}
	tmp.scanCodeSections(r, size, singleMap)
	return tmp.Refs
}

func (idx *Index) buildPE(r io.ReaderAt, size int64) {
	tbl, err := templates.ParsePEImports(r, size)
	if err != nil {
		idx.buildRaw(r, size)
		return
	}
	if tbl.Is64 {
		idx.Format = "PE32+"
	} else {
		idx.Format = "PE32"
	}
	switch tbl.Machine {
	case 0x014C:
		idx.Arch = "x86-32"
	case 0xAA64:
		idx.Arch = "ARM64"
	default:
		idx.Arch = "x86-64"
	}
	idx.ImageBase = tbl.ImageBase

	for _, sec := range tbl.Sections {
		if int64(sec.RawOffset) >= size {
			continue
		}
		rawSz := int64(sec.RawSize)
		if rawSz > size-int64(sec.RawOffset) {
			rawSz = size - int64(sec.RawOffset)
		}
		isExec := (sec.Characteristics&0x20000000) != 0 || (sec.Characteristics&0x00000020) != 0
		idx.sections = append(idx.sections, sectionSpan{
			name:    sec.Name,
			fileOff: int64(sec.RawOffset),
			rawSize: rawSz,
			va:      tbl.ImageBase + uint64(sec.VirtualAddress),
			vSize:   uint64(sec.VirtualSize),
			exec:    isExec,
		})
	}

	// Entry Point
	if tbl.EntryPointRVA != 0 {
		if epOff, ok := tbl.RVAToFileOffset(uint64(tbl.EntryPointRVA), size); ok {
			idx.Symbols = append(idx.Symbols, Symbol{
				Name:       "EntryPoint",
				Kind:       "ENTRY",
				FileOffset: epOff,
				VA:         tbl.ImageBase + uint64(tbl.EntryPointRVA),
				Section:    idx.sectionNameAtOffset(epOff),
			})
		}
	}

	// Exports
	for _, exp := range tbl.Exports {
		if len(idx.Symbols) >= maxSymbols {
			break
		}
		off, ok := tbl.RVAToFileOffset(uint64(exp.RVA), size)
		if !ok {
			off = exp.NameOffset
		}
		idx.Symbols = append(idx.Symbols, Symbol{
			Name:       exp.Name,
			Kind:       "PE_EXPORT",
			FileOffset: off,
			VA:         tbl.ImageBase + uint64(exp.RVA),
			Section:    idx.sectionNameAtOffset(off),
		})
	}

	// Imports (map IAT slot VA from ThunkOffset so CALL/JMP [rip+disp] resolves directly!)
	for _, dll := range tbl.DLLs {
		for _, fn := range dll.Functions {
			if len(idx.Symbols) >= maxSymbols {
				break
			}
			va, _ := idx.FileOffsetToVA(fn.ThunkOffset)
			name := fn.Name
			if fn.IsOrdinal {
				name = fmt.Sprintf("Ordinal#%d", fn.Ordinal)
			}
			idx.Symbols = append(idx.Symbols, Symbol{
				Name:       fmt.Sprintf("%s!%s", dll.Name, name),
				Kind:       "PE_IMPORT",
				FileOffset: fn.ThunkOffset,
				VA:         va,
				Section:    idx.sectionNameAtOffset(fn.ThunkOffset),
			})
		}
	}
}

func (idx *Index) buildELF(r io.ReaderAt, size int64) {
	if size < 52 {
		idx.buildRaw(r, size)
		return
	}
	var hdr [64]byte
	readN := 64
	if size < 64 {
		readN = int(size)
	}
	if _, err := r.ReadAt(hdr[:readN], 0); err != nil && err != io.EOF {
		idx.buildRaw(r, size)
		return
	}
	is64 := hdr[4] == 2
	if is64 && readN < 64 {
		idx.buildRaw(r, size)
		return
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if hdr[5] == 2 {
		bo = binary.BigEndian
	}
	if is64 {
		idx.Format = "ELF64"
	} else {
		idx.Format = "ELF32"
	}

	machine := bo.Uint16(hdr[18:20])
	switch machine {
	case 3:
		idx.Arch = "x86-32"
	case 62:
		idx.Arch = "x86-64"
	case 183:
		idx.Arch = "ARM64"
	case 243:
		idx.Arch = "RISC-V"
	default:
		idx.Arch = "x86-64"
	}

	var entryVA, shoff uint64
	var shentsize, shnum, shstrndx uint16
	if is64 {
		entryVA = bo.Uint64(hdr[24:32])
		shoff = bo.Uint64(hdr[40:48])
		shentsize = bo.Uint16(hdr[58:60])
		shnum = bo.Uint16(hdr[60:62])
		shstrndx = bo.Uint16(hdr[62:64])
	} else {
		entryVA = uint64(bo.Uint32(hdr[24:28]))
		shoff = uint64(bo.Uint32(hdr[32:36]))
		shentsize = bo.Uint16(hdr[46:48])
		shnum = bo.Uint16(hdr[48:50])
		shstrndx = bo.Uint16(hdr[50:52])
	}

	type elfSec struct {
		nameIdx uint32
		name    string
		shType  uint32
		flags   uint64
		addr    uint64
		offset  uint64
		size    uint64
		link    uint32
		entSize uint64
	}

	var secs []elfSec
	minShEnt := uint16(40)
	if is64 {
		minShEnt = 64
	}
	if shoff > 0 && shnum > 0 && shnum <= 256 && shentsize >= minShEnt && shoff <= uint64(size) {
		secBuf := make([]byte, shentsize)
		for i := uint16(0); i < shnum; i++ {
			pos := shoff + uint64(i)*uint64(shentsize)
			if pos+uint64(shentsize) > uint64(size) {
				break
			}
			if n, _ := r.ReadAt(secBuf, int64(pos)); n < int(shentsize) {
				break
			}
			var s elfSec
			s.nameIdx = bo.Uint32(secBuf[0:4])
			s.shType = bo.Uint32(secBuf[4:8])
			if is64 {
				s.flags = bo.Uint64(secBuf[8:16])
				s.addr = bo.Uint64(secBuf[16:24])
				s.offset = bo.Uint64(secBuf[24:32])
				s.size = bo.Uint64(secBuf[32:40])
				s.link = bo.Uint32(secBuf[40:44])
				s.entSize = bo.Uint64(secBuf[56:64])
			} else {
				s.flags = uint64(bo.Uint32(secBuf[8:12]))
				s.addr = uint64(bo.Uint32(secBuf[12:16]))
				s.offset = uint64(bo.Uint32(secBuf[16:20]))
				s.size = uint64(bo.Uint32(secBuf[20:24]))
				s.link = bo.Uint32(secBuf[24:28])
				s.entSize = uint64(bo.Uint32(secBuf[36:40]))
			}
			secs = append(secs, s)
		}
	}

	// Resolve section names via .shstrtab
	if int(shstrndx) < len(secs) {
		ss := secs[shstrndx]
		if ss.size > 0 && ss.size <= maxELFStrTab && ss.offset+ss.size <= uint64(size) {
			shstr := make([]byte, ss.size)
			if n, _ := r.ReadAt(shstr, int64(ss.offset)); n == len(shstr) {
				for i := range secs {
					secs[i].name = readCStringAt(shstr, int(secs[i].nameIdx))
				}
			}
		}
	}

	for _, s := range secs {
		if s.shType == 8 || s.size == 0 || s.offset >= uint64(size) { // skip SHT_NOBITS
			continue
		}
		rawSz := int64(s.size)
		if rawSz > size-int64(s.offset) {
			rawSz = size - int64(s.offset)
		}
		idx.sections = append(idx.sections, sectionSpan{
			name:    s.name,
			fileOff: int64(s.offset),
			rawSize: rawSz,
			va:      s.addr,
			vSize:   s.size,
			exec:    (s.flags & 0x4) != 0, // SHF_EXECINSTR
		})
	}

	if entryVA != 0 {
		if epOff, ok := idx.VAToFileOffset(entryVA); ok {
			idx.Symbols = append(idx.Symbols, Symbol{
				Name:       "_start",
				Kind:       "ENTRY",
				FileOffset: epOff,
				VA:         entryVA,
				Section:    idx.sectionNameAtOffset(epOff),
			})
		}
	}

	// Parse SHT_SYMTAB (2) and SHT_DYNSYM (11)
	for _, s := range secs {
		if s.shType != 2 && s.shType != 11 {
			continue
		}
		minSym := uint64(16)
		if is64 {
			minSym = 24
		}
		if s.entSize < minSym || s.offset+s.size > uint64(size) || int(s.link) >= len(secs) {
			continue
		}
		strSec := secs[s.link]
		if strSec.size == 0 || strSec.size > maxELFStrTab || strSec.offset+strSec.size > uint64(size) {
			continue
		}
		strtab := make([]byte, strSec.size)
		if n, _ := r.ReadAt(strtab, int64(strSec.offset)); n < len(strtab) {
			continue
		}
		symCount := s.size / s.entSize
		if symCount > 2048 {
			symCount = 2048
		}
		ent := make([]byte, s.entSize)
		for k := uint64(0); k < symCount && len(idx.Symbols) < maxSymbols; k++ {
			if n, _ := r.ReadAt(ent, int64(s.offset+k*s.entSize)); n < int(minSym) {
				break
			}
			var stName uint32
			var stInfo byte
			var stVal, stSize uint64
			if is64 {
				stName = bo.Uint32(ent[0:4])
				stInfo = ent[4]
				stVal = bo.Uint64(ent[8:16])
				stSize = bo.Uint64(ent[16:24])
			} else {
				stName = bo.Uint32(ent[0:4])
				stVal = uint64(bo.Uint32(ent[4:8]))
				stSize = uint64(bo.Uint32(ent[8:12]))
				stInfo = ent[12]
			}
			symName := readCStringAt(strtab, int(stName))
			if symName == "" || stVal == 0 {
				continue
			}
			symOff, ok := idx.VAToFileOffset(stVal)
			if !ok {
				continue
			}
			kind := "ELF_SYM"
			if (stInfo & 0x0F) == 2 { // STT_FUNC
				kind = "ELF_FUNC"
			}
			idx.Symbols = append(idx.Symbols, Symbol{
				Name:       symName,
				Kind:       kind,
				FileOffset: symOff,
				VA:         stVal,
				Size:       int64(stSize),
				Section:    idx.sectionNameAtOffset(symOff),
			})
		}
	}
}

func (idx *Index) buildRaw(r io.ReaderAt, size int64) {
	idx.Format = "RAW"
	idx.Arch = "x86-64"
	scanSz := size
	if scanSz > maxRawScanBytes {
		scanSz = maxRawScanBytes
	}
	idx.sections = []sectionSpan{{
		name:    "raw",
		fileOff: 0,
		rawSize: scanSz,
		va:      0,
		vSize:   uint64(scanSz),
		exec:    true,
	}}
}

func (idx *Index) scanCodeSections(r io.ReaderAt, size int64, targets map[uint64]Symbol) {
	if len(targets) == 0 {
		return
	}
	var scanned int64
	for _, sec := range idx.sections {
		if !sec.exec || sec.rawSize <= 0 || scanned >= maxCodeScanBytes {
			continue
		}
		secLen := sec.rawSize
		if secLen > maxCodeScanBytes-scanned {
			secLen = maxCodeScanBytes - scanned
		}
		if sec.fileOff+secLen > size {
			secLen = size - sec.fileOff
		}
		if secLen < 4 {
			continue
		}
		code := make([]byte, secLen)
		n, _ := r.ReadAt(code, sec.fileOff)
		if n < 4 {
			continue
		}
		code = code[:n]
		scanned += int64(n)

		switch idx.Arch {
		case "ARM64":
			idx.scanARM64Code(code, sec, targets)
		case "x86-32":
			idx.scanX86Code(code, sec, targets, false)
		default:
			idx.scanX86Code(code, sec, targets, true)
		}
	}
}

func (idx *Index) addRef(fromOff int64, fromVA, toVA uint64, kind string, sym Symbol) {
	if len(idx.Refs) >= maxXRefResults {
		return
	}
	toOff := sym.FileOffset
	if toOff < 0 {
		if resolved, ok := idx.VAToFileOffset(toVA); ok {
			toOff = resolved
		}
	}
	dispName := sym.Name
	if sym.DemangledName != "" {
		dispName = sym.DemangledName
	}
	idx.Refs = append(idx.Refs, Reference{
		FromOffset: fromOff,
		FromVA:     fromVA,
		ToOffset:   toOff,
		ToVA:       toVA,
		Kind:       kind,
		TargetName: dispName,
		Detail:     fmt.Sprintf("%s 0x%X -> %s", kind, toVA, dispName),
	})
}

func (idx *Index) scanX86Code(code []byte, sec sectionSpan, targets map[uint64]Symbol, is64 bool) {
	n := len(code)
	for i := 0; i < n && len(idx.Refs) < maxXRefResults; i++ {
		b := code[i]
		instrOff := sec.fileOff + int64(i)
		instrVA := sec.va + uint64(i)

		// 1. E8 rel32 (CALL) / E9 rel32 (JMP)
		if (b == 0xE8 || b == 0xE9) && i+5 <= n {
			rel := int64(int32(binary.LittleEndian.Uint32(code[i+1 : i+5])))
			targetVA := uint64(int64(instrVA) + 5 + rel)
			if sym, ok := targets[targetVA]; ok {
				kind := "CALL"
				if b == 0xE9 {
					kind = "JMP"
				}
				idx.addRef(instrOff, instrVA, targetVA, kind, sym)
				i += 4
				continue
			}
		}

		// 2. FF 15 disp32 / FF 25 disp32 (IAT CALL / JMP)
		if b == 0xFF && i+6 <= n && (code[i+1] == 0x15 || code[i+1] == 0x25) {
			imm := binary.LittleEndian.Uint32(code[i+2 : i+6])
			var targetVA uint64
			if is64 {
				targetVA = uint64(int64(instrVA) + 6 + int64(int32(imm)))
			} else {
				targetVA = uint64(imm)
			}
			if sym, ok := targets[targetVA]; ok {
				kind := "CALL_IAT"
				if code[i+1] == 0x25 {
					kind = "JMP_IAT"
				}
				idx.addRef(instrOff, instrVA, targetVA, kind, sym)
				i += 5
				continue
			}
		}

		// 3. x86-64 RIP-relative LEA: (48|4C) 8D modrm disp32 where (modrm & 0xC7) == 0x05
		if is64 && (b == 0x48 || b == 0x4C) && i+7 <= n && code[i+1] == 0x8D && (code[i+2]&0xC7) == 0x05 {
			disp := int64(int32(binary.LittleEndian.Uint32(code[i+3 : i+7])))
			targetVA := uint64(int64(instrVA) + 7 + disp)
			if sym, ok := targets[targetVA]; ok {
				idx.addRef(instrOff, instrVA, targetVA, "LEA_RIP", sym)
				i += 6
				continue
			}
		}

		// 4. x86-32 PUSH imm32 (0x68 imm32) referencing string/symbol VA
		if !is64 && b == 0x68 && i+5 <= n {
			targetVA := uint64(binary.LittleEndian.Uint32(code[i+1 : i+5]))
			if sym, ok := targets[targetVA]; ok {
				idx.addRef(instrOff, instrVA, targetVA, "PUSH_IMM", sym)
				i += 4
				continue
			}
		}
	}
}

func (idx *Index) scanARM64Code(code []byte, sec sectionSpan, targets map[uint64]Symbol) {
	n := len(code)
	for i := 0; i+4 <= n && len(idx.Refs) < maxXRefResults; i += 4 {
		w := binary.LittleEndian.Uint32(code[i : i+4])
		instrOff := sec.fileOff + int64(i)
		instrVA := sec.va + uint64(i)

		// BL / B imm26
		if (w&0x7C000000) == 0x14000000 {
			imm26 := int32((w & 0x03FFFFFF) << 6) >> 6
			targetVA := uint64(int64(instrVA) + int64(imm26)*4)
			if sym, ok := targets[targetVA]; ok {
				kind := "B"
				if (w & 0x80000000) != 0 {
					kind = "BL"
				}
				idx.addRef(instrOff, instrVA, targetVA, kind, sym)
				continue
			}
		}

		// ADRP Xd, page + immediate following ADD Xd, Xd, #imm12
		if (w&0x9F000000) == 0x90000000 && i+8 <= n {
			rd := w & 0x1F
			immlo := (w >> 29) & 0x3
			immhi := (w >> 5) & 0x7FFFF
			imm21 := int32(((immhi<<2)|immlo)<<11) >> 11
			pageBase := (instrVA &^ 0xFFF) + uint64(int64(imm21)<<12)

			w2 := binary.LittleEndian.Uint32(code[i+4 : i+8])
			// ADD (immediate, 64-bit): 1 0 0 10001 sh(2) imm12 Rn Rd
			if (w2&0xFF000000) == 0x91000000 {
				rn := (w2 >> 5) & 0x1F
				rd2 := w2 & 0x1F
				if rn == rd && rd2 == rd {
					imm12 := uint64((w2 >> 10) & 0xFFF)
					if ((w2 >> 22) & 0x3) == 1 {
						imm12 <<= 12
					}
					targetVA := pageBase + imm12
					if sym, ok := targets[targetVA]; ok {
						idx.addRef(instrOff, instrVA, targetVA, "ADRP_ADD", sym)
						i += 4
					}
				}
			}
		}
	}
}

func readCStringAt(buf []byte, off int) string {
	if off < 0 || off >= len(buf) {
		return ""
	}
	end := off
	for end < len(buf) && buf[end] != 0 && end-off < 256 {
		end++
	}
	return string(buf[off:end])
}
