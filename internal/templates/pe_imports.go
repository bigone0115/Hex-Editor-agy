package templates

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxPESections       = 128
	maxPEImportDLLs     = 256
	maxPEImportsPerDLL  = 1024
	maxPETotalImports   = 8192
	maxPEDelayDLLs      = 128
	maxPEExports        = 2048
	maxPERichEntries    = 128
	maxPEImportNameLen  = 256
	peDirExport         = 0
	peDirImport         = 1
	peDirDelayImport    = 13
	peDataDirectoryMax  = 16
	peRichScanMaxOffset = 64 * 1024
)

// PESectionInfo describes one PE IMAGE_SECTION_HEADER with exact file offsets.
type PESectionInfo struct {
	Index           int
	Name            string
	HeaderOffset    int64
	VirtualSize     uint32
	VirtualAddress  uint32
	RawSize         uint32
	RawOffset       uint32
	Characteristics uint32
}

// PEImportFunc represents a single imported function (named or ordinal) from a DLL.
type PEImportFunc struct {
	DLL           string
	Name          string
	Ordinal       uint16
	IsOrdinal     bool
	Hint          uint16
	DelayLoad     bool
	ThunkOffset   int64 // File offset of ILT/IAT entry
	NameOffset    int64 // File offset of IMAGE_IMPORT_BY_NAME (or ThunkOffset if ordinal)
}

// PEImportDLL groups all imported functions from one DLL descriptor.
type PEImportDLL struct {
	Name             string
	DelayLoad        bool
	DescriptorOffset int64
	NameOffset       int64
	Functions        []PEImportFunc
}

// PEExportFunc represents a single exported symbol from the PE Export Directory.
type PEExportFunc struct {
	Name       string
	Ordinal    uint32
	RVA        uint32
	NameOffset int64
}

// PEImportTable aggregates PE header metadata, sections, standard imports, delay-load imports, and exports.
type PEImportTable struct {
	Is64             bool
	Machine          uint16
	TimeDateStamp    uint32
	TimestampOffset  int64
	EntryPointRVA    uint32
	EntryPointOffset int64 // File offset of AddressOfEntryPoint field
	ImageBase        uint64
	SizeOfHeaders    uint32
	LFANew           int64
	Sections         []PESectionInfo
	DLLs             []PEImportDLL
	Exports          []PEExportFunc
	TotalImports     int
	Warnings         []string
}

// PERichEntry represents one decoded comp.id record inside the Microsoft Rich Header.
type PERichEntry struct {
	ProdID      uint16
	BuildID     uint16
	Count       uint32
	ProductName string
}

// PERichHeader represents a decoded PE Rich Header located between the DOS stub and PE header.
type PERichHeader struct {
	Found      bool
	DanSOffset int64
	RichOffset int64
	XORKey     uint32
	Entries    []PERichEntry
}

// RVAToFileOffset translates a PE Relative Virtual Address (RVA) to a raw file offset using section headers.
func (t *PEImportTable) RVAToFileOffset(rva uint64, fileSize int64) (int64, bool) {
	if rva == 0 || fileSize <= 0 {
		return 0, false
	}
	uFileSize := uint64(fileSize)
	for _, s := range t.Sections {
		span := uint64(s.VirtualSize)
		if uint64(s.RawSize) > span {
			span = uint64(s.RawSize)
		}
		if span == 0 {
			continue
		}
		va := uint64(s.VirtualAddress)
		if rva >= va && rva-va < span {
			delta := rva - va
			if delta >= uint64(s.RawSize) {
				return 0, false
			}
			rawOff := uint64(s.RawOffset)
			if rawOff >= uFileSize || delta >= uFileSize-rawOff {
				return 0, false
			}
			return int64(rawOff + delta), true
		}
	}
	// Fallback: RVA inside PE headers (bounded by SizeOfHeaders when present, else 0x1000)
	hdrLimit := uint64(t.SizeOfHeaders)
	if hdrLimit == 0 {
		hdrLimit = 0x1000
	}
	if rva < hdrLimit && rva < uFileSize {
		return int64(rva), true
	}
	return 0, false
}

// ParsePEImports parses PE32/PE32+ headers, sections, standard Import Table (ILT/IAT, named & ordinal),
// Delay-Load Import Table, and Export Directory using streaming io.ReaderAt (zero full-file copy).
func ParsePEImports(r io.ReaderAt, size int64) (*PEImportTable, error) {
	if r == nil || size < 64 {
		return nil, errors.New("PE 파일이 최소 DOS 헤더 크기(64 B)보다 짧습니다")
	}
	var dos [64]byte
	if err := readFullAtPE(r, dos[:], 0); err != nil {
		return nil, err
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return nil, errors.New("유효한 MZ 시그니처가 아닙니다")
	}
	lfanew := int64(binary.LittleEndian.Uint32(dos[60:64]))
	if lfanew < 64 || lfanew > size-24 {
		return nil, fmt.Errorf("e_lfanew(0x%X)가 파일 범위(0x%X)를 벗어납니다", lfanew, size)
	}
	var nt [24]byte
	if err := readFullAtPE(r, nt[:], lfanew); err != nil {
		return nil, err
	}
	if !bytes.Equal(nt[0:4], []byte{'P', 'E', 0, 0}) {
		return nil, errors.New("유효한 PE\\0\\0 시그니처가 아닙니다")
	}

	machine := binary.LittleEndian.Uint16(nt[4:6])
	numSec := int(binary.LittleEndian.Uint16(nt[6:8]))
	ts := binary.LittleEndian.Uint32(nt[8:12])
	optSize := int64(binary.LittleEndian.Uint16(nt[20:22]))
	optOff := lfanew + 24
	if optSize < 24 || optSize > size-optOff {
		return nil, fmt.Errorf("Optional Header 크기(%d B)가 유효하지 않습니다", optSize)
	}

	optRead := optSize
	if optRead > 512 {
		optRead = 512
	}
	opt := make([]byte, optRead)
	if err := readFullAtPE(r, opt, optOff); err != nil {
		return nil, err
	}
	optMagic := binary.LittleEndian.Uint16(opt[0:2])
	if optMagic != 0x10B && optMagic != 0x20B {
		return nil, fmt.Errorf("지원하지 않는 PE Optional Header Magic: 0x%04X", optMagic)
	}
	is64 := optMagic == 0x20B

	tbl := &PEImportTable{
		Is64:             is64,
		Machine:          machine,
		TimeDateStamp:    ts,
		TimestampOffset:  lfanew + 8,
		EntryPointRVA:    binary.LittleEndian.Uint32(opt[16:20]),
		EntryPointOffset: optOff + 16,
		LFANew:           lfanew,
	}

	if len(opt) >= 64 {
		tbl.SizeOfHeaders = binary.LittleEndian.Uint32(opt[60:64])
	}

	var dirBase int
	if is64 {
		if len(opt) >= 32 {
			tbl.ImageBase = binary.LittleEndian.Uint64(opt[24:32])
		}
		dirBase = 112
	} else {
		if len(opt) >= 32 {
			tbl.ImageBase = uint64(binary.LittleEndian.Uint32(opt[28:32]))
		}
		dirBase = 96
	}

	var dataDirs [peDataDirectoryMax]struct{ rva, sz uint32 }
	if len(opt) >= dirBase {
		numRvaOff := dirBase - 4
		numDirs := uint32(0)
		if numRvaOff >= 0 && numRvaOff+4 <= len(opt) {
			numDirs = binary.LittleEndian.Uint32(opt[numRvaOff : numRvaOff+4])
		}
		if numDirs > peDataDirectoryMax {
			numDirs = peDataDirectoryMax
		}
		for i := uint32(0); i < numDirs; i++ {
			do := dirBase + int(i)*8
			if do+8 > len(opt) {
				break
			}
			dataDirs[i].rva = binary.LittleEndian.Uint32(opt[do : do+4])
			dataDirs[i].sz = binary.LittleEndian.Uint32(opt[do+4 : do+8])
		}
	}

	// Parse Section Headers
	secTableOff := optOff + optSize
	secCap := numSec
	if secCap > maxPESections {
		secCap = maxPESections
		tbl.Warnings = append(tbl.Warnings, fmt.Sprintf("섹션 수(%d)가 상한(%d)을 초과해 일부만 해석했습니다", numSec, maxPESections))
	}
	var secBuf [40]byte
	for i := 0; i < secCap; i++ {
		so := secTableOff + int64(i)*40
		if so > size-40 {
			tbl.Warnings = append(tbl.Warnings, fmt.Sprintf("섹션 헤더[%d]가 파일 끝에서 잘렸습니다", i))
			break
		}
		if err := readFullAtPE(r, secBuf[:], so); err != nil {
			break
		}
		tbl.Sections = append(tbl.Sections, PESectionInfo{
			Index:           i,
			Name:            strings.TrimRight(string(secBuf[0:8]), "\x00"),
			HeaderOffset:    so,
			VirtualSize:     binary.LittleEndian.Uint32(secBuf[8:12]),
			VirtualAddress:  binary.LittleEndian.Uint32(secBuf[12:16]),
			RawSize:         binary.LittleEndian.Uint32(secBuf[16:20]),
			RawOffset:       binary.LittleEndian.Uint32(secBuf[20:24]),
			Characteristics: binary.LittleEndian.Uint32(secBuf[36:40]),
		})
	}

	// 1. Standard Import Directory (ILT / IAT)
	if impDir := dataDirs[peDirImport]; impDir.rva != 0 {
		parseStandardImports(r, size, tbl, impDir.rva)
	}

	// 2. Delay-Load Import Directory
	if delDir := dataDirs[peDirDelayImport]; delDir.rva != 0 {
		parseDelayImports(r, size, tbl, delDir.rva)
	}

	// 3. Export Directory
	if expDir := dataDirs[peDirExport]; expDir.rva != 0 {
		parseExports(r, size, tbl, expDir.rva)
	}

	return tbl, nil
}

func parseStandardImports(r io.ReaderAt, size int64, tbl *PEImportTable, dirRVA uint32) {
	dirOff, ok := tbl.RVAToFileOffset(uint64(dirRVA), size)
	if !ok {
		tbl.Warnings = append(tbl.Warnings, fmt.Sprintf("Import Directory RVA(0x%X)를 파일 오프셋으로 변환할 수 없습니다", dirRVA))
		return
	}

	var desc [20]byte
	seenThunk := make(map[int64]bool)
	for i := 0; i < maxPEImportDLLs && tbl.TotalImports < maxPETotalImports; i++ {
		off := dirOff + int64(i)*20
		if off < 0 || off > size-20 {
			break
		}
		if err := readFullAtPE(r, desc[:], off); err != nil {
			break
		}
		origFirstThunk := binary.LittleEndian.Uint32(desc[0:4])
		nameRVA := binary.LittleEndian.Uint32(desc[12:16])
		firstThunk := binary.LittleEndian.Uint32(desc[16:20])
		if origFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			break
		}
		dllNameOff, ok := tbl.RVAToFileOffset(uint64(nameRVA), size)
		if !ok {
			continue
		}
		dllName := readCStringAtPE(r, size, dllNameOff, maxPEImportNameLen)
		if dllName == "" {
			continue
		}

		thunkRVA := origFirstThunk
		if thunkRVA == 0 {
			thunkRVA = firstThunk
		}
		remain := maxPETotalImports - tbl.TotalImports
		funcs := parseImportThunkArray(r, size, tbl, dllName, uint64(thunkRVA), false, false, remain, seenThunk)
		tbl.DLLs = append(tbl.DLLs, PEImportDLL{
			Name:             dllName,
			DelayLoad:        false,
			DescriptorOffset: off,
			NameOffset:       dllNameOff,
			Functions:        funcs,
		})
		tbl.TotalImports += len(funcs)
	}
}

func parseDelayImports(r io.ReaderAt, size int64, tbl *PEImportTable, dirRVA uint32) {
	dirOff, ok := tbl.RVAToFileOffset(uint64(dirRVA), size)
	if !ok {
		return
	}

	var desc [32]byte
	seenThunk := make(map[int64]bool)
	for i := 0; i < maxPEDelayDLLs && tbl.TotalImports < maxPETotalImports; i++ {
		off := dirOff + int64(i)*32
		if off < 0 || off > size-32 {
			break
		}
		if err := readFullAtPE(r, desc[:], off); err != nil {
			break
		}
		grAttrs := binary.LittleEndian.Uint32(desc[0:4])
		szName := binary.LittleEndian.Uint32(desc[4:8])
		pIAT := binary.LittleEndian.Uint32(desc[12:16])
		pINT := binary.LittleEndian.Uint32(desc[16:20])
		if szName == 0 && pIAT == 0 && pINT == 0 {
			break
		}

		isVA := (grAttrs & 1) == 0
		toRVA := func(v uint32) (uint64, bool) {
			if !isVA {
				return uint64(v), true
			}
			if uint64(v) < tbl.ImageBase {
				return 0, false
			}
			return uint64(v) - tbl.ImageBase, true
		}

		nameRVA, ok := toRVA(szName)
		if !ok {
			continue
		}
		dllNameOff, ok := tbl.RVAToFileOffset(nameRVA, size)
		if !ok {
			continue
		}
		dllName := readCStringAtPE(r, size, dllNameOff, maxPEImportNameLen)
		if dllName == "" {
			continue
		}

		thunkRaw := pINT
		if thunkRaw == 0 {
			thunkRaw = pIAT
		}
		thunkRVA, ok := toRVA(thunkRaw)
		if !ok {
			continue
		}
		remain := maxPETotalImports - tbl.TotalImports
		funcs := parseImportThunkArray(r, size, tbl, dllName, thunkRVA, true, isVA, remain, seenThunk)
		tbl.DLLs = append(tbl.DLLs, PEImportDLL{
			Name:             dllName,
			DelayLoad:        true,
			DescriptorOffset: off,
			NameOffset:       dllNameOff,
			Functions:        funcs,
		})
		tbl.TotalImports += len(funcs)
	}
}

func parseImportThunkArray(r io.ReaderAt, size int64, tbl *PEImportTable, dllName string, thunkRVA uint64, delayLoad, isVA bool, maxCount int, seenThunk map[int64]bool) []PEImportFunc {
	if thunkRVA == 0 || maxCount <= 0 {
		return nil
	}
	thunkOff, ok := tbl.RVAToFileOffset(thunkRVA, size)
	if !ok {
		return nil
	}
	if seenThunk != nil {
		if seenThunk[thunkOff] {
			return nil
		}
		seenThunk[thunkOff] = true
	}

	step := int64(4)
	if tbl.Is64 {
		step = 8
	}
	limit := maxPEImportsPerDLL
	if maxCount < limit {
		limit = maxCount
	}
	var entryBuf [8]byte
	var funcs []PEImportFunc

	for idx := 0; idx < limit; idx++ {
		curOff := thunkOff + int64(idx)*step
		if curOff < 0 || curOff > size-step {
			break
		}
		if err := readFullAtPE(r, entryBuf[:step], curOff); err != nil {
			break
		}

		var val uint64
		var isOrd bool
		if tbl.Is64 {
			val = binary.LittleEndian.Uint64(entryBuf[:8])
			isOrd = (val & (1 << 63)) != 0
		} else {
			val = uint64(binary.LittleEndian.Uint32(entryBuf[:4]))
			isOrd = (val & (1 << 31)) != 0
		}
		if val == 0 {
			break
		}

		if isOrd {
			ord := uint16(val & 0xFFFF)
			funcs = append(funcs, PEImportFunc{
				DLL:         dllName,
				Name:        fmt.Sprintf("Ordinal#%d", ord),
				Ordinal:     ord,
				IsOrdinal:   true,
				DelayLoad:   delayLoad,
				ThunkOffset: curOff,
				NameOffset:  curOff,
			})
			continue
		}

		byNameRVA := val
		if isVA {
			if byNameRVA < tbl.ImageBase {
				continue
			}
			byNameRVA -= tbl.ImageBase
		}
		byNameOff, ok := tbl.RVAToFileOffset(byNameRVA, size)
		if !ok || byNameOff > size-3 {
			continue
		}
		var hintBuf [2]byte
		if err := readFullAtPE(r, hintBuf[:], byNameOff); err != nil {
			continue
		}
		hint := binary.LittleEndian.Uint16(hintBuf[:])
		fnName := readCStringAtPE(r, size, byNameOff+2, maxPEImportNameLen)
		if fnName == "" {
			continue
		}
		funcs = append(funcs, PEImportFunc{
			DLL:         dllName,
			Name:        fnName,
			Hint:        hint,
			DelayLoad:   delayLoad,
			ThunkOffset: curOff,
			NameOffset:  byNameOff + 2,
		})
	}
	return funcs
}

func parseExports(r io.ReaderAt, size int64, tbl *PEImportTable, dirRVA uint32) {
	dirOff, ok := tbl.RVAToFileOffset(uint64(dirRVA), size)
	if !ok || dirOff > size-40 {
		return
	}
	var hdr [40]byte
	if err := readFullAtPE(r, hdr[:], dirOff); err != nil {
		return
	}
	ordBase := binary.LittleEndian.Uint32(hdr[16:20])
	numFuncs := binary.LittleEndian.Uint32(hdr[20:24])
	numNames := binary.LittleEndian.Uint32(hdr[24:28])
	addrFuncsRVA := binary.LittleEndian.Uint32(hdr[28:32])
	addrNamesRVA := binary.LittleEndian.Uint32(hdr[32:36])
	addrOrdsRVA := binary.LittleEndian.Uint32(hdr[36:40])

	funcsOff, okF := tbl.RVAToFileOffset(uint64(addrFuncsRVA), size)
	namesOff, okN := tbl.RVAToFileOffset(uint64(addrNamesRVA), size)
	ordsOff, okO := tbl.RVAToFileOffset(uint64(addrOrdsRVA), size)
	if !okF || !okN || !okO {
		return
	}

	limitU := numNames
	if limitU > maxPEExports {
		limitU = maxPEExports
	}
	limit := int(limitU)
	var u32Buf [4]byte
	var u16Buf [2]byte
	for i := 0; i < limit; i++ {
		nPtrOff := namesOff + int64(i)*4
		oPtrOff := ordsOff + int64(i)*2
		if nPtrOff > size-4 || oPtrOff > size-2 {
			break
		}
		if readFullAtPE(r, u32Buf[:], nPtrOff) != nil || readFullAtPE(r, u16Buf[:], oPtrOff) != nil {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(u32Buf[:])
		ordIdx := uint32(binary.LittleEndian.Uint16(u16Buf[:]))
		if ordIdx >= numFuncs {
			continue
		}
		fPtrOff := funcsOff + int64(ordIdx)*4
		if fPtrOff > size-4 || readFullAtPE(r, u32Buf[:], fPtrOff) != nil {
			continue
		}
		fnRVA := binary.LittleEndian.Uint32(u32Buf[:])
		nOff, ok := tbl.RVAToFileOffset(uint64(nameRVA), size)
		if !ok {
			continue
		}
		name := readCStringAtPE(r, size, nOff, maxPEImportNameLen)
		if name == "" {
			continue
		}
		tbl.Exports = append(tbl.Exports, PEExportFunc{
			Name:       name,
			Ordinal:    ordBase + ordIdx,
			RVA:        fnRVA,
			NameOffset: nOff,
		})
	}
}

// ParsePERichHeader locates and XOR-decodes the Microsoft Rich Header between the DOS header and PE header.
func ParsePERichHeader(r io.ReaderAt, size int64) (*PERichHeader, error) {
	if r == nil || size < 64 {
		return &PERichHeader{Found: false}, nil
	}
	var dos [64]byte
	if err := readFullAtPE(r, dos[:], 0); err != nil {
		return nil, err
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return &PERichHeader{Found: false}, nil
	}
	lfanew := int64(binary.LittleEndian.Uint32(dos[60:64]))
	if lfanew <= 0x40 || lfanew > size {
		return &PERichHeader{Found: false}, nil
	}
	scanEnd := lfanew
	if scanEnd > peRichScanMaxOffset {
		scanEnd = peRichScanMaxOffset
	}
	stubLen := scanEnd - 0x40
	if stubLen < 32 {
		return &PERichHeader{Found: false}, nil
	}
	stub := make([]byte, stubLen)
	if err := readFullAtPE(r, stub, 0x40); err != nil {
		return nil, err
	}

	// Search backward for "Rich" markers (using LastIndex) in case the DOS stub text contains "Rich".
	const dansMagic uint32 = 0x536E6144
	searchEnd := len(stub)
	for searchEnd >= 24 {
		richIdx := bytes.LastIndex(stub[:searchEnd], []byte{'R', 'i', 'c', 'h'})
		if richIdx < 16 {
			return &PERichHeader{Found: false}, nil
		}
		if richIdx+8 > len(stub) {
			searchEnd = richIdx
			continue
		}
		xorKey := binary.LittleEndian.Uint32(stub[richIdx+4 : richIdx+8])

		// Scan backward in 4-byte aligned steps from richIdx for XOR-encoded "DanS" (0x536E6144)
		dansIdx := -1
		for i := richIdx - 4; i >= 0; i -= 4 {
			w := binary.LittleEndian.Uint32(stub[i:i+4]) ^ xorKey
			if w == dansMagic {
				dansIdx = i
				break
			}
		}
		if dansIdx < 0 || richIdx-dansIdx < 16 || (richIdx-(dansIdx+16))%8 != 0 {
			searchEnd = richIdx
			continue
		}

		// Verify 3 zero padding DWORDs immediately after DanS
		padOK := true
		for pad := 1; pad <= 3; pad++ {
			off := dansIdx + pad*4
			if off+4 > richIdx || (binary.LittleEndian.Uint32(stub[off:off+4])^xorKey) != 0 {
				padOK = false
				break
			}
		}
		if !padOK {
			searchEnd = richIdx
			continue
		}

		rh := &PERichHeader{
			Found:      true,
			DanSOffset: 0x40 + int64(dansIdx),
			RichOffset: 0x40 + int64(richIdx),
			XORKey:     xorKey,
		}

		for off := dansIdx + 16; off+8 <= richIdx && len(rh.Entries) < maxPERichEntries; off += 8 {
			compID := binary.LittleEndian.Uint32(stub[off:off+4]) ^ xorKey
			count := binary.LittleEndian.Uint32(stub[off+4:off+8]) ^ xorKey
			buildID := uint16(compID & 0xFFFF)
			prodID := uint16(compID >> 16)
			rh.Entries = append(rh.Entries, PERichEntry{
				ProdID:      prodID,
				BuildID:     buildID,
				Count:       count,
				ProductName: lookupRichProductName(prodID),
			})
		}
		return rh, nil
	}
	return &PERichHeader{Found: false}, nil
}

func lookupRichProductName(prodID uint16) string {
	switch prodID {
	case 0x0001:
		return "Import0 (Linker Import)"
	case 0x0004:
		return "Linker"
	case 0x000A:
		return "CvtRes"
	case 0x005D:
		return "Implib"
	case 0x0093:
		return "Import (MSVC)"
	case 0x0094:
		return "Linker (MSVC)"
	case 0x0095:
		return "MASM (ML)"
	case 0x00AA:
		return "UTC C Compiler"
	case 0x00AB:
		return "UTC C++ Compiler"
	case 0x00FF:
		return "Resource Compiler / CvtRes"
	case 0x0102:
		return "Linker (VS2017+)"
	case 0x0103:
		return "MASM (VS2017+)"
	case 0x0104:
		return "UTC C (VS2017+)"
	case 0x0105:
		return "UTC C++ (VS2017+)"
	default:
		return fmt.Sprintf("ProdID 0x%04X", prodID)
	}
}

func readFullAtPE(r io.ReaderAt, dst []byte, off int64) error {
	if len(dst) == 0 {
		return nil
	}
	n, err := r.ReadAt(dst, off)
	if n == len(dst) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func readCStringAtPE(r io.ReaderAt, size, off int64, maxLen int) string {
	if off < 0 || off >= size || maxLen <= 0 {
		return ""
	}
	if maxLen > maxPEImportNameLen {
		maxLen = maxPEImportNameLen
	}
	toRead := int64(maxLen)
	if toRead > size-off {
		toRead = size - off
	}
	var stackBuf [maxPEImportNameLen]byte
	buf := stackBuf[:toRead]
	n, _ := r.ReadAt(buf, off)
	buf = buf[:n]
	if nul := bytes.IndexByte(buf, 0); nul >= 0 {
		buf = buf[:nul]
	}
	for _, b := range buf {
		if b < 0x20 || b > 0x7E {
			return ""
		}
	}
	return string(buf)
}
