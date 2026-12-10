package diff

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

const (
	maxStructZIPEntries = 2048
	maxStructELFPH      = 256
	maxStructELFSH      = 512
	maxELFShStrTabBytes = 1024 * 1024 // 1 MB safety cap for .shstrtab
)

func init() {
	RegisterAdapter(zipAdapter{})
	RegisterAdapter(elfAdapter{})
}

// ===========================================================================
// ZIP / ZIP64 Structure Adapter (Streaming ReadAt, Normalized Path + Occurrence)
// ===========================================================================

type zipAdapter struct{}

func (zipAdapter) FormatName() string { return "ZIP" }

func (zipAdapter) Match(head []byte) bool {
	return len(head) >= 4 && (bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(head[:4], []byte{'P', 'K', 0x05, 0x06}))
}

func (zipAdapter) Extract(r io.ReaderAt, size int64) ([]StructNode, bool, []string, error) {
	if size < 22 {
		return nil, false, nil, errors.New("ZIP 파일이 최소 EOCD 크기(22 B)보다 짧습니다")
	}
	searchLen := int64(65535 + 22)
	if size < searchLen {
		searchLen = size
	}
	tailStart := size - searchLen
	tail := make([]byte, searchLen)
	if err := readFullAt(r, tail, tailStart); err != nil {
		return nil, false, nil, err
	}

	eocdIdx := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if tail[i] == 'P' && tail[i+1] == 'K' && tail[i+2] == 0x05 && tail[i+3] == 0x06 {
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+22+commentLen == len(tail) {
				eocdIdx = i
				break
			}
		}
	}
	if eocdIdx < 0 {
		return nil, false, nil, errors.New("유효한 ZIP EOCD(PK\\x05\\x06)를 찾을 수 없습니다")
	}

	eocdOff := tailStart + int64(eocdIdx)
	eocd := tail[eocdIdx : eocdIdx+22]
	totalEntries := uint64(binary.LittleEndian.Uint16(eocd[10:12]))
	cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
	cdOffset := uint64(binary.LittleEndian.Uint32(eocd[16:20]))

	var nodes []StructNode
	var warnings []string
	partial := false
	isZIP64 := false

	addNode := func(path, key, typ, val string, off, length int64, raw []byte) {
		nodes = append(nodes, StructNode{
			Path:      path,
			Key:       key,
			TypeName:  typ,
			Value:     val,
			Offset:    off,
			Length:    length,
			RawHash:   crc32.ChecksumIEEE(raw),
			RawSHA256: sha256.Sum256(raw),
		})
	}

	addNode("ZIP.EOCD", "ZIP.EOCD", "EOCD[22]", fmt.Sprintf("Entries:%d CD@0x%X (%d B)", totalEntries, cdOffset, cdSize), eocdOff, 22, eocd)

	// Optional ZIP64 EOCD Locator & ZIP64 EOCD
	if eocdOff >= 20 {
		var loc [20]byte
		if err := readFullAt(r, loc[:], eocdOff-20); err == nil && bytes.Equal(loc[0:4], []byte{'P', 'K', 0x06, 0x07}) {
			z64Off := binary.LittleEndian.Uint64(loc[8:16])
			addNode("ZIP.ZIP64Locator", "ZIP.ZIP64Locator", "ZIP64_Locator[20]", fmt.Sprintf("ZIP64EOCD@0x%X", z64Off), eocdOff-20, 20, loc[:])
			if z64Off <= uint64(size) && uint64(size)-z64Off >= 56 {
				var z64 [56]byte
				if err := readFullAt(r, z64[:], int64(z64Off)); err == nil && bytes.Equal(z64[0:4], []byte{'P', 'K', 0x06, 0x06}) {
					isZIP64 = true
					totalEntries = binary.LittleEndian.Uint64(z64[32:40])
					cdSize = binary.LittleEndian.Uint64(z64[40:48])
					cdOffset = binary.LittleEndian.Uint64(z64[48:56])
					addNode("ZIP.ZIP64EOCD", "ZIP.ZIP64EOCD", "ZIP64_EOCD[56]", fmt.Sprintf("Entries:%d CD@0x%X (%d B)", totalEntries, cdOffset, cdSize), int64(z64Off), 56, z64[:])
				} else {
					partial = true
					warnings = append(warnings, "ZIP64 EOCD 시그니처가 유효하지 않습니다")
				}
			} else {
				partial = true
				warnings = append(warnings, "ZIP64 EOCD 오프셋이 파일 범위를 초과했습니다")
			}
		}
	}

	if cdOffset > uint64(size) || cdSize > uint64(size)-cdOffset {
		return nodes, true, append(warnings, "Central Directory 범위가 파일 크기를 초과했습니다"), nil
	}

	limit := totalEntries
	if limit > maxStructZIPEntries {
		limit = maxStructZIPEntries
		partial = true
		warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 수(%d)가 상한(%d)을 초과해 일부만 비교합니다", totalEntries, maxStructZIPEntries))
	}

	pos := cdOffset
	cdEnd := cdOffset + cdSize
	nameOcc := make(map[string]int, limit)
	var cdHdr [46]byte
	var streamBuf []byte

	for i := uint64(0); i < limit; i++ {
		if cdEnd-pos < 46 || uint64(size)-pos < 46 {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Central Directory 엔트리[%d]가 잘렸습니다", i))
			break
		}
		if err := readFullAt(r, cdHdr[:], int64(pos)); err != nil || !bytes.Equal(cdHdr[0:4], []byte{'P', 'K', 0x01, 0x02}) {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Central Directory 엔트리[%d] 헤더가 손상되었습니다", i))
			break
		}

		flags := binary.LittleEndian.Uint16(cdHdr[8:10])
		method := binary.LittleEndian.Uint16(cdHdr[10:12])
		crcVal := binary.LittleEndian.Uint32(cdHdr[16:20])
		comp := uint64(binary.LittleEndian.Uint32(cdHdr[20:24]))
		uncomp := uint64(binary.LittleEndian.Uint32(cdHdr[24:28]))
		nameLen := uint64(binary.LittleEndian.Uint16(cdHdr[28:30]))
		extraLen := uint64(binary.LittleEndian.Uint16(cdHdr[30:32]))
		commentLen := uint64(binary.LittleEndian.Uint16(cdHdr[32:34]))
		lhOff := uint64(binary.LittleEndian.Uint32(cdHdr[42:46]))

		recSize := 46 + nameLen + extraLen + commentLen
		if recSize > cdEnd-pos || recSize > uint64(size)-pos {
			partial = true
			warnings = append(warnings, fmt.Sprintf("CD 엔트리[%d] 레코드가 잘렸습니다", i))
			break
		}

		nameBuf := make([]byte, nameLen)
		if err := readFullAt(r, nameBuf, int64(pos+46)); err != nil {
			partial = true
			break
		}
		rawName := string(nameBuf)
		normName := normalizeZIPDiffPath(rawName)
		if normName == "" {
			normName = fmt.Sprintf("entry_%d", i)
		}

		// Parse ZIP64 extra field if needed (extraLen is uint16, max 65535 bytes)
		if comp == 0xFFFFFFFF || uncomp == 0xFFFFFFFF || lhOff == 0xFFFFFFFF {
			z64Parsed := false
			if extraLen > 0 {
				exBuf := make([]byte, extraLen)
				if err := readFullAt(r, exBuf, int64(pos+46+nameLen)); err == nil {
					if u, c, l, ok := parseZIP64ExtraDiff(exBuf, uncomp == 0xFFFFFFFF, comp == 0xFFFFFFFF, lhOff == 0xFFFFFFFF); ok {
						z64Parsed = true
						if uncomp == 0xFFFFFFFF {
							uncomp = u
						}
						if comp == 0xFFFFFFFF {
							comp = c
						}
						if lhOff == 0xFFFFFFFF {
							lhOff = l
						}
					}
				}
			}
			if !z64Parsed {
				partial = true
				warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s'의 ZIP64 Extra Field 해석에 실패했습니다", normName))
			}
		}

		occ := nameOcc[normName]
		nameOcc[normName] = occ + 1
		id := normName
		if occ > 0 {
			id = fmt.Sprintf("%s#%d", normName, occ)
		}
		prefix := fmt.Sprintf("ZIP.Entry[%s]", id)
		keyPrefix := fmt.Sprintf("ZIP.Entry[%q#%d]", normName, occ)

		addNode(prefix+".CD.Flags", keyPrefix+".CD.Flags", "uint16", fmt.Sprintf("0x%04X", flags), int64(pos+8), 2, cdHdr[8:10])
		addNode(prefix+".CD.Method", keyPrefix+".CD.Method", "uint16", fmt.Sprintf("%d", method), int64(pos+10), 2, cdHdr[10:12])
		addNode(prefix+".CD.CRC32", keyPrefix+".CD.CRC32", "uint32", fmt.Sprintf("0x%08X", crcVal), int64(pos+16), 4, cdHdr[16:20])
		addNode(prefix+".CD.CompressedSize", keyPrefix+".CD.CompressedSize", "uint64", fmt.Sprintf("%d B", comp), int64(pos+20), 4, cdHdr[20:24])
		addNode(prefix+".CD.UncompressedSize", keyPrefix+".CD.UncompressedSize", "uint64", fmt.Sprintf("%d B", uncomp), int64(pos+24), 4, cdHdr[24:28])
		addNode(prefix+".CD.LocalHeaderOffset", keyPrefix+".CD.LocalHeaderOffset", "uint64", fmt.Sprintf("0x%X", lhOff), int64(pos+42), 4, cdHdr[42:46])

		// Corresponding Local File Header & Payload Range & Optional Data Descriptor
		if lhOff <= uint64(size) && uint64(size)-lhOff >= 30 {
			var lfh [30]byte
			if err := readFullAt(r, lfh[:], int64(lhOff)); err == nil && bytes.Equal(lfh[0:4], []byte{'P', 'K', 0x03, 0x04}) {
				lhNameLen := uint64(binary.LittleEndian.Uint16(lfh[26:28]))
				lhExtraLen := uint64(binary.LittleEndian.Uint16(lfh[28:30]))
				lhCRC := binary.LittleEndian.Uint32(lfh[14:18])
				addNode(prefix+".LFH.CRC32", keyPrefix+".LFH.CRC32", "uint32", fmt.Sprintf("0x%08X", lhCRC), int64(lhOff+14), 4, lfh[14:18])

				hdrTotal := 30 + lhNameLen + lhExtraLen
				if hdrTotal <= uint64(size)-lhOff {
					dataOff := lhOff + hdrTotal
					if comp <= uint64(size)-dataOff {
						if streamBuf == nil {
							streamBuf = make([]byte, structStreamBufSize)
						}
						dataHash, dataSHA, derr := streamHashesWithBuf(r, int64(dataOff), int64(comp), streamBuf)
						if derr == nil {
							nodes = append(nodes, StructNode{
								Path:      prefix + ".Data",
								Key:       keyPrefix + ".Data",
								TypeName:  "ZIP_Payload",
								Value:     fmt.Sprintf("%d B (RawCRC 0x%08X)", comp, dataHash),
								Offset:    int64(dataOff),
								Length:    int64(comp),
								RawHash:   dataHash,
								RawSHA256: dataSHA,
							})
						} else {
							partial = true
							warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s' 페이로드 해시 실패: %v", id, derr))
						}
						// Optional Data Descriptor (Bit 3)
						if (flags & 0x0008) != 0 {
							ddOff := int64(dataOff + comp)
							if ddLen, ddCRCOff, ddCRCVal, ok := probeZIPDataDescriptorDiff(r, size, ddOff, comp, uncomp, isZIP64); ok {
								var cBuf [4]byte
								binary.LittleEndian.PutUint32(cBuf[:], ddCRCVal)
								addNode(prefix+".DataDescriptor.CRC32", keyPrefix+".DataDescriptor.CRC32", "uint32", fmt.Sprintf("0x%08X (%d B DD)", ddCRCVal, ddLen), ddCRCOff, 4, cBuf[:])
							} else {
								partial = true
								warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s'의 Data Descriptor를 오프셋 0x%X에서 확인하지 못했습니다", id, ddOff))
							}
						}
					} else {
						partial = true
						warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s' 페이로드 범위가 파일 크기를 초과했습니다", id))
					}
				} else {
					partial = true
					warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s' LFH 헤더가 파일 끝에서 잘렸습니다", id))
				}
			} else {
				partial = true
				warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s'의 Local File Header(0x%X)가 손상되었습니다", id, lhOff))
			}
		} else {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ZIP 엔트리 '%s'의 LFH 오프셋(0x%X)이 파일 범위를 벗어났습니다", id, lhOff))
		}

		pos += recSize
	}

	return nodes, partial, warnings, nil
}

func normalizeZIPDiffPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for {
		if strings.HasPrefix(s, "./") {
			s = s[2:]
		} else if strings.HasPrefix(s, "/") {
			s = s[1:]
		} else {
			break
		}
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	return s
}

func parseZIP64ExtraDiff(extra []byte, needU, needC, needL bool) (uint64, uint64, uint64, bool) {
	pos := 0
	for pos+4 <= len(extra) {
		id := binary.LittleEndian.Uint16(extra[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		pos += 4
		if pos+sz > len(extra) {
			break
		}
		if id == 0x0001 {
			sub := extra[pos : pos+sz]
			off := 0
			var u, c, l uint64
			if needU {
				if off+8 > len(sub) {
					return 0, 0, 0, false
				}
				u = binary.LittleEndian.Uint64(sub[off : off+8])
				off += 8
			}
			if needC {
				if off+8 > len(sub) {
					return 0, 0, 0, false
				}
				c = binary.LittleEndian.Uint64(sub[off : off+8])
				off += 8
			}
			if needL {
				if off+8 > len(sub) {
					return 0, 0, 0, false
				}
				l = binary.LittleEndian.Uint64(sub[off : off+8])
			}
			return u, c, l, true
		}
		pos += sz
	}
	return 0, 0, 0, false
}

func probeZIPDataDescriptorDiff(r io.ReaderAt, size, ddOff int64, comp, uncomp uint64, prefer64 bool) (int64, int64, uint32, bool) {
	if ddOff < 0 || ddOff+12 > size {
		return 0, 0, 0, false
	}
	avail := size - ddOff
	if avail > 24 {
		avail = 24
	}
	var peek [24]byte
	if err := readFullAt(r, peek[:avail], ddOff); err != nil {
		return 0, 0, 0, false
	}
	base := int64(0)
	if avail >= 4 && bytes.Equal(peek[0:4], []byte{'P', 'K', 0x07, 0x08}) {
		base = 4
	}
	try64 := func() (int64, int64, uint32, bool) {
		if base+20 > avail {
			return 0, 0, 0, false
		}
		cs := binary.LittleEndian.Uint64(peek[base+4 : base+12])
		us := binary.LittleEndian.Uint64(peek[base+12 : base+20])
		if cs == comp && us == uncomp {
			return base + 20, ddOff + base, binary.LittleEndian.Uint32(peek[base : base+4]), true
		}
		return 0, 0, 0, false
	}
	try32 := func() (int64, int64, uint32, bool) {
		if base+12 > avail {
			return 0, 0, 0, false
		}
		cs := uint64(binary.LittleEndian.Uint32(peek[base+4 : base+8]))
		us := uint64(binary.LittleEndian.Uint32(peek[base+8 : base+12]))
		if cs == comp && us == uncomp {
			return base + 12, ddOff + base, binary.LittleEndian.Uint32(peek[base : base+4]), true
		}
		return 0, 0, 0, false
	}
	if prefer64 {
		if l, o, c, ok := try64(); ok {
			return l, o, c, true
		}
		return try32()
	}
	if l, o, c, ok := try32(); ok {
		return l, o, c, true
	}
	return try64()
}

// ===========================================================================
// ELF Structure Adapter (32/64-bit, Little/Big Endian, Section Names + PH)
// ===========================================================================

type elfAdapter struct{}

func (elfAdapter) FormatName() string { return "ELF" }

func (elfAdapter) Match(head []byte) bool {
	return len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7F, 'E', 'L', 'F'})
}

func (elfAdapter) Extract(r io.ReaderAt, size int64) ([]StructNode, bool, []string, error) {
	if size < 52 {
		return nil, false, nil, errors.New("ELF 헤더가 최소 크기(52 B)보다 짧습니다")
	}
	var ident [16]byte
	if err := readFullAt(r, ident[:], 0); err != nil {
		return nil, false, nil, err
	}
	class := ident[4]
	dataEnc := ident[5]
	if (class != 1 && class != 2) || (dataEnc != 1 && dataEnc != 2) {
		return nil, false, nil, fmt.Errorf("유효하지 않은 ELF Class(%d) 또는 Endian(%d)", class, dataEnc)
	}
	is64 := class == 2
	hdrLen := int64(52)
	if is64 {
		hdrLen = 64
	}
	if size < hdrLen {
		return nil, false, nil, fmt.Errorf("ELF%d 헤더가 잘렸습니다 (%d B < %d B)", map[bool]int{true: 64, false: 32}[is64], size, hdrLen)
	}

	var bo binary.ByteOrder = binary.LittleEndian
	endianLabel := "Little Endian"
	if dataEnc == 2 {
		bo = binary.BigEndian
		endianLabel = "Big Endian"
	}
	classLabel := "ELF32"
	if is64 {
		classLabel = "ELF64"
	}

	hdr := make([]byte, hdrLen)
	if err := readFullAt(r, hdr, 0); err != nil {
		return nil, false, nil, err
	}

	var nodes []StructNode
	var warnings []string
	partial := false

	addNode := func(path, key, typ, val string, off, length int64, raw []byte) {
		nodes = append(nodes, StructNode{
			Path:      path,
			Key:       key,
			TypeName:  typ,
			Value:     val,
			Offset:    off,
			Length:    length,
			RawHash:   crc32.ChecksumIEEE(raw),
			RawSHA256: sha256.Sum256(raw),
		})
	}

	eType := bo.Uint16(hdr[16:18])
	eMachine := bo.Uint16(hdr[18:20])
	var eEntry, ePHOff, eSHOff uint64
	var eFlags uint32
	var ePHEntSize, ePHNum, eSHEntSize, eSHNum, eSHStrNdx uint16
	var entryOff, phOffPos, shOffPos int64
	var addrSz int64

	if is64 {
		eEntry = bo.Uint64(hdr[24:32])
		ePHOff = bo.Uint64(hdr[32:40])
		eSHOff = bo.Uint64(hdr[40:48])
		eFlags = bo.Uint32(hdr[48:52])
		ePHEntSize = bo.Uint16(hdr[54:56])
		ePHNum = bo.Uint16(hdr[56:58])
		eSHEntSize = bo.Uint16(hdr[58:60])
		eSHNum = bo.Uint16(hdr[60:62])
		eSHStrNdx = bo.Uint16(hdr[62:64])
		entryOff, phOffPos, shOffPos, addrSz = 24, 32, 40, 8
	} else {
		eEntry = uint64(bo.Uint32(hdr[24:28]))
		ePHOff = uint64(bo.Uint32(hdr[28:32]))
		eSHOff = uint64(bo.Uint32(hdr[32:36]))
		eFlags = bo.Uint32(hdr[36:40])
		ePHEntSize = bo.Uint16(hdr[42:44])
		ePHNum = bo.Uint16(hdr[44:46])
		eSHEntSize = bo.Uint16(hdr[46:48])
		eSHNum = bo.Uint16(hdr[48:50])
		eSHStrNdx = bo.Uint16(hdr[50:52])
		entryOff, phOffPos, shOffPos, addrSz = 24, 28, 32, 4
	}

	addNode("ELF.Header.Class", "ELF.Header.Class", "uint8", classLabel, 4, 1, hdr[4:5])
	addNode("ELF.Header.Endian", "ELF.Header.Endian", "uint8", endianLabel, 5, 1, hdr[5:6])
	addNode("ELF.Header.Type", "ELF.Header.Type", "uint16", fmt.Sprintf("0x%04X", eType), 16, 2, hdr[16:18])
	addNode("ELF.Header.Machine", "ELF.Header.Machine", "uint16", elfMachineName(eMachine), 18, 2, hdr[18:20])
	addNode("ELF.Header.Entry", "ELF.Header.Entry", "Addr", fmt.Sprintf("0x%X", eEntry), entryOff, addrSz, hdr[entryOff:entryOff+addrSz])
	addNode("ELF.Header.PHOff", "ELF.Header.PHOff", "Off", fmt.Sprintf("0x%X (%d entries)", ePHOff, ePHNum), phOffPos, addrSz, hdr[phOffPos:phOffPos+addrSz])
	addNode("ELF.Header.SHOff", "ELF.Header.SHOff", "Off", fmt.Sprintf("0x%X (%d entries)", eSHOff, eSHNum), shOffPos, addrSz, hdr[shOffPos:shOffPos+addrSz])
	_ = eFlags

	// 1. Program Header Table
	minPHSize := uint16(32)
	if is64 {
		minPHSize = 56
	}
	if ePHNum > 0 && ePHOff > 0 {
		if ePHEntSize < minPHSize {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Program Header 크기(%d B)가 최소 크기(%d B)보다 작습니다", ePHEntSize, minPHSize))
		} else {
			phCount := int(ePHNum)
			if phCount > maxStructELFPH {
				phCount = maxStructELFPH
				partial = true
				warnings = append(warnings, fmt.Sprintf("Program Header 수(%d)가 상한을 초과해 일부만 비교합니다", ePHNum))
			}
			phBuf := make([]byte, ePHEntSize)
			typeOcc := make(map[string]int, phCount)
			for i := 0; i < phCount; i++ {
				delta := uint64(i) * uint64(ePHEntSize)
				if ePHOff > uint64(size) || delta > uint64(size)-ePHOff || uint64(size)-ePHOff-delta < uint64(ePHEntSize) {
					partial = true
					warnings = append(warnings, fmt.Sprintf("ProgramHeader[%d]가 파일 끝에서 잘렸습니다", i))
					break
				}
				po := ePHOff + delta
				if err := readFullAt(r, phBuf, int64(po)); err != nil {
					partial = true
					break
				}
				pType := bo.Uint32(phBuf[0:4])
				tName := elfPHTypeName(pType)
				occ := typeOcc[tName]
				typeOcc[tName] = occ + 1
				prefix := fmt.Sprintf("ELF.ProgramHeader[%s#%d]", tName, occ)

				var pFlags uint32
				var pOff, pVAddr, pFileSz, pMemSz uint64
				if is64 {
					pFlags = bo.Uint32(phBuf[4:8])
					pOff = bo.Uint64(phBuf[8:16])
					pVAddr = bo.Uint64(phBuf[16:24])
					pFileSz = bo.Uint64(phBuf[32:40])
					pMemSz = bo.Uint64(phBuf[40:48])
				} else {
					pOff = uint64(bo.Uint32(phBuf[4:8]))
					pVAddr = uint64(bo.Uint32(phBuf[8:12]))
					pFileSz = uint64(bo.Uint32(phBuf[16:20]))
					pMemSz = uint64(bo.Uint32(phBuf[20:24]))
					pFlags = bo.Uint32(phBuf[24:28])
				}
				addNode(prefix+".Header", prefix+".Header", "Elf_Phdr",
					fmt.Sprintf("Off:0x%X VAddr:0x%X FileSz:0x%X MemSz:0x%X Flg:0x%X", pOff, pVAddr, pFileSz, pMemSz, pFlags),
					int64(po), int64(ePHEntSize), phBuf)
			}
		}
	}

	// 2. Section Header Table + Safe .shstrtab Name Resolution
	minSHSize := uint16(40)
	if is64 {
		minSHSize = 64
	}
	if eSHNum > 0 && eSHOff > 0 {
		if eSHEntSize < minSHSize {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Section Header 크기(%d B)가 최소 크기(%d B)보다 작습니다", eSHEntSize, minSHSize))
		} else {
			shCount := int(eSHNum)
			if shCount > maxStructELFSH {
				shCount = maxStructELFSH
				partial = true
				warnings = append(warnings, fmt.Sprintf("Section Header 수(%d)가 상한을 초과해 일부만 비교합니다", eSHNum))
			}

			// Try reading .shstrtab safely (with uint64 overflow guard)
			var shstrtab []byte
			if int(eSHStrNdx) < int(eSHNum) {
				strDelta := uint64(eSHStrNdx) * uint64(eSHEntSize)
				if eSHOff <= uint64(size) && strDelta <= uint64(size)-eSHOff && uint64(size)-eSHOff-strDelta >= uint64(eSHEntSize) {
					strShOff := eSHOff + strDelta
					tmpSH := make([]byte, eSHEntSize)
					if err := readFullAt(r, tmpSH, int64(strShOff)); err == nil {
						var stOff, stSz uint64
						if is64 {
							stOff = bo.Uint64(tmpSH[24:32])
							stSz = bo.Uint64(tmpSH[32:40])
						} else {
							stOff = uint64(bo.Uint32(tmpSH[16:20]))
							stSz = uint64(bo.Uint32(tmpSH[20:24]))
						}
						if stSz > 0 && stSz <= maxELFShStrTabBytes && stOff <= uint64(size) && uint64(size)-stOff >= stSz {
							tab := make([]byte, stSz)
							if err := readFullAt(r, tab, int64(stOff)); err == nil {
								shstrtab = tab
							}
						}
					}
				}
			}
			if len(shstrtab) == 0 && eSHStrNdx != 0 {
				partial = true
				warnings = append(warnings, "섹션 이름 문자열 테이블(.shstrtab)을 읽을 수 없어 인덱스 기반으로 폴백했습니다")
			}

			shBuf := make([]byte, eSHEntSize)
			nameOcc := make(map[string]int, shCount)
			secMetas := make([]elfSecMeta, 0, shCount)
			var streamBuf []byte
			for i := 0; i < shCount; i++ {
				sDelta := uint64(i) * uint64(eSHEntSize)
				if eSHOff > uint64(size) || sDelta > uint64(size)-eSHOff || uint64(size)-eSHOff-sDelta < uint64(eSHEntSize) {
					partial = true
					warnings = append(warnings, fmt.Sprintf("SectionHeader[%d]가 파일 끝에서 잘렸습니다", i))
					break
				}
				so := eSHOff + sDelta
				if err := readFullAt(r, shBuf, int64(so)); err != nil {
					partial = true
					break
				}

				shNameOff := bo.Uint32(shBuf[0:4])
				shType := bo.Uint32(shBuf[4:8])
				var shFlags, shAddr, shOffset, shSize, shEntSize uint64
				var shLink, shInfo uint32
				var szFieldOff, offFieldOff int64
				if is64 {
					shFlags = bo.Uint64(shBuf[8:16])
					shAddr = bo.Uint64(shBuf[16:24])
					shOffset = bo.Uint64(shBuf[24:32])
					shSize = bo.Uint64(shBuf[32:40])
					shLink = bo.Uint32(shBuf[40:44])
					shInfo = bo.Uint32(shBuf[44:48])
					shEntSize = bo.Uint64(shBuf[56:64])
					offFieldOff, szFieldOff = int64(so+24), int64(so+32)
				} else {
					shFlags = uint64(bo.Uint32(shBuf[8:12]))
					shAddr = uint64(bo.Uint32(shBuf[12:16]))
					shOffset = uint64(bo.Uint32(shBuf[16:20]))
					shSize = uint64(bo.Uint32(shBuf[20:24]))
					shLink = bo.Uint32(shBuf[24:28])
					shInfo = bo.Uint32(shBuf[28:32])
					shEntSize = uint64(bo.Uint32(shBuf[36:40]))
					offFieldOff, szFieldOff = int64(so+16), int64(so+20)
				}

				secName := readCStringFromTab(shstrtab, shNameOff)
				if secName == "" {
					secName = fmt.Sprintf("section_%d", i)
				}
				occ := nameOcc[secName]
				nameOcc[secName] = occ + 1
				secID := secName
				if occ > 0 {
					secID = fmt.Sprintf("%s#%d", secName, occ)
				}
				prefix := fmt.Sprintf("ELF.Section[%s]", secID)
				keyPrefix := fmt.Sprintf("ELF.Section[%q#%d]", secName, occ)

				secMetas = append(secMetas, elfSecMeta{
					index:   i,
					name:    secID,
					shType:  shType,
					offset:  shOffset,
					size:    shSize,
					link:    shLink,
					info:    shInfo,
					entSize: shEntSize,
				})

				addNode(prefix+".Header", keyPrefix+".Header", "Elf_Shdr",
					fmt.Sprintf("Type:0x%X Addr:0x%X Off:0x%X Size:%d B Flg:0x%X", shType, shAddr, shOffset, shSize, shFlags),
					int64(so), int64(eSHEntSize), shBuf)
				addNode(prefix+".Offset", keyPrefix+".Offset", "Off", fmt.Sprintf("0x%X", shOffset), offFieldOff, addrSz, shBuf[offFieldOff-int64(so):offFieldOff-int64(so)+addrSz])
				addNode(prefix+".Size", keyPrefix+".Size", "Size", fmt.Sprintf("%d B (0x%X)", shSize, shSize), szFieldOff, addrSz, shBuf[szFieldOff-int64(so):szFieldOff-int64(so)+addrSz])

				// Hash file-backed section payload (excluding SHT_NULL=0 and SHT_NOBITS=8)
				if shType != 0 && shType != 8 && shSize > 0 && shOffset <= uint64(size) && shSize <= uint64(size)-shOffset {
					if streamBuf == nil {
						streamBuf = make([]byte, structStreamBufSize)
					}
					dCRC, dSHA, herr := streamHashesWithBuf(r, int64(shOffset), int64(shSize), streamBuf)
					if herr == nil {
						nodes = append(nodes, StructNode{
							Path:      prefix + ".Data",
							Key:       keyPrefix + ".Data",
							TypeName:  "ELF_SectionData",
							Value:     fmt.Sprintf("%d B (CRC 0x%08X)", shSize, dCRC),
							Offset:    int64(shOffset),
							Length:    int64(shSize),
							RawHash:   dCRC,
							RawSHA256: dSHA,
						})
					}
				}
			}

			// 3. Symbol Tables (SHT_SYMTAB, SHT_DYNSYM) & Relocations (SHT_REL, SHT_RELA)
			symRelNodes, srPartial, srWarns := extractELFSymbolsAndRelocs(r, size, is64, bo, secMetas)
			nodes = append(nodes, symRelNodes...)
			if srPartial {
				partial = true
			}
			warnings = append(warnings, srWarns...)
		}
	}

	return nodes, partial, warnings, nil
}

func readCStringFromTab(tab []byte, off uint32) string {
	const maxELFSymbolNameLen = 512
	if uint64(off) >= uint64(len(tab)) {
		return ""
	}
	sub := tab[off:]
	end := bytes.IndexByte(sub, 0)
	if end < 0 {
		if len(sub) > maxELFSymbolNameLen {
			sub = sub[:maxELFSymbolNameLen]
		}
		return string(sub)
	}
	if end > maxELFSymbolNameLen {
		end = maxELFSymbolNameLen
	}
	return string(sub[:end])
}

func elfMachineName(m uint16) string {
	switch m {
	case 0x03:
		return "x86 (0x0003)"
	case 0x08:
		return "MIPS (0x0008)"
	case 0x28:
		return "ARM (0x0028)"
	case 0x3E:
		return "x86-64 (0x003E)"
	case 0xB7:
		return "AArch64 (0x00B7)"
	case 0xF3:
		return "RISC-V (0x00F3)"
	default:
		return fmt.Sprintf("0x%04X", m)
	}
}

func elfPHTypeName(t uint32) string {
	switch t {
	case 0:
		return "PT_NULL"
	case 1:
		return "PT_LOAD"
	case 2:
		return "PT_DYNAMIC"
	case 3:
		return "PT_INTERP"
	case 4:
		return "PT_NOTE"
	case 6:
		return "PT_PHDR"
	case 7:
		return "PT_TLS"
	default:
		return fmt.Sprintf("PT_0x%X", t)
	}
}
