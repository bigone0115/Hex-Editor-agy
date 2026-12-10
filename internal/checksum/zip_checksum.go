package checksum

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

type zipEOCDInfo struct {
	eocdOff      int64
	isZIP64      bool
	isMultiDisk  bool
	totalEntries uint64
	cdSize       uint64
	cdOffset     uint64
}

type zipCDEntry struct {
	cdOff        int64
	flags        uint16
	method       uint16
	crc32        uint32
	compSize     uint64
	uncompSize   uint64
	lhOffset     uint64
	name         string
	normName     string
	isZIP64Extra bool
}

type zipDDInfo struct {
	found      bool
	hasSig     bool
	isZIP64    bool
	ddOff      int64
	crcOff     int64
	crc32      uint32
	compSize   uint64
	uncompSize uint64
}

// inspectZIP performs full EOCD + ZIP64 EOCD + Central Directory + Local File Header + Data Descriptor
// consistency inspection and streaming CRC-32 verification (zero full-file copy) using an immutable opts snapshot.
func inspectZIP(r io.ReaderAt, size int64, opts InspectOptions) Report {
	opts = SanitizeInspectOptions(opts)
	rep := Report{Format: "ZIP", AppliedOptions: opts}

	eocd, err := parseZIPEOCD(r, size)
	if err != nil {
		rep.Entries = append(rep.Entries, Entry{
			ID:        "zip_eocd_err",
			Format:    "ZIP",
			Path:      "ZIP.EOCD",
			Algorithm: AlgCRC32IEEE.Name(),
			Status:    StatusError,
			CanRepair: false,
			Reason:    err.Error(),
		})
		return rep
	}
	if eocd.isZIP64 {
		rep.Format = "ZIP64"
	}
	if eocd.isMultiDisk {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "zip_multidisk",
			Format:      rep.Format,
			Path:        "ZIP.EOCD",
			Algorithm:   AlgCRC32IEEE.Name(),
			FieldOffset: eocd.eocdOff,
			Status:      StatusUnsupported,
			CanRepair:   false,
			Reason:      "분할/멀티디스크 ZIP 아카이브는 안전상 자동 복구를 차단합니다",
		})
		return rep
	}
	if eocd.cdOffset > uint64(size) || eocd.cdSize > uint64(size)-eocd.cdOffset {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "zip_cd_oob",
			Format:      rep.Format,
			Path:        "ZIP.CentralDirectory",
			Algorithm:   AlgCRC32IEEE.Name(),
			FieldOffset: eocd.eocdOff,
			Status:      StatusError,
			CanRepair:   false,
			Reason:      fmt.Sprintf("Central Directory 범위(0x%X + %d B)가 파일 크기(0x%X)를 초과합니다", eocd.cdOffset, eocd.cdSize, size),
		})
		return rep
	}

	// 1. Parse all Central Directory entries first (detecting corruption and duplicate filenames)
	cdEntries, cdErr := parseZIPCentralDirectory(r, size, eocd)
	if cdErr != nil {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "zip_cd_corrupt",
			Format:      rep.Format,
			Path:        "ZIP.CentralDirectory",
			Algorithm:   AlgCRC32IEEE.Name(),
			FieldOffset: int64(eocd.cdOffset),
			Status:      StatusError,
			CanRepair:   false,
			Reason:      cdErr.Error(),
		})
		return rep
	}
	if len(cdEntries) == 0 {
		rep.Warnings = append(rep.Warnings, "ZIP 아카이브에 검사할 엔트리가 없습니다.")
		return rep
	}

	nameCounts := make(map[string]int, len(cdEntries))
	for _, ce := range cdEntries {
		nameCounts[ce.normName]++
	}

		// 2. Inspect each CD entry against its Local File Header, Data Descriptor, and streaming payload CRC-32
	streamBuf := make([]byte, streamBufSize)
	for idx, ce := range cdEntries {
		entryFmt := "ZIP"
		if eocd.isZIP64 || ce.isZIP64Extra {
			entryFmt = "ZIP64"
		}
		entryPath := fmt.Sprintf("%s.entry[%d](%s).CRC32", entryFmt, idx, ce.name)

		var curCDBytes [4]byte
		binary.LittleEndian.PutUint32(curCDBytes[:], ce.crc32)

		entry := Entry{
			ID:           fmt.Sprintf("zip_%d", idx),
			Format:       entryFmt,
			Path:         entryPath,
			Algorithm:    AlgCRC32IEEE.Name(),
			FieldOffset:  ce.cdOff + 16,
			FieldLength:  4,
			ExcludeSelf:  true,
			CurrentBytes: append([]byte(nil), curCDBytes[:]...),
			CurrentHex:   fmt.Sprintf("0x%08X", ce.crc32),
			ExpectedHex:  "-",
		}

		// Duplicate filename ambiguity check
		if nameCounts[ce.normName] > 1 {
			entry.Status = StatusUnsupported
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("중복 파일명('%s')으로 엔트리 식별이 모호하여 자동 복구를 차단합니다", ce.name)
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		// Encrypted entry guard (Bit 0 or Strong Encryption Bit 6)
		if (ce.flags&0x0001) != 0 || (ce.flags&0x0040) != 0 {
			entry.Status = StatusUnsupported
			entry.CanRepair = false
			entry.Reason = "암호화된 ZIP 엔트리 — 복호화 없이는 CRC-32를 확정할 수 없어 복구를 차단합니다"
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		// Validate Local File Header at ce.lhOffset
		if ce.lhOffset > uint64(size) || uint64(size)-ce.lhOffset < 30 {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("Local File Header 오프셋(0x%X)이 파일 범위를 초과합니다", ce.lhOffset)
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		var lfh [30]byte
		if err := readFullAt(r, lfh[:], int64(ce.lhOffset)); err != nil {
			entry.Status = StatusError
			entry.Reason = "Local File Header 읽기 실패: " + err.Error()
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		if !bytes.Equal(lfh[0:4], []byte{'P', 'K', 0x03, 0x04}) {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("오프셋 0x%X에 유효한 Local File Header(PK\\x03\\x04)가 없어 CD 관계를 확정할 수 없습니다", ce.lhOffset)
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		lhFlags := binary.LittleEndian.Uint16(lfh[6:8])
		lhMethod := binary.LittleEndian.Uint16(lfh[8:10])
		lhCRC := binary.LittleEndian.Uint32(lfh[14:18])
		lhComp32 := uint64(binary.LittleEndian.Uint32(lfh[18:22]))
		lhUncomp32 := uint64(binary.LittleEndian.Uint32(lfh[22:26]))
		lhNameLen := uint64(binary.LittleEndian.Uint16(lfh[26:28]))
		lhExtraLen := uint64(binary.LittleEndian.Uint16(lfh[28:30]))

		if (lhFlags&0x0001) != 0 || (lhFlags&0x0040) != 0 {
			entry.Status = StatusUnsupported
			entry.CanRepair = false
			entry.Reason = "암호화된 ZIP 엔트리(LFH Bit 0/6) — 복구를 차단합니다"
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		if lhMethod != ce.method {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("LFH 압축 방식(%d)과 CD 압축 방식(%d)이 불일치하여 복구를 차단합니다", lhMethod, ce.method)
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		if ce.lhOffset+30+lhNameLen+lhExtraLen > uint64(size) {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = "LFH 이름/확장 필드 길이가 파일 크기를 초과합니다"
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		lhNameBytes := make([]byte, lhNameLen)
		if err := readFullAt(r, lhNameBytes, int64(ce.lhOffset+30)); err != nil {
			entry.Status = StatusError
			entry.Reason = "LFH 파일명 읽기 실패: " + err.Error()
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		if string(lhNameBytes) != ce.name {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("LFH 파일명('%s')과 CD 파일명('%s')이 불일치하여 관계를 확정할 수 없습니다", string(lhNameBytes), ce.name)
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		lhExtraZIP64 := false
		lhComp := lhComp32
		lhUncomp := lhUncomp32
		if lhComp32 == 0xFFFFFFFF || lhUncomp32 == 0xFFFFFFFF {
			if lhExtraLen == 0 {
				entry.Status = StatusError
				entry.CanRepair = false
				entry.Reason = "LFH ZIP64 센티널(0xFFFFFFFF)이 설정되어 있으나 확장 필드가 누락되었습니다"
				rep.Entries = append(rep.Entries, entry)
				continue
			}
			extraBuf := make([]byte, lhExtraLen)
			if err := readFullAt(r, extraBuf, int64(ce.lhOffset+30+lhNameLen)); err != nil {
				entry.Status = StatusError
				entry.CanRepair = false
				entry.Reason = "LFH ZIP64 확장 필드 읽기 실패: " + err.Error()
				rep.Entries = append(rep.Entries, entry)
				continue
			}
			// Per APPNOTE 4.5.3, LFH ZIP64 extra field MUST include both original & compressed sizes.
			u, c, ok := parseZIP64LFHExtra(extraBuf, lhUncomp32 == 0xFFFFFFFF, lhComp32 == 0xFFFFFFFF)
			if !ok {
				entry.Status = StatusError
				entry.CanRepair = false
				entry.Reason = "LFH ZIP64 Extra Field(0x0001) 스펙 불일치로 복구를 차단합니다"
				rep.Entries = append(rep.Entries, entry)
				continue
			}
			lhExtraZIP64 = true
			if lhUncomp32 == 0xFFFFFFFF {
				lhUncomp = u
			}
			if lhComp32 == 0xFFFFFFFF {
				lhComp = c
			}
		}

		cdHasDD := (ce.flags & 0x0008) != 0
		lhHasDD := (lhFlags & 0x0008) != 0
		if cdHasDD != lhHasDD {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = "LFH와 CD의 Data Descriptor 플래그(Bit 3)가 불일치하여 복구를 차단합니다"
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		hasDD := cdHasDD
		if !hasDD && (lhComp != ce.compSize || lhUncomp != ce.uncompSize) {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("LFH 크기(%d/%d)와 CD 크기(%d/%d)가 불일치하여 복구를 차단합니다", lhComp, lhUncomp, ce.compSize, ce.uncompSize)
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		dataOff := ce.lhOffset + 30 + lhNameLen + lhExtraLen
		if dataOff > uint64(size) || ce.compSize > uint64(size)-dataOff {
			entry.Status = StatusError
			entry.CanRepair = false
			entry.Reason = fmt.Sprintf("압축 데이터 범위(0x%X + %d B)가 파일 크기(0x%X)를 초과합니다", dataOff, ce.compSize, size)
			rep.Entries = append(rep.Entries, entry)
			continue
		}
		entry.RangeOffset = int64(dataOff)
		entry.RangeLength = int64(ce.compSize)

		// Data Descriptor detection when Bit 3 is set
		var dd zipDDInfo
		if hasDD {
			ddOff := int64(dataOff + ce.compSize)
			dd = detectZIPDataDescriptor(r, size, ddOff, ce.compSize, ce.uncompSize, eocd.isZIP64 || ce.isZIP64Extra || lhExtraZIP64)
			if !dd.found {
				entry.Status = StatusError
				entry.CanRepair = false
				entry.Reason = fmt.Sprintf("Data Descriptor(Bit 3)를 오프셋 0x%X에서 확정할 수 없어 복구를 차단합니다", ddOff)
				rep.Entries = append(rep.Entries, entry)
				continue
			}
		}

		// Streaming CRC-32 calculation over uncompressed payload with configured zip-bomb guards
		calcCRC, calcErr, unsupported := computeZIPEntryCRCStreaming(r, int64(dataOff), ce.compSize, ce.uncompSize, ce.method, opts, streamBuf)
		if calcErr != nil {
			if unsupported {
				entry.Status = StatusUnsupported
			} else {
				entry.Status = StatusError
			}
			entry.CanRepair = false
			entry.Reason = calcErr.Error()
			rep.Entries = append(rep.Entries, entry)
			continue
		}

		var expBytes [4]byte
		binary.LittleEndian.PutUint32(expBytes[:], calcCRC)
		entry.ExpectedBytes = expBytes[:]
		entry.ExpectedHex = fmt.Sprintf("0x%08X", calcCRC)

		// Evaluate consistency across LFH, CD, and Data Descriptor (when present)
		var targets []FieldTarget
		var issues []string

		if !hasDD {
			if lhCRC != calcCRC {
				targets = append(targets, FieldTarget{
					Label:      "LFH",
					Offset:     int64(ce.lhOffset + 14),
					Length:     4,
					CurrentHex: fmt.Sprintf("0x%08X", lhCRC),
				})
				issues = append(issues, fmt.Sprintf("LFH(0x%08X)", lhCRC))
			}
		} else {
			// For Bit 3 entries, LFH CRC is conventionally 0; if non-zero and wrong, flag it too.
			if lhCRC != 0 && lhCRC != calcCRC {
				targets = append(targets, FieldTarget{
					Label:      "LFH",
					Offset:     int64(ce.lhOffset + 14),
					Length:     4,
					CurrentHex: fmt.Sprintf("0x%08X", lhCRC),
				})
				issues = append(issues, fmt.Sprintf("LFH(0x%08X)", lhCRC))
			}
			if dd.crc32 != calcCRC {
				ddLbl := "DD"
				if dd.isZIP64 {
					ddLbl = "DD64"
				}
				targets = append(targets, FieldTarget{
					Label:      ddLbl,
					Offset:     dd.crcOff,
					Length:     4,
					CurrentHex: fmt.Sprintf("0x%08X", dd.crc32),
				})
				sigTxt := "무서명"
				if dd.hasSig {
					sigTxt = "서명"
				}
				issues = append(issues, fmt.Sprintf("%s-%s(0x%08X)", ddLbl, sigTxt, dd.crc32))
			}
		}

		if ce.crc32 != calcCRC {
			targets = append(targets, FieldTarget{
				Label:      "CD",
				Offset:     ce.cdOff + 16,
				Length:     4,
				CurrentHex: fmt.Sprintf("0x%08X", ce.crc32),
			})
			issues = append(issues, fmt.Sprintf("CD(0x%08X)", ce.crc32))
		}

		if len(targets) == 0 {
			entry.Status = StatusOK
			methodTxt := "Store"
			if ce.method == 8 {
				methodTxt = "Deflate"
			}
			if hasDD {
				sigTxt := "무서명 DD"
				if dd.hasSig {
					sigTxt = "서명 DD"
				}
				if dd.isZIP64 {
					sigTxt += "64"
				}
				entry.Reason = fmt.Sprintf("정상 (%s, %s + CD 일치)", methodTxt, sigTxt)
			} else {
				entry.Reason = fmt.Sprintf("정상 (%s, LFH + CD 일치)", methodTxt)
			}
		} else {
			entry.Status = StatusMismatch
			entry.CanRepair = true
			entry.Targets = targets
			entry.FieldOffset = targets[0].Offset
			entry.CurrentHex = targets[0].CurrentHex
			var curTargetBytes [4]byte
			if err := readFullAt(r, curTargetBytes[:], targets[0].Offset); err == nil {
				entry.CurrentBytes = append([]byte(nil), curTargetBytes[:]...)
			}
			entry.Reason = fmt.Sprintf("CRC-32 불일치 [%s] -> 계산값 0x%08X로 일관 복구 가능", strings.Join(issues, ", "), calcCRC)
		}

		rep.Entries = append(rep.Entries, entry)
	}

	return rep
}

func parseZIPEOCD(r io.ReaderAt, size int64) (zipEOCDInfo, error) {
	if size < 22 {
		return zipEOCDInfo{}, fmt.Errorf("ZIP 파일이 최소 EOCD 크기(22 B)보다 짧습니다")
	}
	searchLen := int64(65535 + 22)
	if size < searchLen {
		searchLen = size
	}
	tailStart := size - searchLen
	tail := make([]byte, searchLen)
	if err := readFullAt(r, tail, tailStart); err != nil {
		return zipEOCDInfo{}, fmt.Errorf("ZIP EOCD 탐색 읽기 실패: %w", err)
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
		return zipEOCDInfo{}, fmt.Errorf("유효한 ZIP EOCD(PK\\x05\\x06)를 찾을 수 없거나 파일이 잘렸습니다")
	}

	eocd := tail[eocdIdx : eocdIdx+22]
	eocdOff := tailStart + int64(eocdIdx)
	diskNum := binary.LittleEndian.Uint16(eocd[4:6])
	cdDisk := binary.LittleEndian.Uint16(eocd[6:8])
	entriesOnDisk := binary.LittleEndian.Uint16(eocd[8:10])
	totalEntries := binary.LittleEndian.Uint16(eocd[10:12])
	cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
	cdOffset := uint64(binary.LittleEndian.Uint32(eocd[16:20]))

	info := zipEOCDInfo{
		eocdOff:      eocdOff,
		totalEntries: uint64(totalEntries),
		cdSize:       cdSize,
		cdOffset:     cdOffset,
	}

	needZIP64 := diskNum == 0xFFFF || cdDisk == 0xFFFF || entriesOnDisk == 0xFFFF || totalEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF

	// Check for ZIP64 EOCD Locator immediately before EOCD (20 bytes: PK\x06\x07)
	if eocdOff >= 20 {
		var loc [20]byte
		if err := readFullAt(r, loc[:], eocdOff-20); err == nil && bytes.Equal(loc[0:4], []byte{'P', 'K', 0x06, 0x07}) {
			locDisk := binary.LittleEndian.Uint32(loc[4:8])
			z64Off := binary.LittleEndian.Uint64(loc[8:16])
			totalDisks := binary.LittleEndian.Uint32(loc[16:20])
			if locDisk != 0 || totalDisks > 1 {
				info.isZIP64 = true
				info.isMultiDisk = true
				return info, nil
			}
			if z64Off > uint64(size) || uint64(size)-z64Off < 56 {
				return zipEOCDInfo{}, fmt.Errorf("ZIP64 EOCD 오프셋(0x%X)이 파일 범위를 초과합니다", z64Off)
			}
			var z64 [56]byte
			if err := readFullAt(r, z64[:], int64(z64Off)); err != nil {
				return zipEOCDInfo{}, fmt.Errorf("ZIP64 EOCD 읽기 실패: %w", err)
			}
			if !bytes.Equal(z64[0:4], []byte{'P', 'K', 0x06, 0x06}) {
				return zipEOCDInfo{}, fmt.Errorf("유효한 ZIP64 EOCD 시그니처(PK\\x06\\x06)가 아닙니다")
			}
			d64 := binary.LittleEndian.Uint32(z64[16:20])
			cdD64 := binary.LittleEndian.Uint32(z64[20:24])
			entDisk64 := binary.LittleEndian.Uint64(z64[24:32])
			totEnt64 := binary.LittleEndian.Uint64(z64[32:40])
			info.isZIP64 = true
			if d64 != 0 || cdD64 != 0 || entDisk64 != totEnt64 {
				info.isMultiDisk = true
				return info, nil
			}
			info.totalEntries = totEnt64
			info.cdSize = binary.LittleEndian.Uint64(z64[40:48])
			info.cdOffset = binary.LittleEndian.Uint64(z64[48:56])
			return info, nil
		}
	}

	if needZIP64 {
		return zipEOCDInfo{}, fmt.Errorf("ZIP64 센티널 값이 있으나 ZIP64 EOCD Locator(PK\\x06\\x07)가 누락되었습니다")
	}
	if diskNum != 0 || cdDisk != 0 || entriesOnDisk != totalEntries {
		info.isMultiDisk = true
	}
	return info, nil
}

func parseZIPCentralDirectory(r io.ReaderAt, size int64, eocd zipEOCDInfo) ([]zipCDEntry, error) {
	if eocd.totalEntries > maxZIPEntries {
		return nil, fmt.Errorf("ZIP 엔트리 수(%d)가 안전 상한(%d)을 초과했습니다", eocd.totalEntries, maxZIPEntries)
	}
	entries := make([]zipCDEntry, 0, eocd.totalEntries)
	pos := eocd.cdOffset
	cdEnd := eocd.cdOffset + eocd.cdSize
	var hdr [46]byte

	for i := uint64(0); i < eocd.totalEntries; i++ {
		if pos+46 > cdEnd || pos+46 > uint64(size) {
			return nil, fmt.Errorf("Central Directory 엔트리[%d]가 잘렸습니다", i)
		}
		if err := readFullAt(r, hdr[:], int64(pos)); err != nil {
			return nil, fmt.Errorf("Central Directory 엔트리[%d] 읽기 실패: %w", i, err)
		}
		if !bytes.Equal(hdr[0:4], []byte{'P', 'K', 0x01, 0x02}) {
			return nil, fmt.Errorf("Central Directory 엔트리[%d] 시그니처(PK\\x01\\x02) 불일치", i)
		}

		flags := binary.LittleEndian.Uint16(hdr[8:10])
		method := binary.LittleEndian.Uint16(hdr[10:12])
		crcVal := binary.LittleEndian.Uint32(hdr[16:20])
		comp32 := uint64(binary.LittleEndian.Uint32(hdr[20:24]))
		uncomp32 := uint64(binary.LittleEndian.Uint32(hdr[24:28]))
		nameLen := uint64(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := uint64(binary.LittleEndian.Uint16(hdr[30:32]))
		commentLen := uint64(binary.LittleEndian.Uint16(hdr[32:34]))
		diskStart := binary.LittleEndian.Uint16(hdr[34:36])
		lhOff32 := uint64(binary.LittleEndian.Uint32(hdr[42:46]))

		recSize := 46 + nameLen + extraLen + commentLen
		if pos+recSize > cdEnd || pos+recSize > uint64(size) {
			return nil, fmt.Errorf("Central Directory 엔트리[%d] 확장/이름 길이가 디렉터리 범위를 초과합니다", i)
		}
		if diskStart != 0 && diskStart != 0xFFFF {
			return nil, fmt.Errorf("분할/멀티디스크 ZIP 엔트리(disk=%d)는 복구를 차단합니다", diskStart)
		}

		nameBuf := make([]byte, nameLen)
		if err := readFullAt(r, nameBuf, int64(pos+46)); err != nil {
			return nil, err
		}
		nameStr := string(nameBuf)

		comp := comp32
		uncomp := uncomp32
		lhOff := lhOff32
		isZ64Extra := false
		needU := uncomp32 == 0xFFFFFFFF
		needC := comp32 == 0xFFFFFFFF
		needL := lhOff32 == 0xFFFFFFFF
		needD := diskStart == 0xFFFF
		if needU || needC || needL || needD {
			extraBuf := make([]byte, extraLen)
			if err := readFullAt(r, extraBuf, int64(pos+46+nameLen)); err != nil {
				return nil, err
			}
			u, c, l, d64, ok := parseZIP64Extra(extraBuf, needU, needC, needL, needD)
			if !ok {
				return nil, fmt.Errorf("엔트리 '%s'의 ZIP64 Extra Field(0x0001)를 해석할 수 없습니다", nameStr)
			}
			if needD && d64 != 0 {
				return nil, fmt.Errorf("분할/멀티디스크 ZIP64 엔트리(disk=%d)는 복구를 차단합니다", d64)
			}
			isZ64Extra = true
			if needU {
				uncomp = u
			}
			if needC {
				comp = c
			}
			if needL {
				lhOff = l
			}
		}

		entries = append(entries, zipCDEntry{
			cdOff:        int64(pos),
			flags:        flags,
			method:       method,
			crc32:        crcVal,
			compSize:     comp,
			uncompSize:   uncomp,
			lhOffset:     lhOff,
			name:         nameStr,
			normName:     normalizeZIPPath(nameStr),
			isZIP64Extra: isZ64Extra,
		})
		pos += recSize
	}
	return entries, nil
}

func parseZIP64Extra(extra []byte, needUncomp, needComp, needLHOff, needDisk bool) (uint64, uint64, uint64, uint32, bool) {
	pos := 0
	for pos+4 <= len(extra) {
		hdrID := binary.LittleEndian.Uint16(extra[pos : pos+2])
		dataLen := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		pos += 4
		if pos+dataLen > len(extra) {
			break
		}
		if hdrID == 0x0001 {
			sub := extra[pos : pos+dataLen]
			off := 0
			var u, c, l uint64
			var d uint32
			if needUncomp {
				if off+8 > len(sub) {
					return 0, 0, 0, 0, false
				}
				u = binary.LittleEndian.Uint64(sub[off : off+8])
				off += 8
			}
			if needComp {
				if off+8 > len(sub) {
					return 0, 0, 0, 0, false
				}
				c = binary.LittleEndian.Uint64(sub[off : off+8])
				off += 8
			}
			if needLHOff {
				if off+8 > len(sub) {
					return 0, 0, 0, 0, false
				}
				l = binary.LittleEndian.Uint64(sub[off : off+8])
				off += 8
			}
			if needDisk {
				if off+4 > len(sub) {
					return 0, 0, 0, 0, false
				}
				d = binary.LittleEndian.Uint32(sub[off : off+4])
				off += 4
			}
			return u, c, l, d, true
		}
		pos += dataLen
	}
	return 0, 0, 0, 0, false
}

// parseZIP64LFHExtra parses LFH ZIP64 extra field (0x0001) per APPNOTE 4.5.3:
// LFH ZIP64 MUST store both Original Size (8B) and Compressed Size (8B) when present.
func parseZIP64LFHExtra(extra []byte, needUncomp, needComp bool) (uint64, uint64, bool) {
	pos := 0
	for pos+4 <= len(extra) {
		hdrID := binary.LittleEndian.Uint16(extra[pos : pos+2])
		dataLen := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		pos += 4
		if pos+dataLen > len(extra) {
			break
		}
		if hdrID == 0x0001 {
			sub := extra[pos : pos+dataLen]
			if len(sub) >= 16 {
				u := binary.LittleEndian.Uint64(sub[0:8])
				c := binary.LittleEndian.Uint64(sub[8:16])
				return u, c, true
			}
			// Non-standard single-field fallback only if exactly one sentinel was set
			if len(sub) == 8 && needUncomp != needComp {
				v := binary.LittleEndian.Uint64(sub[0:8])
				if needUncomp {
					return v, 0, true
				}
				return 0, v, true
			}
			return 0, 0, false
		}
		pos += dataLen
	}
	return 0, 0, false
}

func detectZIPDataDescriptor(r io.ReaderAt, size, ddOff int64, compSize, uncompSize uint64, preferZIP64 bool) zipDDInfo {
	if ddOff < 0 || size < 12 || ddOff > size-12 {
		return zipDDInfo{}
	}
	var peek [24]byte
	avail := size - ddOff
	if avail > 24 {
		avail = 24
	}
	if err := readFullAt(r, peek[:avail], ddOff); err != nil {
		return zipDDInfo{}
	}

	tryAt := func(base int, signed bool) (zipDDInfo, bool) {
		check64 := func() (zipDDInfo, bool) {
			if int64(base+20) > avail {
				return zipDDInfo{}, false
			}
			cVal := binary.LittleEndian.Uint32(peek[base : base+4])
			cs := binary.LittleEndian.Uint64(peek[base+4 : base+12])
			us := binary.LittleEndian.Uint64(peek[base+12 : base+20])
			if cs == compSize && us == uncompSize {
				return zipDDInfo{
					found:      true,
					hasSig:     signed,
					isZIP64:    true,
					ddOff:      ddOff,
					crcOff:     ddOff + int64(base),
					crc32:      cVal,
					compSize:   cs,
					uncompSize: us,
				}, true
			}
			return zipDDInfo{}, false
		}
		check32 := func() (zipDDInfo, bool) {
			if int64(base+12) > avail {
				return zipDDInfo{}, false
			}
			cVal := binary.LittleEndian.Uint32(peek[base : base+4])
			cs := uint64(binary.LittleEndian.Uint32(peek[base+4 : base+8]))
			us := uint64(binary.LittleEndian.Uint32(peek[base+8 : base+12]))
			if cs == compSize && us == uncompSize {
				return zipDDInfo{
					found:      true,
					hasSig:     signed,
					isZIP64:    false,
					ddOff:      ddOff,
					crcOff:     ddOff + int64(base),
					crc32:      cVal,
					compSize:   cs,
					uncompSize: us,
				}, true
			}
			return zipDDInfo{}, false
		}
		if preferZIP64 {
			if info, ok := check64(); ok {
				return info, true
			}
			return check32()
		}
		if info, ok := check32(); ok {
			return info, true
		}
		return check64()
	}

	hasSig := avail >= 4 && bytes.Equal(peek[0:4], []byte{'P', 'K', 0x07, 0x08})
	if hasSig {
		if info, ok := tryAt(4, true); ok {
			return info
		}
		// Fallback: an unsigned Data Descriptor whose CRC-32 happens to equal 0x08074B50 ("PK\x07\x08")
		if info, ok := tryAt(0, false); ok {
			return info
		}
		return zipDDInfo{}
	}
	if info, ok := tryAt(0, false); ok {
		return info
	}
	return zipDDInfo{}
}

func computeZIPEntryCRCStreaming(r io.ReaderAt, dataOff int64, compSize, uncompSize uint64, method uint16, opts InspectOptions, streamBuf []byte) (uint32, error, bool) {
	maxBytes := opts.ZIPMaxDecompBytes
	maxMiB := maxBytes / (1024 * 1024)
	maxRatio := uint64(opts.ZIPMaxCompRatio)

	switch method {
	case 0: // Store
		if compSize != uncompSize {
			return 0, fmt.Errorf("Store 엔트리 압축 크기(%d)와 비압축 크기(%d)가 불일치합니다", compSize, uncompSize), false
		}
		h := crc32.NewIEEE()
		if err := streamRangeIntoHashWithBuf(r, h, dataOff, int64(compSize), false, 0, 0, streamBuf); err != nil {
			return 0, fmt.Errorf("Store 데이터 CRC 스트리밍 계산 실패: %w", err), false
		}
		return h.Sum32(), nil, false

	case 8: // Deflate
		if uncompSize > uint64(maxBytes) {
			return 0, fmt.Errorf("압축 해제 중단: 최대 출력 크기 %d MiB 초과 (헤더 비압축 크기 %d B)", maxMiB, uncompSize), true
		}
		// Check compression ratio on non-trivial payloads (>= 4 KiB) to avoid false positives on tiny test files
		if compSize > 0 && uncompSize >= 4096 && uncompSize/compSize > maxRatio {
			return 0, fmt.Errorf("압축 해제 중단: 압축비 %d:1 초과 (감지 %d:1)", maxRatio, uncompSize/compSize), true
		}
		// Pre-clamp io.LimitReader dynamically using maxRatio so a forged small uncompSize header
		// cannot force full maxBytes (up to 512 MiB) decompression before ratio enforcement triggers.
		readCap := maxBytes
		if compSize > 0 && maxRatio > 0 && compSize <= uint64(maxBytes)/maxRatio {
			ratioBound := int64(compSize * maxRatio)
			if ratioBound < 4096 {
				ratioBound = 4096
			}
			if ratioBound < readCap {
				readCap = ratioBound
			}
		}

		sr := io.NewSectionReader(r, dataOff, int64(compSize))
		fr := flate.NewReader(sr)
		h := crc32.NewIEEE()
		written, derr := io.CopyBuffer(h, io.LimitReader(fr, readCap+1), streamBuf)
		cerr := fr.Close()
		if written > maxBytes {
			return 0, fmt.Errorf("압축 해제 중단: 최대 출력 크기 %d MiB 초과", maxMiB), true
		}
		if compSize > 0 && written >= 4096 && uint64(written)/compSize > maxRatio {
			return 0, fmt.Errorf("압축 해제 중단: 압축비 %d:1 초과 (실제 %d:1)", maxRatio, uint64(written)/compSize), true
		}
		if derr != nil || cerr != nil {
			return 0, fmt.Errorf("Deflate 스트림 해제 실패 — 손상된 압축 스트림으로 복구를 차단합니다"), false
		}
		if uint64(written) != uncompSize {
			return 0, fmt.Errorf("Deflate 해제 크기(%d B)가 헤더(%d B)와 불일치하여 복구를 차단합니다", written, uncompSize), false
		}
		return h.Sum32(), nil, false

	default:
		return 0, fmt.Errorf("지원하지 않는 ZIP 압축 방식(method=%d) — 복구를 차단합니다", method), true
	}
}

func normalizeZIPPath(p string) string {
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
