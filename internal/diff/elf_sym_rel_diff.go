package diff

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

const (
	shtSymtab = 2
	shtStrtab = 3
	shtRela   = 4
	shtRel    = 9
	shtDynsym = 11

	maxStructELFSymbolsPerTable = 2048
	maxStructELFRelocsPerTable  = 2048
	maxStructELFSymbolsTotal    = 8192
	maxStructELFRelocsTotal     = 8192
	maxELFStrTabBytes           = 2 * 1024 * 1024 // 2 MB cap per unique string table
)

type elfSecMeta struct {
	index   int
	name    string
	shType  uint32
	offset  uint64
	size    uint64
	link    uint32
	info    uint32
	entSize uint64
}

// extractELFSymbolsAndRelocs extracts structured diff nodes for SHT_SYMTAB, SHT_DYNSYM,
// SHT_REL, and SHT_RELA sections without copying the full file into memory.
func extractELFSymbolsAndRelocs(r io.ReaderAt, size int64, is64 bool, bo binary.ByteOrder, secs []elfSecMeta) ([]StructNode, bool, []string) {
	var nodes []StructNode
	var warnings []string
	partial := false

	// Cache parsed symbol names per symtab section index so relocation entries can resolve symbol names,
	// and cache loaded SHT_STRTAB slices by section index to prevent multi-GB OOM DoS.
	symNamesBySec := make(map[int][]string)
	strtabCache := make(map[uint32][]byte)
	strtabFailed := make(map[uint32]bool)
	totalSymbolsEmitted := uint64(0)
	totalRelocsEmitted := uint64(0)

	// Pass 1: Symbol tables (SHT_SYMTAB, SHT_DYNSYM)
	for _, sec := range secs {
		if sec.shType != shtSymtab && sec.shType != shtDynsym {
			continue
		}
		if totalSymbolsEmitted >= maxStructELFSymbolsTotal {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 전체 심볼 상한(%d)에 도달해 추가 심볼 테이블 '%s'을 생략했습니다", maxStructELFSymbolsTotal, sec.name))
			break
		}
		minEnt := uint64(16)
		if is64 {
			minEnt = 24
		}
		if sec.entSize < minEnt {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 심볼 섹션 '%s'의 sh_entsize(%d)가 최소 크기(%d)보다 작아 건너뛰었습니다", sec.name, sec.entSize, minEnt))
			continue
		}
		if sec.offset > uint64(size) || sec.size > uint64(size)-sec.offset {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 심볼 섹션 '%s' 범위(0x%X + %d B)가 파일 크기를 초과합니다", sec.name, sec.offset, sec.size))
			continue
		}
		if sec.size%sec.entSize != 0 {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 심볼 섹션 '%s'에 잘린 엔트리가 있어 완전한 엔트리만 분석했습니다", sec.name))
		}

		// Load linked SHT_STRTAB safely via sh_link with caching
		var strtab []byte
		strtabValid := false
		if cached, ok := strtabCache[sec.link]; ok {
			strtab = cached
			strtabValid = true
		} else if !strtabFailed[sec.link] && uint64(sec.link) < uint64(len(secs)) {
			ls := secs[sec.link]
			if ls.shType == shtStrtab && ls.size > 0 && ls.size <= maxELFStrTabBytes && ls.offset <= uint64(size) && ls.size <= uint64(size)-ls.offset {
				buf := make([]byte, ls.size)
				if err := readFullAt(r, buf, int64(ls.offset)); err == nil {
					strtab = buf
					strtabCache[sec.link] = buf
					strtabValid = true
				} else {
					strtabFailed[sec.link] = true
				}
			} else {
				strtabFailed[sec.link] = true
			}
		}
		if !strtabValid {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 심볼 섹션 '%s'의 문자열 테이블(sh_link=%d)을 읽을 수 없어 인덱스 기반 경로로 폴백했습니다", sec.name, sec.link))
		}

		totalSyms := sec.size / sec.entSize
		limit := totalSyms
		if limit > maxStructELFSymbolsPerTable {
			limit = maxStructELFSymbolsPerTable
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 심볼 섹션 '%s'의 심볼 수(%d)가 상한(%d)을 초과해 일부만 비교합니다", sec.name, totalSyms, maxStructELFSymbolsPerTable))
		}
		if rem := maxStructELFSymbolsTotal - totalSymbolsEmitted; limit > rem {
			limit = rem
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 전체 심볼 상한(%d)을 초과해 섹션 '%s'의 일부 심볼만 비교합니다", maxStructELFSymbolsTotal, sec.name))
		}

		var rawEnt [24]byte
		entBuf := rawEnt[:minEnt]
		nameOcc := make(map[string]int, limit)
		resolvedNames := make([]string, limit)

		for i := uint64(0); i < limit; i++ {
			eo := sec.offset + i*sec.entSize
			if err := readFullAt(r, entBuf, int64(eo)); err != nil {
				partial = true
				break
			}

			var stName uint32
			var stInfo, stOther byte
			var stShndx uint16
			var stValue, stSize uint64
			var valOff, szOff, infoOff, otherOff, shndxOff int64
			var valLen int64

			if is64 {
				stName = bo.Uint32(entBuf[0:4])
				stInfo = entBuf[4]
				stOther = entBuf[5]
				stShndx = bo.Uint16(entBuf[6:8])
				stValue = bo.Uint64(entBuf[8:16])
				stSize = bo.Uint64(entBuf[16:24])
				infoOff, otherOff, shndxOff = int64(eo+4), int64(eo+5), int64(eo+6)
				valOff, szOff, valLen = int64(eo+8), int64(eo+16), 8
			} else {
				stName = bo.Uint32(entBuf[0:4])
				stValue = uint64(bo.Uint32(entBuf[4:8]))
				stSize = uint64(bo.Uint32(entBuf[8:12]))
				stInfo = entBuf[12]
				stOther = entBuf[13]
				stShndx = bo.Uint16(entBuf[14:16])
				valOff, szOff, valLen = int64(eo+4), int64(eo+8), 4
				infoOff, otherOff, shndxOff = int64(eo+12), int64(eo+13), int64(eo+14)
			}

			symName := ""
			if strtabValid {
				symName = readCStringFromTab(strtab, stName)
			}
			resolvedNames[i] = symName

			var symPath string
			if symName != "" {
				nameOcc[symName]++
				occ := nameOcc[symName]
				symPath = fmt.Sprintf("ELF.Sections[%q].Symbols[%q#%d]", sec.name, symName, occ)
			} else {
				symPath = fmt.Sprintf("ELF.Sections[%q].Symbols[index=%d]", sec.name, i)
			}

			bindStr := elfSymBindName(stInfo >> 4)
			typeStr := elfSymTypeName(stInfo & 0x0F)
			visStr := elfSymVisName(stOther & 0x03)
			shndxStr := elfShndxName(stShndx)

			nodes = append(nodes,
				StructNode{
					Path:      symPath + ".Value",
					Key:       symPath + ".Value",
					TypeName:  "Elf_Addr",
					Value:     fmt.Sprintf("0x%X", stValue),
					Offset:    valOff,
					Length:    valLen,
					RawHash:   crc32.ChecksumIEEE(entBuf[valOff-int64(eo) : valOff-int64(eo)+valLen]),
					RawSHA256: sha256.Sum256(entBuf[valOff-int64(eo) : valOff-int64(eo)+valLen]),
				},
				StructNode{
					Path:      symPath + ".Size",
					Key:       symPath + ".Size",
					TypeName:  "Elf_Xword",
					Value:     fmt.Sprintf("%d B (0x%X)", stSize, stSize),
					Offset:    szOff,
					Length:    valLen,
					RawHash:   crc32.ChecksumIEEE(entBuf[szOff-int64(eo) : szOff-int64(eo)+valLen]),
					RawSHA256: sha256.Sum256(entBuf[szOff-int64(eo) : szOff-int64(eo)+valLen]),
				},
				StructNode{
					Path:      symPath + ".Info",
					Key:       symPath + ".Info",
					TypeName:  "uint8",
					Value:     fmt.Sprintf("Bind:%s Type:%s (0x%02X)", bindStr, typeStr, stInfo),
					Offset:    infoOff,
					Length:    1,
					RawHash:   crc32.ChecksumIEEE(entBuf[infoOff-int64(eo) : infoOff-int64(eo)+1]),
					RawSHA256: sha256.Sum256(entBuf[infoOff-int64(eo) : infoOff-int64(eo)+1]),
				},
				StructNode{
					Path:      symPath + ".Visibility",
					Key:       symPath + ".Visibility",
					TypeName:  "uint8",
					Value:     fmt.Sprintf("%s (0x%02X)", visStr, stOther),
					Offset:    otherOff,
					Length:    1,
					RawHash:   crc32.ChecksumIEEE(entBuf[otherOff-int64(eo) : otherOff-int64(eo)+1]),
					RawSHA256: sha256.Sum256(entBuf[otherOff-int64(eo) : otherOff-int64(eo)+1]),
				},
				StructNode{
					Path:      symPath + ".Shndx",
					Key:       symPath + ".Shndx",
					TypeName:  "uint16",
					Value:     shndxStr,
					Offset:    shndxOff,
					Length:    2,
					RawHash:   crc32.ChecksumIEEE(entBuf[shndxOff-int64(eo) : shndxOff-int64(eo)+2]),
					RawSHA256: sha256.Sum256(entBuf[shndxOff-int64(eo) : shndxOff-int64(eo)+2]),
				},
			)
			totalSymbolsEmitted++
		}
		symNamesBySec[sec.index] = resolvedNames
	}

	// Pass 2: Relocation tables (SHT_REL, SHT_RELA)
	for _, sec := range secs {
		if sec.shType != shtRel && sec.shType != shtRela {
			continue
		}
		if totalRelocsEmitted >= maxStructELFRelocsTotal {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 전체 Relocation 상한(%d)에 도달해 섹션 '%s'을 생략했습니다", maxStructELFRelocsTotal, sec.name))
			break
		}
		isRela := sec.shType == shtRela
		var minEnt uint64
		switch {
		case is64 && isRela:
			minEnt = 24
		case is64 && !isRela:
			minEnt = 16
		case !is64 && isRela:
			minEnt = 12
		default:
			minEnt = 8
		}

		if sec.entSize < minEnt {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF Relocation 섹션 '%s'의 sh_entsize(%d)가 최소 크기(%d)보다 작아 건너뛰었습니다", sec.name, sec.entSize, minEnt))
			continue
		}
		if sec.offset > uint64(size) || sec.size > uint64(size)-sec.offset {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF Relocation 섹션 '%s' 범위(0x%X + %d B)가 파일 크기를 초과합니다", sec.name, sec.offset, sec.size))
			continue
		}
		if sec.size%sec.entSize != 0 {
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF Relocation 섹션 '%s'에 잘린 엔트리가 있어 완전한 엔트리만 분석했습니다", sec.name))
		}

		targetSecName := fmt.Sprintf("section_%d", sec.info)
		if uint64(sec.info) < uint64(len(secs)) {
			targetSecName = secs[sec.info].name
		}
		var linkedSyms []string
		if uint64(sec.link) < uint64(len(secs)) {
			linkedSyms = symNamesBySec[int(sec.link)]
		}

		totalRels := sec.size / sec.entSize
		limit := totalRels
		if limit > maxStructELFRelocsPerTable {
			limit = maxStructELFRelocsPerTable
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF Relocation 섹션 '%s'의 항목 수(%d)가 상한(%d)을 초과해 일부만 비교합니다", sec.name, totalRels, maxStructELFRelocsPerTable))
		}
		if rem := maxStructELFRelocsTotal - totalRelocsEmitted; limit > rem {
			limit = rem
			partial = true
			warnings = append(warnings, fmt.Sprintf("ELF 전체 Relocation 상한(%d)을 초과해 섹션 '%s'의 일부 항목만 비교합니다", maxStructELFRelocsTotal, sec.name))
		}

		var rawEnt [24]byte
		entBuf := rawEnt[:minEnt]
		relOcc := make(map[string]int, limit)
		wordLen := int64(4)
		if is64 {
			wordLen = 8
		}

		for i := uint64(0); i < limit; i++ {
			eo := sec.offset + i*sec.entSize
			if err := readFullAt(r, entBuf, int64(eo)); err != nil {
				partial = true
				break
			}

			var rOffset, rInfo, rSym, rType uint64
			var rAddend int64
			if is64 {
				rOffset = bo.Uint64(entBuf[0:8])
				rInfo = bo.Uint64(entBuf[8:16])
				rSym = rInfo >> 32
				rType = rInfo & 0xFFFFFFFF
				if isRela {
					rAddend = int64(bo.Uint64(entBuf[16:24]))
				}
			} else {
				rOffset = uint64(bo.Uint32(entBuf[0:4]))
				rInfo = uint64(bo.Uint32(entBuf[4:8]))
				rSym = rInfo >> 8
				rType = rInfo & 0xFF
				if isRela {
					rAddend = int64(int32(bo.Uint32(entBuf[8:12])))
				}
			}

			symLabel := fmt.Sprintf("sym#%d", rSym)
			if rSym < uint64(len(linkedSyms)) && linkedSyms[rSym] != "" {
				symLabel = linkedSyms[rSym]
			}

			baseKey := fmt.Sprintf("%s@0x%X:type=%d", targetSecName, rOffset, rType)
			relOcc[baseKey]++
			relPath := fmt.Sprintf("ELF.Sections[%q].Relocs[%q#%d]", sec.name, baseKey, relOcc[baseKey])

			nodes = append(nodes,
				StructNode{
					Path:      relPath + ".Offset",
					Key:       relPath + ".Offset",
					TypeName:  "Elf_Addr",
					Value:     fmt.Sprintf("0x%X (Target:%s)", rOffset, targetSecName),
					Offset:    int64(eo),
					Length:    wordLen,
					RawHash:   crc32.ChecksumIEEE(entBuf[0:wordLen]),
					RawSHA256: sha256.Sum256(entBuf[0:wordLen]),
				},
				StructNode{
					Path:      relPath + ".Info",
					Key:       relPath + ".Info",
					TypeName:  "Elf_Info",
					Value:     fmt.Sprintf("Type:%d Sym:%s (idx=%d)", rType, symLabel, rSym),
					Offset:    int64(eo) + wordLen,
					Length:    wordLen,
					RawHash:   crc32.ChecksumIEEE(entBuf[wordLen : wordLen*2]),
					RawSHA256: sha256.Sum256(entBuf[wordLen : wordLen*2]),
				},
			)
			if isRela {
				nodes = append(nodes, StructNode{
					Path:      relPath + ".Addend",
					Key:       relPath + ".Addend",
					TypeName:  "Elf_Sxword",
					Value:     fmt.Sprintf("%d (0x%X)", rAddend, uint64(rAddend)),
					Offset:    int64(eo) + wordLen*2,
					Length:    wordLen,
					RawHash:   crc32.ChecksumIEEE(entBuf[wordLen*2 : wordLen*3]),
					RawSHA256: sha256.Sum256(entBuf[wordLen*2 : wordLen*3]),
				})
			}
			totalRelocsEmitted++
		}
	}

	return nodes, partial, warnings
}

func elfSymBindName(b byte) string {
	switch b {
	case 0:
		return "LOCAL"
	case 1:
		return "GLOBAL"
	case 2:
		return "WEAK"
	default:
		return fmt.Sprintf("BIND_%d", b)
	}
}

func elfSymTypeName(t byte) string {
	switch t {
	case 0:
		return "NOTYPE"
	case 1:
		return "OBJECT"
	case 2:
		return "FUNC"
	case 3:
		return "SECTION"
	case 4:
		return "FILE"
	case 6:
		return "TLS"
	default:
		return fmt.Sprintf("TYPE_%d", t)
	}
}

func elfSymVisName(v byte) string {
	switch v {
	case 0:
		return "DEFAULT"
	case 1:
		return "INTERNAL"
	case 2:
		return "HIDDEN"
	case 3:
		return "PROTECTED"
	default:
		return fmt.Sprintf("VIS_%d", v)
	}
}

func elfShndxName(ndx uint16) string {
	switch ndx {
	case 0:
		return "SHN_UNDEF (0)"
	case 0xFFF1:
		return "SHN_ABS (0xFFF1)"
	case 0xFFF2:
		return "SHN_COMMON (0xFFF2)"
	default:
		return fmt.Sprintf("%d", ndx)
	}
}
