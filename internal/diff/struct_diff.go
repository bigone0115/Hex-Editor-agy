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
	"sync"
)

const (
	structStreamBufSize = 64 * 1024
	maxStructPNGChunks  = 65536
	maxStructPESections = 128
)

// ChangeKind classifies a semantic difference between two parsed binary structures.
type ChangeKind string

const (
	ChangeAdded        ChangeKind = "추가"
	ChangeRemoved      ChangeKind = "삭제"
	ChangeValueChanged ChangeKind = "값 변경"
	ChangeSizeChanged  ChangeKind = "크기 변경"
	ChangeMoved        ChangeKind = "이동 가능성"
)

// StructNode is the lightweight common structure node shared across format adapters.
// It keeps interpreted value + raw byte range + compact CRC32 hash (never storing full raw payloads).
type StructNode struct {
	Path      string   // Stable logical path, e.g. "PE.OptionalHeader.CheckSum", "PNG.IHDR.Width"
	Key       string   // Stable matching identity key for comparing across reorder/insert/delete
	TypeName  string
	Value     string
	Offset    int64
	Length    int64
	RawHash   uint32   // Lightweight CRC32 of raw bytes
	RawSHA256 [32]byte // Collision-resistant SHA-256 digest of raw bytes
}

// StructDiffEntry represents one semantic difference between left and right binary structures.
type StructDiffEntry struct {
	Path        string
	Kind        ChangeKind
	LeftValue   string
	RightValue  string
	LeftOffset  int64
	LeftLength  int64
	RightOffset int64
	RightLength int64
	Detail      string
}

// StructDiffResult holds the full outcome of a structure-aware comparison,
// including safe fallback metadata and reverse-lookup node maps.
type StructDiffResult struct {
	Format       string // "PE", "PNG", or ""
	Supported    bool
	Fallback     bool
	FallbackNote string
	Partial      bool
	Warnings     []string
	Entries      []StructDiffEntry
	LeftNodes    []StructNode
	RightNodes   []StructNode
}

// FormatAdapter is the extensible interface for format-specific structure extraction.
// Phase 1 implements PE and PNG; ZIP and ELF can register adapters via RegisterAdapter.
type FormatAdapter interface {
	FormatName() string
	Match(head []byte) bool
	Extract(r io.ReaderAt, size int64) (nodes []StructNode, partial bool, warnings []string, err error)
}

var (
	adaptersMu sync.RWMutex
	adapters   = []FormatAdapter{
		peAdapter{},
		pngAdapter{},
	}
)

// RegisterAdapter registers an additional FormatAdapter (extension point for ZIP, ELF, etc.).
func RegisterAdapter(a FormatAdapter) {
	if a == nil {
		return
	}
	adaptersMu.Lock()
	adapters = append(adapters, a)
	adaptersMu.Unlock()
}

// CompareStructures parses both binaries via streaming io.ReaderAt (zero full-file copy)
// and computes structure-aware semantic diffs. If formats differ or parsing fails, it safely
// sets Fallback=true with an explanatory FallbackNote so callers fall back to raw byte diff.
func CompareStructures(left io.ReaderAt, leftSize int64, right io.ReaderAt, rightSize int64) StructDiffResult {
	if left == nil || right == nil || leftSize <= 0 || rightSize <= 0 {
		return StructDiffResult{
			Fallback:     true,
			FallbackNote: "비교할 버퍼가 비어 있어 원시 바이트 Diff로 폴백합니다.",
		}
	}

	leftHead := readHead(left, leftSize)
	rightHead := readHead(right, rightSize)

	leftAdapter := matchAdapter(leftHead)
	rightAdapter := matchAdapter(rightHead)

	if leftAdapter == nil || rightAdapter == nil {
		return StructDiffResult{
			Fallback:     true,
			FallbackNote: "구조 Diff 미지원 포맷(지원: PE/MZ, PNG, ZIP, ELF) — 원시 바이트 Diff로 안전하게 폴백했습니다.",
		}
	}
	if leftAdapter.FormatName() != rightAdapter.FormatName() {
		return StructDiffResult{
			Fallback:     true,
			FallbackNote: fmt.Sprintf("두 파일의 포맷이 다릅니다 (%s vs %s) — 원시 바이트 Diff로 안전하게 폴백했습니다.", leftAdapter.FormatName(), rightAdapter.FormatName()),
		}
	}

	leftNodes, lPartial, lWarn, lErr := leftAdapter.Extract(left, leftSize)
	rightNodes, rPartial, rWarn, rErr := rightAdapter.Extract(right, rightSize)

	if lErr != nil || rErr != nil || (len(leftNodes) == 0 && len(rightNodes) == 0) {
		reason := ""
		if lErr != nil {
			reason = "좌측 파싱 실패: " + lErr.Error()
		}
		if rErr != nil {
			if reason != "" {
				reason += " / "
			}
			reason += "우측 파싱 실패: " + rErr.Error()
		}
		if reason == "" {
			reason = "유효한 구조 노드를 추출하지 못했습니다"
		}
		return StructDiffResult{
			Format:       leftAdapter.FormatName(),
			Fallback:     true,
			FallbackNote: reason + " — 원시 바이트 Diff로 안전하게 폴백했습니다.",
		}
	}

	warnings := make([]string, 0, len(lWarn)+len(rWarn))
	for _, w := range lWarn {
		warnings = append(warnings, "[좌] "+w)
	}
	for _, w := range rWarn {
		warnings = append(warnings, "[우] "+w)
	}

	entries := diffNodeLists(leftNodes, rightNodes)
	return StructDiffResult{
		Format:     leftAdapter.FormatName(),
		Supported:  true,
		Fallback:   false,
		Partial:    lPartial || rPartial,
		Warnings:   warnings,
		Entries:    entries,
		LeftNodes:  leftNodes,
		RightNodes: rightNodes,
	}
}

// FindPathAtOffset returns the most specific (smallest enclosing span) structure path
// covering offset, or "" if offset is outside any known structure field (e.g. raw padding).
func FindPathAtOffset(nodes []StructNode, offset int64) string {
	bestPath := ""
	bestLen := int64(1<<62 - 1)
	for _, n := range nodes {
		if n.Length <= 0 {
			continue
		}
		if offset >= n.Offset && offset-n.Offset < n.Length {
			if n.Length <= bestLen {
				bestLen = n.Length
				bestPath = n.Path
			}
		}
	}
	return bestPath
}

func disambiguateNodeKeys(nodes []StructNode) []string {
	keys := make([]string, len(nodes))
	seen := make(map[string]int, len(nodes))
	for i, n := range nodes {
		c := seen[n.Key]
		seen[n.Key] = c + 1
		if c == 0 {
			keys[i] = n.Key
		} else {
			keys[i] = fmt.Sprintf("%s\x00dup#%d", n.Key, c)
		}
	}
	return keys
}

func diffNodeLists(left, right []StructNode) []StructDiffEntry {
	leftKeys := disambiguateNodeKeys(left)
	rightKeys := disambiguateNodeKeys(right)

	rightByKey := make(map[string]StructNode, len(right))
	for i, rn := range right {
		rightByKey[rightKeys[i]] = rn
	}
	leftByKey := make(map[string]StructNode, len(left))
	for i, ln := range left {
		leftByKey[leftKeys[i]] = ln
	}

	entries := make([]StructDiffEntry, 0, 16)

	for i, ln := range left {
		rn, exists := rightByKey[leftKeys[i]]
		if !exists {
			entries = append(entries, StructDiffEntry{
				Path:        ln.Path,
				Kind:        ChangeRemoved,
				LeftValue:   ln.Value,
				RightValue:  "(없음)",
				LeftOffset:  ln.Offset,
				LeftLength:  ln.Length,
				RightOffset: -1,
				RightLength: 0,
				Detail:      "우측 파일에서 제거됨",
			})
			continue
		}

		// Same logical structure node exists in both files
		valDiff := ln.Value != rn.Value
		sizeDiff := ln.Length != rn.Length
		hashDiff := ln.RawHash != rn.RawHash || ln.RawSHA256 != rn.RawSHA256
		moved := ln.Offset != rn.Offset

		switch {
		case sizeDiff:
			entries = append(entries, StructDiffEntry{
				Path:        ln.Path,
				Kind:        ChangeSizeChanged,
				LeftValue:   ln.Value,
				RightValue:  rn.Value,
				LeftOffset:  ln.Offset,
				LeftLength:  ln.Length,
				RightOffset: rn.Offset,
				RightLength: rn.Length,
				Detail:      fmt.Sprintf("크기 변경: %d B -> %d B", ln.Length, rn.Length),
			})
		case valDiff || hashDiff:
			detail := "필드 값 변경"
			if moved {
				detail = fmt.Sprintf("값 변경 + 오프셋 이동 (0x%X -> 0x%X)", ln.Offset, rn.Offset)
			}
			entries = append(entries, StructDiffEntry{
				Path:        ln.Path,
				Kind:        ChangeValueChanged,
				LeftValue:   ln.Value,
				RightValue:  rn.Value,
				LeftOffset:  ln.Offset,
				LeftLength:  ln.Length,
				RightOffset: rn.Offset,
				RightLength: rn.Length,
				Detail:      detail,
			})
		case moved:
			entries = append(entries, StructDiffEntry{
				Path:        ln.Path,
				Kind:        ChangeMoved,
				LeftValue:   ln.Value,
				RightValue:  rn.Value,
				LeftOffset:  ln.Offset,
				LeftLength:  ln.Length,
				RightOffset: rn.Offset,
				RightLength: rn.Length,
				Detail:      fmt.Sprintf("동일 내용, 오프셋 이동 (0x%X -> 0x%X)", ln.Offset, rn.Offset),
			})
		}
	}

	for i, rn := range right {
		if _, exists := leftByKey[rightKeys[i]]; !exists {
			entries = append(entries, StructDiffEntry{
				Path:        rn.Path,
				Kind:        ChangeAdded,
				LeftValue:   "(없음)",
				RightValue:  rn.Value,
				LeftOffset:  -1,
				LeftLength:  0,
				RightOffset: rn.Offset,
				RightLength: rn.Length,
				Detail:      "우측 파일에 추가됨",
			})
		}
	}

	return entries
}

// ===========================================================================
// PE/MZ Structure Adapter (Streaming ReadAt, Section matching by Name)
// ===========================================================================

type peAdapter struct{}

func (peAdapter) FormatName() string { return "PE" }

func (peAdapter) Match(head []byte) bool {
	return len(head) >= 2 && head[0] == 'M' && head[1] == 'Z'
}

func (peAdapter) Extract(r io.ReaderAt, size int64) ([]StructNode, bool, []string, error) {
	if size < 64 {
		return nil, false, nil, errors.New("PE DOS 헤더가 64바이트보다 짧습니다")
	}
	var dos [64]byte
	if err := readFullAt(r, dos[:], 0); err != nil {
		return nil, false, nil, err
	}
	lfanew := int64(binary.LittleEndian.Uint32(dos[60:64]))
	if !validSpan(lfanew, 24, size) {
		return nil, false, nil, fmt.Errorf("e_lfanew(0x%X)가 파일 범위를 벗어납니다", lfanew)
	}
	var nt [24]byte
	if err := readFullAt(r, nt[:], lfanew); err != nil {
		return nil, false, nil, err
	}
	if !bytes.Equal(nt[0:4], []byte{'P', 'E', 0, 0}) {
		return nil, false, nil, errors.New("PE\\0\\0 시그니처가 없습니다")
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

	// DOS Header key field
	addNode("PE.DOSHeader.e_lfanew", "PE.DOSHeader.e_lfanew", "uint32", fmt.Sprintf("0x%08X", lfanew), 60, 4, dos[60:64])

	// COFF File Header
	machine := binary.LittleEndian.Uint16(nt[4:6])
	numSec := int(binary.LittleEndian.Uint16(nt[6:8]))
	ts := binary.LittleEndian.Uint32(nt[8:12])
	optSize := int64(binary.LittleEndian.Uint16(nt[20:22]))
	chars := binary.LittleEndian.Uint16(nt[22:24])

	addNode("PE.FileHeader.Machine", "PE.FileHeader.Machine", "uint16", fmt.Sprintf("0x%04X", machine), lfanew+4, 2, nt[4:6])
	addNode("PE.FileHeader.NumberOfSections", "PE.FileHeader.NumberOfSections", "uint16", fmt.Sprintf("%d", numSec), lfanew+6, 2, nt[6:8])
	addNode("PE.FileHeader.TimeDateStamp", "PE.FileHeader.TimeDateStamp", "uint32", fmt.Sprintf("0x%08X", ts), lfanew+8, 4, nt[8:12])
	addNode("PE.FileHeader.SizeOfOptionalHeader", "PE.FileHeader.SizeOfOptionalHeader", "uint16", fmt.Sprintf("%d B", optSize), lfanew+20, 2, nt[20:22])
	addNode("PE.FileHeader.Characteristics", "PE.FileHeader.Characteristics", "uint16", fmt.Sprintf("0x%04X", chars), lfanew+22, 2, nt[22:24])

	// Optional Header
	optOff := lfanew + 24
	if optSize > 0 {
		if !validSpan(optOff, optSize, size) {
			partial = true
			warnings = append(warnings, fmt.Sprintf("OptionalHeader(0x%X + %d B)가 파일 끝에서 잘렸습니다", optOff, optSize))
		} else {
			readOptLen := optSize
			if readOptLen > 256 {
				readOptLen = 256
			}
			opt := make([]byte, readOptLen)
			if err := readFullAt(r, opt, optOff); err != nil {
				partial = true
				warnings = append(warnings, "OptionalHeader 읽기 실패: "+err.Error())
			} else if len(opt) >= 24 {
				optMagic := binary.LittleEndian.Uint16(opt[0:2])
				ep := binary.LittleEndian.Uint32(opt[16:20])
				addNode("PE.OptionalHeader.Magic", "PE.OptionalHeader.Magic", "uint16", fmt.Sprintf("0x%04X", optMagic), optOff, 2, opt[0:2])
				addNode("PE.OptionalHeader.AddressOfEntryPoint", "PE.OptionalHeader.AddressOfEntryPoint", "uint32", fmt.Sprintf("0x%08X", ep), optOff+16, 4, opt[16:20])

				if len(opt) >= 36 {
					if optMagic == 0x20B {
						imgBase := binary.LittleEndian.Uint64(opt[24:32])
						addNode("PE.OptionalHeader.ImageBase", "PE.OptionalHeader.ImageBase", "uint64", fmt.Sprintf("0x%016X", imgBase), optOff+24, 8, opt[24:32])
					} else {
						imgBase := binary.LittleEndian.Uint32(opt[28:32])
						addNode("PE.OptionalHeader.ImageBase", "PE.OptionalHeader.ImageBase", "uint32", fmt.Sprintf("0x%08X", imgBase), optOff+28, 4, opt[28:32])
					}
					secAlign := binary.LittleEndian.Uint32(opt[32:36])
					addNode("PE.OptionalHeader.SectionAlignment", "PE.OptionalHeader.SectionAlignment", "uint32", fmt.Sprintf("0x%X", secAlign), optOff+32, 4, opt[32:36])
				}
				if len(opt) >= 40 {
					fileAlign := binary.LittleEndian.Uint32(opt[36:40])
					addNode("PE.OptionalHeader.FileAlignment", "PE.OptionalHeader.FileAlignment", "uint32", fmt.Sprintf("0x%X", fileAlign), optOff+36, 4, opt[36:40])
				}
				if len(opt) >= 60 {
					sizeOfImg := binary.LittleEndian.Uint32(opt[56:60])
					addNode("PE.OptionalHeader.SizeOfImage", "PE.OptionalHeader.SizeOfImage", "uint32", fmt.Sprintf("0x%X (%d B)", sizeOfImg, sizeOfImg), optOff+56, 4, opt[56:60])
				}
				if len(opt) >= 64 {
					sizeOfHdrs := binary.LittleEndian.Uint32(opt[60:64])
					addNode("PE.OptionalHeader.SizeOfHeaders", "PE.OptionalHeader.SizeOfHeaders", "uint32", fmt.Sprintf("0x%X (%d B)", sizeOfHdrs, sizeOfHdrs), optOff+60, 4, opt[60:64])
				}
				if len(opt) >= 68 {
					csum := binary.LittleEndian.Uint32(opt[64:68])
					addNode("PE.OptionalHeader.CheckSum", "PE.OptionalHeader.CheckSum", "uint32", fmt.Sprintf("0x%08X", csum), optOff+64, 4, opt[64:68])
				}
				if len(opt) >= 72 {
					subsys := binary.LittleEndian.Uint16(opt[68:70])
					dllChars := binary.LittleEndian.Uint16(opt[70:72])
					addNode("PE.OptionalHeader.Subsystem", "PE.OptionalHeader.Subsystem", "uint16", fmt.Sprintf("0x%04X", subsys), optOff+68, 2, opt[68:70])
					addNode("PE.OptionalHeader.DllCharacteristics", "PE.OptionalHeader.DllCharacteristics", "uint16", fmt.Sprintf("0x%04X", dllChars), optOff+70, 2, opt[70:72])
				}
			}
		}
	}

	// Section Headers — matched by stable Section Name (disambiguated if duplicated)
	secTableOff := optOff + optSize
	secCount := numSec
	if secCount > maxStructPESections {
		secCount = maxStructPESections
		partial = true
		warnings = append(warnings, fmt.Sprintf("섹션 수(%d)가 상한(%d)을 초과해 일부만 분석했습니다", numSec, maxStructPESections))
	}

	nameSeen := make(map[string]int, secCount)
	var secBuf [40]byte
	var streamBuf []byte
	for i := 0; i < secCount; i++ {
		so := secTableOff + int64(i)*40
		if !validSpan(so, 40, size) {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Section[%d] 헤더가 파일 끝에서 잘렸습니다", i))
			break
		}
		if err := readFullAt(r, secBuf[:], so); err != nil {
			partial = true
			warnings = append(warnings, fmt.Sprintf("Section[%d] 읽기 실패: %v", i, err))
			break
		}

		rawName := strings.TrimRight(string(secBuf[0:8]), "\x00")
		if rawName == "" {
			rawName = fmt.Sprintf("unnamed_%d", i)
		}
		occ := nameSeen[rawName]
		nameSeen[rawName] = occ + 1
		secID := rawName
		if occ > 0 {
			secID = fmt.Sprintf("%s#%d", rawName, occ)
		}
		prefix := fmt.Sprintf("PE.Section[%s]", secID)
		keyPrefix := fmt.Sprintf("PE.Section[%q#%d]", rawName, occ)

		vSize := binary.LittleEndian.Uint32(secBuf[8:12])
		vAddr := binary.LittleEndian.Uint32(secBuf[12:16])
		rawSize := binary.LittleEndian.Uint32(secBuf[16:20])
		rawPtr := binary.LittleEndian.Uint32(secBuf[20:24])
		sChars := binary.LittleEndian.Uint32(secBuf[36:40])

		addNode(prefix+".Header", keyPrefix+".Header", "IMAGE_SECTION_HEADER", fmt.Sprintf("RVA:0x%X Raw:0x%X (%d B)", vAddr, rawPtr, rawSize), so, 40, secBuf[:])
		addNode(prefix+".VirtualSize", keyPrefix+".VirtualSize", "uint32", fmt.Sprintf("0x%X (%d B)", vSize, vSize), so+8, 4, secBuf[8:12])
		addNode(prefix+".VirtualAddress", keyPrefix+".VirtualAddress", "uint32", fmt.Sprintf("0x%08X", vAddr), so+12, 4, secBuf[12:16])
		addNode(prefix+".SizeOfRawData", keyPrefix+".SizeOfRawData", "uint32", fmt.Sprintf("0x%X (%d B)", rawSize, rawSize), so+16, 4, secBuf[16:20])
		addNode(prefix+".PointerToRawData", keyPrefix+".PointerToRawData", "uint32", fmt.Sprintf("0x%08X", rawPtr), so+20, 4, secBuf[20:24])
		addNode(prefix+".Characteristics", keyPrefix+".Characteristics", "uint32", fmt.Sprintf("0x%08X", sChars), so+36, 4, secBuf[36:40])

		// Hash active section payload bytes (bounded by VirtualSize when smaller than SizeOfRawData
		// so trailing file-alignment padding does not trigger false semantic diffs).
		if rawSize > 0 && rawPtr > 0 {
			dataLen := int64(rawSize)
			if vSize > 0 && int64(vSize) < dataLen {
				dataLen = int64(vSize)
			}
			if validSpan(int64(rawPtr), dataLen, size) {
				if streamBuf == nil {
					streamBuf = make([]byte, structStreamBufSize)
				}
				dCRC, dSHA, herr := streamHashesWithBuf(r, int64(rawPtr), dataLen, streamBuf)
				if herr == nil {
					nodes = append(nodes, StructNode{
						Path:      prefix + ".Data",
						Key:       keyPrefix + ".Data",
						TypeName:  "PE_SectionData",
						Value:     fmt.Sprintf("%d B (CRC 0x%08X)", dataLen, dCRC),
						Offset:    int64(rawPtr),
						Length:    dataLen,
						RawHash:   dCRC,
						RawSHA256: dSHA,
					})
				} else {
					partial = true
					warnings = append(warnings, fmt.Sprintf("PE 섹션 '%s' 본문 해시 실패: %v", secID, herr))
				}
			}
		}
	}

	return nodes, partial, warnings, nil
}

// ===========================================================================
// PNG Structure Adapter (Streaming ReadAt, Chunk matching by Type#Occurrence)
// ===========================================================================

type pngAdapter struct{}

func (pngAdapter) FormatName() string { return "PNG" }

func (pngAdapter) Match(head []byte) bool {
	return len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
}

func (pngAdapter) Extract(r io.ReaderAt, size int64) ([]StructNode, bool, []string, error) {
	if size < 20 {
		return nil, false, nil, errors.New("PNG 파일이 최소 길이(20B)보다 짧습니다")
	}

	var nodes []StructNode
	var warnings []string
	partial := false

	typeSeen := make(map[string]int)
	off := int64(8)
	var hdr [8]byte
	var crcBuf [4]byte
	streamBuf := make([]byte, structStreamBufSize)

	for idx := 0; off < size && idx < maxStructPNGChunks; idx++ {
		if size-off < 12 {
			partial = true
			warnings = append(warnings, fmt.Sprintf("오프셋 0x%X에서 PNG 청크가 잘렸습니다", off))
			break
		}
		if err := readFullAt(r, hdr[:], off); err != nil {
			partial = true
			warnings = append(warnings, fmt.Sprintf("PNG 청크[%d] 읽기 실패: %v", idx, err))
			break
		}
		cLen := int64(binary.BigEndian.Uint32(hdr[0:4]))
		cType := sanitizeChunkTag(hdr[4:8])
		if cLen > 0x7FFFFFFF || !validSpan(off, 12+cLen, size) {
			partial = true
			warnings = append(warnings, fmt.Sprintf("PNG 청크[%d](%s) 길이(%d B)가 파일 범위를 초과했습니다", idx, cType, cLen))
			break
		}
		if err := readFullAt(r, crcBuf[:], off+8+cLen); err != nil {
			partial = true
			warnings = append(warnings, fmt.Sprintf("PNG 청크[%d](%s) CRC 읽기 실패: %v", idx, cType, err))
			break
		}

		occ := typeSeen[cType]
		typeSeen[cType] = occ + 1
		// Match chunks stably by Type + Type-occurrence index so inserting a chunk doesn't cascade false diffs
		chunkKey := fmt.Sprintf("PNG.Chunk[%s#%d]", cType, occ)
		chunkDisplay := fmt.Sprintf("PNG.chunk[%d](%s)", idx, cType)

		// Parse IHDR sub-fields explicitly
		if cType == "IHDR" && occ == 0 && cLen == 13 {
			var ihdr [13]byte
			if err := readFullAt(r, ihdr[:], off+8); err == nil {
				w := binary.BigEndian.Uint32(ihdr[0:4])
				h := binary.BigEndian.Uint32(ihdr[4:8])
				nodes = append(nodes,
					StructNode{Path: "PNG.IHDR.Width", Key: "PNG.IHDR.Width", TypeName: "uint32_be", Value: fmt.Sprintf("%d px", w), Offset: off + 8, Length: 4, RawHash: crc32.ChecksumIEEE(ihdr[0:4])},
					StructNode{Path: "PNG.IHDR.Height", Key: "PNG.IHDR.Height", TypeName: "uint32_be", Value: fmt.Sprintf("%d px", h), Offset: off + 12, Length: 4, RawHash: crc32.ChecksumIEEE(ihdr[4:8])},
					StructNode{Path: "PNG.IHDR.BitDepth", Key: "PNG.IHDR.BitDepth", TypeName: "uint8", Value: fmt.Sprintf("%d", ihdr[8]), Offset: off + 16, Length: 1, RawHash: crc32.ChecksumIEEE(ihdr[8:9])},
					StructNode{Path: "PNG.IHDR.ColorType", Key: "PNG.IHDR.ColorType", TypeName: "uint8", Value: fmt.Sprintf("%d", ihdr[9]), Offset: off + 17, Length: 1, RawHash: crc32.ChecksumIEEE(ihdr[9:10])},
					StructNode{Path: "PNG.IHDR.Compression", Key: "PNG.IHDR.Compression", TypeName: "uint8", Value: fmt.Sprintf("%d", ihdr[10]), Offset: off + 18, Length: 1, RawHash: crc32.ChecksumIEEE(ihdr[10:11])},
					StructNode{Path: "PNG.IHDR.Filter", Key: "PNG.IHDR.Filter", TypeName: "uint8", Value: fmt.Sprintf("%d", ihdr[11]), Offset: off + 19, Length: 1, RawHash: crc32.ChecksumIEEE(ihdr[11:12])},
					StructNode{Path: "PNG.IHDR.Interlace", Key: "PNG.IHDR.Interlace", TypeName: "uint8", Value: fmt.Sprintf("%d", ihdr[12]), Offset: off + 20, Length: 1, RawHash: crc32.ChecksumIEEE(ihdr[12:13])},
				)
			}
		}

		// Compute streaming CRC32 + SHA-256 over chunk data reusing a single 64KB buffer
		dataHash, dataSHA, herr := streamHashesWithBuf(r, off+8, cLen, streamBuf)
		if herr != nil {
			partial = true
			warnings = append(warnings, fmt.Sprintf("PNG 청크[%d](%s) 데이터 해시 실패: %v", idx, cType, herr))
			break
		}
		crcVal := binary.BigEndian.Uint32(crcBuf[:])

		nodes = append(nodes,
			StructNode{
				Path:      chunkDisplay + ".Data",
				Key:       chunkKey + ".Data",
				TypeName:  "PNG_ChunkData",
				Value:     fmt.Sprintf("%d B (CRC 0x%08X)", cLen, dataHash),
				Offset:    off + 8,
				Length:    cLen,
				RawHash:   dataHash,
				RawSHA256: dataSHA,
			},
			StructNode{
				Path:      chunkDisplay + ".CRC",
				Key:       chunkKey + ".CRC",
				TypeName:  "uint32_be",
				Value:     fmt.Sprintf("0x%08X", crcVal),
				Offset:    off + 8 + cLen,
				Length:    4,
				RawHash:   crc32.ChecksumIEEE(crcBuf[:]),
				RawSHA256: sha256.Sum256(crcBuf[:]),
			},
		)

		off += 12 + cLen
		if cType == "IEND" {
			break
		}
	}

	if len(nodes) == 0 {
		return nil, partial, warnings, errors.New("유효한 PNG 청크를 파싱하지 못했습니다")
	}
	return nodes, partial, warnings, nil
}

// --- Internal Helpers ---

func matchAdapter(head []byte) FormatAdapter {
	adaptersMu.RLock()
	defer adaptersMu.RUnlock()
	for _, a := range adapters {
		if a.Match(head) {
			return a
		}
	}
	return nil
}

func readHead(r io.ReaderAt, size int64) []byte {
	n := int64(16)
	if size < n {
		n = size
	}
	buf := make([]byte, n)
	got, _ := r.ReadAt(buf, 0)
	return buf[:got]
}

func validSpan(off, length, total int64) bool {
	if off < 0 || length < 0 || total < 0 {
		return false
	}
	return off <= total && length <= total-off
}

func readFullAt(r io.ReaderAt, dst []byte, off int64) error {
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

func streamHashesWithBuf(r io.ReaderAt, start, length int64, buf []byte) (uint32, [32]byte, error) {
	if length <= 0 {
		return 0, sha256.Sum256(nil), nil
	}
	if len(buf) == 0 {
		buf = make([]byte, structStreamBufSize)
	}
	hCRC := crc32.NewIEEE()
	hSHA := sha256.New()
	pos := start
	end := start + length
	for pos < end {
		toRead := int64(len(buf))
		if end-pos < toRead {
			toRead = end - pos
		}
		if err := readFullAt(r, buf[:toRead], pos); err != nil {
			return 0, [32]byte{}, err
		}
		_, _ = hCRC.Write(buf[:toRead])
		_, _ = hSHA.Write(buf[:toRead])
		pos += toRead
	}
	var sum [32]byte
	copy(sum[:], hSHA.Sum(nil))
	return hCRC.Sum32(), sum, nil
}

func sanitizeChunkTag(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('?')
		}
	}
	return sb.String()
}
