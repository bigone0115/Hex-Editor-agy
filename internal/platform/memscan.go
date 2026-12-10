package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ScanValueType identifies the value representation used by the live RAM scanner.
type ScanValueType string

const (
	ScanInt8    ScanValueType = "int8"
	ScanUint8   ScanValueType = "uint8"
	ScanInt16   ScanValueType = "int16"
	ScanUint16  ScanValueType = "uint16"
	ScanInt32   ScanValueType = "int32"
	ScanUint32  ScanValueType = "uint32"
	ScanInt64   ScanValueType = "int64"
	ScanUint64  ScanValueType = "uint64"
	ScanFloat32 ScanValueType = "float32"
	ScanFloat64 ScanValueType = "float64"
	ScanASCII   ScanValueType = "ASCII"
	ScanUTF16LE ScanValueType = "UTF-16LE"
)

// AllScanValueTypes lists all supported RAM scanner value encodings in UI cycle order.
var AllScanValueTypes = []ScanValueType{
	ScanInt32,
	ScanUint32,
	ScanInt16,
	ScanInt64,
	ScanFloat32,
	ScanFloat64,
	ScanInt8,
	ScanUint8,
	ScanUint16,
	ScanUint64,
	ScanASCII,
	ScanUTF16LE,
}

// ScanFilterOp selects how a follow-up (Next Scan) narrows previous hits.
type ScanFilterOp string

const (
	ScanOpExact     ScanFilterOp = "일치 (Exact)"
	ScanOpChanged   ScanFilterOp = "변경됨 (Changed)"
	ScanOpUnchanged ScanFilterOp = "유지됨 (Unchanged)"
	ScanOpIncreased ScanFilterOp = "증가함 (Increased)"
	ScanOpDecreased ScanFilterOp = "감소함 (Decreased)"
)

// AllScanFilterOps lists the Next Scan refinement operations in UI cycle order.
var AllScanFilterOps = []ScanFilterOp{
	ScanOpExact,
	ScanOpChanged,
	ScanOpUnchanged,
	ScanOpIncreased,
	ScanOpDecreased,
}

// MemoryScanHit records one matched address and its most recently read value snapshot.
type MemoryScanHit struct {
	Addr         uint64
	RegionBase   uint64
	RegionSize   uint64
	Raw          []byte
	PrevRaw      []byte
	DisplayValue string
	PrevDisplay  string
}

// EncodeScanValue parses rawText according to typ and returns the little-endian byte representation.
func EncodeScanValue(typ ScanValueType, rawText string) ([]byte, error) {
	if typ == ScanASCII {
		if rawText == "" {
			return nil, fmt.Errorf("검색할 ASCII 문자열을 입력하세요")
		}
		return []byte(rawText), nil
	}
	if typ == ScanUTF16LE {
		if rawText == "" {
			return nil, fmt.Errorf("검색할 UTF-16LE 문자열을 입력하세요")
		}
		u16 := utf16.Encode([]rune(rawText))
		out := make([]byte, len(u16)*2)
		for i, c := range u16 {
			binary.LittleEndian.PutUint16(out[i*2:], c)
		}
		return out, nil
	}

	s := strings.TrimSpace(rawText)
	if s == "" {
		return nil, fmt.Errorf("검색할 값을 입력하세요")
	}
	switch typ {
	case ScanInt8:
		v, err := strconv.ParseInt(s, 0, 8)
		if err != nil {
			return nil, fmt.Errorf("int8 형식 오류: %w", err)
		}
		return []byte{byte(int8(v))}, nil
	case ScanUint8:
		v, err := strconv.ParseUint(s, 0, 8)
		if err != nil {
			return nil, fmt.Errorf("uint8 형식 오류: %w", err)
		}
		return []byte{byte(v)}, nil
	case ScanInt16:
		v, err := strconv.ParseInt(s, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("int16 형식 오류: %w", err)
		}
		out := make([]byte, 2)
		binary.LittleEndian.PutUint16(out, uint16(int16(v)))
		return out, nil
	case ScanUint16:
		v, err := strconv.ParseUint(s, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("uint16 형식 오류: %w", err)
		}
		out := make([]byte, 2)
		binary.LittleEndian.PutUint16(out, uint16(v))
		return out, nil
	case ScanInt32:
		v, err := strconv.ParseInt(s, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("int32 형식 오류: %w", err)
		}
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, uint32(int32(v)))
		return out, nil
	case ScanUint32:
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("uint32 형식 오류: %w", err)
		}
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, uint32(v))
		return out, nil
	case ScanInt64:
		v, err := strconv.ParseInt(s, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("int64 형식 오류: %w", err)
		}
		out := make([]byte, 8)
		binary.LittleEndian.PutUint64(out, uint64(v))
		return out, nil
	case ScanUint64:
		v, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("uint64 형식 오류: %w", err)
		}
		out := make([]byte, 8)
		binary.LittleEndian.PutUint64(out, v)
		return out, nil
	case ScanFloat32:
		v, err := strconv.ParseFloat(s, 32)
		if err != nil {
			return nil, fmt.Errorf("float32 형식 오류: %w", err)
		}
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, math.Float32bits(float32(v)))
		return out, nil
	case ScanFloat64:
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("float64 형식 오류: %w", err)
		}
		out := make([]byte, 8)
		binary.LittleEndian.PutUint64(out, math.Float64bits(v))
		return out, nil
	default:
		return nil, fmt.Errorf("지원하지 않는 스캔 타입: %s", typ)
	}
}

// FormatScanValue renders raw bytes according to typ for display in the scanner result table.
func FormatScanValue(typ ScanValueType, raw []byte) string {
	switch typ {
	case ScanInt8:
		if len(raw) >= 1 {
			return strconv.FormatInt(int64(int8(raw[0])), 10)
		}
	case ScanUint8:
		if len(raw) >= 1 {
			return strconv.FormatUint(uint64(raw[0]), 10)
		}
	case ScanInt16:
		if len(raw) >= 2 {
			return strconv.FormatInt(int64(int16(binary.LittleEndian.Uint16(raw))), 10)
		}
	case ScanUint16:
		if len(raw) >= 2 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint16(raw)), 10)
		}
	case ScanInt32:
		if len(raw) >= 4 {
			return strconv.FormatInt(int64(int32(binary.LittleEndian.Uint32(raw))), 10)
		}
	case ScanUint32:
		if len(raw) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10)
		}
	case ScanInt64:
		if len(raw) >= 8 {
			return strconv.FormatInt(int64(binary.LittleEndian.Uint64(raw)), 10)
		}
	case ScanUint64:
		if len(raw) >= 8 {
			return strconv.FormatUint(binary.LittleEndian.Uint64(raw), 10)
		}
	case ScanFloat32:
		if len(raw) >= 4 {
			return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(raw))), 'g', 7, 32)
		}
	case ScanFloat64:
		if len(raw) >= 8 {
			return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(raw)), 'g', 10, 64)
		}
	case ScanASCII:
		return string(raw)
	case ScanUTF16LE:
		n := len(raw) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return ""
}

func scanValueToFloat(typ ScanValueType, raw []byte) (float64, bool) {
	switch typ {
	case ScanInt8:
		if len(raw) >= 1 {
			return float64(int8(raw[0])), true
		}
	case ScanUint8:
		if len(raw) >= 1 {
			return float64(raw[0]), true
		}
	case ScanInt16:
		if len(raw) >= 2 {
			return float64(int16(binary.LittleEndian.Uint16(raw))), true
		}
	case ScanUint16:
		if len(raw) >= 2 {
			return float64(binary.LittleEndian.Uint16(raw)), true
		}
	case ScanInt32:
		if len(raw) >= 4 {
			return float64(int32(binary.LittleEndian.Uint32(raw))), true
		}
	case ScanUint32:
		if len(raw) >= 4 {
			return float64(binary.LittleEndian.Uint32(raw)), true
		}
	case ScanInt64:
		if len(raw) >= 8 {
			return float64(int64(binary.LittleEndian.Uint64(raw))), true
		}
	case ScanUint64:
		if len(raw) >= 8 {
			return float64(binary.LittleEndian.Uint64(raw)), true
		}
	case ScanFloat32:
		if len(raw) >= 4 {
			v := float64(math.Float32frombits(binary.LittleEndian.Uint32(raw)))
			return v, !math.IsNaN(v)
		}
	case ScanFloat64:
		if len(raw) >= 8 {
			v := math.Float64frombits(binary.LittleEndian.Uint64(raw))
			return v, !math.IsNaN(v)
		}
	}
	return 0, false
}

// ScanBytesForValue searches an in-memory chunk for occurrences of query encoded as typ.
func ScanBytesForValue(baseAddr, regionBase, regionSize uint64, data []byte, typ ScanValueType, query string, maxHits int) ([]MemoryScanHit, error) {
	if maxHits <= 0 {
		maxHits = 1000
	}
	needle, err := EncodeScanValue(typ, query)
	if err != nil {
		return nil, err
	}
	if len(needle) == 0 || len(data) < len(needle) {
		return nil, nil
	}

	var hits []MemoryScanHit
	if typ == ScanFloat32 || typ == ScanFloat64 {
		targetF, _ := scanValueToFloat(typ, needle)
		eps := 1e-3
		if typ == ScanFloat64 {
			eps = 1e-6
		}
		sz := len(needle)
		step := 4
		if typ == ScanFloat64 {
			step = 4
		}
		for i := 0; i+sz <= len(data) && len(hits) < maxHits; i += step {
			v, ok := scanValueToFloat(typ, data[i:i+sz])
			if ok && math.Abs(v-targetF) <= eps {
				cp := append([]byte(nil), data[i:i+sz]...)
				disp := FormatScanValue(typ, cp)
				hits = append(hits, MemoryScanHit{
					Addr:         baseAddr + uint64(i),
					RegionBase:   regionBase,
					RegionSize:   regionSize,
					Raw:          cp,
					PrevRaw:      cp,
					DisplayValue: disp,
					PrevDisplay:  disp,
				})
			}
		}
		return hits, nil
	}

	off := 0
	for off+len(needle) <= len(data) && len(hits) < maxHits {
		idx := bytes.Index(data[off:], needle)
		if idx < 0 {
			break
		}
		pos := off + idx
		cp := append([]byte(nil), data[pos:pos+len(needle)]...)
		disp := FormatScanValue(typ, cp)
		hits = append(hits, MemoryScanHit{
			Addr:         baseAddr + uint64(pos),
			RegionBase:   regionBase,
			RegionSize:   regionSize,
			Raw:          cp,
			PrevRaw:      cp,
			DisplayValue: disp,
			PrevDisplay:  disp,
		})
		off = pos + 1
	}
	return hits, nil
}

// RefineScanHits filters prev hits by reading updated values through readAt and applying op.
func RefineScanHits(prev []MemoryScanHit, readAt func(addr uint64, size int) ([]byte, error), typ ScanValueType, op ScanFilterOp, query string) ([]MemoryScanHit, error) {
	if len(prev) == 0 {
		return nil, nil
	}
	var exactNeedle []byte
	var exactFloat float64
	if op == ScanOpExact {
		var err error
		exactNeedle, err = EncodeScanValue(typ, query)
		if err != nil {
			return nil, err
		}
		if typ == ScanFloat32 || typ == ScanFloat64 {
			exactFloat, _ = scanValueToFloat(typ, exactNeedle)
		}
	}

	out := make([]MemoryScanHit, 0, len(prev)/2+1)
	for _, h := range prev {
		needLen := len(h.Raw)
		if op == ScanOpExact && len(exactNeedle) > 0 {
			needLen = len(exactNeedle)
		}
		if needLen <= 0 {
			continue
		}
		curRaw, err := readAt(h.Addr, needLen)
		if err != nil || len(curRaw) < needLen {
			continue
		}
		curRaw = append([]byte(nil), curRaw[:needLen]...)

		keep := false
		switch op {
		case ScanOpExact:
			if typ == ScanFloat32 || typ == ScanFloat64 {
				eps := 1e-3
				if typ == ScanFloat64 {
					eps = 1e-6
				}
				v, ok := scanValueToFloat(typ, curRaw)
				keep = ok && math.Abs(v-exactFloat) <= eps
			} else {
				keep = bytes.Equal(curRaw, exactNeedle)
			}
		case ScanOpChanged:
			keep = !bytes.Equal(curRaw, h.Raw)
		case ScanOpUnchanged:
			keep = bytes.Equal(curRaw, h.Raw)
		case ScanOpIncreased:
			pv, pok := scanValueToFloat(typ, h.Raw)
			cv, cok := scanValueToFloat(typ, curRaw)
			keep = pok && cok && cv > pv
		case ScanOpDecreased:
			pv, pok := scanValueToFloat(typ, h.Raw)
			cv, cok := scanValueToFloat(typ, curRaw)
			keep = pok && cok && cv < pv
		}
		if keep {
			out = append(out, MemoryScanHit{
				Addr:         h.Addr,
				RegionBase:   h.RegionBase,
				RegionSize:   h.RegionSize,
				Raw:          curRaw,
				PrevRaw:      h.Raw,
				DisplayValue: FormatScanValue(typ, curRaw),
				PrevDisplay:  h.DisplayValue,
			})
		}
	}
	return out, nil
}

// ScanProgress reports live progress during an asynchronous RAM value scan.
type ScanProgress struct {
	ScannedRegions int
	TotalRegions   int
	ScannedBytes   uint64
	TargetBytes    uint64
	HitCount       int
}

// ScanRegionsWithReaderCtx scans regions using a custom chunk reader with context cancellation and progress callbacks.
func ScanRegionsWithReaderCtx(
	ctx context.Context,
	regions []MemoryRegion,
	readChunk func(addr uint64, size int) ([]byte, error),
	typ ScanValueType,
	query string,
	maxTotalBytes uint64,
	maxHits int,
	onProgress func(ScanProgress),
) ([]MemoryScanHit, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := EncodeScanValue(typ, query); err != nil {
		return nil, 0, err
	}
	if maxTotalBytes == 0 {
		maxTotalBytes = 64 * 1024 * 1024
	}
	if maxHits <= 0 {
		maxHits = 1000
	}
	const chunkCap = 2 * 1024 * 1024

	var targetBytes uint64
	for _, r := range regions {
		if targetBytes >= maxTotalBytes {
			targetBytes = maxTotalBytes
			break
		}
		if r.Size > maxTotalBytes-targetBytes {
			targetBytes = maxTotalBytes
			break
		}
		targetBytes += r.Size
	}

	var hits []MemoryScanHit
	var scannedBytes uint64
	scannedRegions := 0

	emit := func() {
		if onProgress != nil {
			onProgress(ScanProgress{
				ScannedRegions: scannedRegions,
				TotalRegions:   len(regions),
				ScannedBytes:   scannedBytes,
				TargetBytes:    targetBytes,
				HitCount:       len(hits),
			})
		}
	}

	for _, reg := range regions {
		if err := ctx.Err(); err != nil {
			emit()
			return hits, scannedRegions, err
		}
		if scannedBytes >= maxTotalBytes || len(hits) >= maxHits {
			break
		}
		if reg.Size == 0 {
			continue
		}
		scannedRegions++
		var offset uint64
		for offset < reg.Size && scannedBytes < maxTotalBytes && len(hits) < maxHits {
			if err := ctx.Err(); err != nil {
				emit()
				return hits, scannedRegions, err
			}
			rem := reg.Size - offset
			if rem > chunkCap {
				rem = chunkCap
			}
			if rem > maxTotalBytes-scannedBytes {
				rem = maxTotalBytes - scannedBytes
			}
			data, err := readChunk(reg.BaseAddr+offset, int(rem))
			if err != nil || len(data) == 0 {
				break
			}
			scannedBytes += uint64(len(data))
			found, ferr := ScanBytesForValue(reg.BaseAddr+offset, reg.BaseAddr, reg.Size, data, typ, query, maxHits-len(hits))
			if ferr != nil {
				return nil, scannedRegions, ferr
			}
			hits = append(hits, found...)
			offset += uint64(len(data))
			emit()
		}
	}
	emit()
	return hits, scannedRegions, nil
}

// FirstScanProcessMemoryCtx scans readable memory regions of pid asynchronously with cancellation and progress reporting.
func FirstScanProcessMemoryCtx(
	ctx context.Context,
	pid uint32,
	regions []MemoryRegion,
	typ ScanValueType,
	query string,
	maxTotalBytes uint64,
	maxHits int,
	onProgress func(ScanProgress),
) ([]MemoryScanHit, int, error) {
	return ScanRegionsWithReaderCtx(ctx, regions, func(addr uint64, size int) ([]byte, error) {
		return ReadProcessMemoryRegion(pid, addr, size)
	}, typ, query, maxTotalBytes, maxHits, onProgress)
}

// FirstScanProcessMemory scans readable memory regions of pid up to maxTotalBytes (default 64 MiB).
func FirstScanProcessMemory(pid uint32, regions []MemoryRegion, typ ScanValueType, query string, maxTotalBytes uint64, maxHits int) ([]MemoryScanHit, int, error) {
	return FirstScanProcessMemoryCtx(context.Background(), pid, regions, typ, query, maxTotalBytes, maxHits, nil)
}

// NextScanProcessMemory re-reads each previously matched address in pid and applies op.
func NextScanProcessMemory(pid uint32, prev []MemoryScanHit, typ ScanValueType, op ScanFilterOp, query string) ([]MemoryScanHit, error) {
	return RefineScanHits(prev, func(addr uint64, size int) ([]byte, error) {
		return ReadProcessMemoryRegion(pid, addr, size)
	}, typ, op, query)
}
