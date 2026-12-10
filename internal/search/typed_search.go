package search

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// SearchValueReader streams r in 256 KB overlapping windows to locate typed numeric values
// (int16, uint16, int32, uint32, int64, uint64, float32, float64) in Little or Big Endian.
// For float32/float64, when floatTol > 0, matches any value within +/- floatTol of the target.
func SearchValueReader(r io.ReaderAt, total int, valType string, query string, bigEndian bool, floatTol float64, maxResults int) ([]Match, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return nil, errors.New("검색할 숫자 값을 입력하세요")
	}
	if maxResults <= 0 {
		maxResults = 500
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if bigEndian {
		bo = binary.BigEndian
	}

	typ := strings.ToLower(strings.TrimSpace(valType))
	var exactNeedle []byte
	var isFloat32, isFloat64 bool
	var targetF64 float64

	switch typ {
	case "int16":
		v, err := strconv.ParseInt(trimmed, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("int16 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 2)
		bo.PutUint16(exactNeedle, uint16(int16(v)))
	case "uint16":
		v, err := strconv.ParseUint(trimmed, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("uint16 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 2)
		bo.PutUint16(exactNeedle, uint16(v))
	case "int32":
		v, err := strconv.ParseInt(trimmed, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("int32 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 4)
		bo.PutUint32(exactNeedle, uint32(int32(v)))
	case "uint32":
		v, err := strconv.ParseUint(trimmed, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("uint32 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 4)
		bo.PutUint32(exactNeedle, uint32(v))
	case "int64":
		v, err := strconv.ParseInt(trimmed, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("int64 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 8)
		bo.PutUint64(exactNeedle, uint64(v))
	case "uint64":
		v, err := strconv.ParseUint(trimmed, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("uint64 범위 오류: %w", err)
		}
		exactNeedle = make([]byte, 8)
		bo.PutUint64(exactNeedle, v)
	case "float32":
		v, err := strconv.ParseFloat(trimmed, 32)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("유효한 float32 숫자를 입력하세요")
		}
		if floatTol > 0 {
			isFloat32 = true
			targetF64 = float64(float32(v))
		} else {
			exactNeedle = make([]byte, 4)
			bo.PutUint32(exactNeedle, math.Float32bits(float32(v)))
		}
	case "float64":
		v, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("유효한 float64 숫자를 입력하세요")
		}
		if floatTol > 0 {
			isFloat64 = true
			targetF64 = v
		} else {
			exactNeedle = make([]byte, 8)
			bo.PutUint64(exactNeedle, math.Float64bits(v))
		}
	default:
		return nil, fmt.Errorf("지원하지 않는 수치 검색 타입: %s", valType)
	}

	if r == nil || total <= 0 {
		return nil, nil
	}

	if len(exactNeedle) > 0 {
		return searchExactBytesReader(r, total, exactNeedle, maxResults)
	}

	// Tolerance-based IEEE-754 float32 / float64 streaming search
	width := 4
	if isFloat64 {
		width = 8
	}
	if total < width {
		return nil, nil
	}
	const chunkSize = 256 * 1024
	overlap := width - 1
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	var matches []Match

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > total {
			readLen = total - base
		}
		n, rerr := r.ReadAt(buf[:readLen], int64(base))
		if n < width {
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return matches, rerr
			}
			break
		}
		limit := n - width + 1
		if limit > chunkSize {
			limit = chunkSize
		}
		for i := 0; i < limit && len(matches) < maxResults; i++ {
			var fv float64
			if isFloat32 {
				fv = float64(math.Float32frombits(bo.Uint32(buf[i : i+4])))
			} else {
				fv = math.Float64frombits(bo.Uint64(buf[i : i+8]))
			}
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				continue
			}
			if math.Abs(fv-targetF64) <= floatTol {
				m := buildMatch(buf[:n], i, width)
				m.Offset = base + i
				matches = append(matches, m)
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return matches, rerr
		}
	}
	return matches, nil
}

// SearchUTF16Reader encodes query into UTF-16LE or UTF-16BE (supporting full Unicode/Korean)
// and streams r in 256 KB windows to locate all matches without full-file materialization.
func SearchUTF16Reader(r io.ReaderAt, total int, query string, bigEndian bool, caseSensitive bool, maxResults int) ([]Match, error) {
	if query == "" {
		return nil, errors.New("검색할 UTF-16 문자열을 입력하세요")
	}
	if maxResults <= 0 {
		maxResults = 500
	}
	units := utf16.Encode([]rune(query))
	if len(units) == 0 {
		return nil, errors.New("검색할 UTF-16 문자열이 비어 있습니다")
	}
	patLen := len(units) * 2
	if r == nil || total < patLen {
		return nil, nil
	}

	var bo binary.ByteOrder = binary.LittleEndian
	if bigEndian {
		bo = binary.BigEndian
	}

	if caseSensitive {
		needle := make([]byte, patLen)
		for i, u := range units {
			bo.PutUint16(needle[i*2:i*2+2], u)
		}
		return searchExactBytesReader(r, total, needle, maxResults)
	}

	// Case-insensitive UTF-16 matching (1:1 ASCII fold on uint16 code units, preserving exact offsets)
	lowerUnits := make([]uint16, len(units))
	for i, u := range units {
		if u >= 'A' && u <= 'Z' {
			lowerUnits[i] = u + 32
		} else {
			lowerUnits[i] = u
		}
	}

	const chunkSize = 256 * 1024
	overlap := patLen - 1
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	var matches []Match

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > total {
			readLen = total - base
		}
		n, rerr := r.ReadAt(buf[:readLen], int64(base))
		if n < patLen {
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return matches, rerr
			}
			break
		}
		limit := n - patLen + 1
		if limit > chunkSize {
			limit = chunkSize
		}
		for i := 0; i < limit && len(matches) < maxResults; i++ {
			ok := true
			for k, want := range lowerUnits {
				u := bo.Uint16(buf[i+k*2 : i+k*2+2])
				if u >= 'A' && u <= 'Z' {
					u += 32
				}
				if u != want {
					ok = false
					break
				}
			}
			if ok {
				m := buildMatch(buf[:n], i, patLen)
				m.Offset = base + i
				matches = append(matches, m)
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return matches, rerr
		}
	}
	return matches, nil
}

func searchExactBytesReader(r io.ReaderAt, total int, needle []byte, maxResults int) ([]Match, error) {
	patLen := len(needle)
	if patLen == 0 || total < patLen {
		return nil, nil
	}
	const chunkSize = 256 * 1024
	overlap := patLen - 1
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	var matches []Match

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > total {
			readLen = total - base
		}
		n, rerr := r.ReadAt(buf[:readLen], int64(base))
		if n < patLen {
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return matches, rerr
			}
			break
		}
		pos := 0
		for pos <= n-patLen && len(matches) < maxResults {
			idx := bytes.Index(buf[pos:n], needle)
			if idx < 0 {
				break
			}
			mOff := pos + idx
			if mOff < chunkSize {
				m := buildMatch(buf[:n], mOff, patLen)
				m.Offset = base + mOff
				matches = append(matches, m)
			}
			pos = mOff + 1
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return matches, rerr
		}
	}
	return matches, nil
}
