package templates

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// FieldEditInfo describes whether a parsed template Field can be edited inline and how to encode it.
type FieldEditInfo struct {
	Editable     bool
	CanonicalTyp string // uint8, int8, uint16, int16, uint32, int32, uint64, int64, float32, float64, ascii, bytes
	BigEndian    bool
	ByteSize     int
	Hint         string
}

// InspectFieldEditability inspects a template Field's TypeName and Size to determine
// whether it supports safe fixed-width inline editing and which byte order applies.
func InspectFieldEditability(f Field) FieldEditInfo {
	if f.Size <= 0 || f.Offset < 0 {
		return FieldEditInfo{}
	}
	raw := strings.ToLower(strings.TrimSpace(f.TypeName))
	if raw == "" {
		return FieldEditInfo{}
	}

	// Detect endianness markers ("_be", "(be)", "be ", "big")
	bigEndian := false
	cleaned := raw
	if strings.HasPrefix(cleaned, "be ") {
		bigEndian = true
		cleaned = strings.TrimSpace(strings.TrimPrefix(cleaned, "be "))
	} else if strings.HasPrefix(cleaned, "le ") {
		cleaned = strings.TrimSpace(strings.TrimPrefix(cleaned, "le "))
	}
	if strings.Contains(cleaned, "(be)") || strings.HasSuffix(cleaned, "_be") {
		bigEndian = true
		cleaned = strings.ReplaceAll(cleaned, "(be)", "")
		cleaned = strings.TrimSuffix(strings.TrimSpace(cleaned), "_be")
	}
	cleaned = strings.TrimSuffix(strings.TrimSpace(cleaned), "_le")
	// Strip parenthetical annotations such as "uint32 (rva)"
	if idx := strings.Index(cleaned, "("); idx > 0 {
		cleaned = strings.TrimSpace(cleaned[:idx])
	}

	switch cleaned {
	case "uint8", "u8", "byte":
		if f.Size == 1 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "uint8", ByteSize: 1, Hint: "0..255 또는 0x00..0xFF"}
		}
	case "int8", "s8":
		if f.Size == 1 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "int8", ByteSize: 1, Hint: "-128..127"}
		}
	case "uint16", "u16":
		if f.Size == 2 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "uint16", BigEndian: bigEndian, ByteSize: 2, Hint: "0..65535 또는 0xFFFF"}
		}
	case "int16", "s16":
		if f.Size == 2 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "int16", BigEndian: bigEndian, ByteSize: 2, Hint: "-32768..32767"}
		}
	case "uint32", "u32", "time32_t":
		if f.Size == 4 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "uint32", BigEndian: bigEndian, ByteSize: 4, Hint: "정수 또는 0x12345678"}
		}
	case "int32", "s32":
		if f.Size == 4 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "int32", BigEndian: bigEndian, ByteSize: 4, Hint: "부호 있는 32비트 정수"}
		}
	case "uint64", "u64":
		if f.Size == 8 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "uint64", BigEndian: bigEndian, ByteSize: 8, Hint: "64비트 정수 또는 0x..."}
		}
	case "int64", "s64":
		if f.Size == 8 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "int64", BigEndian: bigEndian, ByteSize: 8, Hint: "부호 있는 64비트 정수"}
		}
	case "float32", "float":
		if f.Size == 4 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "float32", BigEndian: bigEndian, ByteSize: 4, Hint: "IEEE-754 실수 (예: 3.14)"}
		}
	case "float64", "double":
		if f.Size == 8 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "float64", BigEndian: bigEndian, ByteSize: 8, Hint: "IEEE-754 배정밀도 실수"}
		}
	case "ascii", "char":
		if f.Size >= 1 && f.Size <= 256 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "ascii", ByteSize: f.Size, Hint: fmt.Sprintf("ASCII 최대 %d바이트 (남는 공간 0x00 패딩)", f.Size)}
		}
	case "bytes":
		if f.Size >= 1 && f.Size <= 256 {
			return FieldEditInfo{Editable: true, CanonicalTyp: "bytes", ByteSize: f.Size, Hint: fmt.Sprintf("Hex %d바이트 (예: 4D 5A ...)", f.Size)}
		}
	}

	// Fixed-length char[N], ascii[N], bytes[N], uint8[N]
	if f.Size >= 1 && f.Size <= 256 {
		if strings.HasPrefix(cleaned, "char[") || strings.HasPrefix(cleaned, "ascii[") {
			return FieldEditInfo{Editable: true, CanonicalTyp: "ascii", ByteSize: f.Size, Hint: fmt.Sprintf("ASCII 최대 %d바이트 (남는 공간 0x00 패딩)", f.Size)}
		}
		if strings.HasPrefix(cleaned, "bytes[") || strings.HasPrefix(cleaned, "uint8[") || strings.HasPrefix(cleaned, "u8[") {
			return FieldEditInfo{Editable: true, CanonicalTyp: "bytes", ByteSize: f.Size, Hint: fmt.Sprintf("Hex %d바이트 (공백 구분)", f.Size)}
		}
	}

	return FieldEditInfo{}
}

// FormatFieldForEdit returns a clean editable text representation of f's current raw bytes.
func FormatFieldForEdit(f Field, raw []byte) (string, FieldEditInfo) {
	info := InspectFieldEditability(f)
	if !info.Editable || len(raw) < info.ByteSize {
		return "", FieldEditInfo{}
	}
	slice := raw[:info.ByteSize]
	var bo binary.ByteOrder = binary.LittleEndian
	if info.BigEndian {
		bo = binary.BigEndian
	}

	switch info.CanonicalTyp {
	case "uint8":
		return strconv.FormatUint(uint64(slice[0]), 10), info
	case "int8":
		return strconv.FormatInt(int64(int8(slice[0])), 10), info
	case "uint16":
		return strconv.FormatUint(uint64(bo.Uint16(slice)), 10), info
	case "int16":
		return strconv.FormatInt(int64(int16(bo.Uint16(slice))), 10), info
	case "uint32":
		v := bo.Uint32(slice)
		if strings.Contains(strings.ToLower(f.ValueStr), "0x") && !strings.Contains(f.ValueStr, " ") {
			return fmt.Sprintf("0x%08X", v), info
		}
		return strconv.FormatUint(uint64(v), 10), info
	case "int32":
		return strconv.FormatInt(int64(int32(bo.Uint32(slice))), 10), info
	case "uint64":
		return strconv.FormatUint(bo.Uint64(slice), 10), info
	case "int64":
		return strconv.FormatInt(int64(bo.Uint64(slice)), 10), info
	case "float32":
		return strconv.FormatFloat(float64(math.Float32frombits(bo.Uint32(slice))), 'g', -1, 32), info
	case "float64":
		return strconv.FormatFloat(math.Float64frombits(bo.Uint64(slice)), 'g', -1, 64), info
	case "ascii":
		trimmed := strings.TrimRight(string(slice), "\x00")
		return trimmed, info
	case "bytes":
		parts := make([]string, len(slice))
		for i, b := range slice {
			parts[i] = fmt.Sprintf("%02X", b)
		}
		return strings.Join(parts, " "), info
	default:
		return "", FieldEditInfo{}
	}
}

// EncodeFieldValue encodes user-entered text into the exact byte representation required by f,
// applying strict range/length checks and the field's declared byte order.
func EncodeFieldValue(f Field, input string) ([]byte, error) {
	info := InspectFieldEditability(f)
	if !info.Editable {
		return nil, fmt.Errorf("필드 '%s' (%s)는 인라인 편집을 지원하지 않습니다", f.Name, f.TypeName)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if info.BigEndian {
		bo = binary.BigEndian
	}

	trimmed := strings.TrimSpace(input)
	switch info.CanonicalTyp {
	case "uint8":
		v, err := strconv.ParseUint(trimmed, 0, 8)
		if err != nil {
			return nil, fmt.Errorf("uint8 범위(0..255) 오류: %w", err)
		}
		return []byte{byte(v)}, nil
	case "int8":
		v, err := strconv.ParseInt(trimmed, 0, 8)
		if err != nil {
			return nil, fmt.Errorf("int8 범위(-128..127) 오류: %w", err)
		}
		return []byte{byte(int8(v))}, nil
	case "uint16":
		v, err := strconv.ParseUint(trimmed, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("uint16 범위(0..65535) 오류: %w", err)
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(v))
		return out, nil
	case "int16":
		v, err := strconv.ParseInt(trimmed, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("int16 범위(-32768..32767) 오류: %w", err)
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(int16(v)))
		return out, nil
	case "uint32":
		v, err := strconv.ParseUint(trimmed, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("uint32 범위 오류: %w", err)
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(v))
		return out, nil
	case "int32":
		v, err := strconv.ParseInt(trimmed, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("int32 범위 오류: %w", err)
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(int32(v)))
		return out, nil
	case "uint64":
		v, err := strconv.ParseUint(trimmed, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("uint64 범위 오류: %w", err)
		}
		out := make([]byte, 8)
		bo.PutUint64(out, v)
		return out, nil
	case "int64":
		v, err := strconv.ParseInt(trimmed, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("int64 범위 오류: %w", err)
		}
		out := make([]byte, 8)
		bo.PutUint64(out, uint64(v))
		return out, nil
	case "float32":
		v, err := strconv.ParseFloat(trimmed, 32)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("유효한 float32 실수 값을 입력하세요")
		}
		out := make([]byte, 4)
		bo.PutUint32(out, math.Float32bits(float32(v)))
		return out, nil
	case "float64":
		v, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("유효한 float64 실수 값을 입력하세요")
		}
		out := make([]byte, 8)
		bo.PutUint64(out, math.Float64bits(v))
		return out, nil
	case "ascii":
		rawBytes := []byte(input)
		if len(rawBytes) > info.ByteSize {
			return nil, fmt.Errorf("문자열 길이(%d B)가 필드 크기(%d B)를 초과했습니다", len(rawBytes), info.ByteSize)
		}
		out := make([]byte, info.ByteSize)
		copy(out, rawBytes)
		return out, nil
	case "bytes":
		cleaned := strings.NewReplacer(" ", "", "\t", "", ",", "", "0x", "", "0X", "").Replace(trimmed)
		if len(cleaned) == 0 || len(cleaned)%2 != 0 {
			return nil, fmt.Errorf("유효한 짝수 자리 Hex 문자열(%d 바이트)을 입력하세요", info.ByteSize)
		}
		decoded, err := hex.DecodeString(cleaned)
		if err != nil {
			return nil, fmt.Errorf("Hex 디코딩 오류: %w", err)
		}
		if len(decoded) != info.ByteSize {
			return nil, fmt.Errorf("입력 바이트 수(%d B)가 필드 크기(%d B)와 일치해야 합니다", len(decoded), info.ByteSize)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("지원하지 않는 필드 타입: %s", f.TypeName)
	}
}
