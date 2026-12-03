package inspector

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Row represents a single decoded data type row in the Data Inspector panel.
type Row struct {
	TypeID   string
	Label    string
	ValueStr string
	ByteSize int
	Editable bool
}

// DecodeAt decodes the byte window starting at offset into fundamental integer,
// float, timestamp, character, and color representations in Little or Big Endian.
func DecodeAt(data []byte, offset int, littleEndian bool) []Row {
	var window []byte
	if offset >= 0 && offset < len(data) {
		end := offset + 16
		if end > len(data) {
			end = len(data)
		}
		window = data[offset:end]
	}
	avail := len(window)
	var bo binary.ByteOrder = binary.LittleEndian
	if !littleEndian {
		bo = binary.BigEndian
	}

	rows := make([]Row, 0, 15)

	// 1. Binary (8-bit)
	binStr := "—"
	if avail >= 1 {
		binStr = fmt.Sprintf("%08b", window[0])
	}
	rows = append(rows, Row{"binary8", "Binary (8-bit)", binStr, 1, avail >= 1})

	// 2. int8 & uint8
	i8Str, u8Str := "—", "—"
	if avail >= 1 {
		i8Str = strconv.Itoa(int(int8(window[0])))
		u8Str = strconv.Itoa(int(window[0]))
	}
	rows = append(rows,
		Row{"int8", "int8", i8Str, 1, avail >= 1},
		Row{"uint8", "uint8", u8Str, 1, avail >= 1},
	)

	// 3. int16 & uint16
	i16Str, u16Str := "—", "—"
	if avail >= 2 {
		u16 := bo.Uint16(window[:2])
		i16Str = strconv.Itoa(int(int16(u16)))
		u16Str = strconv.FormatUint(uint64(u16), 10)
	}
	rows = append(rows,
		Row{"int16", "int16", i16Str, 2, avail >= 2},
		Row{"uint16", "uint16", u16Str, 2, avail >= 2},
	)

	// 4. uint24
	u24Str := "—"
	if avail >= 3 {
		var u24 uint32
		if littleEndian {
			u24 = uint32(window[0]) | uint32(window[1])<<8 | uint32(window[2])<<16
		} else {
			u24 = uint32(window[2]) | uint32(window[1])<<8 | uint32(window[0])<<16
		}
		u24Str = strconv.FormatUint(uint64(u24), 10)
	}
	rows = append(rows, Row{"uint24", "uint24", u24Str, 3, avail >= 3})

	// 5. int32 & uint32
	i32Str, u32Str := "—", "—"
	if avail >= 4 {
		u32 := bo.Uint32(window[:4])
		i32Str = strconv.FormatInt(int64(int32(u32)), 10)
		u32Str = strconv.FormatUint(uint64(u32), 10)
	}
	rows = append(rows,
		Row{"int32", "int32", i32Str, 4, avail >= 4},
		Row{"uint32", "uint32", u32Str, 4, avail >= 4},
	)

	// 6. int64 & uint64
	i64Str, u64Str := "—", "—"
	if avail >= 8 {
		u64 := bo.Uint64(window[:8])
		i64Str = strconv.FormatInt(int64(u64), 10)
		u64Str = strconv.FormatUint(u64, 10)
	}
	rows = append(rows,
		Row{"int64", "int64", i64Str, 8, avail >= 8},
		Row{"uint64", "uint64", u64Str, 8, avail >= 8},
	)

	// 7. float32 & float64
	f32Str, f64Str := "—", "—"
	if avail >= 4 {
		f32 := math.Float32frombits(bo.Uint32(window[:4]))
		f32Str = formatFloat(float64(f32), 7, 32)
	}
	if avail >= 8 {
		f64 := math.Float64frombits(bo.Uint64(window[:8]))
		f64Str = formatFloat(f64, 15, 64)
	}
	rows = append(rows,
		Row{"float32", "float32 (IEEE-754)", f32Str, 4, avail >= 4},
		Row{"float64", "float64 (Double)", f64Str, 8, avail >= 8},
	)

	// 8. UTF-8 & UTF-16 character
	utf8Str := "—"
	utf8Size := 1
	if avail >= 1 {
		r, size := utf8.DecodeRune(window)
		if !(r == utf8.RuneError && size == 1) && size > 0 {
			utf8Size = size
			if r >= 0x20 && r != 0x7F {
				utf8Str = fmt.Sprintf("'%c' (U+%04X)", r, r)
			} else {
				utf8Str = fmt.Sprintf("U+%04X", r)
			}
		} else {
			utf8Str = "Invalid UTF-8"
		}
	}

	utf16Str := "—"
	if avail >= 2 {
		u16 := bo.Uint16(window[:2])
		runes := utf16.Decode([]uint16{u16})
		if len(runes) > 0 {
			r := runes[0]
			if r >= 0x20 && r != 0x7F && r != utf8.RuneError {
				utf16Str = fmt.Sprintf("'%c' (U+%04X)", r, r)
			} else {
				utf16Str = fmt.Sprintf("U+%04X", r)
			}
		}
	}
	rows = append(rows,
		Row{"utf8", "UTF-8 Rune", utf8Str, utf8Size, false},
		Row{"utf16", "UTF-16 Unit", utf16Str, 2, false},
	)

	// 9. Unix Timestamp (32-bit)
	unixStr := "—"
	if avail >= 4 {
		ts := bo.Uint32(window[:4])
		if ts <= 4102444800 {
			unixStr = time.Unix(int64(ts), 0).UTC().Format("2006-01-02 15:04:05 UTC")
		} else {
			unixStr = fmt.Sprintf("Out of range (%d)", ts)
		}
	}
	rows = append(rows, Row{"unix32", "Unix Time (32-bit)", unixStr, 4, avail >= 4})

	// 10. RGBA Color
	rgbaStr := "—"
	if avail >= 4 {
		rgbaStr = fmt.Sprintf("#%02X%02X%02X (A:%d)", window[0], window[1], window[2], window[3])
	}
	rows = append(rows, Row{"rgba8", "Color (RGBA)", rgbaStr, 4, false})

	// 11. Unix Timestamp (64-bit sec / ms)
	unix64Str := "—"
	if avail >= 8 {
		v := int64(bo.Uint64(window[:8]))
		if v >= 0 && v <= 32503680000 {
			unix64Str = time.Unix(v, 0).UTC().Format("2006-01-02 15:04:05 UTC")
		} else if v > 32503680000 && v <= 32503680000000 {
			unix64Str = fmt.Sprintf("%s.%03d UTC (ms)", time.Unix(v/1000, 0).UTC().Format("2006-01-02 15:04:05"), v%1000)
		} else {
			unix64Str = fmt.Sprintf("Out of range (%d)", v)
		}
	}
	rows = append(rows, Row{"unix64", "Unix Time (64-bit)", unix64Str, 8, avail >= 8})

	// 12. Windows FILETIME (64-bit 100ns ticks since 1601-01-01 UTC)
	ftStr := "—"
	if avail >= 8 {
		ft := bo.Uint64(window[:8])
		ftStr = formatFiletime(ft)
	}
	rows = append(rows, Row{"filetime64", "Win FILETIME (UTC)", ftStr, 8, avail >= 8})

	// 13. MS-DOS FAT / ZIP Date & Time (32-bit)
	dosStr := "—"
	if avail >= 4 {
		dosStr = formatDOSDateTime(bo.Uint32(window[:4]))
	}
	rows = append(rows, Row{"dos32", "MS-DOS Date/Time", dosStr, 4, false})

	// 14. IPv4 Address (4-byte dotted quad)
	ipStr := "—"
	if avail >= 4 {
		ipStr = fmt.Sprintf("%d.%d.%d.%d", window[0], window[1], window[2], window[3])
	}
	rows = append(rows, Row{"ipv4", "IPv4 Address", ipStr, 4, avail >= 4})

	// 15. GUID / UUID (16-byte Microsoft Mixed-Endian in LE, RFC 4122 in BE)
	guidStr := "—"
	if avail >= 16 {
		guidStr = formatGUID(window[:16], littleEndian)
	}
	rows = append(rows, Row{"guid", "GUID / UUID (16B)", guidStr, 16, avail >= 16})

	return rows
}

const filetimeEpochDiffSec = 11644473600 // Seconds between 1601-01-01 and 1970-01-01

func formatFiletime(ft uint64) string {
	if ft == 0 {
		return "0 (Unset)"
	}
	// Max reasonable FILETIME ~ year 3000 (441481536000000000 ticks)
	if ft > 441481536000000000 {
		return fmt.Sprintf("Out of range (0x%X)", ft)
	}
	sec1601 := int64(ft / 10000000)
	nsec := int64((ft % 10000000) * 100)
	unixSec := sec1601 - filetimeEpochDiffSec
	return time.Unix(unixSec, nsec).UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatDOSDateTime(u32 uint32) string {
	dosTime := uint16(u32 & 0xFFFF)
	dosDate := uint16(u32 >> 16)
	sec := int((dosTime & 0x1F) * 2)
	min := int((dosTime >> 5) & 0x3F)
	hour := int((dosTime >> 11) & 0x1F)
	day := int(dosDate & 0x1F)
	month := int((dosDate >> 5) & 0x0F)
	year := 1980 + int((dosDate >> 9) & 0x7F)
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59 {
		return "Invalid DOS Date/Time"
	}
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", year, month, day, hour, min, sec)
}

func formatGUID(b []byte, mixedEndian bool) string {
	var d1 uint32
	var d2, d3 uint16
	if mixedEndian {
		d1 = binary.LittleEndian.Uint32(b[0:4])
		d2 = binary.LittleEndian.Uint16(b[4:6])
		d3 = binary.LittleEndian.Uint16(b[6:8])
	} else {
		d1 = binary.BigEndian.Uint32(b[0:4])
		d2 = binary.BigEndian.Uint16(b[4:6])
		d3 = binary.BigEndian.Uint16(b[6:8])
	}
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func parseFlexibleUTC(s string) (time.Time, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimSuffix(trimmed, " (ms)")
	trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, "UTC"))
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.ParseInLocation(l, trimmed, time.UTC); err == nil {
			return t.UTC(), nil
		}
	}
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("날짜 형식 오류 (예: 2026-01-02 15:04:05 UTC): %q", s)
}

func formatFloat(v float64, prec, bitSize int) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', prec, bitSize)
}

// EncodeValue parses a user-edited string from the Data Inspector and encodes it into raw bytes.
func EncodeValue(typeID, textValue string, littleEndian bool) ([]byte, error) {
	cleaned := strings.TrimSpace(textValue)
	if cleaned == "" {
		return nil, errors.New("빈 값입니다")
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if !littleEndian {
		bo = binary.BigEndian
	}

	switch typeID {
	case "binary8":
		bits := strings.TrimPrefix(strings.TrimPrefix(cleaned, "0b"), "0B")
		bits = strings.ReplaceAll(bits, " ", "")
		v, err := strconv.ParseUint(bits, 2, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(v)}, nil

	case "int8":
		v, err := strconv.ParseInt(cleaned, 0, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(int8(v))}, nil

	case "uint8":
		v, err := strconv.ParseUint(cleaned, 0, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(v)}, nil

	case "int16":
		v, err := strconv.ParseInt(cleaned, 0, 16)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(int16(v)))
		return out, nil

	case "uint16":
		v, err := strconv.ParseUint(cleaned, 0, 16)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(v))
		return out, nil

	case "uint24":
		v, err := strconv.ParseUint(cleaned, 0, 24)
		if err != nil {
			return nil, err
		}
		if littleEndian {
			return []byte{byte(v), byte(v >> 8), byte(v >> 16)}, nil
		}
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}, nil

	case "int32":
		v, err := strconv.ParseInt(cleaned, 0, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(int32(v)))
		return out, nil

	case "uint32":
		v, err := strconv.ParseUint(cleaned, 0, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(v))
		return out, nil

	case "int64":
		v, err := strconv.ParseInt(cleaned, 0, 64)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		bo.PutUint64(out, uint64(v))
		return out, nil

	case "uint64":
		v, err := strconv.ParseUint(cleaned, 0, 64)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		bo.PutUint64(out, v)
		return out, nil

	case "float32":
		v, err := strconv.ParseFloat(cleaned, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		bo.PutUint32(out, math.Float32bits(float32(v)))
		return out, nil

	case "float64":
		v, err := strconv.ParseFloat(cleaned, 64)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		bo.PutUint64(out, math.Float64bits(v))
		return out, nil

	case "unix32":
		if u, err := strconv.ParseUint(cleaned, 0, 32); err == nil {
			out := make([]byte, 4)
			bo.PutUint32(out, uint32(u))
			return out, nil
		}
		t, err := parseFlexibleUTC(cleaned)
		if err != nil {
			return nil, err
		}
		sec := t.Unix()
		if sec < 0 || sec > math.MaxUint32 {
			return nil, fmt.Errorf("Unix 32-bit 범위를 벗어났습니다: %d", sec)
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(sec))
		return out, nil

	case "unix64":
		if i, err := strconv.ParseInt(cleaned, 0, 64); err == nil {
			out := make([]byte, 8)
			bo.PutUint64(out, uint64(i))
			return out, nil
		}
		isMillis := strings.Contains(cleaned, "(ms)")
		t, err := parseFlexibleUTC(cleaned)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		if isMillis {
			bo.PutUint64(out, uint64(t.UnixMilli()))
		} else {
			bo.PutUint64(out, uint64(t.Unix()))
		}
		return out, nil

	case "filetime64":
		if u, err := strconv.ParseUint(cleaned, 0, 64); err == nil {
			out := make([]byte, 8)
			bo.PutUint64(out, u)
			return out, nil
		}
		t, err := parseFlexibleUTC(cleaned)
		if err != nil {
			return nil, err
		}
		sec := t.Unix()
		if sec < -filetimeEpochDiffSec {
			return nil, errors.New("Windows FILETIME은 1601-01-01 이전 시각을 표현할 수 없습니다")
		}
		ft := uint64(sec+filetimeEpochDiffSec)*10000000 + uint64(t.Nanosecond()/100)
		out := make([]byte, 8)
		bo.PutUint64(out, ft)
		return out, nil

	case "ipv4":
		ip := net.ParseIP(cleaned)
		ip4 := ip.To4()
		if ip4 == nil || strings.Contains(cleaned, ":") {
			return nil, fmt.Errorf("유효한 IPv4 주소가 아닙니다: %q", cleaned)
		}
		out := make([]byte, 4)
		copy(out, ip4)
		return out, nil

	case "guid":
		hexClean := strings.TrimPrefix(strings.TrimSuffix(cleaned, "}"), "{")
		hexClean = strings.ReplaceAll(hexClean, "-", "")
		if len(hexClean) != 32 {
			return nil, fmt.Errorf("GUID/UUID는 32자리 16진수여야 합니다: %q", cleaned)
		}
		raw, err := hex.DecodeString(hexClean)
		if err != nil || len(raw) != 16 {
			return nil, fmt.Errorf("GUID 16진수 디코딩 실패: %w", err)
		}
		if littleEndian {
			// Reverse Data1(0:4), Data2(4:6), Data3(6:8) into Microsoft Mixed-Endian layout
			raw[0], raw[1], raw[2], raw[3] = raw[3], raw[2], raw[1], raw[0]
			raw[4], raw[5] = raw[5], raw[4]
			raw[6], raw[7] = raw[7], raw[6]
		}
		return raw, nil
	}

	return nil, fmt.Errorf("지원하지 않는 자료형 편집: %s", typeID)
}
