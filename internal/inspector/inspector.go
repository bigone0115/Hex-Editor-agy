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
		f32Str = formatFloat(float64(f32), -1, 32)
	}
	if avail >= 8 {
		f64 := math.Float64frombits(bo.Uint64(window[:8]))
		f64Str = formatFloat(f64, -1, 64)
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
	utf16Size := 2
	if avail >= 2 {
		u16 := bo.Uint16(window[:2])
		if u16 >= 0xD800 && u16 <= 0xDBFF {
			if avail >= 4 {
				u16Lo := bo.Uint16(window[2:4])
				if u16Lo >= 0xDC00 && u16Lo <= 0xDFFF {
					r := utf16.DecodeRune(rune(u16), rune(u16Lo))
					utf16Size = 4
					utf16Str = fmt.Sprintf("'%c' (U+%04X)", r, r)
				} else {
					utf16Str = fmt.Sprintf("Lone Surrogate (0x%04X)", u16)
				}
			} else {
				utf16Str = fmt.Sprintf("Lone Surrogate (0x%04X)", u16)
			}
		} else if u16 >= 0xDC00 && u16 <= 0xDFFF {
			utf16Str = fmt.Sprintf("Lone Surrogate (0x%04X)", u16)
		} else {
			r := rune(u16)
			if r >= 0x20 && r != 0x7F {
				utf16Str = fmt.Sprintf("'%c' (U+%04X)", r, r)
			} else {
				utf16Str = fmt.Sprintf("U+%04X", r)
			}
		}
	}
	rows = append(rows,
		Row{"utf8", "UTF-8 Rune", utf8Str, utf8Size, false},
		Row{"utf16", "UTF-16 Unit", utf16Str, utf16Size, false},
	)

	// 9. Unix Timestamp (32-bit unsigned: 1970-01-01 .. 2106-02-07 UTC)
	unixStr := "—"
	if avail >= 4 {
		ts := bo.Uint32(window[:4])
		unixStr = time.Unix(int64(ts), 0).UTC().Format("2006-01-02 15:04:05 UTC")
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
		const (
			minUnix64Sec = -62135596800 // 0001-01-01 00:00:00 UTC
			maxUnix64Sec = 32503680000  // 3000-01-01 00:00:00 UTC
			maxUnix64Ms  = 32503680000000
		)
		if v >= minUnix64Sec && v <= maxUnix64Sec {
			unix64Str = time.Unix(v, 0).UTC().Format("2006-01-02 15:04:05 UTC")
		} else if v > maxUnix64Sec && v <= maxUnix64Ms {
			unix64Str = fmt.Sprintf("%s.%03d UTC (ms)", time.UnixMilli(v).UTC().Format("2006-01-02 15:04:05"), v%1000)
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

	// 16. IEEE-754 float16 (Half Precision) & bfloat16 (AI/GPU Weights)
	f16Str, bf16Str := "—", "—"
	if avail >= 2 {
		u16 := bo.Uint16(window[:2])
		f16Str = formatFloat(float64(float16ToFloat32(u16)), -1, 32)
		bf16Str = formatFloat(float64(bfloat16ToFloat32(u16)), -1, 32)
	}
	rows = append(rows,
		Row{"float16", "float16 (IEEE Half)", f16Str, 2, avail >= 2},
		Row{"bfloat16", "bfloat16 (Brain FP)", bf16Str, 2, avail >= 2},
	)

	// 17. ULEB128 & SLEB128 (DWARF / WASM / DEX / Protobuf-style varint)
	ulebStr, slebStr := "—", "—"
	ulebSz, slebSz := 1, 1
	if avail >= 1 {
		if uv, n, ok := decodeULEB128(window); ok {
			ulebStr = strconv.FormatUint(uv, 10)
			ulebSz = n
		} else {
			ulebStr = "Overflow / Unterminated"
		}
		if sv, n, ok := decodeSLEB128(window); ok {
			slebStr = strconv.FormatInt(sv, 10)
			slebSz = n
		} else {
			slebStr = "Overflow / Unterminated"
		}
	}
	rows = append(rows,
		Row{"uleb128", "ULEB128 (Varint)", ulebStr, ulebSz, avail >= 1},
		Row{"sleb128", "SLEB128 (Signed)", slebStr, slebSz, avail >= 1},
	)

	// 18. IPv6 Address (16 bytes)
	ipv6Str := "—"
	if avail >= 16 {
		ipv6Str = net.IP(window[:16]).String()
	}
	rows = append(rows, Row{"ipv6", "IPv6 Address (16B)", ipv6Str, 16, avail >= 16})

	// 19. OLE Automation Date (64-bit IEEE float days since 1899-12-30 UTC)
	oleStr := "—"
	if avail >= 8 {
		days := math.Float64frombits(bo.Uint64(window[:8]))
		oleStr = formatOLEDate(days)
	}
	rows = append(rows, Row{"oledate64", "OLE Date (double)", oleStr, 8, false})

	// 20. Mac HFS+ / Apple Classic Timestamp (32-bit seconds since 1904-01-01 UTC)
	hfsStr := "—"
	if avail >= 4 {
		hfsStr = formatMacHFSPlus(bo.Uint32(window[:4]))
	}
	rows = append(rows, Row{"machfs32", "Mac HFS+ Time", hfsStr, 4, false})

	// 21. 8-bit Active Flag Bits (b7..b0)
	flagsStr := "—"
	if avail >= 1 {
		flagsStr = formatBitFlags(window[0])
	}
	rows = append(rows, Row{"bitflags8", "Bit Flags (b7..b0)", flagsStr, 1, false})

	return rows
}

func float16ToFloat32(h uint16) float32 {
	sign := uint32(h>>15) << 31
	exp := uint32((h >> 10) & 0x1F)
	frac := uint32(h & 0x03FF)
	switch exp {
	case 0:
		if frac == 0 {
			return math.Float32frombits(sign)
		}
		// Subnormal half -> normal float32
		exp32 := uint32(127 - 14)
		for (frac & 0x0400) == 0 {
			frac <<= 1
			exp32--
		}
		frac &= 0x03FF
		return math.Float32frombits(sign | (exp32 << 23) | (frac << 13))
	case 0x1F:
		return math.Float32frombits(sign | (0xFF << 23) | (frac << 13))
	default:
		return math.Float32frombits(sign | ((exp + (127 - 15)) << 23) | (frac << 13))
	}
}

func float32ToFloat16(f float32) uint16 {
	bits := math.Float32bits(f)
	sign := uint16((bits >> 16) & 0x8000)
	exp := int((bits>>23)&0xFF) - 127 + 15
	frac := bits & 0x007FFFFF
	if exp <= 0 {
		if exp < -10 {
			return sign
		}
		frac |= 0x00800000
		shift := uint(14 - exp)
		return sign | uint16(frac>>shift)
	}
	if exp >= 31 {
		if (bits&0x7FFFFFFF) > 0x7F800000 { // NaN
			return sign | 0x7E00
		}
		return sign | 0x7C00 // Inf
	}
	return sign | uint16(exp<<10) | uint16((frac+0x00001000)>>13)
}

func bfloat16ToFloat32(bf uint16) float32 {
	return math.Float32frombits(uint32(bf) << 16)
}

func float32ToBFloat16(f float32) uint16 {
	bits := math.Float32bits(f)
	// Round to nearest even
	bits += 0x7FFF + ((bits >> 16) & 1)
	return uint16(bits >> 16)
}

func decodeULEB128(data []byte) (uint64, int, bool) {
	var result uint64
	var shift uint
	for i := 0; i < len(data) && i < 10; i++ {
		b := data[i]
		if i == 9 && b > 1 {
			return 0, 0, false
		}
		result |= uint64(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return result, i + 1, true
		}
		shift += 7
	}
	return 0, 0, false
}

func encodeULEB128(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7F)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func decodeSLEB128(data []byte) (int64, int, bool) {
	var result int64
	var shift uint
	for i := 0; i < len(data) && i < 10; i++ {
		b := data[i]
		result |= int64(b&0x7F) << shift
		shift += 7
		if (b & 0x80) == 0 {
			if shift < 64 && (b&0x40) != 0 {
				result |= -1 << shift
			}
			return result, i + 1, true
		}
	}
	return 0, 0, false
}

func encodeSLEB128(v int64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7F)
		v >>= 7
		done := (v == 0 && (b&0x40) == 0) || (v == -1 && (b&0x40) != 0)
		if !done {
			b |= 0x80
		}
		out = append(out, b)
		if done {
			break
		}
	}
	return out
}

func formatOLEDate(days float64) string {
	if math.IsNaN(days) || math.IsInf(days, 0) || days < -657434 || days > 2958465 {
		return "Out of range"
	}
	// OLE Automation epoch: 1899-12-30 00:00:00 UTC
	epoch := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	sec := int64(math.Round(days * 86400.0))
	return epoch.Add(time.Duration(sec) * time.Second).UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatMacHFSPlus(sec uint32) string {
	if sec == 0 {
		return "0 (Unset)"
	}
	const hfsEpochDiff int64 = 2082844800 // Seconds between 1904-01-01 and 1970-01-01
	return time.Unix(int64(sec)-hfsEpochDiff, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatBitFlags(b byte) string {
	if b == 0 {
		return "None (0x00)"
	}
	var set []string
	for bit := 7; bit >= 0; bit-- {
		if (b>>uint(bit))&1 != 0 {
			set = append(set, fmt.Sprintf("b%d", bit))
		}
	}
	return strings.Join(set, "|")
}

const (
	filetimeEpochDiffSec = 11644473600        // Seconds between 1601-01-01 and 1970-01-01
	maxFiletimeTicks     = 441481536000000000 // Year 3000-01-01 00:00:00 UTC in 100ns ticks
)

func formatFiletime(ft uint64) string {
	if ft == 0 {
		return "0 (Unset)"
	}
	if ft > maxFiletimeTicks {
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
	t := time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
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
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, "(ms)") {
		trimmed = strings.TrimSpace(trimmed[:len(trimmed)-4])
	}
	if strings.HasSuffix(strings.ToUpper(trimmed), "UTC") {
		trimmed = strings.TrimSpace(trimmed[:len(trimmed)-3])
	}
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
	if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("날짜 형식 오류 (예: 2026-01-02 15:04:05 UTC): %q", s)
}

// parseIntFlexible parses signed integers in decimal by default (so leading zeros like "08" or "010"
// are never misread as octal), while still supporting explicit 0x/0b/0o prefixes.
func parseIntFlexible(s string, bitSize int) (int64, error) {
	neg := false
	body := s
	if strings.HasPrefix(body, "-") {
		neg = true
		body = body[1:]
	} else if strings.HasPrefix(body, "+") {
		body = body[1:]
	}
	base := 10
	switch {
	case strings.HasPrefix(body, "0x") || strings.HasPrefix(body, "0X"):
		base = 16
		body = body[2:]
	case strings.HasPrefix(body, "0b") || strings.HasPrefix(body, "0B"):
		base = 2
		body = body[2:]
	case strings.HasPrefix(body, "0o") || strings.HasPrefix(body, "0O"):
		base = 8
		body = body[2:]
	}
	if body == "" {
		return 0, fmt.Errorf("유효한 정수가 아닙니다: %q", s)
	}
	if neg {
		return strconv.ParseInt("-"+body, base, bitSize)
	}
	return strconv.ParseInt(body, base, bitSize)
}

// parseUintFlexible parses unsigned integers in decimal by default, supporting explicit 0x/0b/0o prefixes.
func parseUintFlexible(s string, bitSize int) (uint64, error) {
	body := s
	if strings.HasPrefix(body, "+") {
		body = body[1:]
	}
	base := 10
	switch {
	case strings.HasPrefix(body, "0x") || strings.HasPrefix(body, "0X"):
		base = 16
		body = body[2:]
	case strings.HasPrefix(body, "0b") || strings.HasPrefix(body, "0B"):
		base = 2
		body = body[2:]
	case strings.HasPrefix(body, "0o") || strings.HasPrefix(body, "0O"):
		base = 8
		body = body[2:]
	}
	if body == "" {
		return 0, fmt.Errorf("유효한 부호 없는 정수가 아닙니다: %q", s)
	}
	return strconv.ParseUint(body, base, bitSize)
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
		v, err := parseIntFlexible(cleaned, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(int8(v))}, nil

	case "uint8":
		v, err := parseUintFlexible(cleaned, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(v)}, nil

	case "int16":
		v, err := parseIntFlexible(cleaned, 16)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(int16(v)))
		return out, nil

	case "uint16":
		v, err := parseUintFlexible(cleaned, 16)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, uint16(v))
		return out, nil

	case "uint24":
		v, err := parseUintFlexible(cleaned, 24)
		if err != nil {
			return nil, err
		}
		if littleEndian {
			return []byte{byte(v), byte(v >> 8), byte(v >> 16)}, nil
		}
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}, nil

	case "int32":
		v, err := parseIntFlexible(cleaned, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(int32(v)))
		return out, nil

	case "uint32":
		v, err := parseUintFlexible(cleaned, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		bo.PutUint32(out, uint32(v))
		return out, nil

	case "int64":
		v, err := parseIntFlexible(cleaned, 64)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		bo.PutUint64(out, uint64(v))
		return out, nil

	case "uint64":
		v, err := parseUintFlexible(cleaned, 64)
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
		if u, err := parseUintFlexible(cleaned, 32); err == nil {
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
		if i, err := parseIntFlexible(cleaned, 64); err == nil {
			out := make([]byte, 8)
			bo.PutUint64(out, uint64(i))
			return out, nil
		}
		isMillis := strings.Contains(strings.ToLower(cleaned), "(ms)")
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
		if u, err := parseUintFlexible(cleaned, 64); err == nil {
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
		sec1601 := uint64(sec + filetimeEpochDiffSec)
		if sec1601 > maxFiletimeTicks/10000000 {
			return nil, errors.New("Windows FILETIME 지원 범위(3000-01-01 UTC)를 초과했습니다")
		}
		ft := sec1601*10000000 + uint64(t.Nanosecond()/100)
		if ft > maxFiletimeTicks {
			return nil, errors.New("Windows FILETIME 지원 범위(3000-01-01 UTC)를 초과했습니다")
		}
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

	case "float16":
		v, err := strconv.ParseFloat(cleaned, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, float32ToFloat16(float32(v)))
		return out, nil

	case "bfloat16":
		v, err := strconv.ParseFloat(cleaned, 32)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2)
		bo.PutUint16(out, float32ToBFloat16(float32(v)))
		return out, nil

	case "uleb128":
		v, err := parseUintFlexible(cleaned, 64)
		if err != nil {
			return nil, err
		}
		return encodeULEB128(v), nil

	case "sleb128":
		v, err := parseIntFlexible(cleaned, 64)
		if err != nil {
			return nil, err
		}
		return encodeSLEB128(v), nil

	case "ipv6":
		ip := net.ParseIP(cleaned)
		if ip == nil || !strings.Contains(cleaned, ":") {
			return nil, fmt.Errorf("유효한 IPv6 주소가 아닙니다: %q", cleaned)
		}
		ip16 := ip.To16()
		if len(ip16) != 16 {
			return nil, fmt.Errorf("IPv6 16바이트 변환 실패: %q", cleaned)
		}
		out := make([]byte, 16)
		copy(out, ip16)
		return out, nil
	}

	return nil, fmt.Errorf("지원하지 않는 자료형 편집: %s", typeID)
}
