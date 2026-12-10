package templates

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// ParseBuiltinNamedPreset force-parses data using a specific protocol/format parser ("protobuf", "asn1", "wasm").
func ParseBuiltinNamedPreset(preset string, data []byte) ([]Field, bool) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "wasm":
		return parseWASM(data), true
	case "asn1", "der", "x509":
		return ParseASN1DER(data), true
	case "protobuf", "proto":
		return ParseProtobufWire(data), true
	default:
		return nil, false
	}
}

func readULEB128(data []byte, pos int) (uint64, int, bool) {
	var val uint64
	var shift uint
	start := pos
	for pos < len(data) && pos-start < 10 {
		b := data[pos]
		pos++
		val |= uint64(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return val, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

// parseWASM parses WebAssembly binary modules (\x00asm + version + section stream).
func parseWASM(data []byte) []Field {
	if len(data) < 8 || !bytes.HasPrefix(data, []byte{0x00, 'a', 's', 'm'}) {
		return parseGenericHeader(data)
	}
	ver := binary.LittleEndian.Uint32(data[4:8])
	fields := []Field{
		{"WASM_MODULE", "WebAssembly", 0, len(data), fmt.Sprintf("WASM v%d (%d B)", ver, len(data)), 0xFFE5A93C, 0},
		{"magic", "uint8[4]", 0, 4, `"\x00asm"`, 0xFFE5A93C, 1},
		{"version", "uint32", 4, 4, fmt.Sprintf("%d (0x%X)", ver, ver), 0xFF56B6C2, 1},
	}
	pos := 8
	secIdx := 0
	for pos < len(data) && secIdx < 48 {
		secStart := pos
		secID := data[pos]
		pos++
		secSize, nextPos, ok := readULEB128(data, pos)
		if !ok || secSize > uint64(len(data)-nextPos) {
			break
		}
		bodyStart := nextPos
		bodyEnd := bodyStart + int(secSize)
		secName := wasmSectionName(secID)
		valStr := fmt.Sprintf("id=%d payload=%d B", secID, secSize)
		if secID == 0 && bodyStart < bodyEnd {
			// Custom section starts with name length (ULEB128) + UTF-8 name
			if nameLen, namePos, nok := readULEB128(data, bodyStart); nok && nameLen <= 64 && namePos+int(nameLen) <= bodyEnd {
				valStr = fmt.Sprintf("custom %q (%d B)", string(data[namePos:namePos+int(nameLen)]), secSize)
			}
		} else if bodyStart < bodyEnd {
			if cnt, _, cok := readULEB128(data, bodyStart); cok && secID >= 1 && secID <= 12 && secID != 8 {
				valStr = fmt.Sprintf("entries=%d payload=%d B", cnt, secSize)
			}
		}
		fields = append(fields, Field{
			Name:     fmt.Sprintf("section[%d] %s", secIdx, secName),
			TypeName: "WASM_Section",
			Offset:   secStart,
			Size:     bodyEnd - secStart,
			ValueStr: valStr,
			Color:    wasmSectionColor(secID),
			Depth:    1,
		})
		pos = bodyEnd
		secIdx++
	}
	return fields
}

func wasmSectionName(id byte) string {
	switch id {
	case 0:
		return "Custom"
	case 1:
		return "Type"
	case 2:
		return "Import"
	case 3:
		return "Function"
	case 4:
		return "Table"
	case 5:
		return "Memory"
	case 6:
		return "Global"
	case 7:
		return "Export"
	case 8:
		return "Start"
	case 9:
		return "Element"
	case 10:
		return "Code"
	case 11:
		return "Data"
	case 12:
		return "DataCount"
	default:
		return fmt.Sprintf("ID_%d", id)
	}
}

func wasmSectionColor(id byte) uint32 {
	switch id {
	case 10:
		return 0xFFE5A93C
	case 2, 7:
		return 0xFF98C379
	case 11:
		return 0xFFC678DD
	default:
		return 0xFF56B6C2
	}
}

// isValidASN1DER checks whether data begins with a structurally valid DER CONSTRUCTED SEQUENCE (0x30)
// whose encoded TLV length matches the payload bounds (strict to avoid false positives on generic binaries).
func isValidASN1DER(data []byte) bool {
	if len(data) < 8 || data[0] != 0x30 {
		return false
	}
	valStart, valLen, ok := readDERLength(data, 1)
	if !ok || valLen < 4 {
		return false
	}
	total := valStart + valLen
	if total > len(data) {
		return false
	}
	// Accept exact match or trailing zero padding <= 16 bytes
	if len(data)-total > 16 {
		return false
	}
	// First child inside outer SEQUENCE must itself be a valid DER TLV within outer bounds
	if valStart+2 > total {
		return false
	}
	cStart, cLen, cok := readDERLength(data, valStart+1)
	return cok && cStart+cLen <= total
}

func readDERLength(data []byte, pos int) (int, int, bool) {
	if pos >= len(data) {
		return 0, 0, false
	}
	b := data[pos]
	pos++
	if b < 0x80 {
		return pos, int(b), true
	}
	numOctets := int(b & 0x7F)
	if numOctets == 0 || numOctets > 4 || pos+numOctets > len(data) {
		return 0, 0, false
	}
	var length int
	for i := 0; i < numOctets; i++ {
		length = (length << 8) | int(data[pos+i])
	}
	return pos + numOctets, length, true
}

// ParseASN1DER decodes an ASN.1 / DER TLV tree (such as X.509 certificates, PKCS#7/PKCS#8 keys, CMS signatures).
func ParseASN1DER(data []byte) []Field {
	if len(data) < 2 {
		return parseGenericHeader(data)
	}
	fields := []Field{
		{"ASN1_DER_TREE", "ASN.1/DER", 0, len(data), fmt.Sprintf("DER TLV (%d B)", len(data)), 0xFFE5A93C, 0},
	}
	parseDERNodes(data, 0, len(data), 1, &fields)
	if len(fields) == 1 {
		return parseGenericHeader(data)
	}
	return fields
}

func parseDERNodes(data []byte, start, end, depth int, fields *[]Field) {
	if depth > 6 || start >= end {
		return
	}
	pos := start
	for pos+2 <= end && len(*fields) < 128 {
		tag := data[pos]
		valStart, valLen, ok := readDERLength(data, pos+1)
		if !ok || valStart+valLen > end {
			break
		}
		nodeEnd := valStart + valLen
		isConstructed := (tag & 0x20) != 0
		tagClass := tag >> 6
		tagNum := tag & 0x1F
		valBytes := data[valStart:nodeEnd]

		name, col, valStr := describeDERNode(tag, tagClass, tagNum, isConstructed, valBytes)
		*fields = append(*fields, Field{
			Name:     name,
			TypeName: fmt.Sprintf("DER[0x%02X]", tag),
			Offset:   pos,
			Size:     nodeEnd - pos,
			ValueStr: valStr,
			Color:    col,
			Depth:    depth,
		})

		if isConstructed && valLen > 0 {
			parseDERNodes(data, valStart, nodeEnd, depth+1, fields)
		}
		pos = nodeEnd
	}
}

func describeDERNode(tag, tagClass, tagNum byte, constructed bool, val []byte) (string, uint32, string) {
	if tagClass == 2 { // Context-specific [N]
		return fmt.Sprintf("[%d]", tagNum), 0xFF4A90E2, fmt.Sprintf("context len=%d B", len(val))
	}
	switch tag {
	case 0x30:
		return "SEQUENCE", 0xFFE5A93C, fmt.Sprintf("len=%d B", len(val))
	case 0x31:
		return "SET", 0xFFE5A93C, fmt.Sprintf("len=%d B", len(val))
	case 0x02:
		if len(val) <= 8 {
			var u uint64
			for _, b := range val {
				u = (u << 8) | uint64(b)
			}
			return "INTEGER", 0xFF56B6C2, fmt.Sprintf("%d (0x%X)", u, u)
		}
		return "INTEGER", 0xFF56B6C2, fmt.Sprintf("%d B (0x%X...)", len(val), val[:min(6, len(val))])
	case 0x03:
		return "BIT STRING", 0xFFC678DD, fmt.Sprintf("%d B", len(val))
	case 0x04:
		return "OCTET STRING", 0xFFC678DD, fmt.Sprintf("%d B", len(val))
	case 0x05:
		return "NULL", 0xFF7D8590, "null"
	case 0x06:
		oid := decodeDEROID(val)
		if label, ok := wellKnownOIDs[oid]; ok {
			return "OID", 0xFF98C379, fmt.Sprintf("%s (%s)", oid, label)
		}
		return "OID", 0xFF98C379, oid
	case 0x0C, 0x13, 0x16, 0x1A:
		s := string(val)
		if len(s) > 48 {
			s = s[:48] + "..."
		}
		return "STRING", 0xFF98C379, fmt.Sprintf("%q", s)
	case 0x17:
		return "UTCTime", 0xFF56B6C2, string(val)
	case 0x18:
		return "GeneralizedTime", 0xFF56B6C2, string(val)
	default:
		if constructed {
			return fmt.Sprintf("CONSTRUCTED_0x%02X", tag), 0xFF4A90E2, fmt.Sprintf("len=%d B", len(val))
		}
		return fmt.Sprintf("TAG_0x%02X", tag), 0xFF56B6C2, fmt.Sprintf("len=%d B", len(val))
	}
}

func decodeDEROID(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	first := int(raw[0])
	parts := []string{fmt.Sprintf("%d", first/40), fmt.Sprintf("%d", first%40)}
	var val uint64
	for i := 1; i < len(raw); i++ {
		b := raw[i]
		val = (val << 7) | uint64(b&0x7F)
		if (b & 0x80) == 0 {
			parts = append(parts, fmt.Sprintf("%d", val))
			val = 0
		}
	}
	return strings.Join(parts, ".")
}

var wellKnownOIDs = map[string]string{
	"1.2.840.113549.1.1.1":  "rsaEncryption",
	"1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
	"1.2.840.10045.2.1":     "ecPublicKey",
	"1.2.840.10045.4.3.2":   "ecdsa-with-SHA256",
	"2.5.4.3":               "commonName (CN)",
	"2.5.4.6":               "countryName (C)",
	"2.5.4.7":               "localityName (L)",
	"2.5.4.8":               "stateOrProvince (ST)",
	"2.5.4.10":              "organizationName (O)",
	"2.5.4.11":              "organizationalUnit (OU)",
	"2.5.29.14":             "subjectKeyIdentifier",
	"2.5.29.15":             "keyUsage",
	"2.5.29.17":             "subjectAltName",
	"2.5.29.19":             "basicConstraints",
	"2.5.29.37":             "extKeyUsage",
}

// ParseProtobufWire decodes a raw Protocol Buffers wire-format payload without a .proto schema.
func ParseProtobufWire(data []byte) []Field {
	if len(data) == 0 {
		return parseGenericHeader(data)
	}
	fields := []Field{
		{"PROTOBUF_WIRE", "Protobuf (Raw)", 0, len(data), fmt.Sprintf("Wire Message (%d B)", len(data)), 0xFFE5A93C, 0},
	}
	ok := parseProtobufRange(data, 0, len(data), 1, &fields)
	if !ok || len(fields) == 1 {
		return []Field{
			{"PROTOBUF_WIRE", "Protobuf (Raw)", 0, len(data), "유효한 Protobuf 와이어 필드를 찾지 못했습니다", 0xFFE06C75, 0},
		}
	}
	return fields
}

func isPrintableUTF8(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func parseProtobufRange(data []byte, start, end, depth int, fields *[]Field) bool {
	if depth > 4 || start >= end {
		return false
	}
	pos := start
	parsedAny := false
	for pos < end && len(*fields) < 96 {
		fieldStart := pos
		tag, nextPos, ok := readULEB128(data, pos)
		if !ok || tag == 0 {
			return false
		}
		fieldNum := tag >> 3
		wireType := tag & 0x07
		if fieldNum == 0 || fieldNum > 536870911 {
			return false
		}
		pos = nextPos
		switch wireType {
		case 0: // Varint
			v, np, vok := readULEB128(data, pos)
			if !vok || np > end {
				return false
			}
			pos = np
			zz := int64((v >> 1) ^ -(v & 1))
			valStr := fmt.Sprintf("%d (0x%X)", v, v)
			if zz < 0 {
				valStr = fmt.Sprintf("%d / sint:%d (0x%X)", v, zz, v)
			}
			*fields = append(*fields, Field{
				Name:     fmt.Sprintf("field_%d", fieldNum),
				TypeName: "varint (w0)",
				Offset:   fieldStart,
				Size:     pos - fieldStart,
				ValueStr: valStr,
				Color:    0xFF56B6C2,
				Depth:    depth,
			})
			parsedAny = true

		case 1: // 64-bit fixed
			if pos+8 > end {
				return false
			}
			u64 := binary.LittleEndian.Uint64(data[pos : pos+8])
			f64 := math.Float64frombits(u64)
			pos += 8
			*fields = append(*fields, Field{
				Name:     fmt.Sprintf("field_%d", fieldNum),
				TypeName: "fixed64 (w1)",
				Offset:   fieldStart,
				Size:     pos - fieldStart,
				ValueStr: fmt.Sprintf("0x%016X (f64=%.4g)", u64, f64),
				Color:    0xFF4A90E2,
				Depth:    depth,
			})
			parsedAny = true

		case 2: // Length-delimited (string / bytes / embedded message)
			l, np, lok := readULEB128(data, pos)
			if !lok || l > uint64(end-np) {
				return false
			}
			bodyStart := np
			bodyEnd := np + int(l)
			pos = bodyEnd
			body := data[bodyStart:bodyEnd]

			if isPrintableUTF8(body) {
				s := string(body)
				if len(s) > 48 {
					s = s[:48] + "..."
				}
				*fields = append(*fields, Field{
					Name:     fmt.Sprintf("field_%d", fieldNum),
					TypeName: "string (w2)",
					Offset:   fieldStart,
					Size:     pos - fieldStart,
					ValueStr: fmt.Sprintf("%q (%d B)", s, len(body)),
					Color:    0xFF98C379,
					Depth:    depth,
				})
			} else {
				// Probe whether body cleanly parses as a nested Protobuf message
				var subFields []Field
				if len(body) >= 2 && depth < 4 && parseProtobufRange(data, bodyStart, bodyEnd, depth+1, &subFields) && len(subFields) > 0 {
					*fields = append(*fields, Field{
						Name:     fmt.Sprintf("field_%d", fieldNum),
						TypeName: "message (w2)",
						Offset:   fieldStart,
						Size:     pos - fieldStart,
						ValueStr: fmt.Sprintf("nested message (%d B, %d fields)", len(body), len(subFields)),
						Color:    0xFFE5A93C,
						Depth:    depth,
					})
					for _, sf := range subFields {
						if len(*fields) >= 96 {
							break
						}
						*fields = append(*fields, sf)
					}
				} else {
					prev := body
					if len(prev) > 8 {
						prev = prev[:8]
					}
					*fields = append(*fields, Field{
						Name:     fmt.Sprintf("field_%d", fieldNum),
						TypeName: "bytes (w2)",
						Offset:   fieldStart,
						Size:     pos - fieldStart,
						ValueStr: fmt.Sprintf("%d B (%X)", len(body), prev),
						Color:    0xFFC678DD,
						Depth:    depth,
					})
				}
			}
			parsedAny = true

		case 5: // 32-bit fixed
			if pos+4 > end {
				return false
			}
			u32 := binary.LittleEndian.Uint32(data[pos : pos+4])
			f32 := math.Float32frombits(u32)
			pos += 4
			*fields = append(*fields, Field{
				Name:     fmt.Sprintf("field_%d", fieldNum),
				TypeName: "fixed32 (w5)",
				Offset:   fieldStart,
				Size:     pos - fieldStart,
				ValueStr: fmt.Sprintf("0x%08X (f32=%.4g)", u32, f32),
				Color:    0xFF4A90E2,
				Depth:    depth,
			})
			parsedAny = true

		default:
			return false
		}
	}
	return parsedAny && pos == end
}
