package templates

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// Field represents a parsed binary structure node mapped to an exact byte range.
type Field struct {
	Name     string
	TypeName string
	Offset   int
	Size     int
	ValueStr string
	Color    uint32 // ARGB hex
	Depth    int
}

// CustomTemplateSpec defines a user-loadable JSON binary structure template.
type CustomTemplateSpec struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Endian      string                 `json:"endian"` // "le" or "be"
	Fields      []CustomFieldSchema    `json:"fields"`
	Checksums   []CustomChecksumSchema `json:"checksums,omitempty"`
}

// CustomFieldSchema describes a single field inside a JSON binary template.
type CustomFieldSchema struct {
	Name     string `json:"name"`
	Type     string `json:"type"`     // uint8, int8, uint16, int16, uint32, int32, uint64, float32, float64, ascii, bytes
	Offset   int    `json:"offset"`   // optional: if < 0, auto-advances from previous field end
	Length   int    `json:"length"`   // required for ascii/bytes
	Color    string `json:"color"`    // optional #RRGGBB
	ReadOnly bool   `json:"readonly"` // optional: blocks checksum auto-repair on this field
}

// CustomChecksumSchema declares an optional checksum verification/repair rule inside a JSON template.
type CustomChecksumSchema struct {
	Field       string `json:"field,omitempty"`
	Label       string `json:"label,omitempty"`
	Algorithm   string `json:"algorithm"`
	Offset      any    `json:"offset,omitempty"` // int or expression string (optional if field is set)
	Width       int    `json:"width,omitempty"`  // byte width (optional if field is set)
	Start       any    `json:"start"`            // int or expression string
	Length      any    `json:"length,omitempty"` // int or expression string (mutually exclusive with End)
	End         any    `json:"end,omitempty"`    // int or expression string (mutually exclusive with Length)
	ExcludeSelf *bool  `json:"exclude_self,omitempty"`
	Endian      string `json:"endian,omitempty"` // "le" or "be" (defaults to template endian)
	ReadOnly    bool   `json:"readonly,omitempty"`
	// Optional Rocksoft custom CRC parameters (when algorithm is "crc-custom" / "custom-crc")
	CRCWidth int   `json:"crc_width,omitempty"` // 8, 16, 32, or 64 bits
	Poly     any   `json:"poly,omitempty"`      // uint64 or hex/expr string
	Init     any   `json:"init,omitempty"`      // uint64 or hex/expr string
	XorOut   any   `json:"xorout,omitempty"`    // uint64 or hex/expr string
	RefIn    *bool `json:"refin,omitempty"`
	RefOut   *bool `json:"refout,omitempty"`
}

// LoadCustomJSONTemplate reads a user JSON template file and evaluates it against data.
func LoadCustomJSONTemplate(jsonPath string, data []byte) (string, []Field, error) {
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return "", nil, err
	}
	return ParseCustomJSONTemplate(raw, data)
}

// ParseCustomJSONTemplate evaluates a JSON binary structure template against data.
func ParseCustomJSONTemplate(jsonBytes []byte, data []byte) (string, []Field, error) {
	title, fields, _, err := ParseCustomJSONTemplateWithChecksums(jsonBytes, data, int64(len(data)))
	return title, fields, err
}

func parseTemplateColor(hexStr string, fallback uint32) uint32 {
	c := strings.TrimPrefix(strings.TrimSpace(hexStr), "#")
	if len(c) == 6 {
		if v, err := strconv.ParseUint(c, 16, 32); err == nil {
			return 0xFF000000 | uint32(v)
		}
	}
	return fallback
}

func fieldByteSize(typ string, length int) int {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "uint8", "int8", "byte":
		return 1
	case "uint16", "int16":
		return 2
	case "uint32", "int32", "float32":
		return 4
	case "uint64", "int64", "float64":
		return 8
	default:
		if length > 0 {
			return length
		}
		return 4
	}
}

func decodeCustomField(slice []byte, typ string, bo binary.ByteOrder) string {
	n := len(slice)
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "uint8", "byte":
		if n >= 1 {
			return fmt.Sprintf("%d (0x%02X)", slice[0], slice[0])
		}
	case "int8":
		if n >= 1 {
			return fmt.Sprintf("%d", int8(slice[0]))
		}
	case "uint16":
		if n >= 2 {
			v := bo.Uint16(slice[:2])
			return fmt.Sprintf("%d (0x%04X)", v, v)
		}
	case "int16":
		if n >= 2 {
			return fmt.Sprintf("%d", int16(bo.Uint16(slice[:2])))
		}
	case "uint32":
		if n >= 4 {
			v := bo.Uint32(slice[:4])
			return fmt.Sprintf("%d (0x%08X)", v, v)
		}
	case "int32":
		if n >= 4 {
			return fmt.Sprintf("%d", int32(bo.Uint32(slice[:4])))
		}
	case "uint64":
		if n >= 8 {
			v := bo.Uint64(slice[:8])
			return fmt.Sprintf("%d (0x%X)", v, v)
		}
	case "int64":
		if n >= 8 {
			return fmt.Sprintf("%d", int64(bo.Uint64(slice[:8])))
		}
	case "float32":
		if n >= 4 {
			return fmt.Sprintf("%.6g", math.Float32frombits(bo.Uint32(slice[:4])))
		}
	case "float64":
		if n >= 8 {
			return fmt.Sprintf("%.8g", math.Float64frombits(bo.Uint64(slice[:8])))
		}
	case "ascii", "string":
		clean := strings.TrimRight(string(slice), "\x00")
		return fmt.Sprintf("'%s'", clean)
	}
	lim := minInt(n, 8)
	parts := make([]string, lim)
	for i := 0; i < lim; i++ {
		parts[i] = fmt.Sprintf("%02X", slice[i])
	}
	return strings.Join(parts, " ")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ParseBuffer inspects the file signature and flattens hierarchical structure fields for UI rendering.
func ParseBuffer(data []byte) []Field {
	if len(data) == 0 {
		return nil
	}
	switch {
	case bytes.HasPrefix(data, []byte("AGY\x01")) && len(data) >= 32:
		return parseAGYFirmware(data)
	case bytes.HasPrefix(data, []byte("MZ")) && len(data) >= 64:
		return parsePEMZ(data)
	case bytes.HasPrefix(data, []byte("\x7FELF")) && len(data) >= 52:
		return parseELF(data)
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1A\n")) && len(data) >= 33:
		return parsePNG(data)
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) && len(data) >= 30:
		return parseZIP(data)
	case bytes.HasPrefix(data, []byte("BM")) && len(data) >= 54:
		return parseBMP(data)
	case bytes.HasPrefix(data, []byte("SQLite format 3\x00")) && len(data) >= 100:
		return parseSQLite3(data)
	case bytes.HasPrefix(data, []byte("ElfFile\x00")) && len(data) >= 128:
		return parseEVTX(data)
	case bytes.HasPrefix(data, []byte("regf")) && len(data) >= 64:
		return parseRegistryHive(data)
	case bytes.HasPrefix(data, []byte("EFI PART")) && len(data) >= 92:
		return parseGPTHeaderAt(data, 0)
	case bytes.HasPrefix(data, []byte{0x0A, 0x0D, 0x0D, 0x0A}) && len(data) >= 28:
		return parsePCAPNG(data)
	case len(data) >= 24 && (bytes.HasPrefix(data, []byte{0xD4, 0xC3, 0xB2, 0xA1}) ||
		bytes.HasPrefix(data, []byte{0xA1, 0xB2, 0xC3, 0xD4}) ||
		bytes.HasPrefix(data, []byte{0x4D, 0x3C, 0xB2, 0xA1}) ||
		bytes.HasPrefix(data, []byte{0xA1, 0xB2, 0x3C, 0x4D})):
		return parsePCAP(data)
	case len(data) >= 76 && bytes.Equal(data[0:20], []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}):
		return parseWindowsLNK(data)
	case (len(data) >= 8 && bytes.HasPrefix(data, []byte{'M', 'A', 'M', 0x04})) ||
		(len(data) >= 84 && bytes.Equal(data[4:8], []byte("SCCA"))):
		return parseWindowsPrefetch(data)
	case len(data) >= 28 && (bytes.HasPrefix(data, []byte{0xFE, 0xED, 0xFA, 0xCE}) ||
		bytes.HasPrefix(data, []byte{0xCE, 0xFA, 0xED, 0xFE}) ||
		bytes.HasPrefix(data, []byte{0xFE, 0xED, 0xFA, 0xCF}) ||
		bytes.HasPrefix(data, []byte{0xCF, 0xFA, 0xED, 0xFE}) ||
		bytes.HasPrefix(data, []byte{0xCA, 0xFE, 0xBA, 0xBE})):
		return parseMachO(data)
	case bytes.HasPrefix(data, []byte("%PDF-")) && len(data) >= 16:
		return parsePDF(data)
	case len(data) >= 16 && bytes.Equal(data[4:8], []byte("ftyp")):
		return parseMP4BMFF(data)
	case len(data) >= 112 && bytes.HasPrefix(data, []byte("dex\n")) && data[7] == 0x00:
		return parseAndroidDEX(data)
	case len(data) >= 8 && bytes.HasPrefix(data, []byte{0x00, 'a', 's', 'm'}):
		return parseWASM(data)
	case isValidASN1DER(data):
		return ParseASN1DER(data)
	case len(data) >= 512 && data[510] == 0x55 && data[511] == 0xAA:
		return parseMBRAndOptionalGPT(data)
	default:
		return parseGenericHeader(data)
	}
}

func parseAGYFirmware(data []byte) []Field {
	verMaj := data[4]
	verMin := data[5]
	buildYear := binary.LittleEndian.Uint16(data[6:8])
	ts := binary.LittleEndian.Uint32(data[8:12])
	entryPt := binary.LittleEndian.Uint32(data[12:16])
	imgSize := binary.LittleEndian.Uint32(data[16:20])
	hdrSize := binary.LittleEndian.Uint32(data[20:24])
	guard := binary.LittleEndian.Uint32(data[24:28])
	rev := string(data[28:32])
	dtStr := time.Unix(int64(ts), 0).UTC().Format("2006-01-02 15:04:05")

	fields := []Field{
		{"AGY_FIRMWARE_HEADER", "struct Header[32]", 0, 32, fmt.Sprintf("v%d.%d (%s)", verMaj, verMin, rev), 0xFFE5A93C, 0},
		{"magic", "char[4]", 0, 4, "'AGY\\x01'", 0xFFE5A93C, 1},
		{"version", "uint8[2]", 4, 2, fmt.Sprintf("%d.%d", verMaj, verMin), 0xFF56B6C2, 1},
		{"build_year", "uint16", 6, 2, fmt.Sprintf("%d", buildYear), 0xFF56B6C2, 1},
		{"timestamp", "time32_t", 8, 4, dtStr, 0xFF98C379, 1},
		{"entry_point", "uint32", 12, 4, fmt.Sprintf("0x%08X", entryPt), 0xFF4A90E2, 1},
		{"image_size", "uint32", 16, 4, fmt.Sprintf("%d B (0x%X)", imgSize, imgSize), 0xFF4A90E2, 1},
		{"header_size", "uint32", 20, 4, fmt.Sprintf("%d B", hdrSize), 0xFF4A90E2, 1},
		{"header_guard", "uint32", 24, 4, fmt.Sprintf("0x%08X", guard), 0xFFD19A66, 1},
		{"revision_tag", "char[4]", 28, 4, fmt.Sprintf("'%s'", rev), 0xFFE5A93C, 1},
	}

	if len(data) >= 0x60 {
		fields = append(fields, Field{"SECTION_DIRECTORY", "SectionEntry[4]", 0x20, 64, "4 segments", 0xFF4A90E2, 0})
		for idx := 0; idx < 4; idx++ {
			base := 0x20 + idx*16
			name := strings.TrimRight(string(data[base:base+8]), "\x00")
			sOff := binary.LittleEndian.Uint16(data[base+8 : base+10])
			sLen := binary.LittleEndian.Uint16(data[base+10 : base+12])
			sFlags := binary.LittleEndian.Uint32(data[base+12 : base+16])
			fields = append(fields, Field{
				Name:     fmt.Sprintf("section[%d] (%s)", idx, name),
				TypeName: "SectionEntry",
				Offset:   base,
				Size:     16,
				ValueStr: fmt.Sprintf("Off:0x%04X Len:0x%04X Flg:0x%X", sOff, sLen, sFlags),
				Color:    0xFF4A90E2,
				Depth:    1,
			})
		}
	}

	if len(data) >= 0x90 {
		fields = append(fields, Field{"CALIBRATION_TABLE", "CalibPair[6]", 0x60, 48, "IEEE-754 float32 table", 0xFF56B6C2, 0})
		for idx := 0; idx < 6; idx++ {
			base := 0x60 + idx*8
			chID := binary.LittleEndian.Uint32(data[base : base+4])
			coeff := math.Float32frombits(binary.LittleEndian.Uint32(data[base+4 : base+8]))
			fields = append(fields, Field{
				Name:     fmt.Sprintf("channel[%d]", idx),
				TypeName: "CalibPair",
				Offset:   base,
				Size:     8,
				ValueStr: fmt.Sprintf("ID=%d -> %.6g", chID, coeff),
				Color:    0xFF56B6C2,
				Depth:    1,
			})
		}
	}

	return fields
}

func parsePEMZ(data []byte) []Field {
	cblp := binary.LittleEndian.Uint16(data[2:4])
	cp := binary.LittleEndian.Uint16(data[4:6])
	lfanewU32 := binary.LittleEndian.Uint32(data[60:64])
	lfanew := int(lfanewU32)

	fields := []Field{
		{"IMAGE_DOS_HEADER", "DOS_Header[64]", 0, 64, fmt.Sprintf("PE @ 0x%08X", lfanewU32), 0xFFE5A93C, 0},
		{"e_magic", "char[2]", 0, 2, "'MZ' (0x5A4D)", 0xFFE5A93C, 1},
		{"e_cblp", "uint16", 2, 2, fmt.Sprintf("%d", cblp), 0xFF56B6C2, 1},
		{"e_cp", "uint16", 4, 2, fmt.Sprintf("%d pages", cp), 0xFF56B6C2, 1},
		{"e_lfanew", "uint32", 60, 4, fmt.Sprintf("0x%08X", lfanewU32), 0xFF4A90E2, 1},
	}

	if lfanewU32 > 0 && uint64(lfanewU32) <= uint64(len(data)) && uint64(len(data))-uint64(lfanewU32) >= 24 && bytes.Equal(data[lfanew:lfanew+4], []byte("PE\x00\x00")) {
		machine := binary.LittleEndian.Uint16(data[lfanew+4 : lfanew+6])
		numSec := int(binary.LittleEndian.Uint16(data[lfanew+6 : lfanew+8]))
		ts := binary.LittleEndian.Uint32(data[lfanew+8 : lfanew+12])
		optSize := int(binary.LittleEndian.Uint16(data[lfanew+20 : lfanew+22]))
		chars := binary.LittleEndian.Uint16(data[lfanew+22 : lfanew+24])

		arch := fmt.Sprintf("0x%04X", machine)
		switch machine {
		case 0x014C:
			arch = "x86 (I386)"
		case 0x8664:
			arch = "x86-64 (AMD64)"
		case 0xAA64:
			arch = "ARM64"
		}

		fields = append(fields,
			Field{"IMAGE_NT_HEADERS", "PE_Header[24]", lfanew, 24, fmt.Sprintf("%s, %d sections", arch, numSec), 0xFF4A90E2, 0},
			Field{"Signature", "char[4]", lfanew, 4, "'PE\\0\\0'", 0xFFE5A93C, 1},
			Field{"Machine", "uint16", lfanew + 4, 2, arch, 0xFF4A90E2, 1},
			Field{"NumberOfSections", "uint16", lfanew + 6, 2, fmt.Sprintf("%d", numSec), 0xFF56B6C2, 1},
			Field{"TimeDateStamp", "uint32", lfanew + 8, 4, fmt.Sprintf("0x%08X", ts), 0xFF98C379, 1},
			Field{"SizeOfOptionalHeader", "uint16", lfanew + 20, 2, fmt.Sprintf("%d B", optSize), 0xFF56B6C2, 1},
			Field{"Characteristics", "uint16", lfanew + 22, 2, fmt.Sprintf("0x%04X", chars), 0xFFD19A66, 1},
		)

		// Optional Header (PE32 / PE32+)
		optOff := lfanew + 24
		if optSize >= 24 && optOff+optSize <= len(data) {
			optMagic := binary.LittleEndian.Uint16(data[optOff : optOff+2])
			epRVA := binary.LittleEndian.Uint32(data[optOff+16 : optOff+20])
			magicLabel := fmt.Sprintf("0x%04X", optMagic)
			if optMagic == 0x10B {
				magicLabel = "PE32 (32-bit)"
			} else if optMagic == 0x20B {
				magicLabel = "PE32+ (64-bit)"
			}
			fields = append(fields,
				Field{"IMAGE_OPTIONAL_HEADER", fmt.Sprintf("OptHdr[%d]", optSize), optOff, optSize, magicLabel, 0xFF56B6C2, 0},
				Field{"AddressOfEntryPoint", "uint32 (RVA)", optOff + 16, 4, fmt.Sprintf("0x%08X", epRVA), 0xFFE5A93C, 1},
			)
			fields = appendPEAuthenticodeFields(fields, data, optOff, optSize, optMagic == 0x20B)
		}

		// All PE Section Headers (40 bytes each)
		secTableOff := optOff + optSize
		maxSec := numSec
		if maxSec > 32 {
			maxSec = 32
		}
		if maxSec > 0 && secTableOff+40 <= len(data) {
			fields = append(fields, Field{"SECTION_HEADERS", fmt.Sprintf("Section[%d]", maxSec), secTableOff, minInt(maxSec*40, len(data)-secTableOff), fmt.Sprintf("%d sections", numSec), 0xFF98C379, 0})
			for i := 0; i < maxSec; i++ {
				so := secTableOff + i*40
				if so+40 > len(data) {
					break
				}
				sName := strings.TrimRight(string(data[so:so+8]), "\x00")
				rawSize := binary.LittleEndian.Uint32(data[so+16 : so+20])
				rawPtr := binary.LittleEndian.Uint32(data[so+20 : so+24])
				fields = append(fields, Field{
					Name:     fmt.Sprintf("section[%d] %s", i, sName),
					TypeName: "IMAGE_SECTION_HEADER",
					Offset:   so,
					Size:     40,
					ValueStr: fmt.Sprintf("Raw:0x%X (%d B)", rawPtr, rawSize),
					Color:    0xFF98C379,
					Depth:    1,
				})
			}
		}
	}
	return fields
}

func parseELF(data []byte) []Field {
	bits := "32-bit"
	is64 := false
	hdrSz := 52
	if data[4] == 2 {
		bits = "64-bit"
		is64 = true
		if len(data) >= 64 {
			hdrSz = 64
		}
	}
	endian := "Little Endian"
	var bo binary.ByteOrder = binary.LittleEndian
	if data[5] == 2 {
		endian = "Big Endian"
		bo = binary.BigEndian
	}
	fields := []Field{
		{"ELF_HEADER", "Elf_Ehdr", 0, hdrSz, fmt.Sprintf("ELF %s (%s)", bits, endian), 0xFFE5A93C, 0},
		{"e_ident[EI_MAG]", "char[4]", 0, 4, "'\\x7FELF'", 0xFFE5A93C, 1},
		{"e_ident[EI_CLASS]", "uint8", 4, 1, bits, 0xFF4A90E2, 1},
		{"e_ident[EI_DATA]", "uint8", 5, 1, endian, 0xFF4A90E2, 1},
	}
	return appendELFDynamicGotPltFields(fields, data, is64, bo)
}

func parsePNG(data []byte) []Field {
	fields := []Field{
		{"PNG_SIGNATURE", "uint8[8]", 0, 8, "89 50 4E 47 0D 0A 1A 0A", 0xFFE5A93C, 0},
	}
	hasValidIHDR := len(data) >= 33 && binary.BigEndian.Uint32(data[8:12]) == 13 && bytes.Equal(data[12:16], []byte("IHDR"))
	if hasValidIHDR {
		w := binary.BigEndian.Uint32(data[16:20])
		h := binary.BigEndian.Uint32(data[20:24])
		depth := data[24]
		fields = append(fields,
			Field{"IHDR_CHUNK", "PNG_IHDR[25]", 8, 25, fmt.Sprintf("%dx%d (%d-bit)", w, h, depth), 0xFF4A90E2, 0},
			Field{"width", "uint32_be", 16, 4, fmt.Sprintf("%d px", w), 0xFF4A90E2, 1},
			Field{"height", "uint32_be", 20, 4, fmt.Sprintf("%d px", h), 0xFF4A90E2, 1},
			Field{"bit_depth", "uint8", 24, 1, fmt.Sprintf("%d bpp", depth), 0xFF98C379, 1},
		)
	}
	// Walk all PNG chunks (up to 48 chunks)
	off := 8
	for count := 0; off <= len(data)-12 && count < 48; count++ {
		cLenU32 := binary.BigEndian.Uint32(data[off : off+4])
		cType := string(data[off+4 : off+8])
		if cLenU32 > 0x7FFFFFFF || uint64(cLenU32) > uint64(len(data)-off-12) {
			break
		}
		cLen := int(cLenU32)
		totalChunk := 12 + cLen
		if !(hasValidIHDR && off == 8) {
			fields = append(fields, Field{
				Name:     fmt.Sprintf("CHUNK '%s'", cType),
				TypeName: "PNG_Chunk",
				Offset:   off,
				Size:     totalChunk,
				ValueStr: fmt.Sprintf("Data %d B", cLen),
				Color:    0xFF56B6C2,
				Depth:    0,
			})
		}
		off += totalChunk
		if cType == "IEND" {
			break
		}
	}
	return fields
}

func parseZIP(data []byte) []Field {
	crc := binary.LittleEndian.Uint32(data[14:18])
	csize := binary.LittleEndian.Uint32(data[18:22])
	usize := binary.LittleEndian.Uint32(data[22:26])
	fnLen := int(binary.LittleEndian.Uint16(data[26:28]))
	fname := "entry"
	if 30+fnLen <= len(data) {
		fname = string(data[30 : 30+fnLen])
	}
	return []Field{
		{"ZIP_LOCAL_HEADER", "ZipLocalHeader", 0, 30, fname, 0xFFE5A93C, 0},
		{"signature", "char[4]", 0, 4, "'PK\\x03\\x04'", 0xFFE5A93C, 1},
		{"crc32", "uint32", 14, 4, fmt.Sprintf("0x%08X", crc), 0xFFD19A66, 1},
		{"compressed_size", "uint32", 18, 4, fmt.Sprintf("%d B", csize), 0xFF4A90E2, 1},
		{"uncompressed_size", "uint32", 22, 4, fmt.Sprintf("%d B", usize), 0xFF4A90E2, 1},
	}
}

func parseBMP(data []byte) []Field {
	fsize := binary.LittleEndian.Uint32(data[2:6])
	pixOff := binary.LittleEndian.Uint32(data[10:14])
	w := int32(binary.LittleEndian.Uint32(data[18:22]))
	h := int32(binary.LittleEndian.Uint32(data[22:26]))
	bpp := binary.LittleEndian.Uint16(data[28:30])
	return []Field{
		{"BMP_FILE_HEADER", "BITMAPFILEHEADER[14]", 0, 14, fmt.Sprintf("%d B, Pixels @ 0x%X", fsize, pixOff), 0xFFE5A93C, 0},
		{"DIB_INFO_HEADER", "BITMAPINFOHEADER[40]", 14, 40, fmt.Sprintf("%dx%d (%d bpp)", w, h, bpp), 0xFF4A90E2, 0},
	}
}

func parseGenericHeader(data []byte) []Field {
	headLen := len(data)
	if headLen > 16 {
		headLen = 16
	}
	mLen := len(data)
	if mLen > 4 {
		mLen = 4
	}
	parts := make([]string, mLen)
	for i := 0; i < mLen; i++ {
		parts[i] = fmt.Sprintf("%02X", data[i])
	}
	magic := strings.Join(parts, " ")
	return []Field{
		{"BINARY_HEADER_BLOCK", fmt.Sprintf("uint8[%d]", headLen), 0, headLen, "Magic: " + magic, 0xFF4A90E2, 0},
		{"magic_dword", fmt.Sprintf("uint8[%d]", mLen), 0, mLen, magic, 0xFFE5A93C, 1},
	}
}

func parseSQLite3(data []byte) []Field {
	rawPageSz := binary.BigEndian.Uint16(data[16:18])
	pageSz := uint32(rawPageSz)
	if rawPageSz == 1 {
		pageSz = 65536
	}
	writeVer := data[18]
	readVer := data[19]
	changeCnt := binary.BigEndian.Uint32(data[24:28])
	dbPages := binary.BigEndian.Uint32(data[28:32])
	freeFirst := binary.BigEndian.Uint32(data[32:36])
	freeCnt := binary.BigEndian.Uint32(data[36:40])
	schemaFmt := binary.BigEndian.Uint32(data[44:48])
	textEnc := binary.BigEndian.Uint32(data[56:60])
	userVer := binary.BigEndian.Uint32(data[60:64])
	sqliteVer := binary.BigEndian.Uint32(data[96:100])

	encName := fmt.Sprintf("Unknown (%d)", textEnc)
	switch textEnc {
	case 1:
		encName = "1 (UTF-8)"
	case 2:
		encName = "2 (UTF-16LE)"
	case 3:
		encName = "3 (UTF-16BE)"
	}
	journalMode := "Rollback"
	if writeVer == 2 || readVer == 2 {
		journalMode = "WAL"
	}
	totalEst := uint64(pageSz) * uint64(dbPages)

	return []Field{
		{"SQLITE3_DATABASE_HEADER", "SQLiteHeader[100]", 0, 100, fmt.Sprintf("Page %d B × %d pages (%d B, %s)", pageSz, dbPages, totalEst, journalMode), 0xFFE5A93C, 0},
		{"magic", "char[16]", 0, 16, "'SQLite format 3'", 0xFFE5A93C, 1},
		{"page_size", "uint16_be", 16, 2, fmt.Sprintf("%d B", pageSz), 0xFF4A90E2, 1},
		{"write_read_version", "uint8[2]", 18, 2, fmt.Sprintf("W:%d / R:%d (%s)", writeVer, readVer, journalMode), 0xFF56B6C2, 1},
		{"file_change_counter", "uint32_be", 24, 4, fmt.Sprintf("%d", changeCnt), 0xFF98C379, 1},
		{"database_size_pages", "uint32_be", 28, 4, fmt.Sprintf("%d pages (%d B)", dbPages, totalEst), 0xFF4A90E2, 1},
		{"freelist_trunk_page", "uint32_be", 32, 4, fmt.Sprintf("Page %d (%d free pages)", freeFirst, freeCnt), 0xFFD19A66, 1},
		{"schema_format", "uint32_be", 44, 4, fmt.Sprintf("%d", schemaFmt), 0xFF56B6C2, 1},
		{"text_encoding", "uint32_be", 56, 4, encName, 0xFF98C379, 1},
		{"user_version", "uint32_be", 60, 4, fmt.Sprintf("%d (0x%08X)", userVer, userVer), 0xFF56B6C2, 1},
		{"sqlite_version", "uint32_be", 96, 4, fmt.Sprintf("%d", sqliteVer), 0xFF98C379, 1},
	}
}

func parseEVTX(data []byte) []Field {
	firstChunk := binary.LittleEndian.Uint64(data[8:16])
	lastChunk := binary.LittleEndian.Uint64(data[16:24])
	nextRecID := binary.LittleEndian.Uint64(data[24:32])
	hdrSize := binary.LittleEndian.Uint32(data[32:36])
	minVer := binary.LittleEndian.Uint16(data[36:38])
	majVer := binary.LittleEndian.Uint16(data[38:40])
	hdrBlkSz := binary.LittleEndian.Uint16(data[40:42])
	numChunks := binary.LittleEndian.Uint16(data[42:44])
	flags := binary.LittleEndian.Uint32(data[120:124])
	crc := binary.LittleEndian.Uint32(data[124:128])

	flagDesc := "CLEAN"
	if flags&0x1 != 0 {
		flagDesc = "DIRTY"
	}
	if flags&0x2 != 0 {
		flagDesc += "|FULL"
	}

	return []Field{
		{"EVTX_FILE_HEADER", "ELF_LOGFILE_HEADER[128]", 0, 128, fmt.Sprintf("v%d.%d, %d chunks, NextRecord #%d (%s)", majVer, minVer, numChunks, nextRecID, flagDesc), 0xFFE5A93C, 0},
		{"signature", "char[8]", 0, 8, "'ElfFile\\x00'", 0xFFE5A93C, 1},
		{"first_chunk_number", "uint64", 8, 8, fmt.Sprintf("%d", firstChunk), 0xFF4A90E2, 1},
		{"last_chunk_number", "uint64", 16, 8, fmt.Sprintf("%d", lastChunk), 0xFF4A90E2, 1},
		{"next_record_id", "uint64", 24, 8, fmt.Sprintf("%d", nextRecID), 0xFF98C379, 1},
		{"header_size", "uint32", 32, 4, fmt.Sprintf("%d B (Block %d B)", hdrSize, hdrBlkSz), 0xFF56B6C2, 1},
		{"version", "uint16[2]", 36, 4, fmt.Sprintf("%d.%d", majVer, minVer), 0xFF56B6C2, 1},
		{"number_of_chunks", "uint16", 42, 2, fmt.Sprintf("%d (Est. %d B)", numChunks, uint64(hdrBlkSz)+uint64(numChunks)*65536), 0xFFD19A66, 1},
		{"file_flags", "uint32", 120, 4, fmt.Sprintf("0x%08X (%s)", flags, flagDesc), 0xFFE06C75, 1},
		{"header_crc32", "uint32", 124, 4, fmt.Sprintf("0x%08X", crc), 0xFFD19A66, 1},
	}
}

func parseRegistryHive(data []byte) []Field {
	seq1 := binary.LittleEndian.Uint32(data[4:8])
	seq2 := binary.LittleEndian.Uint32(data[8:12])
	ft := binary.LittleEndian.Uint64(data[12:20])
	majVer := binary.LittleEndian.Uint32(data[20:24])
	minVer := binary.LittleEndian.Uint32(data[24:28])
	rootCell := binary.LittleEndian.Uint32(data[36:40])
	binsSize := binary.LittleEndian.Uint32(data[40:44])

	tsStr := "Unset"
	if ft > 0 && ft <= 441481536000000000 {
		unixSec := int64(ft/10000000) - 11644473600
		nsec := int64((ft % 10000000) * 100)
		tsStr = time.Unix(unixSec, nsec).UTC().Format("2006-01-02 15:04:05 UTC")
	}
	syncState := "SYNCED"
	if seq1 != seq2 {
		syncState = "DIRTY/UNSYNCED"
	}

	rootCellDesc := fmt.Sprintf("0x%X (File 0x%X)", rootCell, uint64(0x1000)+uint64(rootCell))
	if rootCell == 0xFFFFFFFF {
		rootCellDesc = "0xFFFFFFFF (HCELL_NIL / Unset)"
	}

	return []Field{
		{"REGISTRY_HIVE_HEADER", "HBASE_BLOCK[64]", 0, 64, fmt.Sprintf("v%d.%d, %s, LastWrite %s", majVer, minVer, syncState, tsStr), 0xFFE5A93C, 0},
		{"signature", "char[4]", 0, 4, "'regf'", 0xFFE5A93C, 1},
		{"sequence_numbers", "uint32[2]", 4, 8, fmt.Sprintf("Primary=%d, Secondary=%d (%s)", seq1, seq2, syncState), 0xFF4A90E2, 1},
		{"last_written_filetime", "FILETIME", 12, 8, tsStr, 0xFF98C379, 1},
		{"version", "uint32[2]", 20, 8, fmt.Sprintf("%d.%d", majVer, minVer), 0xFF56B6C2, 1},
		{"root_cell_offset", "uint32", 36, 4, rootCellDesc, 0xFFD19A66, 1},
		{"hive_bins_data_size", "uint32", 40, 4, fmt.Sprintf("%d B (0x%X)", binsSize, binsSize), 0xFF4A90E2, 1},
	}
}

func formatMixedGUID(b []byte) string {
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func parseGPTHeaderAt(data []byte, base int) []Field {
	if len(data) < base+92 {
		return nil
	}
	h := data[base : base+92]
	rev := binary.LittleEndian.Uint32(h[8:12])
	hdrSz := binary.LittleEndian.Uint32(h[12:16])
	hdrCRC := binary.LittleEndian.Uint32(h[16:20])
	curLBA := binary.LittleEndian.Uint64(h[24:32])
	bakLBA := binary.LittleEndian.Uint64(h[32:40])
	firstUse := binary.LittleEndian.Uint64(h[40:48])
	lastUse := binary.LittleEndian.Uint64(h[48:56])
	guidStr := formatMixedGUID(h[56:72])
	partLBA := binary.LittleEndian.Uint64(h[72:80])
	numParts := binary.LittleEndian.Uint32(h[80:84])
	entrySz := binary.LittleEndian.Uint32(h[84:88])
	partCRC := binary.LittleEndian.Uint32(h[88:92])

	return []Field{
		{"GPT_PARTITION_HEADER", "EFI_PARTITION_TABLE_HEADER[92]", base, 92, fmt.Sprintf("Disk %s, %d entries @ LBA %d", guidStr, numParts, partLBA), 0xFF56B6C2, 0},
		{"signature", "char[8]", base, 8, "'EFI PART'", 0xFFE5A93C, 1},
		{"revision", "uint32", base + 8, 4, fmt.Sprintf("0x%08X", rev), 0xFF56B6C2, 1},
		{"header_size", "uint32", base + 12, 4, fmt.Sprintf("%d B", hdrSz), 0xFF4A90E2, 1},
		{"header_crc32", "uint32", base + 16, 4, fmt.Sprintf("0x%08X", hdrCRC), 0xFFD19A66, 1},
		{"current_backup_lba", "uint64[2]", base + 24, 16, fmt.Sprintf("Current=%d, Backup=%d", curLBA, bakLBA), 0xFF4A90E2, 1},
		{"usable_lba_range", "uint64[2]", base + 40, 16, fmt.Sprintf("LBA %d .. %d", firstUse, lastUse), 0xFF98C379, 1},
		{"disk_guid", "GUID[16]", base + 56, 16, guidStr, 0xFFE5A93C, 1},
		{"partition_entries", "uint32[3]", base + 72, 20, fmt.Sprintf("LBA %d, %d × %d B (CRC 0x%08X)", partLBA, numParts, entrySz, partCRC), 0xFFD19A66, 1},
	}
}

func mbrPartitionTypeName(t byte) string {
	switch t {
	case 0x00:
		return "Empty"
	case 0x01, 0x04, 0x06, 0x0E:
		return "FAT12/FAT16"
	case 0x07:
		return "NTFS / exFAT"
	case 0x0B, 0x0C:
		return "FAT32"
	case 0x82:
		return "Linux Swap"
	case 0x83:
		return "Linux Filesystem"
	case 0x8E:
		return "Linux LVM"
	case 0xEE:
		return "GPT Protective"
	case 0xEF:
		return "EFI System (ESP)"
	default:
		return fmt.Sprintf("Type 0x%02X", t)
	}
}

func parseMBRAndOptionalGPT(data []byte) []Field {
	diskSig := binary.LittleEndian.Uint32(data[440:444])
	fields := make([]Field, 0, 16)
	activeParts := 0
	for i := 0; i < 4; i++ {
		ent := data[446+i*16 : 446+(i+1)*16]
		if ent[4] != 0 {
			activeParts++
		}
	}
	fields = append(fields,
		Field{"MBR_SECTOR_0", "MasterBootRecord[512]", 0, 512, fmt.Sprintf("DiskSig=0x%08X, %d partition(s)", diskSig, activeParts), 0xFFE5A93C, 0},
		Field{"bootstrap_code", "uint8[440]", 0, 440, "x86 Real-Mode Bootstrap", 0xFF56B6C2, 1},
		Field{"disk_signature", "uint32", 440, 4, fmt.Sprintf("0x%08X", diskSig), 0xFF4A90E2, 1},
	)
	for i := 0; i < 4; i++ {
		off := 446 + i*16
		ent := data[off : off+16]
		status := ent[0]
		pType := ent[4]
		firstLBA := binary.LittleEndian.Uint32(ent[8:12])
		secCnt := binary.LittleEndian.Uint32(ent[12:16])
		bootStr := ""
		if status == 0x80 {
			bootStr = " [BOOT]"
		}
		desc := "Unused"
		if pType != 0 || secCnt != 0 {
			desc = fmt.Sprintf("%s%s | LBA %d (%d sectors)", mbrPartitionTypeName(pType), bootStr, firstLBA, secCnt)
		}
		fields = append(fields, Field{
			Name:     fmt.Sprintf("partition_%d", i),
			TypeName: "MBRPartEntry[16]",
			Offset:   off,
			Size:     16,
			ValueStr: desc,
			Color:    0xFF98C379,
			Depth:    1,
		})
	}
	fields = append(fields, Field{"boot_signature", "uint16", 510, 2, "0xAA55 (Valid Boot Sector)", 0xFFD19A66, 1})

	if len(data) >= 604 && bytes.Equal(data[512:520], []byte("EFI PART")) {
		fields = append(fields, parseGPTHeaderAt(data, 512)...)
	}
	return fields
}
