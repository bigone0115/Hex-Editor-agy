package templates

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// parsePCAP parses standard libpcap headers (LE/BE, microsecond/nanosecond) and up to 32 packet records.
func parsePCAP(data []byte) []Field {
	if len(data) < 24 {
		return parseGenericHeader(data)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	endianTag := "LE"
	tsUnit := "us"
	switch {
	case bytes.Equal(data[0:4], []byte{0xD4, 0xC3, 0xB2, 0xA1}):
		bo = binary.LittleEndian
	case bytes.Equal(data[0:4], []byte{0xA1, 0xB2, 0xC3, 0xD4}):
		bo = binary.BigEndian
		endianTag = "BE"
	case bytes.Equal(data[0:4], []byte{0x4D, 0x3C, 0xB2, 0xA1}):
		bo = binary.LittleEndian
		tsUnit = "ns"
	case bytes.Equal(data[0:4], []byte{0xA1, 0xB2, 0x3C, 0x4D}):
		bo = binary.BigEndian
		endianTag = "BE"
		tsUnit = "ns"
	default:
		return parseGenericHeader(data)
	}

	sfx := ""
	if bo == binary.BigEndian {
		sfx = "_be"
	}
	vMaj := bo.Uint16(data[4:6])
	vMin := bo.Uint16(data[6:8])
	snapLen := bo.Uint32(data[16:20])
	linkType := bo.Uint32(data[20:24])
	linkName := pcapLinkTypeName(linkType)

	fields := []Field{
		{"PCAP_GLOBAL_HEADER", "pcap_hdr_t[24]", 0, 24, fmt.Sprintf("v%d.%d (%s/%s, %s)", vMaj, vMin, endianTag, tsUnit, linkName), 0xFFE5A93C, 0},
		{"magic_number", "uint32" + sfx, 0, 4, fmt.Sprintf("0x%08X (%s/%s)", bo.Uint32(data[0:4]), endianTag, tsUnit), 0xFFE5A93C, 1},
		{"version_major", "uint16" + sfx, 4, 2, fmt.Sprintf("%d", vMaj), 0xFF56B6C2, 1},
		{"version_minor", "uint16" + sfx, 6, 2, fmt.Sprintf("%d", vMin), 0xFF56B6C2, 1},
		{"snaplen", "uint32" + sfx, 16, 4, fmt.Sprintf("%d B", snapLen), 0xFF4A90E2, 1},
		{"network", "uint32" + sfx, 20, 4, fmt.Sprintf("%d (%s)", linkType, linkName), 0xFF98C379, 1},
	}

	off := 24
	for pktIdx := 0; off+16 <= len(data) && pktIdx < 32; pktIdx++ {
		tsSec := bo.Uint32(data[off : off+4])
		tsSub := bo.Uint32(data[off+4 : off+8])
		inclLen := bo.Uint32(data[off+8 : off+12])
		origLen := bo.Uint32(data[off+12 : off+16])
		if uint64(inclLen) > uint64(len(data)-off-16) {
			break
		}
		totalRec := 16 + int(inclLen)
		tsStr := time.Unix(int64(tsSec), 0).UTC().Format("2006-01-02 15:04:05")
		fields = append(fields, Field{
			Name:     fmt.Sprintf("PACKET[%d]", pktIdx),
			TypeName: "pcaprec_hdr_t",
			Offset:   off,
			Size:     totalRec,
			ValueStr: fmt.Sprintf("%s.%06d (%d/%d B)", tsStr, tsSub, inclLen, origLen),
			Color:    0xFF4A90E2,
			Depth:    0,
		})
		off += totalRec
	}
	return fields
}

func pcapLinkTypeName(lt uint32) string {
	switch lt {
	case 0:
		return "NULL/Loopback"
	case 1:
		return "Ethernet"
	case 101:
		return "Raw IP"
	case 105:
		return "IEEE 802.11"
	case 113:
		return "Linux SLL"
	default:
		return fmt.Sprintf("DLT_%d", lt)
	}
}

// parsePCAPNG parses PCAPNG Section Header Block and walks up to 48 typed blocks.
func parsePCAPNG(data []byte) []Field {
	if len(data) < 28 {
		return parseGenericHeader(data)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	endianTag := "LE"
	if binary.BigEndian.Uint32(data[8:12]) == 0x1A2B3C4D {
		bo = binary.BigEndian
		endianTag = "BE"
	} else if binary.LittleEndian.Uint32(data[8:12]) != 0x1A2B3C4D {
		return parseGenericHeader(data)
	}
	sfx := ""
	if bo == binary.BigEndian {
		sfx = "_be"
	}

	shbLen := bo.Uint32(data[4:8])
	vMaj := bo.Uint16(data[12:14])
	vMin := bo.Uint16(data[14:16])
	secLen := int64(bo.Uint64(data[16:24]))
	shbSpan := minInt(int(shbLen), len(data))
	if shbSpan < 28 {
		shbSpan = 28
	}

	fields := []Field{
		{"PCAPNG_SHB", "SectionHeaderBlock", 0, shbSpan, fmt.Sprintf("v%d.%d (%s)", vMaj, vMin, endianTag), 0xFFE5A93C, 0},
		{"block_type", "uint32" + sfx, 0, 4, "0x0A0D0D0A (SHB)", 0xFFE5A93C, 1},
		{"block_total_length", "uint32" + sfx, 4, 4, fmt.Sprintf("%d B", shbLen), 0xFF4A90E2, 1},
		{"byte_order_magic", "uint32" + sfx, 8, 4, fmt.Sprintf("0x1A2B3C4D (%s)", endianTag), 0xFF56B6C2, 1},
		{"major_version", "uint16" + sfx, 12, 2, fmt.Sprintf("%d", vMaj), 0xFF56B6C2, 1},
		{"minor_version", "uint16" + sfx, 14, 2, fmt.Sprintf("%d", vMin), 0xFF56B6C2, 1},
		{"section_length", "int64" + sfx, 16, 8, fmt.Sprintf("%d", secLen), 0xFF98C379, 1},
	}

	off := int(shbLen)
	for blk := 1; off >= 28 && off+12 <= len(data) && blk < 48; blk++ {
		bType := bo.Uint32(data[off : off+4])
		bLen := bo.Uint32(data[off+4 : off+8])
		if bLen < 12 || uint64(bLen) > uint64(len(data)-off) {
			break
		}
		bName := pcapngBlockName(bType)
		fields = append(fields, Field{
			Name:     fmt.Sprintf("BLOCK[%d] %s", blk, bName),
			TypeName: "pcapng_block",
			Offset:   off,
			Size:     int(bLen),
			ValueStr: fmt.Sprintf("Type:0x%08X Len:%d B", bType, bLen),
			Color:    0xFF4A90E2,
			Depth:    0,
		})
		off += int(bLen)
	}
	return fields
}

func pcapngBlockName(t uint32) string {
	switch t {
	case 0x0A0D0D0A:
		return "SHB"
	case 0x00000001:
		return "IDB"
	case 0x00000003:
		return "SPB"
	case 0x00000004:
		return "NRB"
	case 0x00000005:
		return "ISB"
	case 0x00000006:
		return "EPB"
	default:
		return fmt.Sprintf("BLK_0x%X", t)
	}
}

func formatWinFiletimeUTC(ft uint64) string {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return fmt.Sprintf("0x%016X (unset)", ft)
	}
	sec := int64((ft - epochDiff) / 10000000)
	return time.Unix(sec, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

// parseWindowsLNK parses Windows Shell Link (.lnk) binary header, LinkTargetIDList, and LinkInfo.
func parseWindowsLNK(data []byte) []Field {
	if len(data) < 76 {
		return parseGenericHeader(data)
	}
	linkFlags := binary.LittleEndian.Uint32(data[20:24])
	fileAttrs := binary.LittleEndian.Uint32(data[24:28])
	cTime := binary.LittleEndian.Uint64(data[28:36])
	aTime := binary.LittleEndian.Uint64(data[36:44])
	wTime := binary.LittleEndian.Uint64(data[44:52])
	fileSz := binary.LittleEndian.Uint32(data[52:56])
	iconIdx := int32(binary.LittleEndian.Uint32(data[56:60]))
	showCmd := binary.LittleEndian.Uint32(data[60:64])

	var flagList []string
	if linkFlags&0x01 != 0 {
		flagList = append(flagList, "HasTargetIDList")
	}
	if linkFlags&0x02 != 0 {
		flagList = append(flagList, "HasLinkInfo")
	}
	if linkFlags&0x04 != 0 {
		flagList = append(flagList, "HasName")
	}
	if linkFlags&0x08 != 0 {
		flagList = append(flagList, "HasRelPath")
	}
	if linkFlags&0x10 != 0 {
		flagList = append(flagList, "HasWorkDir")
	}
	if linkFlags&0x20 != 0 {
		flagList = append(flagList, "HasArgs")
	}

	fields := []Field{
		{"SHELL_LINK_HEADER", "ShellLinkHeader[76]", 0, 76, strings.Join(flagList, "|"), 0xFFE5A93C, 0},
		{"HeaderSize", "uint32", 0, 4, "0x0000004C (76)", 0xFFE5A93C, 1},
		{"LinkCLSID", "bytes[16]", 4, 16, "{00021401-0000-0000-C000-000000000046}", 0xFF56B6C2, 1},
		{"LinkFlags", "uint32", 20, 4, fmt.Sprintf("0x%08X", linkFlags), 0xFF4A90E2, 1},
		{"FileAttributes", "uint32", 24, 4, fmt.Sprintf("0x%08X", fileAttrs), 0xFF4A90E2, 1},
		{"CreationTime", "uint64", 28, 8, formatWinFiletimeUTC(cTime), 0xFF98C379, 1},
		{"AccessTime", "uint64", 36, 8, formatWinFiletimeUTC(aTime), 0xFF98C379, 1},
		{"WriteTime", "uint64", 44, 8, formatWinFiletimeUTC(wTime), 0xFF98C379, 1},
		{"FileSize", "uint32", 52, 4, fmt.Sprintf("%d B", fileSz), 0xFF56B6C2, 1},
		{"IconIndex", "int32", 56, 4, fmt.Sprintf("%d", iconIdx), 0xFF56B6C2, 1},
		{"ShowCommand", "uint32", 60, 4, fmt.Sprintf("0x%X", showCmd), 0xFFD19A66, 1},
	}

	off := 76
	if (linkFlags&0x01) != 0 && off+2 <= len(data) {
		idListSz := int(binary.LittleEndian.Uint16(data[off : off+2]))
		if off+2+idListSz <= len(data) {
			fields = append(fields, Field{"LinkTargetIDList", "IDList", off, 2 + idListSz, fmt.Sprintf("%d B", idListSz), 0xFF4A90E2, 0})
			off += 2 + idListSz
		}
	}
	if (linkFlags&0x02) != 0 && off+28 <= len(data) {
		liSize := int(binary.LittleEndian.Uint32(data[off : off+4]))
		if liSize >= 28 && off+liSize <= len(data) {
			localPathOff := int(binary.LittleEndian.Uint32(data[off+16 : off+20]))
			localPath := ""
			if localPathOff >= 28 && off+localPathOff < off+liSize {
				end := bytes.IndexByte(data[off+localPathOff:off+liSize], 0)
				if end > 0 {
					localPath = string(data[off+localPathOff : off+localPathOff+end])
				}
			}
			fields = append(fields, Field{"LinkInfo", "LinkInfo", off, liSize, localPath, 0xFF98C379, 0})
		}
	}
	return fields
}

func decodeUTF16LEFixed(b []byte) string {
	n := len(b) &^ 1
	u16 := make([]uint16, 0, n/2)
	for i := 0; i < n; i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

// parseWindowsPrefetch parses uncompressed Windows Prefetch (SCCA) and Win10/11 compressed (MAM\x04) headers.
func parseWindowsPrefetch(data []byte) []Field {
	if len(data) >= 8 && bytes.Equal(data[0:4], []byte{'M', 'A', 'M', 0x04}) {
		uncompSz := binary.LittleEndian.Uint32(data[4:8])
		return []Field{
			{"PREFETCH_MAM_HEADER", "MAM_Header[8]", 0, 8, fmt.Sprintf("Win10/11 Compressed (%d B uncompressed)", uncompSz), 0xFFE5A93C, 0},
			{"Signature", "char[4]", 0, 4, "'MAM\\x04'", 0xFFE5A93C, 1},
			{"UncompressedSize", "uint32", 4, 4, fmt.Sprintf("%d B", uncompSz), 0xFF4A90E2, 1},
		}
	}
	if len(data) < 84 || !bytes.Equal(data[4:8], []byte("SCCA")) {
		return parseGenericHeader(data)
	}
	ver := binary.LittleEndian.Uint32(data[0:4])
	verName := fmt.Sprintf("v%d", ver)
	switch ver {
	case 17:
		verName = "WinXP/2003 (17)"
	case 23:
		verName = "Vista/Win7 (23)"
	case 26:
		verName = "Win8/8.1 (26)"
	case 30:
		verName = "Win10/11 (30)"
	}
	fileSz := binary.LittleEndian.Uint32(data[12:16])
	exeName := decodeUTF16LEFixed(data[16:76])
	pfHash := binary.LittleEndian.Uint32(data[76:80])

	fields := []Field{
		{"PREFETCH_HEADER", "Prefetch_Header[84]", 0, 84, fmt.Sprintf("%s — %s", verName, exeName), 0xFFE5A93C, 0},
		{"FormatVersion", "uint32", 0, 4, verName, 0xFF4A90E2, 1},
		{"Signature", "char[4]", 4, 4, "'SCCA'", 0xFFE5A93C, 1},
		{"FileSize", "uint32", 12, 4, fmt.Sprintf("%d B", fileSz), 0xFF56B6C2, 1},
		{"ExecutableName", "bytes[60]", 16, 60, exeName, 0xFF98C379, 1},
		{"PrefetchHash", "uint32", 76, 4, fmt.Sprintf("0x%08X", pfHash), 0xFFD19A66, 1},
	}
	if ver == 30 && len(data) >= 212 {
		runCount := binary.LittleEndian.Uint32(data[208:212])
		fields = append(fields, Field{"RunCount", "uint32", 208, 4, fmt.Sprintf("%d runs", runCount), 0xFF56B6C2, 1})
	} else if ver == 23 && len(data) >= 156 {
		runCount := binary.LittleEndian.Uint32(data[152:156])
		fields = append(fields, Field{"RunCount", "uint32", 152, 4, fmt.Sprintf("%d runs", runCount), 0xFF56B6C2, 1})
	}
	return fields
}

// parseMachO parses 32/64-bit Little/Big-Endian Mach-O headers & load commands, plus Universal FAT headers.
func parseMachO(data []byte) []Field {
	if len(data) < 28 {
		return parseGenericHeader(data)
	}
	beMagic := binary.BigEndian.Uint32(data[0:4])
	// Universal FAT binary (0xCAFEBABE): distinguish from Java class by reasonable nfat_arch (1..32)
	if beMagic == 0xCAFEBABE {
		nArch := binary.BigEndian.Uint32(data[4:8])
		if nArch >= 1 && nArch <= 32 && len(data) >= int(8+nArch*20) {
			fields := []Field{
				{"MACHO_FAT_HEADER", "fat_header[8]", 0, 8, fmt.Sprintf("Universal FAT (%d archs)", nArch), 0xFFE5A93C, 0},
				{"magic", "uint32_be", 0, 4, "0xCAFEBABE", 0xFFE5A93C, 1},
				{"nfat_arch", "uint32_be", 4, 4, fmt.Sprintf("%d", nArch), 0xFF4A90E2, 1},
			}
			for i := uint32(0); i < nArch; i++ {
				p := 8 + int(i)*20
				cpu := binary.BigEndian.Uint32(data[p : p+4])
				off := binary.BigEndian.Uint32(data[p+8 : p+12])
				sz := binary.BigEndian.Uint32(data[p+12 : p+16])
				fields = append(fields, Field{
					Name:     fmt.Sprintf("fat_arch[%d]", i),
					TypeName: "fat_arch[20]",
					Offset:   p,
					Size:     20,
					ValueStr: fmt.Sprintf("%s Off:0x%X (%d B)", machOCPUName(cpu), off, sz),
					Color:    0xFF56B6C2,
					Depth:    1,
				})
			}
			return fields
		}
		return parseGenericHeader(data)
	}

	var bo binary.ByteOrder = binary.LittleEndian
	is64 := false
	switch beMagic {
	case 0xFEEDFACE:
		bo = binary.BigEndian
	case 0xCEFAEDFE:
		bo = binary.LittleEndian
	case 0xFEEDFACF:
		bo = binary.BigEndian
		is64 = true
	case 0xCFFAEDFE:
		bo = binary.LittleEndian
		is64 = true
	default:
		return parseGenericHeader(data)
	}
	hdrSz := 28
	if is64 {
		hdrSz = 32
	}
	if len(data) < hdrSz {
		return parseGenericHeader(data)
	}
	sfx := ""
	if bo == binary.BigEndian {
		sfx = "_be"
	}

	cpuType := bo.Uint32(data[4:8])
	cpuSub := bo.Uint32(data[8:12])
	fileType := bo.Uint32(data[12:16])
	ncmds := bo.Uint32(data[16:20])
	sizeofcmds := bo.Uint32(data[20:24])
	flags := bo.Uint32(data[24:28])

	archBits := "32-bit"
	if is64 {
		archBits = "64-bit"
	}
	fields := []Field{
		{"MACHO_HEADER", fmt.Sprintf("mach_header[%d]", hdrSz), 0, hdrSz, fmt.Sprintf("%s %s (%s)", archBits, machOCPUName(cpuType), machOFileTypeName(fileType)), 0xFFE5A93C, 0},
		{"magic", "uint32" + sfx, 0, 4, fmt.Sprintf("0x%08X", bo.Uint32(data[0:4])), 0xFFE5A93C, 1},
		{"cputype", "uint32" + sfx, 4, 4, machOCPUName(cpuType), 0xFF4A90E2, 1},
		{"cpusubtype", "uint32" + sfx, 8, 4, fmt.Sprintf("0x%X", cpuSub), 0xFF56B6C2, 1},
		{"filetype", "uint32" + sfx, 12, 4, machOFileTypeName(fileType), 0xFF98C379, 1},
		{"ncmds", "uint32" + sfx, 16, 4, fmt.Sprintf("%d", ncmds), 0xFF56B6C2, 1},
		{"sizeofcmds", "uint32" + sfx, 20, 4, fmt.Sprintf("%d B", sizeofcmds), 0xFF56B6C2, 1},
		{"flags", "uint32" + sfx, 24, 4, fmt.Sprintf("0x%08X", flags), 0xFFD19A66, 1},
	}

	off := hdrSz
	maxCmds := int(ncmds)
	if maxCmds > 48 {
		maxCmds = 48
	}
	for i := 0; i < maxCmds && off+8 <= len(data); i++ {
		cmd := bo.Uint32(data[off : off+4])
		cmdSz := bo.Uint32(data[off+4 : off+8])
		if cmdSz < 8 || uint64(cmdSz) > uint64(len(data)-off) {
			break
		}
		extra := ""
		if (cmd == 0x19 || cmd == 0x01) && off+24 <= len(data) { // LC_SEGMENT_64 / LC_SEGMENT
			segName := strings.TrimRight(string(data[off+8:off+24]), "\x00")
			extra = " " + segName
		}
		fields = append(fields, Field{
			Name:     fmt.Sprintf("LC[%d] %s%s", i, machOLoadCmdName(cmd), extra),
			TypeName: "load_command",
			Offset:   off,
			Size:     int(cmdSz),
			ValueStr: fmt.Sprintf("cmd=0x%X (%d B)", cmd, cmdSz),
			Color:    0xFF4A90E2,
			Depth:    0,
		})
		off += int(cmdSz)
	}
	return fields
}

func machOCPUName(cpu uint32) string {
	switch cpu {
	case 0x01000007:
		return "x86_64"
	case 0x0100000C:
		return "ARM64"
	case 7:
		return "i386"
	case 12:
		return "ARM"
	default:
		return fmt.Sprintf("CPU_0x%X", cpu)
	}
}

func machOFileTypeName(ft uint32) string {
	switch ft {
	case 1:
		return "MH_OBJECT"
	case 2:
		return "MH_EXECUTE"
	case 6:
		return "MH_DYLIB"
	case 8:
		return "MH_BUNDLE"
	default:
		return fmt.Sprintf("TYPE_%d", ft)
	}
}

func machOLoadCmdName(cmd uint32) string {
	switch cmd {
	case 0x01:
		return "LC_SEGMENT"
	case 0x02:
		return "LC_SYMTAB"
	case 0x0B:
		return "LC_DYSYMTAB"
	case 0x0C:
		return "LC_LOAD_DYLIB"
	case 0x19:
		return "LC_SEGMENT_64"
	case 0x1D:
		return "LC_CODE_SIGNATURE"
	case 0x80000028:
		return "LC_MAIN"
	default:
		return fmt.Sprintf("LC_0x%X", cmd)
	}
}

// appendPEAuthenticodeFields decodes PE Data Directory #4 (IMAGE_DIRECTORY_ENTRY_SECURITY) WIN_CERTIFICATE / PKCS#7.
func appendPEAuthenticodeFields(fields []Field, data []byte, optOff, optSize int, is64 bool) []Field {
	ddBase := optOff + 96
	if is64 {
		ddBase = optOff + 112
	}
	secDirOff := ddBase + 4*8 // Directory index 4 = Security (raw file offset, NOT RVA)
	if secDirOff+8 > optOff+optSize || secDirOff+8 > len(data) {
		return fields
	}
	certFileOff := binary.LittleEndian.Uint32(data[secDirOff : secDirOff+4])
	certSize := binary.LittleEndian.Uint32(data[secDirOff+4 : secDirOff+8])
	if certFileOff == 0 || certSize < 8 {
		return fields
	}
	fields = append(fields, Field{
		Name:     "SECURITY_DIRECTORY (Authenticode)",
		TypeName: "IMAGE_DATA_DIRECTORY",
		Offset:   secDirOff,
		Size:     8,
		ValueStr: fmt.Sprintf("FileOff:0x%X (%d B)", certFileOff, certSize),
		Color:    0xFFE5A93C,
		Depth:    0,
	})
	if uint64(certFileOff) <= uint64(len(data)) && uint64(len(data))-uint64(certFileOff) >= 8 {
		co := int(certFileOff)
		dwLen := binary.LittleEndian.Uint32(data[co : co+4])
		wRev := binary.LittleEndian.Uint16(data[co+4 : co+6])
		wType := binary.LittleEndian.Uint16(data[co+6 : co+8])
		typeDesc := fmt.Sprintf("0x%04X", wType)
		if wType == 0x0002 {
			typeDesc = "WIN_CERT_TYPE_PKCS_SIGNED_DATA (PKCS#7)"
		}
		fields = append(fields,
			Field{"WIN_CERTIFICATE.dwLength", "uint32", co, 4, fmt.Sprintf("%d B", dwLen), 0xFF56B6C2, 1},
			Field{"WIN_CERTIFICATE.wRevision", "uint16", co + 4, 2, fmt.Sprintf("0x%04X", wRev), 0xFF56B6C2, 1},
			Field{"WIN_CERTIFICATE.wCertificateType", "uint16", co + 6, 2, typeDesc, 0xFF98C379, 1},
		)
		if co+8 < len(data) {
			pkcsLen := int(certSize) - 8
			if co+8+pkcsLen > len(data) {
				pkcsLen = len(data) - (co + 8)
			}
			asnTag := "raw blob"
			if pkcsLen > 0 && data[co+8] == 0x30 {
				asnTag = "ASN.1 SEQUENCE (DER PKCS#7)"
			}
			fields = append(fields, Field{
				Name:     "Authenticode_PKCS7_Blob",
				TypeName: "PKCS7_SignedData",
				Offset:   co + 8,
				Size:     pkcsLen,
				ValueStr: fmt.Sprintf("%s (%d B)", asnTag, pkcsLen),
				Color:    0xFFD19A66,
				Depth:    1,
			})
		}
	}
	return fields
}

// appendELFDynamicGotPltFields extends parseELF with Section Headers plus .dynamic, .plt, .got, .got.plt inspection.
func appendELFDynamicGotPltFields(fields []Field, data []byte, is64 bool, bo binary.ByteOrder) []Field {
	var shoff uint64
	var shentsize, shnum, shstrndx uint16
	if is64 {
		if len(data) < 64 {
			return fields
		}
		shoff = bo.Uint64(data[40:48])
		shentsize = bo.Uint16(data[58:60])
		shnum = bo.Uint16(data[60:62])
		shstrndx = bo.Uint16(data[62:64])
	} else {
		if len(data) < 52 {
			return fields
		}
		shoff = uint64(bo.Uint32(data[32:36]))
		shentsize = bo.Uint16(data[46:48])
		shnum = bo.Uint16(data[48:50])
		shstrndx = bo.Uint16(data[50:52])
	}
	minEnt := uint16(40)
	if is64 {
		minEnt = 64
	}
	if shoff == 0 || shnum == 0 || shnum > 128 || shentsize < minEnt || shoff >= uint64(len(data)) {
		return fields
	}

	type secEntry struct {
		nameIdx uint32
		name    string
		shType  uint32
		addr    uint64
		off     uint64
		sz      uint64
		link    uint32
		hdrOff  int
	}
	secs := make([]secEntry, 0, shnum)
	for i := uint16(0); i < shnum; i++ {
		p := shoff + uint64(i)*uint64(shentsize)
		if p+uint64(shentsize) > uint64(len(data)) {
			break
		}
		b := data[p : p+uint64(shentsize)]
		se := secEntry{
			nameIdx: bo.Uint32(b[0:4]),
			shType:  bo.Uint32(b[4:8]),
			hdrOff:  int(p),
		}
		if is64 {
			se.addr = bo.Uint64(b[16:24])
			se.off = bo.Uint64(b[24:32])
			se.sz = bo.Uint64(b[32:40])
			se.link = bo.Uint32(b[40:44])
		} else {
			se.addr = uint64(bo.Uint32(b[12:16]))
			se.off = uint64(bo.Uint32(b[16:20]))
			se.sz = uint64(bo.Uint32(b[20:24]))
			se.link = bo.Uint32(b[24:28])
		}
		secs = append(secs, se)
	}
	if int(shstrndx) < len(secs) {
		ss := secs[shstrndx]
		if ss.off < uint64(len(data)) && ss.sz <= uint64(len(data))-ss.off {
			strb := data[ss.off : ss.off+ss.sz]
			for i := range secs {
				ni := int(secs[i].nameIdx)
				if ni >= 0 && ni < len(strb) {
					end := bytes.IndexByte(strb[ni:], 0)
					if end < 0 {
						end = len(strb) - ni
					}
					if end > 64 {
						end = 64
					}
					secs[i].name = string(strb[ni : ni+end])
				}
			}
		}
	}

	for _, se := range secs {
		isSpecial := se.shType == 6 || se.name == ".dynamic" || se.name == ".plt" || se.name == ".plt.got" || se.name == ".got" || se.name == ".got.plt"
		if !isSpecial {
			continue
		}
		spanOff := int(se.off)
		spanSz := int(se.sz)
		if se.off >= uint64(len(data)) {
			spanOff = se.hdrOff
			spanSz = int(shentsize)
		} else if uint64(spanSz) > uint64(len(data))-se.off {
			spanSz = len(data) - int(se.off)
		}
		fields = append(fields, Field{
			Name:     fmt.Sprintf("ELF_SECTION %s", se.name),
			TypeName: "Elf_Shdr",
			Offset:   spanOff,
			Size:     spanSz,
			ValueStr: fmt.Sprintf("VA:0x%X Off:0x%X (%d B)", se.addr, se.off, se.sz),
			Color:    0xFF98C379,
			Depth:    0,
		})

		// Decode SHT_DYNAMIC (shType == 6) entries (DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_PLTGOT, etc.)
		if se.shType == 6 && se.off < uint64(len(data)) {
			var dynStr []byte
			if int(se.link) < len(secs) {
				ls := secs[se.link]
				if ls.off < uint64(len(data)) && ls.sz <= uint64(len(data))-ls.off {
					dynStr = data[ls.off : ls.off+ls.sz]
				}
			}
			entSz := 8
			if is64 {
				entSz = 16
			}
			end := int(se.off) + spanSz
			for p, cnt := int(se.off), 0; p+entSz <= end && cnt < 32; p, cnt = p+entSz, cnt+1 {
				var tag, val uint64
				if is64 {
					tag = bo.Uint64(data[p : p+8])
					val = bo.Uint64(data[p+8 : p+16])
				} else {
					tag = uint64(bo.Uint32(data[p : p+4]))
					val = uint64(bo.Uint32(data[p+4 : p+8]))
				}
				if tag == 0 { // DT_NULL
					break
				}
				tagName := elfDynTagName(tag)
				valStr := fmt.Sprintf("0x%X", val)
				if (tag == 1 || tag == 14 || tag == 15 || tag == 29) && val < uint64(len(dynStr)) {
					eIdx := bytes.IndexByte(dynStr[val:], 0)
					if eIdx > 0 {
						valStr = fmt.Sprintf("%q", string(dynStr[val:val+uint64(eIdx)]))
					}
				}
				fields = append(fields, Field{
					Name:     tagName,
					TypeName: "Elf_Dyn",
					Offset:   p,
					Size:     entSz,
					ValueStr: valStr,
					Color:    0xFF56B6C2,
					Depth:    1,
				})
			}
		}
	}
	return fields
}

func elfDynTagName(tag uint64) string {
	switch tag {
	case 1:
		return "DT_NEEDED"
	case 2:
		return "DT_PLTRELSZ"
	case 3:
		return "DT_PLTGOT"
	case 4:
		return "DT_HASH"
	case 5:
		return "DT_STRTAB"
	case 6:
		return "DT_SYMTAB"
	case 7:
		return "DT_RELA"
	case 12:
		return "DT_INIT"
	case 13:
		return "DT_FINI"
	case 14:
		return "DT_SONAME"
	case 15:
		return "DT_RPATH"
	case 23:
		return "DT_JMPREL"
	case 29:
		return "DT_RUNPATH"
	default:
		return fmt.Sprintf("DT_0x%X", tag)
	}
}

// parsePDF parses PDF header version, indirect object definitions, xref, trailer, and %%EOF markers.
func parsePDF(data []byte) []Field {
	if len(data) < 8 || !bytes.HasPrefix(data, []byte("%PDF-")) {
		return parseGenericHeader(data)
	}
	lineEnd := bytes.IndexAny(data, "\r\n")
	if lineEnd < 0 || lineEnd > 32 {
		lineEnd = 8
		if len(data) < lineEnd {
			lineEnd = len(data)
		}
	}
	hdrLine := strings.TrimSpace(string(data[:lineEnd]))
	ver := strings.TrimPrefix(hdrLine, "%PDF-")

	fields := []Field{
		{"PDF_DOCUMENT", "PDF " + ver, 0, len(data), fmt.Sprintf("PDF %s (%d B)", ver, len(data)), 0xFFE5A93C, 0},
		{"header", "char[]", 0, lineEnd, hdrLine, 0xFFE5A93C, 1},
	}

	// Cap scanning range to 2 MiB for UI responsiveness on huge files.
	scanLimit := len(data)
	if scanLimit > 2*1024*1024 {
		scanLimit = 2 * 1024 * 1024
	}
	scanBuf := data[:scanLimit]

	// Scan indirect objects ("<num> <gen> obj") up to 24 entries.
	objCount := 0
	pos := lineEnd
	for pos < len(scanBuf) && objCount < 24 {
		idx := bytes.Index(scanBuf[pos:], []byte(" obj"))
		if idx < 0 {
			break
		}
		mark := pos + idx
		// Verify delimiter after " obj"
		after := mark + 4
		if after < len(scanBuf) && scanBuf[after] != '\r' && scanBuf[after] != '\n' && scanBuf[after] != ' ' && scanBuf[after] != '<' && scanBuf[after] != '[' {
			pos = after
			continue
		}
		// Walk backward to line start (max 24 bytes) to confirm "<num> <gen>"
		start := mark
		for start > 0 && mark-start < 24 && scanBuf[start-1] != '\n' && scanBuf[start-1] != '\r' {
			start--
		}
		prefix := strings.TrimSpace(string(scanBuf[start:mark]))
		parts := strings.Fields(prefix)
		if len(parts) == 2 && isAllDigits(parts[0]) && isAllDigits(parts[1]) {
			endObjIdx := bytes.Index(scanBuf[after:], []byte("endobj"))
			objSz := (mark + 4) - start
			if endObjIdx >= 0 && endObjIdx < 256*1024 {
				objSz = (after + endObjIdx + 6) - start
			}
			if start+objSz > len(data) {
				objSz = len(data) - start
			}
			preview := ""
			bodyEnd := after + 96
			if bodyEnd > start+objSz {
				bodyEnd = start + objSz
			}
			if bodyEnd > after {
				snippet := strings.TrimSpace(string(scanBuf[after:bodyEnd]))
				snippet = strings.ReplaceAll(snippet, "\r", " ")
				snippet = strings.ReplaceAll(snippet, "\n", " ")
				if len(snippet) > 48 {
					snippet = snippet[:48] + "..."
				}
				preview = snippet
			}
			fields = append(fields, Field{
				Name:     fmt.Sprintf("obj %s %s", parts[0], parts[1]),
				TypeName: "PDF_Object",
				Offset:   start,
				Size:     objSz,
				ValueStr: preview,
				Color:    0xFF56B6C2,
				Depth:    1,
			})
			objCount++
			if endObjIdx >= 0 {
				pos = after + endObjIdx + 6
				continue
			}
		}
		pos = after
	}

	// Key structural markers (search tail window as well for large PDFs)
	tailStart := 0
	if len(data) > 256*1024 {
		tailStart = len(data) - 256*1024
	}
	tail := data[tailStart:]
	for _, kw := range []struct {
		name  string
		token []byte
		color uint32
	}{
		{"xref", []byte("xref"), 0xFF98C379},
		{"trailer", []byte("trailer"), 0xFFC678DD},
		{"startxref", []byte("startxref"), 0xFF4A90E2},
		{"%%EOF", []byte("%%EOF"), 0xFFE5A93C},
	} {
		if idx := bytes.LastIndex(tail, kw.token); idx >= 0 {
			absOff := tailStart + idx
			sz := len(kw.token)
			val := fmt.Sprintf("offset 0x%X", absOff)
			if kw.name == "startxref" {
				end := absOff + 32
				if end > len(data) {
					end = len(data)
				}
				lines := strings.Fields(string(data[absOff:end]))
				if len(lines) >= 2 && isAllDigits(lines[1]) {
					val = fmt.Sprintf("xref @ %s", lines[1])
				}
			}
			fields = append(fields, Field{
				Name:     kw.name,
				TypeName: "PDF_Marker",
				Offset:   absOff,
				Size:     sz,
				ValueStr: val,
				Color:    kw.color,
				Depth:    1,
			})
		}
	}
	return fields
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseMP4BMFF parses ISO Base Media File Format (MP4/MOV/M4A/HEIF) boxes/atoms recursively.
func parseMP4BMFF(data []byte) []Field {
	if len(data) < 16 || !bytes.Equal(data[4:8], []byte("ftyp")) {
		return parseGenericHeader(data)
	}
	fields := []Field{
		{"ISOBMFF_CONTAINER", "MP4/MOV", 0, len(data), fmt.Sprintf("ISO BMFF (%d B)", len(data)), 0xFFE5A93C, 0},
	}
	parseMP4Boxes(data, 0, len(data), 1, &fields)
	return fields
}

func isMP4ContainerBox(boxType string) bool {
	switch boxType {
	case "moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "udta", "moof", "traf":
		return true
	}
	return false
}

func parseMP4Boxes(data []byte, start, end, depth int, fields *[]Field) {
	if depth > 4 || start >= end {
		return
	}
	pos := start
	for pos+8 <= end && len(*fields) < 96 {
		sz32 := uint64(binary.BigEndian.Uint32(data[pos : pos+4]))
		boxType := string(data[pos+4 : pos+8])
		hdrLen := uint64(8)
		boxSz := sz32
		if sz32 == 1 {
			if pos+16 > end {
				break
			}
			boxSz = binary.BigEndian.Uint64(data[pos+8 : pos+16])
			hdrLen = 16
		} else if sz32 == 0 {
			boxSz = uint64(end - pos)
		}
		if boxSz < hdrLen {
			break
		}
		avail := uint64(end - pos)
		if boxSz > avail {
			boxSz = avail
		}

		color := uint32(0xFF56B6C2)
		if boxType == "ftyp" || boxType == "moov" {
			color = 0xFFE5A93C
		} else if boxType == "mdat" {
			color = 0xFF98C379
		} else if isMP4ContainerBox(boxType) {
			color = 0xFF4A90E2
		}

		valStr := fmt.Sprintf("size=%d B (hdr=%d)", boxSz, hdrLen)
		if boxType == "ftyp" && boxSz >= 16 {
			major := string(data[pos+8 : pos+12])
			minor := binary.BigEndian.Uint32(data[pos+12 : pos+16])
			valStr = fmt.Sprintf("brand='%s' minor=%d", major, minor)
		} else if boxType == "mvhd" && boxSz >= 28 {
			ver := data[pos+8]
			if ver == 0 && pos+28 <= end {
				ts := binary.BigEndian.Uint32(data[pos+20 : pos+24])
				dur := binary.BigEndian.Uint32(data[pos+24 : pos+28])
				valStr = fmt.Sprintf("v0 timescale=%d duration=%d", ts, dur)
			}
		}

		*fields = append(*fields, Field{
			Name:     fmt.Sprintf("box '%s'", boxType),
			TypeName: "BMFF_Box",
			Offset:   pos,
			Size:     int(boxSz),
			ValueStr: valStr,
			Color:    color,
			Depth:    depth,
		})

		if boxType == "ftyp" && boxSz >= 16 && len(*fields)+3 < 96 {
			major := string(data[pos+8 : pos+12])
			minor := binary.BigEndian.Uint32(data[pos+12 : pos+16])
			*fields = append(*fields,
				Field{"major_brand", "char[4]", pos + 8, 4, major, 0xFFE5A93C, depth + 1},
				Field{"minor_version", "uint32_be", pos + 12, 4, fmt.Sprintf("%d (0x%X)", minor, minor), 0xFF56B6C2, depth + 1},
			)
			if boxSz > 16 {
				var brands []string
				for bp := pos + 16; bp+4 <= pos+int(boxSz) && len(brands) < 8; bp += 4 {
					brands = append(brands, string(data[bp:bp+4]))
				}
				*fields = append(*fields, Field{
					Name:     "compatible_brands",
					TypeName: "char[4][]",
					Offset:   pos + 16,
					Size:     int(boxSz) - 16,
					ValueStr: strings.Join(brands, ", "),
					Color:    0xFF98C379,
					Depth:    depth + 1,
				})
			}
		} else if isMP4ContainerBox(boxType) && boxSz > hdrLen {
			parseMP4Boxes(data, pos+int(hdrLen), pos+int(boxSz), depth+1, fields)
		}

		pos += int(boxSz)
	}
}

// parseAndroidDEX parses the 112-byte Android Dalvik Executable (DEX) header and string_ids preview.
func parseAndroidDEX(data []byte) []Field {
	if len(data) < 112 || !bytes.HasPrefix(data, []byte("dex\n")) || data[7] != 0x00 {
		return parseGenericHeader(data)
	}
	ver := string(data[4:7])
	endianRaw := binary.LittleEndian.Uint32(data[40:44])
	var bo binary.ByteOrder = binary.LittleEndian
	endianLabel := "ENDIAN_CONSTANT (LE)"
	if endianRaw == 0x78563412 {
		bo = binary.BigEndian
		endianLabel = "REVERSE_ENDIAN_CONSTANT (BE)"
	}

	checksum := bo.Uint32(data[8:12])
	fileSize := bo.Uint32(data[32:36])
	hdrSize := bo.Uint32(data[36:40])
	linkSize := bo.Uint32(data[44:48])
	linkOff := bo.Uint32(data[48:52])
	mapOff := bo.Uint32(data[52:56])
	strIdsSz := bo.Uint32(data[56:60])
	strIdsOff := bo.Uint32(data[60:64])
	typeIdsSz := bo.Uint32(data[64:68])
	typeIdsOff := bo.Uint32(data[68:72])
	protoIdsSz := bo.Uint32(data[72:76])
	protoIdsOff := bo.Uint32(data[76:80])
	fieldIdsSz := bo.Uint32(data[80:84])
	fieldIdsOff := bo.Uint32(data[84:88])
	methodIdsSz := bo.Uint32(data[88:92])
	methodIdsOff := bo.Uint32(data[92:96])
	classDefsSz := bo.Uint32(data[96:100])
	classDefsOff := bo.Uint32(data[100:104])
	dataSize := bo.Uint32(data[104:108])
	dataOff := bo.Uint32(data[108:112])

	fields := []Field{
		{"DEX_HEADER", "header_item[112]", 0, 112, fmt.Sprintf("DEX v%s (classes=%d, methods=%d)", ver, classDefsSz, methodIdsSz), 0xFFE5A93C, 0},
		{"magic", "uint8[8]", 0, 8, fmt.Sprintf("dex\\n%s\\0", ver), 0xFFE5A93C, 1},
		{"checksum", "uint32 (Adler32)", 8, 4, fmt.Sprintf("0x%08X", checksum), 0xFF98C379, 1},
		{"signature", "uint8[20] (SHA-1)", 12, 20, fmt.Sprintf("%X", data[12:32]), 0xFFC678DD, 1},
		{"file_size", "uint32", 32, 4, fmt.Sprintf("%d B (0x%X)", fileSize, fileSize), 0xFF4A90E2, 1},
		{"header_size", "uint32", 36, 4, fmt.Sprintf("%d (0x%X)", hdrSize, hdrSize), 0xFF4A90E2, 1},
		{"endian_tag", "uint32", 40, 4, fmt.Sprintf("0x%08X %s", endianRaw, endianLabel), 0xFF56B6C2, 1},
		{"link_section", "uint32[2]", 44, 8, fmt.Sprintf("size=%d off=0x%X", linkSize, linkOff), 0xFF56B6C2, 1},
		{"map_off", "uint32", 52, 4, fmt.Sprintf("0x%08X", mapOff), 0xFF4A90E2, 1},
		{"string_ids", "uint32[2]", 56, 8, fmt.Sprintf("count=%d @ 0x%X", strIdsSz, strIdsOff), 0xFF98C379, 1},
		{"type_ids", "uint32[2]", 64, 8, fmt.Sprintf("count=%d @ 0x%X", typeIdsSz, typeIdsOff), 0xFF98C379, 1},
		{"proto_ids", "uint32[2]", 72, 8, fmt.Sprintf("count=%d @ 0x%X", protoIdsSz, protoIdsOff), 0xFF56B6C2, 1},
		{"field_ids", "uint32[2]", 80, 8, fmt.Sprintf("count=%d @ 0x%X", fieldIdsSz, fieldIdsOff), 0xFF56B6C2, 1},
		{"method_ids", "uint32[2]", 88, 8, fmt.Sprintf("count=%d @ 0x%X", methodIdsSz, methodIdsOff), 0xFF4A90E2, 1},
		{"class_defs", "uint32[2]", 96, 8, fmt.Sprintf("count=%d @ 0x%X", classDefsSz, classDefsOff), 0xFFE5A93C, 1},
		{"data_section", "uint32[2]", 104, 8, fmt.Sprintf("size=%d @ 0x%X", dataSize, dataOff), 0xFF56B6C2, 1},
	}

	// Preview up to 8 string_id_items if string table lies within buffer
	if strIdsSz > 0 && uint64(strIdsOff)+4 <= uint64(len(data)) {
		maxPreview := int(strIdsSz)
		if maxPreview > 8 {
			maxPreview = 8
		}
		for i := 0; i < maxPreview; i++ {
			idOff := int(strIdsOff) + i*4
			if idOff+4 > len(data) {
				break
			}
			strDataOff := int(bo.Uint32(data[idOff : idOff+4]))
			valStr := fmt.Sprintf("data @ 0x%X", strDataOff)
			if strDataOff > 0 && strDataOff < len(data) {
				// Skip ULEB128 utf16_size
				p := strDataOff
				for p < len(data) && p-strDataOff < 5 {
					b := data[p]
					p++
					if b&0x80 == 0 {
						break
					}
				}
				if p < len(data) {
					nul := bytes.IndexByte(data[p:], 0)
					if nul < 0 || nul > 64 {
						nul = 64
						if p+nul > len(data) {
							nul = len(data) - p
						}
					}
					valStr = fmt.Sprintf("%q (@0x%X)", string(data[p:p+nul]), strDataOff)
				}
			}
			fields = append(fields, Field{
				Name:     fmt.Sprintf("string_id[%d]", i),
				TypeName: "string_id_item",
				Offset:   idOff,
				Size:     4,
				ValueStr: valStr,
				Color:    0xFF98C379,
				Depth:    1,
			})
		}
	}
	return fields
}
