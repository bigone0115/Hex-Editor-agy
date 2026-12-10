package templates

import (
	"encoding/binary"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
)

func hasFieldNamed(fields []Field, substr string) bool {
	for _, f := range fields {
		if strings.Contains(f.Name, substr) {
			return true
		}
	}
	return false
}

func TestTrackB5AdditionalFormatParsers(t *testing.T) {
	// 1. PCAP (LE) with 1 packet record
	pcap := make([]byte, 24+16+12)
	copy(pcap[0:4], []byte{0xD4, 0xC3, 0xB2, 0xA1})
	binary.LittleEndian.PutUint16(pcap[4:6], 2)
	binary.LittleEndian.PutUint16(pcap[6:8], 4)
	binary.LittleEndian.PutUint32(pcap[16:20], 65535)
	binary.LittleEndian.PutUint32(pcap[20:24], 1) // Ethernet
	binary.LittleEndian.PutUint32(pcap[24:28], 1700000000)
	binary.LittleEndian.PutUint32(pcap[32:36], 12)
	binary.LittleEndian.PutUint32(pcap[36:40], 12)
	if fs := ParseBuffer(pcap); !hasFieldNamed(fs, "PCAP_GLOBAL_HEADER") || !hasFieldNamed(fs, "PACKET[0]") {
		t.Fatalf("PCAP parser failed: %+v", fs)
	}

	// 2. PCAPNG (SHB + IDB)
	pcapng := make([]byte, 28+20)
	binary.LittleEndian.PutUint32(pcapng[0:4], 0x0A0D0D0A)
	binary.LittleEndian.PutUint32(pcapng[4:8], 28)
	binary.LittleEndian.PutUint32(pcapng[8:12], 0x1A2B3C4D)
	binary.LittleEndian.PutUint16(pcapng[12:14], 1)
	binary.LittleEndian.PutUint32(pcapng[24:28], 28)
	binary.LittleEndian.PutUint32(pcapng[28:32], 0x00000001) // IDB
	binary.LittleEndian.PutUint32(pcapng[32:36], 20)
	if fs := ParseBuffer(pcapng); !hasFieldNamed(fs, "PCAPNG_SHB") || !hasFieldNamed(fs, "IDB") {
		t.Fatalf("PCAPNG parser failed: %+v", fs)
	}

	// 3. Windows LNK
	lnk := make([]byte, 96)
	copy(lnk[0:20], []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46})
	binary.LittleEndian.PutUint32(lnk[20:24], 0x00000001) // HasTargetIDList
	binary.LittleEndian.PutUint32(lnk[52:56], 4096)
	binary.LittleEndian.PutUint16(lnk[76:78], 8) // IDList size
	if fs := ParseBuffer(lnk); !hasFieldNamed(fs, "SHELL_LINK_HEADER") || !hasFieldNamed(fs, "LinkTargetIDList") {
		t.Fatalf("LNK parser failed: %+v", fs)
	}

	// 4. Windows Prefetch (SCCA uncompressed + MAM compressed)
	pf := make([]byte, 220)
	binary.LittleEndian.PutUint32(pf[0:4], 30)
	copy(pf[4:8], "SCCA")
	binary.LittleEndian.PutUint32(pf[12:16], 220)
	for i, ch := range "CMD.EXE" {
		binary.LittleEndian.PutUint16(pf[16+i*2:], uint16(ch))
	}
	binary.LittleEndian.PutUint32(pf[208:212], 7)
	if fs := ParseBuffer(pf); !hasFieldNamed(fs, "PREFETCH_HEADER") || !hasFieldNamed(fs, "RunCount") {
		t.Fatalf("Prefetch SCCA parser failed: %+v", fs)
	}
	mam := []byte{'M', 'A', 'M', 0x04, 0x00, 0x10, 0x00, 0x00, 0xAA, 0xBB}
	if fs := ParseBuffer(mam); !hasFieldNamed(fs, "PREFETCH_MAM_HEADER") {
		t.Fatalf("Prefetch MAM parser failed: %+v", fs)
	}

	// 5. Mach-O 64-bit LE with LC_SEGMENT_64
	macho := make([]byte, 32+72)
	binary.LittleEndian.PutUint32(macho[0:4], 0xFEEDFACF) // CF FA ED FE in bytes
	binary.LittleEndian.PutUint32(macho[4:8], 0x0100000C) // ARM64
	binary.LittleEndian.PutUint32(macho[12:16], 2)        // MH_EXECUTE
	binary.LittleEndian.PutUint32(macho[16:20], 1)        // ncmds = 1
	binary.LittleEndian.PutUint32(macho[20:24], 72)
	binary.LittleEndian.PutUint32(macho[32:36], 0x19) // LC_SEGMENT_64
	binary.LittleEndian.PutUint32(macho[36:40], 72)
	copy(macho[40:56], "__TEXT")
	if fs := ParseBuffer(macho); !hasFieldNamed(fs, "MACHO_HEADER") || !hasFieldNamed(fs, "LC_SEGMENT_64 __TEXT") {
		t.Fatalf("Mach-O parser failed: %+v", fs)
	}

	// 6. PE Authenticode (Security Directory + WIN_CERTIFICATE)
	pe := make([]byte, 0x300)
	copy(pe[0:2], "MZ")
	binary.LittleEndian.PutUint32(pe[60:64], 0x80)
	copy(pe[0x80:0x84], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[0x84:0x86], 0x8664)
	binary.LittleEndian.PutUint16(pe[0x94:0x96], 0xF0)
	opt := 0x98
	binary.LittleEndian.PutUint16(pe[opt:opt+2], 0x20B)
	secDir := opt + 112 + 4*8
	binary.LittleEndian.PutUint32(pe[secDir:secDir+4], 0x200) // FileOff of WIN_CERTIFICATE
	binary.LittleEndian.PutUint32(pe[secDir+4:secDir+8], 32)
	binary.LittleEndian.PutUint32(pe[0x200:0x204], 32)
	binary.LittleEndian.PutUint16(pe[0x204:0x206], 0x0200)
	binary.LittleEndian.PutUint16(pe[0x206:0x208], 0x0002) // PKCS#7
	pe[0x208] = 0x30                                       // ASN.1 SEQUENCE
	if fs := ParseBuffer(pe); !hasFieldNamed(fs, "SECURITY_DIRECTORY") || !hasFieldNamed(fs, "Authenticode_PKCS7_Blob") {
		t.Fatalf("PE Authenticode parser failed: %+v", fs)
	}

	// 7. ELF64 .dynamic + .got.plt + DT_NEEDED
	elf := make([]byte, 0x400)
	copy(elf[0:4], []byte{0x7F, 'E', 'L', 'F'})
	elf[4] = 2 // 64-bit
	elf[5] = 1 // LE
	binary.LittleEndian.PutUint64(elf[40:48], 0x200) // e_shoff
	binary.LittleEndian.PutUint16(elf[58:60], 64)
	binary.LittleEndian.PutUint16(elf[60:62], 5)
	binary.LittleEndian.PutUint16(elf[62:64], 4) // shstrndx = 4

	copy(elf[0x180:], "\x00.dynamic\x00.dynstr\x00.got.plt\x00.shstrtab\x00")
	copy(elf[0x140:], "\x00libc.so.6\x00")
	// .dynamic at 0x100: DT_NEEDED (tag=1, val=1 -> "libc.so.6"), DT_NULL
	binary.LittleEndian.PutUint64(elf[0x100:0x108], 1)
	binary.LittleEndian.PutUint64(elf[0x108:0x110], 1)
	writeSh := func(i int, nIdx, typ uint32, off, sz uint64, link uint32) {
		p := 0x200 + i*64
		binary.LittleEndian.PutUint32(elf[p:p+4], nIdx)
		binary.LittleEndian.PutUint32(elf[p+4:p+8], typ)
		binary.LittleEndian.PutUint64(elf[p+24:p+32], off)
		binary.LittleEndian.PutUint64(elf[p+32:p+40], sz)
		binary.LittleEndian.PutUint32(elf[p+40:p+44], link)
	}
	writeSh(1, 1, 6, 0x100, 32, 2)  // .dynamic -> link 2 (.dynstr)
	writeSh(2, 10, 3, 0x140, 16, 0) // .dynstr
	writeSh(3, 18, 1, 0x160, 16, 0) // .got.plt
	writeSh(4, 27, 3, 0x180, 40, 0) // .shstrtab
	if fs := ParseBuffer(elf); !hasFieldNamed(fs, ".dynamic") || !hasFieldNamed(fs, "DT_NEEDED") || !hasFieldNamed(fs, ".got.plt") {
		t.Fatalf("ELF .dynamic/.got.plt parser failed: %+v", fs)
	}
}

func TestTrackB5TemplateCustomCRCDeclarationJSONAndHexpat(t *testing.T) {
	// Test JSON custom CRC-16/XMODEM + hexpat custom CRC-8/SMBUS declarations
	raw := make([]byte, 12)
	copy(raw[0:9], "123456789")
	buf := buffer.New(raw, "")

	jsonTpl := []byte(`{
		"name": "CUSTOM_CRC_JSON",
		"endian": "be",
		"fields": [
			{"name": "payload", "type": "ascii", "offset": 0, "length": 9},
			{"name": "xmodem_crc", "type": "uint16", "offset": 9},
			{"name": "smbus_crc", "type": "uint8", "offset": 11}
		],
		"checksums": [
			{"field": "xmodem_crc", "algorithm": "crc-custom", "start": 0, "length": 9, "poly": "0x1021", "init": 0, "xorout": 0, "refin": false, "refout": false}
		]
	}`)
	_, _, specsJ, err := ParseTemplateAutoWithChecksums(jsonTpl, raw, int64(len(raw)))
	if err != nil || len(specsJ) != 1 {
		t.Fatalf("JSON custom CRC parse failed: specs=%d err=%v", len(specsJ), err)
	}
	entriesJ := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specsJ)
	if len(entriesJ) != 1 || !entriesJ[0].CanRepair || entriesJ[0].ExpectedHex != "0x31C3" {
		t.Fatalf("unexpected JSON custom CRC-16/XMODEM evaluation: %+v", entriesJ)
	}

	hexpat := `
		name "CUSTOM_CRC_HEXPAT";
		endian be;
		char[9] payload;
		u16 xmodem_crc;
		u8 smbus_crc;
		checksum(smbus_crc, "crc-custom", start=0, length=9, poly=0x07, init=0, xorout=0, refin=false, refout=false);
	`
	_, _, specsH, err := ParseTemplateAutoWithChecksums([]byte(hexpat), raw, int64(len(raw)))
	if err != nil || len(specsH) != 1 {
		t.Fatalf("hexpat custom CRC parse failed: specs=%d err=%v", len(specsH), err)
	}
	entriesH := checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specsH)
	if len(entriesH) != 1 || !entriesH[0].CanRepair || entriesH[0].ExpectedHex != "0xF4" {
		t.Fatalf("unexpected hexpat custom CRC-8/SMBUS evaluation: %+v", entriesH)
	}
}
