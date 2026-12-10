package templates

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestCHeaderAutoConversionAndEvaluation(t *testing.T) {
	cHeader := `
#pragma once
#define TAG_LEN 4

typedef struct _PACKET_HDR {
	char tag[TAG_LEN];
	uint16_t version;
	DWORD flags;
	uint8_t payload[2];
} PACKET_HDR;
`
	if !IsCHeaderSource(cHeader) {
		t.Fatalf("expected C header source to be detected")
	}
	rootName, hexpat, err := ConvertCHeaderToHexpat(cHeader)
	if err != nil {
		t.Fatalf("ConvertCHeaderToHexpat failed: %v", err)
	}
	if rootName != "PACKET_HDR" {
		t.Fatalf("expected rootName PACKET_HDR, got %q", rootName)
	}
	if !strings.Contains(hexpat, "struct PACKET_HDR") || !strings.Contains(hexpat, "u16 version;") || !strings.Contains(hexpat, "u32 flags;") {
		t.Fatalf("unexpected converted hexpat:\n%s", hexpat)
	}

	sample := []byte{'A', 'G', 'Y', '1', 0x02, 0x00, 0x78, 0x56, 0x34, 0x12, 0xAA, 0xBB}
	title, fields, err := ParseTemplateAuto([]byte(cHeader), sample)
	if err != nil {
		t.Fatalf("ParseTemplateAuto on C header failed: %v", err)
	}
	if title == "" {
		t.Fatalf("expected non-empty template title for C header")
	}
	var sawVersion, sawFlags bool
	for _, f := range fields {
		if f.Name == "version" && f.Offset == 4 && f.Size == 2 {
			sawVersion = true
		}
		if f.Name == "flags" && f.Offset == 6 && f.Size == 4 && strings.Contains(strings.ToUpper(f.ValueStr), "12345678") {
			sawFlags = true
		}
	}
	if !sawVersion || !sawFlags {
		t.Fatalf("expected version & flags parsed from C header struct, got fields: %+v", fields)
	}
}

func TestBuiltinPresetPDF(t *testing.T) {
	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n40\n%%EOF\n")
	fields := ParseBuffer(pdf)
	if len(fields) < 5 || fields[0].Name != "PDF_DOCUMENT" {
		t.Fatalf("expected PDF_DOCUMENT fields, got %+v", fields)
	}
	var sawObj, sawEOF bool
	for _, f := range fields {
		if f.Name == "obj 1 0" {
			sawObj = true
		}
		if f.Name == "%%EOF" {
			sawEOF = true
		}
	}
	if !sawObj || !sawEOF {
		t.Fatalf("expected PDF obj 1 0 and %%EOF fields, got %+v", fields)
	}
}

func TestBuiltinPresetMP4BMFF(t *testing.T) {
	// Construct minimal ftyp (20B) + moov (36B containing mvhd 28B) + mdat (12B)
	buf := make([]byte, 0, 68)
	// ftyp box: size=20, type="ftyp", major="isom", minor=512, compat="mp41"
	ftyp := make([]byte, 20)
	binary.BigEndian.PutUint32(ftyp[0:4], 20)
	copy(ftyp[4:8], "ftyp")
	copy(ftyp[8:12], "isom")
	binary.BigEndian.PutUint32(ftyp[12:16], 512)
	copy(ftyp[16:20], "mp41")
	buf = append(buf, ftyp...)

	// moov box (36B) containing mvhd (28B)
	moov := make([]byte, 36)
	binary.BigEndian.PutUint32(moov[0:4], 36)
	copy(moov[4:8], "moov")
	binary.BigEndian.PutUint32(moov[8:12], 28)
	copy(moov[12:16], "mvhd")
	binary.BigEndian.PutUint32(moov[28:32], 1000) // timescale
	binary.BigEndian.PutUint32(moov[32:36], 5000) // duration
	buf = append(buf, moov...)

	// mdat box (12B)
	mdat := make([]byte, 12)
	binary.BigEndian.PutUint32(mdat[0:4], 12)
	copy(mdat[4:8], "mdat")
	buf = append(buf, mdat...)

	fields := ParseBuffer(buf)
	if len(fields) == 0 || fields[0].Name != "ISOBMFF_CONTAINER" {
		t.Fatalf("expected ISOBMFF_CONTAINER, got %+v", fields)
	}
	var sawFtyp, sawMvhd, sawMdat bool
	for _, f := range fields {
		switch f.Name {
		case "box 'ftyp'":
			sawFtyp = true
		case "box 'mvhd'":
			sawMvhd = true
		case "box 'mdat'":
			sawMdat = true
		}
	}
	if !sawFtyp || !sawMvhd || !sawMdat {
		t.Fatalf("expected ftyp, nested mvhd, and mdat boxes, got %+v", fields)
	}
}

func TestBuiltinPresetAndroidDEX(t *testing.T) {
	dex := make([]byte, 144)
	copy(dex[0:8], []byte{'d', 'e', 'x', '\n', '0', '3', '5', 0x00})
	binary.LittleEndian.PutUint32(dex[8:12], 0xAABBCCDD)
	binary.LittleEndian.PutUint32(dex[32:36], uint32(len(dex)))
	binary.LittleEndian.PutUint32(dex[36:40], 112)
	binary.LittleEndian.PutUint32(dex[40:44], 0x12345678)
	binary.LittleEndian.PutUint32(dex[56:60], 1)   // string_ids_size
	binary.LittleEndian.PutUint32(dex[60:64], 112) // string_ids_off
	binary.LittleEndian.PutUint32(dex[96:100], 2)  // class_defs_size
	// string_id[0] -> 120
	binary.LittleEndian.PutUint32(dex[112:116], 120)
	// string_data at 120: ULEB128 len=5 + "hello\0"
	dex[120] = 5
	copy(dex[121:], []byte("hello\x00"))

	fields := ParseBuffer(dex)
	if len(fields) < 10 || fields[0].Name != "DEX_HEADER" {
		t.Fatalf("expected DEX_HEADER, got %+v", fields)
	}
	var sawStrPreview bool
	for _, f := range fields {
		if f.Name == "string_id[0]" && strings.Contains(f.ValueStr, `"hello"`) {
			sawStrPreview = true
		}
	}
	if !sawStrPreview {
		t.Fatalf("expected DEX string_id[0] preview with 'hello', got %+v", fields)
	}
}
