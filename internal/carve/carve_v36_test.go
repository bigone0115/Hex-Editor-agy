package carve

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestCarvePDFSQLiteGIFAndEVTX(t *testing.T) {
	blob := make([]byte, 96*1024)

	// 1. PDF @ 0x100 (length 42)
	pdfPayload := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n%%EOF\n")
	copy(blob[0x100:], pdfPayload)

	// 2. GIF89a @ 0x400 with ';' (0x3B) inside LZW sub-block to verify block-walk accuracy!
	gifBuf := []byte{
		'G', 'I', 'F', '8', '9', 'a',
		0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // 1x1, no GCT (13B)
		0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // Image Descriptor (10B)
		0x02,                   // LZW min code size
		0x03, 0x3B, 0x44, 0x01, // Sub-block of 3 bytes containing 0x3B (must NOT terminate early!)
		0x00, // Sub-block terminator
		0x3B, // Real GIF Trailer
	}
	copy(blob[0x400:], gifBuf)

	// 3. SQLite3 @ 0x1000 (page_size=512, page_count=2 -> 1024 bytes)
	sqOff := 0x1000
	copy(blob[sqOff:], []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(blob[sqOff+16:sqOff+18], 512)
	blob[sqOff+21], blob[sqOff+22], blob[sqOff+23] = 64, 32, 32
	binary.BigEndian.PutUint32(blob[sqOff+28:sqOff+32], 2)

	// 4. EVTX @ 0x2000 (header=4096 + 1 chunk * 65536 = 69632 bytes)
	evOff := 0x2000
	copy(blob[evOff:], []byte("ElfFile\x00"))
	binary.LittleEndian.PutUint16(blob[evOff+38:evOff+40], 3)
	binary.LittleEndian.PutUint16(blob[evOff+40:evOff+42], 4096)
	binary.LittleEndian.PutUint16(blob[evOff+42:evOff+44], 1)

	r := bytes.NewReader(blob)
	rep := Scan(r, int64(len(blob)), DefaultOptions())
	flat := FlattenResults(rep.Results)

	byFmt := make(map[string]Result)
	for _, it := range flat {
		byFmt[it.Format] = it
	}

	if it, ok := byFmt["PDF"]; !ok || !it.LengthConfirmed || it.Length != int64(len(pdfPayload)) {
		t.Fatalf("PDF carve mismatch: %+v", it)
	}
	if it, ok := byFmt["GIF"]; !ok || !it.LengthConfirmed || it.Length != int64(len(gifBuf)) {
		t.Fatalf("GIF carve mismatch (got len=%d, want %d): %+v", it.Length, len(gifBuf), it)
	}
	if it, ok := byFmt["SQLITE3"]; !ok || !it.LengthConfirmed || it.Length != 1024 {
		t.Fatalf("SQLITE3 carve mismatch: %+v", it)
	}
	if it, ok := byFmt["EVTX"]; !ok || !it.LengthConfirmed || it.Length != 69632 {
		t.Fatalf("EVTX carve mismatch: %+v", it)
	}
}
