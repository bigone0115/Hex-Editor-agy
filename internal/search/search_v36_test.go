package search

import (
	"bytes"
	"testing"
)

func TestExtractStringsReaderBeyond4MBAndUTF16BE(t *testing.T) {
	// Place strings past the old 4 MiB cap (at 5 MiB) in ASCII, UTF-16LE, and UTF-16BE
	const size = 5*1024*1024 + 4096
	data := make([]byte, size)

	offASCII := 5 * 1024 * 1024
	copy(data[offASCII:], []byte("FORENSIC_TAIL_ASCII_MARKER"))

	offLE := offASCII + 128
	leText := "WIDE_LE_MARKER"
	for i := 0; i < len(leText); i++ {
		data[offLE+i*2] = leText[i]
		data[offLE+i*2+1] = 0
	}

	offBE := offASCII + 256
	beText := "WIDE_BE_MARKER"
	for i := 0; i < len(beText); i++ {
		data[offBE+i*2] = 0
		data[offBE+i*2+1] = beText[i]
	}

	got := ExtractStringsReader(bytes.NewReader(data), len(data), 6, 100)
	if len(got) != 3 {
		t.Fatalf("expected exactly 3 strings (no UTF-16LE/BE ghost duplicates), got %d: %+v", len(got), got)
	}
	if got[0].Offset != offASCII || got[0].Encoding != "ASCII" || got[0].Text != "FORENSIC_TAIL_ASCII_MARKER" {
		t.Errorf("got[0] mismatch: %+v", got[0])
	}
	if got[1].Offset != offLE || got[1].Encoding != "UTF-16LE" || got[1].Text != leText {
		t.Errorf("got[1] mismatch: %+v", got[1])
	}
	if got[2].Offset != offBE || got[2].Encoding != "UTF-16BE" || got[2].Text != beText {
		t.Errorf("got[2] mismatch: %+v", got[2])
	}
}
