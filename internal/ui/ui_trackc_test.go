package ui

import (
	"bytes"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/templates"
)

func TestTrackC2MultiEncodingRowDecoder(t *testing.T) {
	// 1. UTF-8 Korean ("한글A") -> '한' (3B) + '글' (3B) + 'A' (1B)
	utf8Row := []byte("한글A\x00")
	cells := decodeRowTextCells(utf8Row, "UTF-8")
	if len(cells) != len(utf8Row) {
		t.Fatalf("cell count mismatch: got %d want %d", len(cells), len(utf8Row))
	}
	if cells[0].glyph != "한" || cells[1].glyph != "" || cells[2].glyph != "" || cells[3].glyph != "글" || cells[6].glyph != "A" || cells[7].printable {
		t.Fatalf("unexpected UTF-8 decoded cells: %+v", cells)
	}

	// 2. UTF-16LE Korean + ASCII ("한A": 0xD55C -> 5C D5, 'A' -> 41 00)
	u16Row := []byte{0x5C, 0xD5, 0x41, 0x00}
	u16Cells := decodeRowTextCells(u16Row, "UTF-16LE")
	if u16Cells[0].glyph != "한" || u16Cells[1].glyph != "" || u16Cells[2].glyph != "A" || u16Cells[3].glyph != "" {
		t.Fatalf("unexpected UTF-16LE decoded cells: %+v", u16Cells)
	}

	// 3. EBCDIC CP037 ("HELLO": C8 C5 D3 D3 D6)
	ebcdicRow := []byte{0xC8, 0xC5, 0xD3, 0xD3, 0xD6}
	ebCells := decodeRowTextCells(ebcdicRow, "EBCDIC")
	got := ebCells[0].glyph + ebCells[1].glyph + ebCells[2].glyph + ebCells[3].glyph + ebCells[4].glyph
	if got != "HELLO" {
		t.Fatalf("EBCDIC CP037 mismatch: got %q want \"HELLO\"", got)
	}

	// 4. LATIN-1 (0xE9 = 'é')
	latCells := decodeRowTextCells([]byte{0xE9, 0x01}, "LATIN-1")
	if latCells[0].glyph != "é" || !latCells[0].printable || latCells[1].printable {
		t.Fatalf("LATIN-1 mismatch: %+v", latCells)
	}

	// 5. Encoding cycling wraps cleanly
	cur := "ASCII"
	for i := 0; i < 5; i++ {
		cur = NextTextEncoding(cur)
	}
	if cur != "ASCII" {
		t.Fatalf("expected 5-step cycle back to ASCII, got %q", cur)
	}
}

func TestTrackC7DiffNavigationAndHunkMerge(t *testing.T) {
	left := buffer.New([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}, "")
	right := buffer.New([]byte{0x00, 0xAA, 0xBB, 0x33, 0x44, 0xCC, 0x66, 0x77}, "")
	hc := NewHexCanvas(left)
	ps := NewPanelsState()

	ps.runDiffComparison(hc, right)
	if len(ps.DiffEntries) != 2 {
		t.Fatalf("expected 2 diff hunks, got %d (%+v)", len(ps.DiffEntries), ps.DiffEntries)
	}
	if ps.DiffStats.MatchingBytes != 5 || ps.DiffStats.DifferentBytes != 3 {
		t.Fatalf("unexpected DiffStats: %+v", ps.DiffStats)
	}

	// F7 navigation wraps cleanly across hunks
	msg1 := ps.NavigateDiffEntry(hc, 1) // 0 -> 1
	if ps.selectedDiff != 1 || hc.CursorOffset != 5 || !strings.Contains(msg1, "[2/2]") {
		t.Fatalf("F7 next mismatch: sel=%d cursor=%d msg=%q", ps.selectedDiff, hc.CursorOffset, msg1)
	}
	msg2 := ps.NavigateDiffEntry(hc, 1) // 1 -> 0 (wrap)
	if ps.selectedDiff != 0 || hc.CursorOffset != 1 || !strings.Contains(msg2, "[1/2]") {
		t.Fatalf("F7 wrap mismatch: sel=%d cursor=%d msg=%q", ps.selectedDiff, hc.CursorOffset, msg2)
	}

	// Right -> Left merge on hunk 0 ([1..3): AA BB)
	mMsg := ps.MergeSelectedDiffHunk(hc, right, true)
	if !strings.Contains(mMsg, "우→좌 병합 완료") {
		t.Fatalf("R2L merge failed: %q", mMsg)
	}
	if !bytes.Equal(left.GetSlice(1, 2), []byte{0xAA, 0xBB}) {
		t.Fatalf("left buffer not patched after R2L merge: %X", left.GetSlice(0, 8))
	}
	if len(ps.DiffEntries) != 1 || ps.DiffStats.DifferentBytes != 1 {
		t.Fatalf("expected 1 remaining diff hunk after R2L merge, got %d (stats=%+v)", len(ps.DiffEntries), ps.DiffStats)
	}

	// Left -> Right merge on remaining hunk ([5..6): 55 -> right)
	mMsg2 := ps.MergeSelectedDiffHunk(hc, right, false)
	if !strings.Contains(mMsg2, "좌→우 병합 완료") {
		t.Fatalf("L2R merge failed: %q", mMsg2)
	}
	if len(ps.DiffEntries) != 0 || ps.DiffStats.SimilarityPct != 100.0 {
		t.Fatalf("expected 100%% similarity after L2R merge, got entries=%d stats=%+v", len(ps.DiffEntries), ps.DiffStats)
	}

	// Undo on left reverts R2L merge atomically
	if _, _, ok := left.Undo(); !ok {
		t.Fatalf("expected left Undo after R2L merge to succeed")
	}
	if !bytes.Equal(left.GetSlice(1, 2), []byte{0x11, 0x22}) {
		t.Fatalf("left Undo did not restore original bytes: %X", left.GetSlice(1, 2))
	}

	// ReadOnly guard prevents merge
	left.ReadOnly = true
	ps.runDiffComparison(hc, right)
	if roMsg := ps.MergeSelectedDiffHunk(hc, right, true); !strings.Contains(roMsg, "읽기 전용") {
		t.Fatalf("expected ReadOnly guard, got %q", roMsg)
	}
}

func TestTrackC9HoverAnnotationAndSummary(t *testing.T) {
	raw := []byte("MZ\x90\x00PE_HEADER_DATA")
	buf := buffer.New(raw, "")
	buf.AddBookmark(buffer.Bookmark{Offset: 0, Length: 4, Label: "DOSMagic", Color: 0xFFE5A93C, Comment: "MZ header"})
	fields := []templates.Field{
		{Name: "DOSHeader", Offset: 0, Size: 16, Depth: 0},
		{Name: "e_magic", Offset: 0, Size: 2, Depth: 1, ValueStr: "MZ"},
		{Name: "e_cblp", Offset: 2, Size: 2, Depth: 1, ValueStr: "0x0090"},
	}

	// Deepest leaf field wins over container + combines with bookmark
	ann0 := resolveOffsetAnnotation(0, buf.BookmarksSnapshot(), fields)
	if !strings.Contains(ann0, "BM:DOSMagic (MZ header)") || !strings.Contains(ann0, "Field:e_magic=MZ") {
		t.Fatalf("unexpected annotation at offset 0: %q", ann0)
	}

	// Offset inside container only (offset 6) resolves container field
	ann6 := resolveOffsetAnnotation(6, buf.BookmarksSnapshot(), fields)
	if ann6 != "Field:DOSHeader" {
		t.Fatalf("expected container field at offset 6, got %q", ann6)
	}

	// Hover summary respects HoverValid and formats printable/non-printable bytes
	hc := NewHexCanvas(buf)
	if s := formatHoverSummary(hc, fields); s != "" {
		t.Fatalf("expected empty hover summary when HoverValid=false, got %q", s)
	}
	hc.HoverValid = true
	hc.HoverOffset = 0
	s0 := formatHoverSummary(hc, fields)
	if !strings.Contains(s0, "HOVER 0x00000000 = 0x4D (77, 'M')") || !strings.Contains(s0, "Field:e_magic=MZ") {
		t.Fatalf("unexpected hover summary at 0: %q", s0)
	}
	hc.HoverOffset = 3 // 0x00 non-printable
	s3 := formatHoverSummary(hc, fields)
	if !strings.Contains(s3, "0x00 (0, ·)") || !strings.Contains(s3, "Field:e_cblp=0x0090") {
		t.Fatalf("unexpected hover summary at 3: %q", s3)
	}
}
