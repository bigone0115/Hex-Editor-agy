package ui

import (
	"bytes"
	"image"
	"strings"
	"testing"

	"gioui.org/f32"

	"hex_editor_agy/internal/buffer"
)

func TestTrackD1VirtualClickPoolUnboundedRows(t *testing.T) {
	var pool VirtualClickPool

	// Frame 1: viewport displays rows [0..29]
	pool.BeginFrame()
	for i := 0; i < 30; i++ {
		if pool.Get(i) == nil {
			t.Fatalf("Get(%d) returned nil", i)
		}
	}
	if pool.Len() != 30 {
		t.Fatalf("expected 30 pooled entries on frame 1, got %d", pool.Len())
	}

	// Same row index returns identical Clickable pointer across frames (required by Gio event routing)
	ptr10 := pool.Get(10)
	pool.BeginFrame()
	if pool.Get(10) != ptr10 {
		t.Fatalf("expected stable Clickable pointer for row 10 across consecutive frames")
	}

	// Scroll far past old 256-row cap: rows [5000..5024]
	for frame := 0; frame < 4; frame++ {
		pool.BeginFrame()
		for i := 5000; i < 5025; i++ {
			if pool.Get(i) == nil {
				t.Fatalf("Get(%d) returned nil", i)
			}
		}
	}

	// Old rows [0..29] must have been evicted -> pool stays strictly O(visible rows) == 25
	if pool.Len() != 25 {
		t.Fatalf("expected old rows evicted and pool bounded to 25 visible rows, got %d", pool.Len())
	}

	// Reset clears cleanly
	pool.Reset()
	if pool.Len() != 0 {
		t.Fatalf("expected 0 entries after Reset, got %d", pool.Len())
	}
}

func TestTrackD2BottomDockCategoryMapping(t *testing.T) {
	// Every tab index 0..13 must belong to exactly one category
	seen := make(map[int]int)
	for cIdx, cat := range bottomDockCategories {
		if len(cat.Tabs) == 0 {
			t.Fatalf("category %d (%s) has no tabs", cIdx, cat.Label)
		}
		for _, tabIdx := range cat.Tabs {
			seen[tabIdx]++
			if got := bottomTabCategory(tabIdx); got != cIdx {
				t.Fatalf("bottomTabCategory(%d) = %d, want %d", tabIdx, got, cIdx)
			}
		}
	}
	for tabIdx := 0; tabIdx < len(bottomDockTabTitles); tabIdx++ {
		if seen[tabIdx] != 1 {
			t.Fatalf("tab %d (%s) mapped %d times across categories, want exactly 1", tabIdx, bottomDockTabTitles[tabIdx], seen[tabIdx])
		}
	}

	// selectBottomTab remembers last-visited tab per category
	ps := NewPanelsState()
	ps.selectBottomTab(12) // XREF -> category 2 (역공학)
	if ps.ActiveBottomTab != 12 || ps.bottomCatLastTab[2] != 12 {
		t.Fatalf("unexpected category memory: active=%d last=%v", ps.ActiveBottomTab, ps.bottomCatLastTab)
	}
}

func TestTrackD3ResyncDiffUIAndMerge(t *testing.T) {
	base := make([]byte, 256)
	for i := range base {
		base[i] = byte((i*19 + 5) & 0xFF)
	}
	inserted := append([]byte{0xFE, 0xED}, base...)
	left := buffer.New(base, "")
	right := buffer.New(inserted, "")

	hc := NewHexCanvas(left)
	ps := NewPanelsState()
	ps.ResyncDiffMode = true
	ps.runDiffComparison(hc, right)

	if len(ps.ResyncDiff.Entries) != 1 || ps.ResyncDiff.Entries[0].Kind != "INSERTED" {
		t.Fatalf("expected 1 INSERTED resync hunk, got %+v", ps.ResyncDiff.Entries)
	}
	if ps.DiffStats.SimilarityPct < 99.0 {
		t.Fatalf("expected >99%% resync similarity, got %.2f%%", ps.DiffStats.SimilarityPct)
	}

	navMsg := ps.NavigateDiffEntry(hc, 1)
	if !strings.Contains(navMsg, "INSERTED") {
		t.Fatalf("unexpected F7 resync nav message: %q", navMsg)
	}

	// Merge INSERTED hunk right->left inserts the 2 bytes at offset 0 -> 100% identical!
	mergeMsg := ps.MergeSelectedDiffHunk(hc, right, true)
	if !strings.Contains(mergeMsg, "우→좌 재동기화 병합 완료") {
		t.Fatalf("resync R2L merge failed: %q", mergeMsg)
	}
	if !bytes.Equal(left.Bytes(), inserted) || len(ps.ResyncDiff.Entries) != 0 || ps.DiffStats.SimilarityPct != 100.0 {
		t.Fatalf("expected 100%% match after resync insert merge, entries=%d sim=%.2f", len(ps.ResyncDiff.Entries), ps.DiffStats.SimilarityPct)
	}

	// Single Undo restores original 256-byte buffer
	if _, _, ok := left.Undo(); !ok || !bytes.Equal(left.Bytes(), base) {
		t.Fatalf("expected Undo after resync insert merge to restore original buffer")
	}
}

func TestTrackD4FloatingTooltipGeometryAndContent(t *testing.T) {
	canvasSz := image.Pt(800, 600)
	cardSz := image.Pt(240, 60)

	// 1. Center position -> placed cleanly bottom-right of pointer
	rcCenter := computeFloatingTooltipRect(f32.Pt(100, 100), cardSz, canvasSz)
	if rcCenter.Min.X != 114 || rcCenter.Min.Y != 118 || rcCenter.Dx() != 240 || rcCenter.Dy() != 60 {
		t.Fatalf("unexpected center tooltip rect: %v", rcCenter)
	}

	// 2. Near bottom-right edge -> auto-flips left and up, never overflows canvas
	rcCorner := computeFloatingTooltipRect(f32.Pt(780, 580), cardSz, canvasSz)
	if rcCorner.Max.X > canvasSz.X || rcCorner.Max.Y > canvasSz.Y || rcCorner.Min.X < 0 || rcCorner.Min.Y < 0 {
		t.Fatalf("tooltip overflowed canvas at bottom-right corner: %v", rcCorner)
	}
	if rcCorner.Min.X >= 780 || rcCorner.Min.Y >= 580 {
		t.Fatalf("expected tooltip to flip left & up near corner, got %v", rcCorner)
	}

	// 3. Multi-byte LE peek + annotation formatting
	buf := buffer.New([]byte{0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00}, "")
	hc := NewHexCanvas(buf)
	hc.HoverValid = true
	hc.HoverOffset = 0
	hc.HoverAnnotation = "BM:DOSMagic · Field:e_magic=MZ"
	lines := buildHoverTooltipLines(hc)
	if len(lines) != 3 {
		t.Fatalf("expected 3 tooltip lines, got %d: %+v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "0x00000000") || !strings.Contains(lines[0], "'M'") {
		t.Fatalf("unexpected line 1: %q", lines[0])
	}
	if !strings.Contains(lines[1], "u16:23117 (0x5A4D)") || !strings.Contains(lines[1], "u32:0x00905A4D") {
		t.Fatalf("unexpected line 2 multi-byte peek: %q", lines[1])
	}
	if lines[2] != "BM:DOSMagic · Field:e_magic=MZ" {
		t.Fatalf("unexpected line 3 annotation: %q", lines[2])
	}
}
