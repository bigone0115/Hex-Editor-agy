package ui

import (
	"strings"
	"testing"
	"time"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/pkg/exporter"
)

func TestSplitDiffIndexTrackingOnSwapAndClose(t *testing.T) {
	ws := &WorkstationApp{
		Theme:   NewWorkstationTheme(),
		Panels:  NewPanelsState(),
		Canvases: []*HexCanvas{
			NewHexCanvas(buffer.New([]byte("TAB0"), "")),
			NewHexCanvas(buffer.New([]byte("TAB1"), "")),
			NewHexCanvas(buffer.New([]byte("TAB2"), "")),
		},
		ActiveTab:          0,
		SplitDiffMode:      true,
		SplitDiffTargetIdx: 2,
	}

	// Swap tab 1 and tab 2 -> SplitDiffTargetIdx should follow TAB2 from 2 to 1
	ws.swapTabs(1, 2)
	if ws.SplitDiffTargetIdx != 1 {
		t.Fatalf("expected SplitDiffTargetIdx=1 after swapTabs(1,2), got %d", ws.SplitDiffTargetIdx)
	}

	// Swap tab 0 and tab 1 -> SplitDiffTargetIdx should follow TAB2 from 1 to 0, then move it back to 2
	ws.swapTabs(1, 2) // now back at index 2
	// Close tab 1 (before SplitDiffTargetIdx=2) -> SplitDiffTargetIdx must decrement to 1 and stay enabled
	ws.forceCloseTab(1)
	if !ws.SplitDiffMode || ws.SplitDiffTargetIdx != 1 {
		t.Fatalf("expected SplitDiffMode=true and SplitDiffTargetIdx=1 after closing middle tab, got mode=%v idx=%d",
			ws.SplitDiffMode, ws.SplitDiffTargetIdx)
	}

	// Close partner tab 1 -> SplitDiffMode must cleanly turn off
	ws.forceCloseTab(1)
	if ws.SplitDiffMode {
		t.Fatal("expected SplitDiffMode=false after closing split partner tab")
	}
}

func TestAsyncCarveMinimapSyncRaceFreeAndReportSanitize(t *testing.T) {
	// > 256 KB buffer to force async startCarveScan goroutine
	big := make([]byte, 300*1024)
	copy(big[1024:], []byte("%PDF-1.7\n1 0 obj\nendobj\n%%EOF\n"))
	// Fill a 8 KB high-entropy pseudo-random region so HighEntropySpans is non-empty
	var seed uint32 = 0x12345678
	for i := 16384; i < 24576; i++ {
		seed = seed*1664525 + 1013904223
		big[i] = byte(seed >> 16)
	}

	buf := buffer.New(big, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	done := make(chan struct{}, 1)
	ps.Hooks.Invalidate = func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	ps.startCarveScan(hc)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for async carve scan")
	}
	// Apply pending spans on UI thread
	ps.syncCarveMinimapOnUI(hc)
	if len(hc.EntropySpans) == 0 {
		t.Fatal("expected hc.EntropySpans populated on UI thread after async carve scan")
	}

	// Verify backtick sanitization & IOC section in Markdown report
	md := exporter.ToNotionMarkdownReport(exporter.ForensicReportInput{
		FileName: "bad`name.bin",
		Size:     16,
		IOCFindings: [][5]string{
			{"URL", "0x00000010", "ASCII", "https://ex.com/`tick`", "HTTPS"},
		},
	})
	if strings.Contains(md, "bad`name.bin") || !strings.Contains(md, "bad'name.bin") {
		t.Fatalf("expected backtick in filename sanitized, got:\n%s", md)
	}
	if !strings.Contains(md, "4.7 침해지표") {
		t.Fatalf("expected Section 4.7 in Markdown report")
	}
}
