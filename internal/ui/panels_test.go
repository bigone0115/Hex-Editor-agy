package ui

import (
	"testing"
	"time"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/search"
)

func TestLargePieceTableAnalysisZeroMaterialization(t *testing.T) {
	const size = 8*1024*1024 + 1024 // > 8 MB
	orig := make([]byte, size)
	copy(orig[0:], []byte("AGY\x01"))
	copy(orig[4096:], []byte("HELLO_STREAM_SEARCH"))

	buf := buffer.NewPieceTableBuffer(orig, "")
	buf.WriteByte(size/2, 0x7F, "single byte edit")

	hc := NewHexCanvas(buf)
	ps := NewPanelsState()

	done := make(chan struct{}, 1)
	ps.SyncWithNotify(hc, func() {
		select {
		case done <- struct{}{}:
		default:
		}
	})

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for background forensic analysis")
	}

	// Verify streaming search on edited 8MB Piece Table also does not materialize
	matches := search.SearchTextReader(buf, buf.Len(), "HELLO_STREAM_SEARCH", true, 10)
	if len(matches) != 1 || matches[0].Offset != 4096 {
		t.Fatalf("expected match at 4096, got %+v", matches)
	}

	if buf.MaterializeCount() != 0 {
		t.Fatalf("expected 0 full materializations during inspector + background analysis + search, got %d", buf.MaterializeCount())
	}
}

func TestBackgroundAnalysisRevisionDiscard(t *testing.T) {
	orig := make([]byte, 512*1024) // > 256 KB to trigger async worker
	buf := buffer.New(orig, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()

	ps.SyncWithNotify(hc, nil)
	// Immediately mutate buffer concurrently with background worker
	for i := 0; i < 20; i++ {
		buf.WriteByte(i, byte(i+1), "concurrent edit")
	}
	// Trigger final sync and wait for completion
	done := make(chan struct{}, 1)
	ps.SyncWithNotify(hc, func() {
		select {
		case done <- struct{}{}:
		default:
		}
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for final sync")
	}
}

func TestHexCanvasAutoGrowAtEOF(t *testing.T) {
	// 1. ASCII typing past initial 4-byte new buffer in OverwriteMode auto-grows without limit
	buf := buffer.CreateEmpty(4)
	hc := NewHexCanvas(buf)
	hc.ActivePane = "ASCII"
	hc.OverwriteMode = true
	if !hc.HandleTextInput("HELLO_WORLD", 16) {
		t.Fatalf("expected HandleTextInput to modify buffer")
	}
	if got := string(buf.GetSlice(0, buf.Len())); got != "HELLO_WORLD" {
		t.Fatalf("expected buffer to grow to 'HELLO_WORLD', got %q (len=%d)", got, buf.Len())
	}

	// 2. HEX typing past EOF auto-grows seamlessly
	buf2 := buffer.CreateEmpty(2)
	hc2 := NewHexCanvas(buf2)
	hc2.ActivePane = "HEX"
	hc2.OverwriteMode = true
	if !hc2.HandleTextInput("DEADBEEF", 16) {
		t.Fatalf("expected HEX HandleTextInput to modify buffer")
	}
	got2 := buf2.GetSlice(0, buf2.Len())
	if len(got2) != 4 || got2[0] != 0xDE || got2[1] != 0xAD || got2[2] != 0xBE || got2[3] != 0xEF {
		t.Fatalf("expected DEADBEEF (len 4), got %X (len %d)", got2, len(got2))
	}

	// 3. RAM snapshot buffer must stay fixed-length (never auto-grow)
	ramBuf := buffer.FromMemorySnapshot("RAM:test", []byte{0x01, 0x02}, "RAM", 1234, 0x1000)
	hcRAM := NewHexCanvas(ramBuf)
	hcRAM.ActivePane = "ASCII"
	hcRAM.OverwriteMode = true
	hcRAM.HandleTextInput("ABCD", 16)
	if ramBuf.Len() != 2 {
		t.Fatalf("RAM snapshot buffer must not auto-grow, got len=%d", ramBuf.Len())
	}
}
