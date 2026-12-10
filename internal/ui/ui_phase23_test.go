package ui

import (
	"image/color"
	"testing"
	"time"

	"gioui.org/io/key"

	"hex_editor_agy/internal/buffer"
)

func TestIOCScanAsyncSnapshotAndRevMismatchClearsBusy(t *testing.T) {
	big := make([]byte, 300*1024)
	copy(big[1024:], []byte("https://example.org/malware.bin 192.168.10.20"))
	buf := buffer.New(big, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	ps.IOC.filterEd.SetText("example.org")

	done := make(chan struct{}, 2)
	ps.Hooks.Invalidate = func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	// 1. Trigger async scan and immediately mutate buffer so revision mismatches
	ps.startIOCScan(hc)
	buf.WriteByte(0, 0xFF, "invalidate scan revision")

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mismatched IOC scan to settle")
	}

	ps.IOC.mu.Lock()
	busyAfterMismatch := ps.IOC.busy
	ps.IOC.mu.Unlock()
	if busyAfterMismatch {
		t.Fatal("expected IOC busy flag to clear on revision mismatch")
	}

	// 2. Clean scan with filter snapshot must succeed and isolate by buffer
	ps.startIOCScan(hc)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for clean IOC scan")
	}

	ps.IOC.mu.Lock()
	matchedBuf := ps.IOC.buf == buf
	busy := ps.IOC.busy
	filteredCount := len(ps.IOC.filtered)
	ps.IOC.mu.Unlock()
	if busy || !matchedBuf || filteredCount == 0 {
		t.Fatalf("expected non-busy matched IOC report with filtered results, got busy=%v matched=%v filtered=%d",
			busy, matchedBuf, filteredCount)
	}
}

func TestCarveAndPEAsyncRevMismatchClearsBusyAndStaleMinimap(t *testing.T) {
	big := make([]byte, 300*1024)
	copy(big[0:], []byte("MZ\x90\x00"))
	var seed uint32 = 0xDEADBEEF
	for i := 4096; i < 12288; i++ {
		seed = seed*1664525 + 1013904223
		big[i] = byte(seed >> 16)
	}

	buf := buffer.New(big, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	done := make(chan struct{}, 4)
	ps.Hooks.Invalidate = func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	// 1. Clean carve scan -> populate minimap spans
	ps.startCarveScan(hc)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for carve scan")
	}
	ps.syncCarveMinimapOnUI(hc)
	if len(hc.EntropySpans) == 0 {
		t.Fatal("expected EntropySpans populated after carve scan")
	}

	// 2. Edit buffer -> syncCarveMinimapOnUI must clear stale EntropySpans
	buf.WriteByte(0, 0x41, "edit invalidates carve minimap")
	ps.syncCarveMinimapOnUI(hc)
	if len(hc.EntropySpans) != 0 {
		t.Fatalf("expected stale EntropySpans cleared after buffer edit, got %d", len(hc.EntropySpans))
	}

	// 3. Revision mismatch during async carve and PE scans must never leave busy stuck true
	ps.startCarveScan(hc)
	ps.startPEAnalysis(hc)
	buf.WriteByte(1, 0x42, "concurrent edit during scans")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ps.V35.mu.Lock()
		cb, pb := ps.V35.carveBusy, ps.V35.peBusy
		ps.V35.mu.Unlock()
		if !cb && !pb {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ps.V35.mu.Lock()
	cb, pb := ps.V35.carveBusy, ps.V35.peBusy
	ps.V35.mu.Unlock()
	if cb || pb {
		t.Fatalf("expected carveBusy and peBusy cleared after rev mismatch, got carve=%v pe=%v", cb, pb)
	}
}

func TestPanelsSyncSelectionDoesNotCancelAnalysisAndResetClearsRefs(t *testing.T) {
	big := make([]byte, 300*1024)
	copy(big[0:], []byte("AGY\x01"))
	copy(big[2048:], []byte("UNIQUE_FORENSIC_TOKEN"))
	buf := buffer.New(big, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()

	done := make(chan struct{}, 8)
	ps.Hooks.Invalidate = func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	// Start full analysis via Sync (which should use Hooks.Invalidate fallback)
	ps.Sync(hc)

	// Immediately change selection while analysis is running -> triggers selection hash
	// without cancelling analysisGen.
	ps.HashSelectionOnly = true
	hc.SelectRange(0, 16, 18)
	ps.Sync(hc)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ps.mu.Lock()
		analyzing := ps.IsAnalyzing
		sig := ps.Signature
		ps.mu.Unlock()
		if !analyzing && sig != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ps.mu.Lock()
	analyzing := ps.IsAnalyzing
	sig := ps.Signature
	ps.mu.Unlock()
	if analyzing || sig == "" {
		t.Fatalf("expected buffer analysis to complete despite selection hash update, analyzing=%v sig=%q", analyzing, sig)
	}

	// Reset must clear buffer references
	ps.Reset()
	ps.mu.Lock()
	lastBuf := ps.lastBuf
	ps.mu.Unlock()
	if lastBuf != nil || ps.searchBuf != nil || ps.diffLeftBuf != nil {
		t.Fatal("expected PanelsState.Reset to release all buffer references")
	}
}

func TestHexCanvasReadOnlyRAMNavigationAndDeletionSafety(t *testing.T) {
	// 1. ReadOnly blocks all mutations
	roBuf := buffer.New([]byte{0x11, 0x22, 0x33, 0x44}, "")
	roBuf.ReadOnly = true
	hcRO := NewHexCanvas(roBuf)
	if hcRO.HandleTextInput("AA", 16) {
		t.Fatal("ReadOnly buffer must reject HEX text input")
	}
	hcRO.ActivePane = "ASCII"
	if hcRO.HandleTextInput("Z", 16) {
		t.Fatal("ReadOnly buffer must reject ASCII text input")
	}
	if hcRO.HandleKeyPress(key.NameDeleteForward, 0, 16) || hcRO.HandleKeyPress(key.NameDeleteBackward, 0, 16) {
		t.Fatal("ReadOnly buffer must reject Delete/Backspace")
	}
	if b, _ := roBuf.GetByte(0); b != 0x11 {
		t.Fatalf("ReadOnly buffer modified unexpectedly: 0x%02X", b)
	}

	// 2. RAM buffer blocks Insert mode toggle and DeleteRange length shrink
	ramBuf := buffer.FromMemorySnapshot("RAM:proc", []byte{0xAA, 0xBB, 0xCC, 0xDD}, "RAM", 42, 0x1000)
	hcRAM := NewHexCanvas(ramBuf)
	hcRAM.HandleKeyPress("Insert", 0, 16)
	if !hcRAM.OverwriteMode {
		t.Fatal("RAM buffer must stay in OverwriteMode after Insert key")
	}
	hcRAM.OverwriteMode = false // simulate forced toggle attempt
	if !hcRAM.HandleKeyPress(key.NameDeleteForward, 0, 16) {
		t.Fatal("expected RAM DeleteForward to zero-fill byte")
	}
	if ramBuf.Len() != 4 {
		t.Fatalf("RAM buffer must never shrink on DeleteForward, got len=%d", ramBuf.Len())
	}
	if b, _ := ramBuf.GetByte(0); b != 0x00 {
		t.Fatalf("expected RAM byte 0 zeroed, got 0x%02X", b)
	}

	// 3. Arrow navigation syncs SelAnchor, and Shift+Arrow selects from new anchor
	buf := buffer.New([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, "")
	hc := NewHexCanvas(buf)
	hc.HandleKeyPress(key.NameRightArrow, 0, 16) // off=1
	hc.HandleKeyPress(key.NameRightArrow, 0, 16) // off=2, SelAnchor must be 2
	hc.HandleKeyPress(key.NameRightArrow, key.ModShift, 16) // select 2..3
	s, l := hc.SelectionRange()
	if s != 2 || l != 2 {
		t.Fatalf("expected selection [2, len=2] after arrow+shift-arrow, got [%d, len=%d]", s, l)
	}

	// 4. DeleteBackward at offset 0 is a no-op; multi-select DeleteRange lands cursor at start
	hc.SelectRange(0, 1, 16)
	hc.OverwriteMode = false
	if hc.HandleKeyPress(key.NameDeleteBackward, 0, 16) {
		t.Fatal("DeleteBackward at offset 0 with single selection must be a no-op")
	}
	if buf.Len() != 5 {
		t.Fatalf("expected len=5 after Backspace at 0, got %d", buf.Len())
	}
	hc.SelectRange(1, 2, 16) // select bytes 1..2
	if !hc.HandleKeyPress(key.NameDeleteForward, 0, 16) {
		t.Fatal("expected DeleteForward to delete selected range")
	}
	if buf.Len() != 3 || hc.CursorOffset != 1 {
		t.Fatalf("expected len=3 and cursor=1 after deleting [1..2], got len=%d cursor=%d", buf.Len(), hc.CursorOffset)
	}

	// 5. VisRows fallback and tracking + OCT formatting
	if hc.VisRows() != 18 {
		t.Fatalf("expected default VisRows=18 before Layout, got %d", hc.VisRows())
	}
	hc.lastVisRows = 30
	if hc.VisRows() != 30 {
		t.Fatalf("expected VisRows=30, got %d", hc.VisRows())
	}
	hc.AddressBase = "OCT"
	if got := hc.formatAddress(64); got != "0000000100" {
		t.Fatalf("expected OCT address 0000000100 for 64, got %q", got)
	}
}

func TestWorkstationTabSyncChecksumIsolationGotoColorAndContrast(t *testing.T) {
	b0 := buffer.New([]byte("ALPHA0000000000000000000000000000"), "")
	b1 := buffer.New([]byte("BRAVO1111111111111111111111111111"), "")
	b2 := buffer.New([]byte("CHARLIE22222222222222222222222222"), "")

	ws := &WorkstationApp{
		Theme:  NewWorkstationTheme(),
		Panels: NewPanelsState(),
		Canvases: []*HexCanvas{
			NewHexCanvas(b0),
			NewHexCanvas(b1),
			NewHexCanvas(b2),
		},
		ActiveTab: 0,
	}
	ws.Panels.V31.patchBaseTabIdx = 2
	ws.swapTabs(1, 2)
	if ws.Panels.V31.patchBaseTabIdx != 1 {
		t.Fatalf("expected patchBaseTabIdx=1 after swapTabs(1,2), got %d", ws.Panels.V31.patchBaseTabIdx)
	}
	ws.forceCloseTab(0)
	if ws.Panels.V31.patchBaseTabIdx != 0 {
		t.Fatalf("expected patchBaseTabIdx=0 after closing tab 0, got %d", ws.Panels.V31.patchBaseTabIdx)
	}

	// ChecksumModal applied paths must be isolated per buffer
	ws.ChecksumModal.appliedByBuf = map[*buffer.BinaryBuffer]map[string]bool{
		b1: {"PE.CheckSum": true},
	}
	if !ws.ChecksumModal.IsPathApplied(b1, "PE.CheckSum") {
		t.Fatal("expected PE.CheckSum marked applied for b1")
	}
	if ws.ChecksumModal.IsPathApplied(b2, "PE.CheckSum") {
		t.Fatal("b2 must NOT inherit b1's applied checksum path")
	}
	ws.ChecksumModal.ClearAppliedForBuf(b1)
	if ws.ChecksumModal.IsPathApplied(b1, "PE.CheckSum") {
		t.Fatal("expected ClearAppliedForBuf to clear b1 paths")
	}

	// SystemModal applyProcFilter("") must reset stale selection & regions
	ws.SystemModal.selectedProc = 3
	ws.SystemModal.selectedRegion = 2
	ws.SystemModal.applyProcFilter("")
	if ws.SystemModal.selectedProc != -1 || ws.SystemModal.selectedRegion != -1 || len(ws.SystemModal.regions) != 0 {
		t.Fatalf("expected applyProcFilter('') to reset selection & regions, got proc=%d reg=%d len=%d",
			ws.SystemModal.selectedProc, ws.SystemModal.selectedRegion, len(ws.SystemModal.regions))
	}

	// executeGoto relative hex & decimal offsets
	hc := ws.Canvases[0]
	hc.SelectRange(4, 1, 18)
	ws.executeGoto(hc, "+0x10")
	if hc.CursorOffset != 20 {
		t.Fatalf("expected cursor at 20 after +0x10, got %d", hc.CursorOffset)
	}
	ws.executeGoto(hc, "-10")
	if hc.CursorOffset != 10 {
		t.Fatalf("expected cursor at 10 after -10, got %d", hc.CursorOffset)
	}
	ws.executeGoto(hc, "+0A")
	if hc.CursorOffset != 20 {
		t.Fatalf("expected cursor at 20 after +0A, got %d", hc.CursorOffset)
	}

	// parseHexColor rejects invalid input instead of silently succeeding
	if _, _, ok := parseHexColor("not-a-color", ARGB(0xFFE5A93C)); ok {
		t.Fatal("expected parseHexColor to reject invalid color string")
	}
	if col, norm, ok := parseHexColor("0x1a2b3c", ARGB(0xFFE5A93C)); !ok || norm != "#1A2B3C" || col.R != 0x1A {
		t.Fatalf("expected valid parse for 0x1a2b3c, got col=%+v norm=%q ok=%v", col, norm, ok)
	}

	// ContrastTextColor chooses dark ink on bright accent and light text on dark accent
	darkInk := ContrastTextColor(ARGB(0xFFE5A93C))
	if darkInk.R > 40 {
		t.Fatalf("expected dark ink on bright SignalAmber, got %+v", darkInk)
	}
	lightInk := ContrastTextColor(color.NRGBA{R: 0x18, G: 0x24, B: 0x58, A: 0xFF})
	if lightInk.R < 200 {
		t.Fatalf("expected light ink on dark navy background, got %+v", lightInk)
	}

	// applyCanvasSettings must keep RAM buffers in OverwriteMode even if DefaultOverwrite=false
	ws.Settings = DefaultSettings()
	ws.Settings.DefaultOverwrite = false
	ramHC := NewHexCanvas(buffer.FromMemorySnapshot("RAM:x", []byte{1, 2, 3, 4}, "RAM", 10, 0x2000))
	ws.applyCanvasSettings(ramHC)
	if !ramHC.OverwriteMode {
		t.Fatal("applyCanvasSettings must keep RAM buffer in OverwriteMode")
	}
}
