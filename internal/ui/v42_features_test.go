package ui

import (
	"image"
	"testing"

	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/op"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/project"
)

func TestV42Phase1WatchlistAndAsyncScanUI(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	sm := &ws.SystemModal
	sm.Visible = true
	sm.ActiveTab = 2

	hit := platform.MemoryScanHit{
		Addr:         0x100040,
		RegionBase:   0x100000,
		RegionSize:   4096,
		Raw:          []byte{0x64, 0x00, 0x00, 0x00},
		PrevRaw:      []byte{0x64, 0x00, 0x00, 0x00},
		DisplayValue: "100",
		PrevDisplay:  "100",
	}
	sm.addWatchEntry(1234, "dummy.exe", hit, platform.ScanInt32)
	if len(sm.watchItems) != 1 || sm.watchSelected != 0 || sm.watchPatchEd.Text() != "100" {
		t.Fatalf("expected 1 watch item selected with '100', got len=%d sel=%d text=%q", len(sm.watchItems), sm.watchSelected, sm.watchPatchEd.Text())
	}
	// Duplicate add must not create a second item
	sm.addWatchEntry(1234, "dummy.exe", hit, platform.ScanInt32)
	if len(sm.watchItems) != 1 {
		t.Fatalf("expected duplicate watch add to keep 1 item, got %d", len(sm.watchItems))
	}

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 680)

	// Render with progress bar active + watchlist visible
	sm.scanMu.Lock()
	sm.scanRunning = true
	sm.scanProg = platform.ScanProgress{ScannedRegions: 3, TotalRegions: 10, ScannedBytes: 4 * 1024 * 1024, TargetBytes: 16 * 1024 * 1024, HitCount: 2}
	sm.scanMu.Unlock()

	ws.layoutSystemModal(newTestGtx(&router, &ops, sz))
	router.Frame(&ops)

	// Focus watchPatchEd and verify isSystemModalEditorFocused returns true
	ops.Reset()
	gtx := newTestGtx(&router, &ops, sz)
	gtx.Execute(key.FocusCmd{Tag: &sm.watchPatchEd})
	ws.layoutSystemModal(gtx)
	router.Frame(&ops)

	ops.Reset()
	gtx = newTestGtx(&router, &ops, sz)
	if !ws.isSystemModalEditorFocused(gtx) {
		t.Fatalf("expected isSystemModalEditorFocused true for watchPatchEd")
	}

	// Step 1 click on RAM patch arms 2-step confirmation without writing yet
	sm.watchPatchEd.SetText("250")
	sm.btnWatchPatch.Click()
	ws.layoutSystemModal(gtx)
	router.Frame(&ops)
	if sm.watchConfirmAddr != 0x100040 || sm.watchConfirmVal != "250" {
		t.Fatalf("expected 2-step confirmation armed for 0x100040='250', got addr=0x%X val=%q", sm.watchConfirmAddr, sm.watchConfirmVal)
	}

	// Remove item from watchlist
	ops.Reset()
	sm.btnWatchRemove.Click()
	ws.layoutSystemModal(newTestGtx(&router, &ops, sz))
	router.Frame(&ops)
	if len(sm.watchItems) != 0 {
		t.Fatalf("expected watch item removed, got %d", len(sm.watchItems))
	}

	ws.closeSystemModal()
	if sm.Visible || sm.watchAutoRefresh {
		t.Fatalf("expected closeSystemModal to hide modal and stop auto-refresh")
	}
}

func TestV42Phase2LiveTemplateEditorAndCalculatorDrawer(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	demo := buffer.CreateDemoFirmware("")
	ws.AddBufferTab(demo)
	ws.ShowHomeView = false

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 680)

	// 1. Live Template Editor modal: load C preset and apply to active buffer
	ws.TemplateEditor.Visible = true
	ws.TemplateEditor.btnPresetC.Click()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	ops.Reset()
	ws.TemplateEditor.btnApply.Click()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.TemplateEditor.isError {
		t.Fatalf("expected C header preset apply to succeed, got error: %s", ws.TemplateEditor.statusMsg)
	}
	ws.Panels.mu.Lock()
	nFields := len(ws.Panels.StructFields)
	ws.Panels.mu.Unlock()
	if nFields < 4 {
		t.Fatalf("expected parsed C header struct fields >= 4, got %d", nFields)
	}

	// Dismiss via Escape
	router.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.TemplateEditor.Visible {
		t.Fatalf("expected Esc to close TemplateEditor modal")
	}

	// 2. Expression Calculator drawer: evaluate "cur + 0x20" and jump
	hc := ws.ActiveCanvas()
	hc.CursorOffset = 0x10
	ws.ActiveDrawer = DrawerCalculator
	ws.calcEd.SetText("cur + 0x20")
	ws.btnCalcGoto.Click()
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if hc.CursorOffset != 0x30 {
		t.Fatalf("expected calculator goto 'cur + 0x20' to move cursor to 0x30, got 0x%X", hc.CursorOffset)
	}
}

func TestV42Phase3HighlightRulesAndSplitDiffSyncShift(t *testing.T) {
	// 1. Byte Highlight Rules parsing & matching (byte, range, multi-byte pattern)
	rByte, err := ParseHighlightRuleSpec("0x90")
	if err != nil || rByte.Kind != "byte" || rByte.Value != 0x90 {
		t.Fatalf("expected byte 0x90 rule, got %+v err=%v", rByte, err)
	}
	rRange, err := ParseHighlightRuleSpec("0x20-0x2F")
	if err != nil || rRange.Kind != "range" || rRange.Min != 0x20 || rRange.Max != 0x2F {
		t.Fatalf("expected range 0x20..0x2F rule, got %+v err=%v", rRange, err)
	}
	rPat, err := ParseHighlightRuleSpec("4D 5A")
	if err != nil || rPat.Kind != "pattern" || rPat.PatternHex != "4D 5A" {
		t.Fatalf("expected pattern '4D 5A' rule, got %+v err=%v", rPat, err)
	}
	rByte.ColorHex = "#98C379"
	rPat.ColorHex = "#E5A93C"
	compiled := CompileHighlightRules([]ByteHighlightRule{rByte, rPat})
	row := []byte{0x4D, 0x5A, 0x90, 0x00}
	if _, ok := compiled.MatchColor(row, 0); !ok {
		t.Fatalf("expected pattern '4D 5A' to match col 0")
	}
	if _, ok := compiled.MatchColor(row, 1); !ok {
		t.Fatalf("expected pattern '4D 5A' to match col 1")
	}
	if _, ok := compiled.MatchColor(row, 2); !ok {
		t.Fatalf("expected byte 0x90 to match col 2")
	}
	if _, ok := compiled.MatchColor(row, 3); ok {
		t.Fatalf("expected byte 0x00 not to match")
	}

	// 2. Split Diff sync scroll toggle + byte shift alignment eliminating shifted false diffs
	ws := NewWorkstationApp(t.TempDir(), nil)
	base := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	shifted := append([]byte{0xFF}, base...) // right is shifted +1 byte
	bL := buffer.New(base, "")
	bL.CustomTitle = "left.bin"
	bR := buffer.New(shifted, "")
	bR.CustomTitle = "right.bin"
	ws.AddBufferTab(bL)
	ws.AddBufferTab(bR)
	ws.ActiveTab = 0
	ws.ShowHomeView = false
	ws.toggleSplitDiff(1)

	leftHC := ws.Canvases[0]
	rightHC := ws.Canvases[1]
	if len(leftHC.DiffOffsets) == 0 {
		t.Fatalf("expected diffs at shift=0")
	}

	// Shift +1 aligns left[i] with right[i+1] -> left should have 0 diffs, right should only mark index 0 (0xFF)
	ws.SplitDiffShiftBytes = 1
	ws.refreshSplitDiffOffsets()
	if len(leftHC.DiffOffsets) != 0 {
		t.Fatalf("expected 0 left diffs at shift=+1, got %d", len(leftHC.DiffOffsets))
	}
	if len(rightHC.DiffOffsets) != 1 || !rightHC.DiffOffsets[0] {
		t.Fatalf("expected only right[0] marked diff at shift=+1, got %+v", rightHC.DiffOffsets)
	}

	// Verify Split Diff banner and Settings Color highlight card render cleanly
	var router input.Router
	var ops op.Ops
	ws.btnSplitToggleSync.Click()
	ws.Layout(newTestGtx(&router, &ops, image.Pt(1100, 680)), nil)
	router.Frame(&ops)
	if ws.SplitDiffSyncScroll {
		t.Fatalf("expected SplitDiffSyncScroll toggled off")
	}

	ws.ShowSettingsView = true
	ws.SettingsUI.ActiveCategory = 1
	ws.SettingsUI.hlNameEd.SetText("MZ Magic")
	ws.SettingsUI.hlSpecEd.SetText("4D 5A")
	ws.SettingsUI.btnHLAdd.Click()
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, image.Pt(1100, 680)), nil)
	router.Frame(&ops)
	if leftHC.HighlightRules == nil {
		t.Fatalf("expected added enabled highlight rule to compile onto canvases")
	}
}

func TestV42Phase5CrashRecoveryBannerRestore(t *testing.T) {
	dir := t.TempDir()
	// Pre-populate a crash recovery snapshot before launching WorkstationApp
	origBuf := buffer.New([]byte{0xDE, 0xAD, 0xBE, 0xEF}, "")
	origBuf.CustomTitle = "crashed_tab.bin"
	origBuf.WriteByte(0, 0xCA, "dirty edit")
	snap := project.BuildRecoverySnapshot([]*buffer.BinaryBuffer{origBuf}, []int{1})
	if err := project.SaveRecovery(dir, snap); err != nil {
		t.Fatalf("SaveRecovery failed: %v", err)
	}

	ws := NewWorkstationApp(dir, nil)
	if ws.pendingRecovery == nil || len(ws.pendingRecovery.Tabs) != 1 {
		t.Fatalf("expected pendingRecovery loaded on startup, got %+v", ws.pendingRecovery)
	}

	var router input.Router
	var ops op.Ops
	ws.btnRecoveryRestore.Click()
	ws.Layout(newTestGtx(&router, &ops, image.Pt(1100, 680)), nil)
	router.Frame(&ops)

	if ws.pendingRecovery != nil {
		t.Fatalf("expected pendingRecovery cleared after restore")
	}
	if len(ws.Canvases) != 1 || ws.Canvases[0].Buf.Bytes()[0] != 0xCA {
		t.Fatalf("expected recovered tab with patched byte 0xCA, got canvases=%d", len(ws.Canvases))
	}
}
