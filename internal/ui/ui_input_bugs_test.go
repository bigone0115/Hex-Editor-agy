package ui

import (
	"bytes"
	"image"
	"strings"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
)

func newTestGtx(router *input.Router, ops *op.Ops, sz image.Point) layout.Context {
	return layout.Context{
		Ops:         ops,
		Source:      router.Source(),
		Constraints: layout.Exact(sz),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
	}
}

func TestBottomHeaderBarFixedHeightAndCanvasVisibility(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.AddBufferTab(buffer.CreateDemoFirmware(""))

	for _, sz := range []image.Point{{X: 1480, Y: 900}, {X: 1100, Y: 680}} {
		// 1. Collapsed bottom tab strip must stay compact (34dp) so center HexCanvas gets full height.
		ws.Settings.ShowBottomDock = false
		ws.emptyDockOverride = true
		var ops op.Ops
		var router input.Router
		gtx := newTestGtx(&router, &ops, sz)
		stripDim := ws.Panels.LayoutBottomTabStrip(gtx, ws.Theme, nil)
		if stripDim.Size.Y != 34 {
			t.Fatalf("at %v: expected collapsed bottom tab strip height 34, got %d", sz, stripDim.Size.Y)
		}

		ops.Reset()
		gtx = newTestGtx(&router, &ops, sz)
		ws.Layout(gtx, nil)
		hc := ws.ActiveCanvas()
		if hc.VisRows() < 12 {
			t.Fatalf("at %v (collapsed): expected center HexCanvas VisRows >= 12, got %d", sz, hc.VisRows())
		}

		// 2. Expanded bottom dock must also reserve real body height for the active tab.
		ws.Settings.ShowBottomDock = true
		ops.Reset()
		gtx = newTestGtx(&router, &ops, sz)
		ws.Layout(gtx, nil)
		if hc.VisRows() < 8 {
			t.Fatalf("at %v (expanded): expected center HexCanvas VisRows >= 8, got %d", sz, hc.VisRows())
		}
	}
}

func TestHexCanvasInputPaneIsolationAndScrollAccum(t *testing.T) {
	buf := buffer.New([]byte("0123456789ABCDEF0123456789ABCDEF"), "")
	hc := NewHexCanvas(buf)

	// 1. ShowASCII=false prevents Tab switching into invisible ASCII pane, and applyCanvasSettings recovers.
	hc.ActivePane = "ASCII"
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.Settings.ShowASCII = false
	ws.applyCanvasSettings(hc)
	if hc.ActivePane != "HEX" {
		t.Fatalf("expected applyCanvasSettings with ShowASCII=false to force ActivePane=HEX, got %q", hc.ActivePane)
	}
	hc.HandleKeyPress(key.NameTab, 0, 16)
	if hc.ActivePane != "HEX" {
		t.Fatalf("expected Tab with ShowASCII=false to stay on HEX, got %q", hc.ActivePane)
	}

	// 2. hitTestInPane with lockPane="HEX" clamps X coordinates from ASCII region to the last HEX column.
	hc.ShowASCII = true
	hc.BytesPerRow = 16
	hc.GroupSize = 4
	hc.rowH = 22
	hc.headerH = 26
	hc.charW = 8
	hc.addrW = 90
	hc.hexStartX = 110
	hc.asciiGap = 24
	off, pane := hc.hitTestInPane(f32.Pt(float32(hc.asciiStartX()+40), float32(hc.headerH+5)), "HEX")
	if pane != "HEX" || off != 15 {
		t.Fatalf("expected locked HEX drag over ASCII area to clamp to col 15, got pane=%q off=%d", pane, off)
	}

	// 3. translateKeyEventToASCII handles shifted symbols, unshifted '=', and Space.
	cases := []struct {
		name key.Name
		mods key.Modifiers
		want string
	}{
		{"1", key.ModShift, "!"},
		{"-", key.ModShift, "_"},
		{"+", 0, "="},
		{"+", key.ModShift, "+"},
		{key.NameSpace, 0, " "},
		{"A", 0, "a"},
		{"A", key.ModShift, "A"},
	}
	for _, tc := range cases {
		if got := translateKeyEventToASCII(tc.name, tc.mods); got != tc.want {
			t.Errorf("translateKeyEventToASCII(%q, %v) = %q, want %q", tc.name, tc.mods, got, tc.want)
		}
	}

	// 4. SelectRange on empty buffer clears NibbleIndex and SelAnchor.
	emptyHC := NewHexCanvas(buffer.New(nil, ""))
	emptyHC.NibbleIndex = 1
	emptyHC.SelAnchor = 5
	emptyHC.SelectRange(0, 1, 16)
	if emptyHC.NibbleIndex != 0 || emptyHC.SelAnchor != 0 {
		t.Fatalf("expected empty SelectRange to reset NibbleIndex/SelAnchor, got nibble=%d anchor=%d", emptyHC.NibbleIndex, emptyHC.SelAnchor)
	}

	// 5. Real Gio router: ASCII EditEvent writes shifted punctuation; HEX ignores non-hex EditEvent; fractional wheel scrolls accumulate.
	bigBuf := buffer.New(bytes.Repeat([]byte("A"), 2048), "")
	hc2 := NewHexCanvas(bigBuf)
	th := NewWorkstationTheme()
	var router input.Router
	var ops op.Ops
	sz := image.Pt(900, 400)

	// Frame 1: register focus target and hit area, click HEX cell to focus canvas.
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)

	router.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(120, 40)},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(120, 40)},
	)
	ops.Reset()
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)
	if !router.Source().Focused(hc2.FocusTag()) {
		t.Fatal("expected primary click on HexCanvas to focus canvasTag")
	}

	// ASCII pane receives EditEvent("!")
	hc2.ActivePane = "ASCII"
	hc2.SelectRange(0, 1, 16)
	router.Queue(key.EditEvent{Text: "!"})
	ops.Reset()
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)
	if b, _ := bigBuf.GetByte(0); b != '!' {
		t.Fatalf("expected ASCII EditEvent('!') to write 0x21, got 0x%02X", b)
	}

	// HEX pane ignores IME EditEvent("ㅁ") so physical hex keystrokes remain clean
	hc2.ActivePane = "HEX"
	hc2.SelectRange(1, 1, 16)
	router.Queue(key.EditEvent{Text: "ㅁ"})
	ops.Reset()
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)
	if b, _ := bigBuf.GetByte(1); b != 'A' {
		t.Fatalf("expected HEX pane to ignore EditEvent('ㅁ'), got 0x%02X", b)
	}

	// Fractional touchpad scroll events accumulate instead of being dropped
	hc2.TopRow = 0
	router.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: f32.Pt(120, 60), Scroll: f32.Pt(0, 20)})
	ops.Reset()
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)
	if hc2.TopRow != 0 {
		t.Fatalf("expected half-row scroll (20px) to wait for accumulator, got TopRow=%d", hc2.TopRow)
	}
	router.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: f32.Pt(120, 60), Scroll: f32.Pt(0, 20)})
	ops.Reset()
	hc2.Layout(newTestGtx(&router, &ops, sz), th)
	router.Frame(&ops)
	if hc2.TopRow != 1 {
		t.Fatalf("expected two 20px scrolls to accumulate to TopRow=1, got %d", hc2.TopRow)
	}
}

func TestEmptyBufferDockToggleAndModalInputIsolation(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.AddBufferTab(buffer.New(nil, "")) // empty 0-byte buffer
	ws.Settings.ShowLeftDock = true
	ws.Settings.ShowRightDock = true
	ws.Settings.ShowBottomDock = false
	ws.emptyDockOverride = false

	// Initially docks are auto-hidden on an empty buffer.
	effL, effR, effB := ws.isDockEffectivelyVisible(ws.ActiveCanvas())
	if effL || effR || effB {
		t.Fatalf("expected all docks effectively hidden on empty buffer before user toggle, got L=%v R=%v B=%v", effL, effR, effB)
	}

	// Simulate clicking left dock toggle -> must turn ON left dock and keep right/bottom OFF.
	var router input.Router
	var ops op.Ops
	sz := image.Pt(1480, 900)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	ws.btnToggleLeft.Click()
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	if !ws.emptyDockOverride || !ws.Settings.ShowLeftDock || ws.Settings.ShowRightDock || ws.Settings.ShowBottomDock {
		t.Fatalf("unexpected dock state after toggling left on empty buffer: override=%v L=%v R=%v B=%v",
			ws.emptyDockOverride, ws.Settings.ShowLeftDock, ws.Settings.ShowRightDock, ws.Settings.ShowBottomDock)
	}

	// Test Ctrl+F syncs bottom category memory and focuses findQueryEd.
	ws.AddBufferTab(buffer.CreateDemoFirmware(""))
	ws.Settings.ShowBottomDock = false
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	router.Queue(key.Event{Name: "F", Modifiers: key.ModCtrl, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !ws.Settings.ShowBottomDock || ws.Panels.ActiveBottomTab != 4 || ws.Panels.bottomCatLastTab[bottomTabCategory(4)] != 4 {
		t.Fatalf("expected Ctrl+F to open bottom dock on tab 4 with synced category, got show=%v tab=%d catLast=%v",
			ws.Settings.ShowBottomDock, ws.Panels.ActiveBottomTab, ws.Panels.bottomCatLastTab)
	}
	if !router.Source().Focused(&ws.Panels.findQueryEd) {
		t.Fatal("expected Ctrl+F to focus findQueryEd")
	}

	// Pressing Esc when no modal/drawer is open releases text editor focus back to canvas.
	router.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if router.Source().Focused(&ws.Panels.findQueryEd) {
		t.Fatal("expected Esc to blur findQueryEd")
	}
	if !router.Source().Focused(ws.ActiveCanvas().FocusTag()) {
		t.Fatal("expected Esc after blurring editor to restore focus to HexCanvas")
	}

	// Modal open blocks background global shortcuts (e.g. Ctrl+N must not create a new tab).
	tabCountBefore := len(ws.Canvases)
	ws.showCloseConfirm = true
	ws.pendingCloseIdx = ws.ActiveTab
	router.Queue(key.Event{Name: "N", Modifiers: key.ModCtrl, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if len(ws.Canvases) != tabCountBefore {
		t.Fatalf("modal must block background Ctrl+N, tabs changed %d -> %d", tabCountBefore, len(ws.Canvases))
	}
}

func TestFileTabClickHoverAndScrollIntoView(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	b0 := buffer.New([]byte{0x01, 0x02}, "")
	b0.CustomTitle = "alpha.bin"
	b1 := buffer.New([]byte{0x03, 0x04}, "")
	b1.CustomTitle = "beta.bin"
	ws.AddBufferTab(b0)
	ws.AddBufferTab(b1)

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1480, 900)
	ws.ActiveTab = 0
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	// scrollTabIntoView must keep First=0 when tab 1 is already visible inside the tab deck.
	ws.scrollTabIntoView(1)
	if ws.tabList.Position.First != 0 {
		t.Fatalf("expected scrollTabIntoView(1) not to push tab 0 off-screen, got First=%d", ws.tabList.Position.First)
	}

	// Move pointer over file tab 1 (after logo ~85px + 3 system tabs ~300px + divider ~11px + tab0 ~110px -> x around 520, y=20)
	// and click it to verify single-tag tab interaction switches ActiveTab without Clickable conflict.
	tab1Pt := f32.Pt(520, 20)
	router.Queue(
		pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: tab1Pt},
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: tab1Pt},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: tab1Pt},
	)
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.ActiveTab != 1 || len(ws.Canvases) != 2 {
		t.Fatalf("expected clicking tab 1 at %v to activate tab 1 (2 tabs total), got ActiveTab=%d tabs=%d", tab1Pt, ws.ActiveTab, len(ws.Canvases))
	}
}

func TestContextMenuPaddingClickDoesNotDismiss(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.AddBufferTab(buffer.CreateDemoFirmware(""))
	ws.showCtxMenu = true
	ws.ctxMenuPos = f32.Pt(200, 200)
	ws.ctxMenuTarget = ws.ActiveCanvas()

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1200, 800)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	// Click inside top-left 2px padding of the menu card -> must stay open (absorbed by ctxMenuCardTag).
	router.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(202, 202)},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(202, 202)},
	)
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !ws.showCtxMenu {
		t.Fatal("clicking inside context menu card padding must not dismiss the menu")
	}

	// Click outside menu card -> must dismiss menu and restore canvas focus.
	router.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(50, 50)},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(50, 50)},
	)
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.showCtxMenu {
		t.Fatal("clicking outside context menu card must dismiss the menu")
	}
}

func TestSearchHexTextFallbackAndDisasmSelectionStability(t *testing.T) {
	// 1. Auto Hex/Text mode falls back to ASCII text when hex bytes match 0 times (e.g. searching "DEAD").
	buf := buffer.New([]byte("prefix DEAD suffix"), "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	th := NewWorkstationTheme()
	ps.findQueryEd.SetText("DEAD")
	ps.searchModeIdx = 0

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 260)
	ps.layoutSearchReplaceTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)

	ps.btnFindAll.Click()
	ops.Reset()
	ps.layoutSearchReplaceTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)
	if len(ps.SearchMatches) != 1 || ps.SearchMatches[0].Offset != 7 {
		t.Fatalf("expected ASCII fallback match for 'DEAD' at offset 7, got %+v", ps.SearchMatches)
	}

	// 2. Selecting an instruction already inside DisasmInsts keeps the disassembly window and scroll intact.
	code := []byte{0x90, 0x90, 0x90, 0x90, 0xC3, 0x90, 0x90, 0x90}
	hc2 := NewHexCanvas(buffer.New(code, ""))
	ps2 := NewPanelsState()
	ps2.Sync(hc2)
	if len(ps2.DisasmInsts) < 5 {
		t.Fatalf("expected >=5 instructions, got %d", len(ps2.DisasmInsts))
	}
	origFirstOff := ps2.DisasmInsts[0].Offset
	ps2.disasmList.Position.First = 2
	ps2.disasmStatusMsg = "keep me"
	hc2.SetHighlight(ps2.DisasmInsts[4].Offset, ps2.DisasmInsts[4].Length, 0xFFE5A93C, hc2.VisRows())
	ps2.Sync(hc2)
	if ps2.DisasmInsts[0].Offset != origFirstOff || ps2.selectedDisasm != 4 || ps2.disasmList.Position.First != 2 {
		t.Fatalf("expected disasm window & scroll preserved on row jump, got firstOff=%d sel=%d scrollFirst=%d",
			ps2.DisasmInsts[0].Offset, ps2.selectedDisasm, ps2.disasmList.Position.First)
	}
	if ps2.disasmStatusMsg != "keep me" {
		t.Fatalf("expected disasmStatusMsg preserved on in-window jump, got %q", ps2.disasmStatusMsg)
	}
}

func TestChecksumModalStatusOKNonToggleAndEmptyApplyFeedback(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	buf := buffer.New([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, "")
	ws.AddBufferTab(buf)
	cm := &ws.ChecksumModal
	cm.Visible = true
	cm.targetCanvas = ws.ActiveCanvas()
	cm.targetBuf = buf
	cm.targetRev = buf.GetRevision()
	cm.Report = checksum.Report{
		Format: "TEST",
		Entries: []checksum.Entry{
			{
				ID:          "ok_item",
				Path:        "IHDR.CRC",
				Algorithm:   "CRC32",
				FieldOffset: 0,
				FieldLength: 4,
				Status:      checksum.StatusOK,
				CanRepair:   true,
			},
			{
				ID:          "bad_item",
				Path:        "IDAT.CRC",
				Algorithm:   "CRC32",
				FieldOffset: -1,
				FieldLength: 4,
				Status:      checksum.StatusMismatch,
				CanRepair:   true,
			},
		},
	}
	cm.Selected = make([]bool, 2)
	cm.ensureRowClickables(2)

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 680)
	ws.layoutChecksumModal(newTestGtx(&router, &ops, sz), ws.ActiveCanvas())
	router.Frame(&ops)

	// Clicking apply with 0 selected items must report actionable status message instead of silent no-op.
	cm.rowToggleBtns[0].Click()
	cm.btnApplyRepair.Click()
	ops.Reset()
	ws.layoutChecksumModal(newTestGtx(&router, &ops, sz), ws.ActiveCanvas())
	router.Frame(&ops)
	if cm.Selected[0] {
		t.Fatal("StatusOK checksum entry must not become selected")
	}
	if !strings.Contains(cm.StatusMsg, "먼저 복구할 항목을 선택하세요") {
		t.Fatalf("expected actionable guidance when applying 0 selected repairs, got %q", cm.StatusMsg)
	}
}

func TestDrawEditorBoxPaddingClickFocusesEditor(t *testing.T) {
	th := NewWorkstationTheme()
	var ed widget.Editor
	ed.SingleLine = true
	var router input.Router
	var ops op.Ops
	sz := image.Pt(200, 32)

	DrawEditorBox(newTestGtx(&router, &ops, sz), th, &ed, "hint", unit.Dp(180), true)
	router.Frame(&ops)

	// Click inside the 5dp/8dp outer padding area (2, 2) -> editorPadTag must focus ed.
	router.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(2, 2)},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(2, 2)},
	)
	ops.Reset()
	DrawEditorBox(newTestGtx(&router, &ops, sz), th, &ed, "hint", unit.Dp(180), true)
	router.Frame(&ops)

	if !router.Source().Focused(&ed) {
		t.Fatal("clicking inside DrawEditorBox outer padding must focus the widget.Editor")
	}
}

func TestCanvasMouseClickSyncsInspectorSameFrameAndClearsHover(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	buf := buffer.New([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}, "")
	ws.AddBufferTab(buf)
	ws.emptyDockOverride = true
	ws.Settings.ShowLeftDock = true
	ws.Settings.ShowRightDock = true

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1480, 900)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	hc := ws.ActiveCanvas()
	hc.HoverValid = true
	hc.HoverOffset = 0

	// Click byte col 3 on row 0 inside the center canvas
	clickX := float32(ws.lastCanvasOrigin.X + hc.byteX(3) + hc.charW/2)
	clickY := float32(ws.lastCanvasOrigin.Y + hc.headerH + hc.rowH/2)
	router.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(clickX, clickY)},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(clickX, clickY)},
	)
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	if hc.CursorOffset != 3 {
		t.Fatalf("expected click on col 3 to move CursorOffset to 3, got %d", hc.CursorOffset)
	}
	if hc.HoverValid {
		t.Fatal("expected primary click on HexCanvas to clear stale HoverValid tooltip state")
	}
	if ws.Panels.lastOffset != 3 {
		t.Fatalf("expected Panels.Sync to update Data Inspector in the same frame as mouse click, got lastOffset=%d", ws.Panels.lastOffset)
	}
}

func TestHexCanvasEOFSafetyOnEndPageDownAndRightArrow(t *testing.T) {
	buf := buffer.New([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, "")
	hc := NewHexCanvas(buf)
	hc.SelectRange(2, 1, 16)

	// End, DownArrow, PageDown must clamp to last real byte (n-1 = 9) and never land on EOF append slot (10).
	hc.HandleKeyPress(key.NameEnd, 0, 16)
	if hc.CursorOffset != 9 {
		t.Fatalf("expected End on short last row to clamp at 9, got %d", hc.CursorOffset)
	}
	hc.HandleKeyPress(key.NameDownArrow, 0, 16)
	if hc.CursorOffset != 9 {
		t.Fatalf("expected DownArrow at last row to stay at 9, got %d", hc.CursorOffset)
	}
	hc.HandleKeyPress(key.NamePageDown, 0, 16)
	if hc.CursorOffset != 9 {
		t.Fatalf("expected PageDown at last row to stay at 9, got %d", hc.CursorOffset)
	}
	// Explicit RightArrow from n-1 may enter EOF append slot (n = 10) on writable non-RAM buffers.
	hc.HandleKeyPress(key.NameRightArrow, 0, 16)
	if hc.CursorOffset != 10 {
		t.Fatalf("expected RightArrow from last byte to enter EOF append slot 10, got %d", hc.CursorOffset)
	}
}

func TestSplitDiffEditPreservesRightScrollPosition(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	left := buffer.New(bytes.Repeat([]byte{0x41}, 64), "")
	right := buffer.New(bytes.Repeat([]byte{0x42}, 2048), "")
	ws.AddBufferTab(left)
	ws.AddBufferTab(right)
	ws.ActiveTab = 0

	ws.toggleSplitDiff(1)
	if !ws.SplitDiffMode {
		t.Fatal("expected SplitDiffMode enabled")
	}
	rightHC := ws.Canvases[1]
	rightHC.TopRow = 40
	right.WriteByte(640, 0x99, "edit deep in right file")
	ws.refreshSplitDiffOffsets()
	if rightHC.TopRow != 40 {
		t.Fatalf("expected Split Diff refresh after edit to preserve right TopRow=40, got %d", rightHC.TopRow)
	}
}

func TestEmptyBufferOverwriteToggleAndSettingsFontBounds(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.AddBufferTab(buffer.New(nil, ""))
	var router input.Router
	var ops op.Ops
	sz := image.Pt(1200, 760)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	// Toggle Overwrite -> Insert on 0-byte empty buffer
	ws.btnToggleMode.Click()
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.ActiveCanvas().OverwriteMode {
		t.Fatal("expected btnToggleMode on empty buffer to switch OverwriteMode to false")
	}

	// Settings font min/max bounds provide status feedback instead of silent no-op
	ws.ShowSettingsView = true
	ws.Settings.MonoFontSize = 10
	ws.SettingsUI.btnFontSmaller.Click()
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !strings.Contains(ws.StatusBanner, "최소 글자 크기") {
		t.Fatalf("expected min font feedback banner, got %q", ws.StatusBanner)
	}
}
