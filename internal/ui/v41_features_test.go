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
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/xref"
)

func TestPhase1JumpHistoryShortcutsSelectBlockAndHorizontalScroll(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	data := make([]byte, 512)
	for i := range data {
		data[i] = byte(i & 0xFF)
	}
	b0 := buffer.New(data, "")
	b0.CustomTitle = "tab0.bin"
	b1 := buffer.New(bytes.Repeat([]byte{0x5A}, 64), "")
	b1.CustomTitle = "tab1.bin"
	ws.AddBufferTab(b0)
	ws.AddBufferTab(b1)
	ws.ActiveTab = 0

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 680)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	hc := ws.ActiveCanvas()

	// 1. Jump history records SelectRange jumps and navigates with Alt+Left / Alt+Right
	hc.SelectRange(0x40, 4, hc.VisRows())
	hc.SelectRange(0x120, 4, hc.VisRows())
	if !hc.CanJumpBack() {
		t.Fatal("expected CanJumpBack true after two jumps")
	}
	router.Queue(key.Event{Name: key.NameLeftArrow, Modifiers: key.ModAlt, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if hc.CursorOffset != 0x40 {
		t.Fatalf("expected Alt+Left to return to 0x40, got 0x%X", hc.CursorOffset)
	}
	router.Queue(key.Event{Name: key.NameRightArrow, Modifiers: key.ModAlt, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if hc.CursorOffset != 0x120 {
		t.Fatalf("expected Alt+Right to advance to 0x120, got 0x%X", hc.CursorOffset)
	}

	// 2. Select Block drawer (length mode & inclusive end mode) + Open Selection in New Tab
	ws.selBlockStartEd.SetText("0x10")
	ws.selBlockLenEd.SetText("16")
	ws.selBlockEndMode = false
	if !ws.executeSelectBlock(hc) {
		t.Fatal("expected executeSelectBlock(length mode) to succeed")
	}
	if s, l := hc.SelectionRange(); s != 0x10 || l != 16 {
		t.Fatalf("expected selection [0x10, 16], got [0x%X, %d]", s, l)
	}
	ws.selBlockStartEd.SetText("0x20")
	ws.selBlockLenEd.SetText("0x2F")
	ws.selBlockEndMode = true
	if !ws.executeSelectBlock(hc) {
		t.Fatal("expected executeSelectBlock(end offset mode) to succeed")
	}
	if s, l := hc.SelectionRange(); s != 0x20 || l != 16 {
		t.Fatalf("expected inclusive end selection [0x20, 16], got [0x%X, %d]", s, l)
	}
	ws.openSelectionInNewTab(hc)
	if len(ws.Canvases) != 3 || ws.ActiveCanvas().Buf.Len() != 16 {
		t.Fatalf("expected new tab with 16 extracted bytes, tabs=%d len=%d", len(ws.Canvases), ws.ActiveCanvas().Buf.Len())
	}

	// 3. Ctrl+Tab cycles tabs, Ctrl+G focuses gotoEditor, Ctrl+D opens bookmark drawer
	ws.ActiveTab = 0
	router.Queue(key.Event{Name: key.NameTab, Modifiers: key.ModCtrl, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.ActiveTab != 1 {
		t.Fatalf("expected Ctrl+Tab to switch ActiveTab 0->1, got %d", ws.ActiveTab)
	}

	router.Queue(key.Event{Name: "G", Modifiers: key.ModCtrl, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !router.Source().Focused(&ws.gotoEditor) {
		t.Fatal("expected Ctrl+G to focus gotoEditor")
	}

	router.Queue(key.Event{Name: "D", Modifiers: key.ModCtrl, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.ActiveDrawer != DrawerBookmarkCreator {
		t.Fatalf("expected Ctrl+D to open DrawerBookmarkCreator, got %v", ws.ActiveDrawer)
	}

	// 4. Horizontal scroll on narrow 32-col HexCanvas via Shift+Wheel
	narrowHC := NewHexCanvas(b0)
	narrowHC.BytesPerRow = 32
	narrowHC.ShowASCII = true
	th := NewWorkstationTheme()
	var cRouter input.Router
	var cOps op.Ops
	narrowSz := image.Pt(600, 320)
	narrowHC.Layout(newTestGtx(&cRouter, &cOps, narrowSz), th)
	cRouter.Frame(&cOps)
	if narrowHC.lastMaxScrollX <= 0 {
		t.Fatalf("expected 32-col canvas in 600px viewport to require horizontal scroll, maxScrollX=%d", narrowHC.lastMaxScrollX)
	}
	cRouter.Queue(pointer.Event{
		Kind:      pointer.Scroll,
		Source:    pointer.Mouse,
		Modifiers: key.ModShift,
		Position:  f32.Pt(250, 80),
		Scroll:    f32.Pt(0, 120),
	})
	cOps.Reset()
	narrowHC.Layout(newTestGtx(&cRouter, &cOps, narrowSz), th)
	cRouter.Frame(&cOps)
	if narrowHC.scrollX <= 0 {
		t.Fatalf("expected Shift+Wheel to increase scrollX, got %d", narrowHC.scrollX)
	}
}

func TestPhase2CommandPaletteAndShortcutHelp(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.AddBufferTab(buffer.CreateDemoFirmware(""))

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1200, 760)
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)

	// 1. Ctrl+Shift+P opens Command Palette in command mode and focuses queryEd
	router.Queue(key.Event{Name: "P", Modifiers: key.ModCtrl | key.ModShift, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !ws.CommandPalette.Visible || ws.CommandPalette.HelpMode {
		t.Fatalf("expected Ctrl+Shift+P to open command palette in command mode, visible=%v help=%v",
			ws.CommandPalette.Visible, ws.CommandPalette.HelpMode)
	}
	if !router.Source().Focused(&ws.CommandPalette.queryEd) {
		t.Fatal("expected CommandPalette queryEd to receive focus on open")
	}

	// 2. Typing "yara" and pressing Enter executes bottom YARA tab command and closes palette
	ws.CommandPalette.queryEd.SetText("yara")
	router.Queue(key.Event{Name: key.NameReturn, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.CommandPalette.Visible {
		t.Fatal("expected Enter on filtered palette command to close palette")
	}
	if !ws.Settings.ShowBottomDock || ws.Panels.ActiveBottomTab != 7 {
		t.Fatalf("expected 'yara' palette command to open bottom tab 7, show=%v tab=%d",
			ws.Settings.ShowBottomDock, ws.Panels.ActiveBottomTab)
	}

	// 3. F1 opens Shortcut Help mode and Esc closes it
	router.Queue(key.Event{Name: key.NameF1, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if !ws.CommandPalette.Visible || !ws.CommandPalette.HelpMode {
		t.Fatalf("expected F1 to open shortcut help mode, visible=%v help=%v",
			ws.CommandPalette.Visible, ws.CommandPalette.HelpMode)
	}
	router.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	ops.Reset()
	ws.Layout(newTestGtx(&router, &ops, sz), nil)
	router.Frame(&ops)
	if ws.CommandPalette.Visible {
		t.Fatal("expected Esc to dismiss shortcut help palette")
	}
}

func TestPhase3DisasmCFGBranchJumpAndHoverXRefAnnotation(t *testing.T) {
	// 0x00: 74 02 (jz 0x04), 0x02: 90 (nop), 0x03: c3 (ret), 0x04: 90 (nop), 0x05: c3 (ret)
	code := []byte{0x74, 0x02, 0x90, 0xC3, 0x90, 0xC3}
	buf := buffer.New(code, "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	th := NewWorkstationTheme()
	ps.Sync(hc)

	if len(ps.DisasmBlocks) != 3 {
		t.Fatalf("expected 3 CFG basic blocks after Sync, got %d", len(ps.DisasmBlocks))
	}

	// Render disasm tab, then click branch target button on row 0 (jz -> 0x04)
	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 260)
	ps.layoutDisasmTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)

	ps.disasmBranchClicks.Get(0).Click()
	ops.Reset()
	ps.layoutDisasmTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)
	if hc.CursorOffset != 4 {
		t.Fatalf("expected branch target click to jump cursor to 0x04, got 0x%X", hc.CursorOffset)
	}
	if !hc.CanJumpBack() {
		t.Fatal("expected branch jump to record return point in JumpHistory")
	}

	// Hover annotation resolves symbol + incoming XREF count
	ps.XRef.mu.Lock()
	ps.XRef.buf = buf
	ps.XRef.rev = buf.GetRevision()
	ps.XRef.index = &xref.Index{
		Symbols: []xref.Symbol{{Name: "_Z4mainv", DemangledName: "main()", FileOffset: 4, Size: 2}},
		Refs:    []xref.Reference{{FromOffset: 0, ToOffset: 4, Kind: "JMP"}},
	}
	ps.XRef.mu.Unlock()
	ann := ps.ResolveXRefAnnotation(buf, 4)
	if ann != "Sym:main() · XREF:1건" {
		t.Fatalf("unexpected XREF hover annotation: %q", ann)
	}
}

func TestPhase4VisualClickJumpZoomAndStringsFilterExport(t *testing.T) {
	// 1. PixelOffsetAt exact mapping
	off, ok := analyzer.PixelOffsetAt(0x100, 4096, 64, 64, analyzer.PixelRGB888, 10, 2)
	wantOff := int64(0x100 + (2*64+10)*3)
	if !ok || off != wantOff {
		t.Fatalf("PixelOffsetAt = (%d, %v), want (%d, true)", off, ok, wantOff)
	}
	if _, ok := analyzer.PixelOffsetAt(0, 10, 64, 64, analyzer.PixelGray8, 20, 0); ok {
		t.Fatal("expected out-of-bounds pixel offset to return false")
	}

	// 2. Interactive visual tab zoom toggle & click-to-jump
	buf := buffer.New(bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 4096), "")
	hc := NewHexCanvas(buf)
	ps := NewPanelsState()
	th := NewWorkstationTheme()

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 280)
	ps.layoutVisualTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)

	// Toggle 1x -> 2x zoom
	ps.Visual.btnCycleZoom.Click()
	ops.Reset()
	ps.layoutVisualTab(newTestGtx(&router, &ops, sz), th, hc)
	router.Frame(&ops)
	if ps.Visual.rawWidth != 64 || ps.Visual.rawHeight != 64 {
		t.Fatalf("expected 2x zoom to render 64x64 preview, got %dx%d", ps.Visual.rawWidth, ps.Visual.rawHeight)
	}

	// Click middle of rendered raw preview -> must jump cursor > 0 and record JumpHistory
	r := ps.Visual.lastRawRect
	if r.Dx() <= 0 || r.Dy() <= 0 {
		t.Fatalf("expected valid lastRawRect, got %v", r)
	}
	// Note: layoutVisualTab places raw preview inside left Flexed(0.52) with top inset + label (~64px down)
	// Test drawInteractiveRawPreview directly with known coordinates for deterministic hit testing.
	var r2 input.Router
	var o2 op.Ops
	ps.drawInteractiveRawPreview(newTestGtx(&r2, &o2, image.Pt(260, 260)), hc, 0, int64(buf.Len()), 64, 64, analyzer.PixelGray8)
	r2.Frame(&o2)
	clickPt := f32.Pt(float32(ps.Visual.lastRawRect.Min.X+ps.Visual.lastRawRect.Dx()/2), float32(ps.Visual.lastRawRect.Min.Y+ps.Visual.lastRawRect.Dy()/2))
	r2.Queue(
		pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: clickPt},
		pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: clickPt},
	)
	o2.Reset()
	ps.drawInteractiveRawPreview(newTestGtx(&r2, &o2, image.Pt(260, 260)), hc, 0, int64(buf.Len()), 64, 64, analyzer.PixelGray8)
	r2.Frame(&o2)
	if hc.CursorOffset <= 0 {
		t.Fatalf("expected click on raw pixel preview center to jump cursor > 0, got %d", hc.CursorOffset)
	}

	// 3. Strings encoding filter (ASCII / UTF-16) and CSV/TXT export formatters
	ps.mu.Lock()
	ps.AllStrings = []search.ExtractedString{
		{Offset: 0x10, Length: 5, Encoding: "ASCII", Text: "hello"},
		{Offset: 0x40, Length: 10, Encoding: "UTF-16LE", Text: "world"},
	}
	ps.strEncFilter = 1
	ps.applyStringFilterLocked("")
	asciiOnly := append([]search.ExtractedString(nil), ps.FilteredStrs...)
	ps.strEncFilter = 2
	ps.applyStringFilterLocked("")
	utf16Only := append([]search.ExtractedString(nil), ps.FilteredStrs...)
	ps.mu.Unlock()

	if len(asciiOnly) != 1 || asciiOnly[0].Text != "hello" {
		t.Fatalf("expected ASCII filter to return only 'hello', got %+v", asciiOnly)
	}
	if len(utf16Only) != 1 || utf16Only[0].Text != "world" {
		t.Fatalf("expected UTF-16 filter to return only 'world', got %+v", utf16Only)
	}
	csvOut := string(formatStringsExport(utf16Only, true))
	if !strings.Contains(csvOut, "Offset,Length,Encoding,Text") || !strings.Contains(csvOut, "0x00000040,10,UTF-16LE,world") {
		t.Fatalf("unexpected CSV strings export: %q", csvOut)
	}
	txtOut := string(formatStringsExport(asciiOnly, false))
	if !strings.Contains(txtOut, "0x00000010\t5B\tASCII\thello") {
		t.Fatalf("unexpected TXT strings export: %q", txtOut)
	}
}

// TestPhase5SystemScannerModalLayoutAndFocus verifies the RAM Value Scanner tab inside SystemModal,
// including editor focus detection (preventing hex canvas leak), type/op cycling, and hit list layout.
func TestPhase5SystemScannerModalLayoutAndFocus(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	ws.SystemModal.Visible = true
	ws.SystemModal.ActiveTab = 2
	ws.SystemModal.scanValueEd.SetText("100")

	var router input.Router
	var ops op.Ops
	sz := image.Pt(1100, 680)

	// Render scanner tab without crashing
	gtx := newTestGtx(&router, &ops, sz)
	ws.layoutSystemModal(gtx)
	router.Frame(&ops)

	// Focus scanValueEd and verify isSystemModalEditorFocused returns true
	ops.Reset()
	gtx = newTestGtx(&router, &ops, sz)
	gtx.Execute(key.FocusCmd{Tag: &ws.SystemModal.scanValueEd})
	ws.layoutSystemModal(gtx)
	router.Frame(&ops)

	ops.Reset()
	gtx = newTestGtx(&router, &ops, sz)
	if !ws.isSystemModalEditorFocused(gtx) {
		t.Fatalf("expected isSystemModalEditorFocused to be true when scanValueEd is focused")
	}

	// Cycle scan type & filter op buttons
	initType := ws.SystemModal.scanTypeIdx
	initOp := ws.SystemModal.scanOpIdx
	ws.SystemModal.btnScanType.Click()
	ws.SystemModal.btnScanOp.Click()
	ws.layoutSystemModal(gtx)
	router.Frame(&ops)
	if ws.SystemModal.scanTypeIdx == initType || ws.SystemModal.scanOpIdx == initOp {
		t.Fatalf("expected scan type and filter op buttons to cycle indices")
	}
}

// TestVisualQAFixesEmptyBannerAndSingleLineEditorBox guards visual QA regressions:
// 1) non-zero untitled buffers (e.g., extracted slices) must NOT show the empty-buffer banner,
// 2) DrawEditorBox with SingleLine=true must honor exact width & uniform 28dp height even with long hints.
func TestVisualQAFixesEmptyBannerAndSingleLineEditorBox(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	blankBuf := buffer.New(make([]byte, 256), "")
	ws.AddBufferTab(blankBuf)
	if !ws.isEmptyUntitledBuffer(ws.ActiveCanvas()) {
		t.Fatalf("expected all-zero untitled buffer to be recognized as empty")
	}
	dataBuf := buffer.New([]byte{0x55, 0x48, 0x89, 0xE5}, "")
	dataBuf.CustomTitle = "slice.bin"
	ws.AddBufferTab(dataBuf)
	if ws.isEmptyUntitledBuffer(ws.ActiveCanvas()) {
		t.Fatalf("expected untitled buffer with non-zero bytes NOT to trigger empty-buffer banner")
	}

	var router input.Router
	var ops op.Ops
	gtx := newTestGtx(&router, &ops, image.Pt(800, 200))
	var ed widget.Editor
	ed.SingleLine = true
	ed.SetText("12")
	d := DrawEditorBox(gtx, ws.Theme, &ed, "매우 긴 힌트 문자열이 들어가도 2줄로 늘어나지 않아야 합니다", unit.Dp(108), true)
	if d.Size.X != gtx.Dp(unit.Dp(108)) || d.Size.Y != gtx.Dp(unit.Dp(28)) {
		t.Fatalf("expected SingleLine DrawEditorBox to be 108x28dp, got %v", d.Size)
	}
}
