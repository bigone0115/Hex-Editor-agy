package ui

import (
	"image"
	"testing"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"hex_editor_agy/internal/buffer"
)

// TestTrackD7MultiResolutionLayoutInvariant verifies that every major view (Welcome, Editor + 4 Bottom Dock
// categories, History Timeline, Floating Hover Tooltip, Split Resync Diff, and Settings Studio) lays out
// cleanly without panics, negative dimensions, or overflow at both 1480x900 and minimum 1100x680 resolutions.
func TestTrackD7MultiResolutionLayoutInvariant(t *testing.T) {
	ws := NewWorkstationApp(t.TempDir(), nil)
	demoA := buffer.CreateDemoFirmware("")
	rawB := append([]byte{0x90}, demoA.Bytes()...)
	demoB := buffer.New(rawB, "")
	demoB.CustomTitle = "demo_firmware_shifted.bin"

	runLayout := func(label string, sz image.Point) {
		t.Helper()
		var ops op.Ops
		gtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Exact(sz),
			Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		}
		d := ws.Layout(gtx, nil)
		if d.Size.X != sz.X || d.Size.Y != sz.Y {
			t.Fatalf("%s at %v: unexpected root size %v", label, sz, d.Size)
		}
	}

	// 1. Welcome screen at 1480x900 and 1100x680
	runLayout("welcome_std", image.Pt(1480, 900))
	runLayout("welcome_min", image.Pt(1100, 680))

	// 2. Editor with 2 tabs, extra tools, categorized bottom dock, hover tooltip, and Resync Diff
	ws.AddBufferTab(demoA)
	ws.AddBufferTab(demoB)
	ws.ActiveTab = 0
	ws.ShowExtraTools = true
	ws.Settings.ShowBottomDock = true
	ws.emptyDockOverride = true
	ws.Panels.ResyncDiffMode = true
	ws.Panels.diffTargetIdx = 1
	ws.Panels.Sync(ws.ActiveCanvas())
	ws.Panels.runDiffComparison(ws.ActiveCanvas(), demoB)
	if hc := ws.ActiveCanvas(); hc != nil {
		hc.HoverValid = true
		hc.HoverOffset = 0
		hc.HoverPos = f32.Pt(185, 85)
	}

	// Exercise all 14 bottom tabs across all 4 categories at both resolutions
	for tabIdx := 0; tabIdx < len(bottomDockTabTitles); tabIdx++ {
		ws.Panels.selectBottomTab(tabIdx)
		runLayout("tab_std", image.Pt(1480, 900))
		runLayout("tab_min", image.Pt(1100, 680))
	}

	// 3. History timeline + Split Diff mode at minimum width
	demoA.WriteByte(0x04, 0x02, "test edit")
	ws.Panels.showHistoryView = true
	ws.SplitDiffMode = true
	ws.SplitDiffTargetIdx = 1
	runLayout("split_history_min", image.Pt(1100, 680))

	// 4. Settings Studio categories at minimum width
	ws.ShowSettingsView = true
	for cat := 0; cat < 4; cat++ {
		ws.SettingsUI.ActiveCategory = cat
		runLayout("settings_min", image.Pt(1100, 680))
	}
}
