package ui

import (
	"bytes"
	_ "embed"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"gioui.org/app"
	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/project"
	"hex_editor_agy/internal/templates"
)

//go:embed icon_brand.png
var embeddedBrandIconPNG []byte

// ToolDrawerMode represents the active secondary engineering tool bar above the Hex Canvas.
type ToolDrawerMode int

const (
	DrawerNone ToolDrawerMode = iota
	DrawerFillAndBitwise
	DrawerCodeExporter
	DrawerBookmarkCreator
	DrawerSelectBlock
	DrawerCalculator
)

const (
	maxRecentFiles     = 4
	maxClipboardBytes  = 4 * 1024 * 1024
	maxTemplateBytes   = 4 * 1024 * 1024
	maxReportDumpBytes = 4096
)

type recentFileStat struct {
	exists bool
	size   int64
}

// WorkstationApp coordinates all open binary tabs, docks, toolbars, settings, and keyboard shortcuts.
type WorkstationApp struct {
	RootDir   string
	Theme     *WorkstationTheme
	Panels    *PanelsState
	Canvases  []*HexCanvas
	ActiveTab int

	// Top-Level View Mode ("HOME", "EDITOR", "SETTINGS")
	ShowHomeView     bool
	ShowSettingsView bool

	// Top Tab Deck Controls & Drag-and-Drop State
	tabList          widget.List
	toolbarList      widget.List
	extraToolsList   widget.List
	drawerList       widget.List
	tabClicks        []widget.Clickable
	tabCloseClicks   []widget.Clickable
	tabDragTags      []int
	tabHoveredIdx    int
	dragTagIdx       int
	dragCandidateIdx int
	dragStartX       float32
	dragCurrentDX    float32
	isTabDragging    bool
	btnHomeTab       widget.Clickable
	btnSettingsTab   widget.Clickable
	btnQuickAddTab   widget.Clickable
	btnTabFirst      widget.Clickable
	btnTabPrev       widget.Clickable
	btnTabNext       widget.Clickable
	btnCloseAll      widget.Clickable
	untitledSeq      int

	// Contextual Command Toolbar Controls
	btnNewBuf           widget.Clickable
	btnOpenFile         widget.Clickable
	btnSaveFile         widget.Clickable
	btnSaveAs           widget.Clickable
	btnUndo             widget.Clickable
	btnRedo             widget.Clickable
	btnCopyHex          widget.Clickable
	btnPasteHex         widget.Clickable
	btnJumpBack         widget.Clickable
	btnJumpFwd          widget.Clickable
	gotoEditor          widget.Editor
	btnGoto             widget.Clickable
	searchEditor        widget.Editor
	btnSearchNext       widget.Clickable
	ShowExtraTools      bool
	btnToggleExtraTools widget.Clickable
	btnEmptyOpen        widget.Clickable
	btnEmptyNew         widget.Clickable
	btnCycleCols        widget.Clickable
	btnCycleBase        widget.Clickable
	btnCycleEncoding    widget.Clickable
	btnToggleHeat       widget.Clickable
	btnToggleMode       widget.Clickable
	btnCopyReport       widget.Clickable
	btnSaveProject      widget.Clickable
	btnLoadProject      widget.Clickable

	// Engineering Drawer Toggles
	ActiveDrawer    ToolDrawerMode
	btnDrawerBit    widget.Clickable
	btnDrawerExport widget.Clickable
	btnDrawerBM     widget.Clickable
	btnDrawerSelect widget.Clickable
	btnDrawerCalc   widget.Clickable

	// Expression & Bitwise Calculator Drawer Widgets
	calcEd         widget.Editor
	btnCalcGoto    widget.Clickable
	btnCalcCopyHex widget.Clickable

	// Select Block Drawer Widgets
	selBlockStartEd  widget.Editor
	selBlockLenEd    widget.Editor
	selBlockEndMode  bool // false=Length, true=End Offset (inclusive)
	btnSelBlockMode  widget.Clickable
	btnApplySelBlock widget.Clickable
	btnExportSelFile widget.Clickable
	btnOpenSelTab    widget.Clickable

	// Fill & Bitwise Drawer Widgets
	fillHexEditor   widget.Editor
	btnFillZero     widget.Clickable
	btnFillNOP      widget.Clickable
	btnFillFF       widget.Clickable
	btnApplyFill    widget.Clickable
	bitwiseOpIdx    int
	btnCycleBitOp   widget.Clickable
	bitOperandEd    widget.Editor
	btnApplyBitwise widget.Clickable

	// Bookmark Drawer Widgets
	bmLabelEditor   widget.Editor
	bmColorIdx      int
	bmTargetCanvas  *HexCanvas
	btnCycleBMColor widget.Clickable
	btnSaveBM       widget.Clickable

	// Code Exporter Drawer Widgets
	exportFmtIdx   int
	btnCycleExpFmt widget.Clickable
	btnCopyExport  widget.Clickable

	// Start Screen & Recent Files (up to 4)
	btnWelcomeNew      widget.Clickable
	btnWelcomeOpen     widget.Clickable
	btnWelcomeSettings widget.Clickable
	RecentFiles        []string
	recentFileMeta     map[string]recentFileStat
	recentFileClicks   [maxRecentFiles]widget.Clickable

	// Workstation Settings State
	Settings   WorkstationSettings
	SettingsUI SettingsUIState

	// Resizable & Collapsible Dock Panel Splitters
	leftSplitTag      int
	rightSplitTag     int
	bottomSplitTag    int
	draggingSplit     int // 0=none, 1=left, 2=right, 3=bottom
	splitStartCoord   float32
	splitStartVal     float32
	lastWorkspaceH    int
	lastAvailDp       int
	lastEffLeftW      int
	lastEffRightW     int
	lastEffShowLeft   bool
	lastEffShowRight  bool
	lastEffShowBottom bool
	emptyDockOverride bool
	btnToggleLeft     widget.Clickable
	btnToggleRight    widget.Clickable
	btnToggleBottom   widget.Clickable

	// Unsaved Changes Close Confirmation Modal
	showCloseConfirm bool
	pendingCloseIdx  int
	pendingCloseAll  bool
	modalBackdropTag int
	wasModalOpen     bool
	modalBackdropBlk widget.Clickable
	btnConfirmSave   widget.Clickable
	btnConfirmDisc   widget.Clickable
	btnConfirmCancel widget.Clickable

	// Hex Canvas Right-Click Floating Context Menu
	showCtxMenu           bool
	ctxMenuPos            f32.Point
	ctxMenuTarget         *HexCanvas
	lastCanvasOrigin      image.Point
	lastRightCanvasOrigin image.Point
	ctxBackdropTag        int
	ctxMenuCardTag        int
	ctxBackdropClk        widget.Clickable
	ctxMenuBtns           [11]widget.Clickable

	// Checksum Inspection & Repair Modal
	ChecksumModal   ChecksumModalState
	btnChecksumOpen widget.Clickable

	// Side-by-Side Synchronized Split-View Binary Diff
	SplitDiffMode       bool
	SplitDiffTargetIdx  int
	SplitDiffSyncScroll bool
	SplitDiffShiftBytes int // right offset = left offset + SplitDiffShiftBytes
	splitDiffLeftBuf    *buffer.BinaryBuffer
	splitDiffRightBuf   *buffer.BinaryBuffer
	splitDiffLeftRev    uint64
	splitDiffRightRev   uint64
	splitDiffLastShift  int
	btnExitSplitDiff    widget.Clickable
	btnSplitToggleSync  widget.Clickable
	btnSplitShiftM16    widget.Clickable
	btnSplitShiftM1     widget.Clickable
	btnSplitShiftZero   widget.Clickable
	btnSplitShiftP1     widget.Clickable
	btnSplitShiftP16    widget.Clickable

	// Command Palette & Shortcut Help Modal (Ctrl+Shift+P / F1)
	CommandPalette CommandPaletteState
	btnPaletteOpen widget.Clickable

	// Built-in Live Structure Template Editor Modal (.hexpat / C .h)
	TemplateEditor TemplateEditorModalState

	// Low-Level OS Inspector Modal (Process RAM & Raw Disk Sectors)
	SystemModal      SystemModalState
	btnSystemOpen    widget.Clickable
	btnWelcomeSystem widget.Clickable
	btnWriteRAM      widget.Clickable

	// RAM Live Patch Confirmation Modal
	showRAMConfirm  bool
	pendingRAMBuf   *buffer.BinaryBuffer
	pendingRAMRev   uint64
	pendingRAMPID   uint32
	pendingRAMAddr  uint64
	pendingRAMSpans []buffer.ModifiedSpan
	btnRAMConfirmOK widget.Clickable
	btnRAMConfirmNo widget.Clickable

	// Auto-Save Crash Recovery Banner & Periodic Snapshot State
	pendingRecovery    *project.RecoverySnapshot
	btnRecoveryRestore widget.Clickable
	btnRecoveryDiscard widget.Clickable
	lastRecoverySave   time.Time
	lastRecoverySig    string

	StatusBanner    string
	btnStatusCancel widget.Clickable
	btnExtReload    widget.Clickable
	btnExtDismiss   widget.Clickable
	brandIconOp     paint.ImageOp
	hasBrandIcon    bool
	asyncActions    chan func()
	activeWin       atomic.Pointer[app.Window]
	dialogBusy      atomic.Bool
}

var (
	bitwiseOps   = []string{"XOR", "AND", "OR", "NOT", "SHL", "SHR", "ADD", "SUB", "REV"}
	exportFmts   = []string{"GO", "C", "RUST", "PYTHON", "HEXDUMP", "BASE64", "RAW_HEX"}
	bmColorPool  = []uint32{0xFFE5A93C, 0xFF4A90E2, 0xFF56B6C2, 0xFF98C379, 0xFFE06C75}
	bmColorNames = []string{"Signal Amber", "Logic Blue", "Diag Teal", "Status Green", "Alert Rust"}
)

// NewWorkstationApp constructs the main workstation application controller.
func NewWorkstationApp(rootDir string, initialFiles []string) *WorkstationApp {
	ws := &WorkstationApp{
		RootDir:          rootDir,
		Theme:            NewWorkstationTheme(),
		Panels:           NewPanelsState(),
		StatusBanner:     "준비 완료 — 새 파일을 만들거나 분석할 파일을 드래그 앤 드롭하세요.",
		asyncActions:     make(chan func(), 16),
		tabHoveredIdx:       -1,
		dragTagIdx:          -1,
		dragCandidateIdx:    -1,
		ShowHomeView:        true,
		SplitDiffSyncScroll: true,
	}
	ws.tabList.Axis = layout.Horizontal
	ws.tabList.ScrollAnyAxis = true
	ws.toolbarList.Axis = layout.Horizontal
	ws.toolbarList.ScrollAnyAxis = true
	ws.extraToolsList.Axis = layout.Horizontal
	ws.extraToolsList.ScrollAnyAxis = true
	ws.drawerList.Axis = layout.Horizontal
	ws.drawerList.ScrollAnyAxis = true
	ws.gotoEditor.SingleLine = true
	ws.gotoEditor.Submit = true
	ws.searchEditor.SingleLine = true
	ws.searchEditor.Submit = true
	ws.fillHexEditor.SingleLine = true
	ws.fillHexEditor.Submit = true
	ws.fillHexEditor.SetText("90")
	ws.bitOperandEd.SingleLine = true
	ws.bitOperandEd.Submit = true
	ws.bitOperandEd.SetText("0x5A")
	ws.bmLabelEditor.SingleLine = true
	ws.bmLabelEditor.Submit = true
	ws.bmLabelEditor.SetText("Custom_Region")
	ws.selBlockStartEd.SingleLine = true
	ws.selBlockStartEd.Submit = true
	ws.selBlockLenEd.SingleLine = true
	ws.selBlockLenEd.Submit = true
	ws.calcEd.SingleLine = true
	ws.calcEd.Submit = true
	ws.calcEd.SetText("cur + 0x10")

	if len(embeddedBrandIconPNG) > 0 {
		if decoded, err := png.Decode(bytes.NewReader(embeddedBrandIconPNG)); err == nil {
			ws.brandIconOp = paint.NewImageOp(decoded)
			ws.hasBrandIcon = true
		}
	}

	ws.loadRecentFiles()
	ws.loadSettings()
	ws.initSystemModal()
	ws.initCommandPalette()
	ws.initTemplateEditorModal()
	if snap, err := project.LoadRecovery(rootDir); err == nil && snap != nil && len(snap.Tabs) > 0 {
		ws.pendingRecovery = snap
	}

	for _, p := range initialFiles {
		if buf, err := buffer.FromFile(p); err == nil {
			ws.AddBufferTab(buf)
		}
	}
	return ws
}

// Layout renders the full workstation frame.
func (ws *WorkstationApp) invalidateWin() {
	if w := ws.activeWin.Load(); w != nil {
		w.Invalidate()
	}
}

func (ws *WorkstationApp) Layout(gtx C, w *app.Window) D {
	if w != nil {
		ws.activeWin.Store(w)
	}
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.ChassisSlate)

	if ws.Panels != nil && ws.Panels.Hooks.Invalidate == nil {
		ws.bindBottomDockHooks(w)
	}

	ws.handleGlobalActions(gtx, w)
	ws.maybeAutoSaveRecovery(gtx.Now)
	modalOpen := ws.isAnyModalOpen()
	if modalOpen && !ws.wasModalOpen {
		ws.showCtxMenu = false
		ws.draggingSplit = 0
		ws.isTabDragging = false
		ws.dragTagIdx = -1
		ws.dragCandidateIdx = -1
		if ws.CommandPalette.Visible {
			gtx.Execute(key.FocusCmd{Tag: &ws.CommandPalette.queryEd})
		} else if ws.TemplateEditor.Visible {
			gtx.Execute(key.FocusCmd{Tag: &ws.TemplateEditor.codeEd})
		} else {
			gtx.Execute(key.FocusCmd{Tag: nil})
		}
	}
	ws.wasModalOpen = modalOpen

	hc := ws.ActiveCanvas()
	if hc == nil && !ws.ShowSettingsView {
		ws.ShowHomeView = true
	}
	ws.Panels.SyncWithNotify(hc, func() {
		if w != nil {
			w.Invalidate()
		}
	})

	renderMain := func(gtx C) D {
		// 1. Settings View Mode (Top Tab Deck + Full Settings Studio + Status Bar)
		if ws.ShowSettingsView {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return ws.layoutTopTabDeck(gtx)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Flexed(1, func(gtx C) D {
					return ws.layoutSettingsPanel(gtx)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(func(gtx C) D {
					return ws.layoutStatusBar(gtx, hc)
				}),
			)
		}

		// 2. Start / Welcome View Mode (Top Tab Deck + Optional Recovery Banner + Center Drag-and-Drop Studio + Status Bar)
		if ws.ShowHomeView || hc == nil {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return ws.layoutTopTabDeck(gtx)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(func(gtx C) D {
					if ws.pendingRecovery == nil {
						return D{}
					}
					return ws.layoutRecoveryBanner(gtx)
				}),
				layout.Flexed(1, func(gtx C) D {
					return ws.layoutWelcomeScreen(gtx, w)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(func(gtx C) D {
					return ws.layoutStatusBar(gtx, nil)
				}),
			)
		}

		emptyBuf := ws.isEmptyUntitledBuffer(hc)
		allowDocks := !emptyBuf || ws.emptyDockOverride
		availDp := int(float32(gtx.Constraints.Max.X) / gtx.Metric.PxPerDp)
		effShowLeft := ws.Settings.ShowLeftDock && allowDocks
		effShowRight := ws.Settings.ShowRightDock && allowDocks
		effShowBottom := ws.Settings.ShowBottomDock && allowDocks
		effLeftW := ws.Settings.LeftDockWidth
		effRightW := ws.Settings.RightDockWidth
		if availDp < 1200 {
			if effLeftW > 210 {
				effLeftW = 210
			}
			if effRightW > 235 {
				effRightW = 235
			}
		}
		if availDp < 960 && effShowLeft && effShowRight {
			effShowLeft = false
		}
		ws.lastAvailDp = availDp
		ws.lastEffLeftW = effLeftW
		ws.lastEffRightW = effRightW
		ws.lastEffShowLeft = effShowLeft
		ws.lastEffShowRight = effShowRight
		ws.lastEffShowBottom = effShowBottom

		bottomRatio := ws.Settings.BottomDockRatio
		if bottomRatio < 0.14 || bottomRatio > 0.62 {
			bottomRatio = 0.28
		}
		topWeight := float32(1.0)
		if effShowBottom {
			topWeight = 1.0 - bottomRatio
		}

		topAccumY := 0
		leftAccumX := 0

		// 3. Active Binary Editor Workstation Mode
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Row 1: Top Workspace Tab Deck (File Tabs + Drag & Drop + Settings Tab)
			layout.Rigid(func(gtx C) D {
				d := ws.layoutTopTabDeck(gtx)
				topAccumY += d.Size.Y
				return d
			}),
			layout.Rigid(func(gtx C) D {
				d := DrawRuleH(gtx, p.HairlineRule)
				topAccumY += d.Size.Y
				return d
			}),

			// Row 2: Reorganized Grouped Command Toolbar
			layout.Rigid(func(gtx C) D {
				d := ws.layoutCommandToolbar(gtx)
				topAccumY += d.Size.Y
				return d
			}),
			layout.Rigid(func(gtx C) D {
				d := DrawRuleH(gtx, p.HairlineRule)
				topAccumY += d.Size.Y
				return d
			}),

			// Optional Crash Recovery Banner
			layout.Rigid(func(gtx C) D {
				if ws.pendingRecovery == nil {
					return D{}
				}
				d := ws.layoutRecoveryBanner(gtx)
				topAccumY += d.Size.Y
				return d
			}),

			// Row 2b: Optional Collapsible Extra Analysis/Display Tools Strip
			layout.Rigid(func(gtx C) D {
				if !ws.ShowExtraTools {
					return D{}
				}
				d := ws.layoutExtraToolsBar(gtx)
				topAccumY += d.Size.Y
				return d
			}),

			// Row 3: Optional Secondary Engineering Tool Drawer (Fill / Bitwise / Bookmark / Exporter)
			layout.Rigid(func(gtx C) D {
				if ws.ActiveDrawer == DrawerNone {
					return D{}
				}
				d := ws.layoutActiveDrawer(gtx, hc)
				topAccumY += d.Size.Y
				return d
			}),

			// Row 3b: Clean Empty-Buffer Guidance Banner (disappears automatically on file open or first byte edit)
			layout.Rigid(func(gtx C) D {
				if !emptyBuf {
					return D{}
				}
				d := ws.layoutEmptyBufferBanner(gtx, w)
				topAccumY += d.Size.Y
				return d
			}),

			// Row 4: Center 3-Column Workstation (Resizable Left Dock | Center Hex / Split Diff | Resizable Right Dock)
			layout.Flexed(topWeight, func(gtx C) D {
				statusH := gtx.Dp(unit.Dp(34)) + 1
				workH := gtx.Constraints.Max.Y
				if effShowBottom && topWeight > 0.05 {
					workH = int(float32(gtx.Constraints.Max.Y) / topWeight)
				}
				if workH < 200 {
					workH = gtx.Constraints.Max.Y
				}
				if avail := workH - statusH; avail > 200 {
					ws.lastWorkspaceH = avail
				} else {
					ws.lastWorkspaceH = workH
				}
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					// Left Dock (Resizable & Collapsible)
					layout.Rigid(func(gtx C) D {
						if !effShowLeft {
							return D{}
						}
						pxW := gtx.Dp(unit.Dp(effLeftW))
						gtx.Constraints.Min.X = pxW
						gtx.Constraints.Max.X = pxW
						d := ws.Panels.LayoutLeftDock(gtx, ws.Theme, hc, func() {
							ws.ActiveDrawer = DrawerBookmarkCreator
							ws.bmTargetCanvas = hc
							if hc != nil {
								s, _ := hc.SelectionRange()
								ws.bmLabelEditor.SetText(fmt.Sprintf("Bookmark_0x%04X", s))
							}
						}, func() {
							ws.openTemplateAction(w)
						})
						leftAccumX += d.Size.X
						return d
					}),
					layout.Rigid(func(gtx C) D {
						if !effShowLeft {
							return D{}
						}
						d := ws.layoutVerticalSplitter(gtx, &ws.leftSplitTag, 1)
						leftAccumX += d.Size.X
						return d
					}),

					// Center GPU Virtual Hex/ASCII Canvas (or Side-by-Side Split Diff)
					layout.Flexed(1, func(gtx C) D {
						ws.lastCanvasOrigin = image.Pt(leftAccumX, topAccumY)
						return ws.layoutCenterHexArea(gtx, w, hc)
					}),

					layout.Rigid(func(gtx C) D {
						if !effShowRight {
							return D{}
						}
						return ws.layoutVerticalSplitter(gtx, &ws.rightSplitTag, 2)
					}),
					// Right Dock: Live Data Inspector (Resizable & Collapsible)
					layout.Rigid(func(gtx C) D {
						if !effShowRight {
							return D{}
						}
						pxW := gtx.Dp(unit.Dp(effRightW))
						gtx.Constraints.Min.X = pxW
						gtx.Constraints.Max.X = pxW
						return ws.Panels.LayoutRightDock(gtx, ws.Theme, hc, func() {
							if hc != nil && hc.Buf != nil {
								ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
							}
							ws.StatusBanner = "데이터 인스펙터 패치 완료"
						})
					}),
				)
			}),

			// Draggable Horizontal Splitter above Bottom Dock (when expanded)
			layout.Rigid(func(gtx C) D {
				if !effShowBottom {
					return D{}
				}
				return ws.layoutHorizontalSplitter(gtx, &ws.bottomSplitTag)
			}),

			// Row 5: Bottom Forensics Console (Expanded) OR Compact 28dp Tab Strip (Collapsed)
			layout.Flexed(func() float32 {
				if !effShowBottom {
					return 0
				}
				return bottomRatio
			}(), func(gtx C) D {
				if !effShowBottom {
					return D{}
				}
				return ws.Panels.LayoutBottomDock(gtx, ws.Theme, hc, ws.allBuffers(), ws.SplitDiffMode, func(targetIdx int) {
					ws.toggleSplitDiff(targetIdx)
				})
			}),
			layout.Rigid(func(gtx C) D {
				if effShowBottom || (emptyBuf && !ws.emptyDockOverride) {
					return D{}
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
					layout.Rigid(func(gtx C) D {
						return ws.Panels.LayoutBottomTabStrip(gtx, ws.Theme, func(tabIdx int) {
							ws.emptyDockOverride = true
							ws.Settings.ShowBottomDock = true
							_ = ws.saveSettings()
						})
					}),
				)
			}),

			layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

			// Row 6: Status Bar
			layout.Rigid(func(gtx C) D {
				return ws.layoutStatusBar(gtx, hc)
			}),
		)
	}

	if !modalOpen && !ws.showCtxMenu {
		return renderMain(gtx)
	}

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx C) D {
			return renderMain(gtx.Disabled())
		}),
		layout.Expanded(func(gtx C) D {
			if ws.showRAMConfirm {
				return ws.layoutRAMConfirmModal(gtx, hc)
			}
			if ws.CommandPalette.Visible {
				return ws.layoutCommandPalette(gtx, w, hc)
			}
			if ws.TemplateEditor.Visible {
				return ws.layoutTemplateEditorModal(gtx, hc)
			}
			if ws.ChecksumModal.Visible {
				return ws.layoutChecksumModal(gtx, hc)
			}
			if ws.SystemModal.Visible {
				return ws.layoutSystemModal(gtx)
			}
			if ws.showCloseConfirm {
				return ws.layoutCloseConfirmModal(gtx, w)
			}
			if ws.showCtxMenu {
				target := ws.ctxMenuTarget
				if target == nil {
					target = hc
				}
				return ws.layoutHexContextMenu(gtx, target)
			}
			return D{}
		}),
	)
}

func (ws *WorkstationApp) layoutStatusBar(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	h := gtx.Dp(unit.Dp(34))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.BilletPanel)
	gtx.Constraints.Min = image.Pt(w, h)
	gtx.Constraints.Max = image.Pt(w, h)

	offText := "OFFSET: —"
	selText := "SEL: 0 B"
	byteText := "HEX: — | DEC: — | BIN: —"
	dirtyText := "MODIFIED: 0 B"
	modeText := "OVERWRITE"
	isOvr := true

	if hc != nil && hc.Buf != nil {
		isOvr = hc.OverwriteMode
		if !isOvr {
			modeText = "INSERT"
		}
		if hc.Buf.Len() > 0 {
			off := hc.CursorOffset
			sStart, sLen := hc.SelectionRange()
			bVal, ok := hc.Buf.GetByte(off)
			offText = fmt.Sprintf("OFFSET: 0x%08X (%d / %d B)", off, off, hc.Buf.Len())
			if hc.Buf.IsMapped && hc.Buf.IsPieceTable() {
				offText += " [MMAP+PT]"
			} else if hc.Buf.IsMapped {
				offText += " [MMAP]"
			} else if hc.Buf.SourceKind == "RAM" {
				offText += fmt.Sprintf(" [RAM PID:%d]", hc.Buf.SourcePID)
			} else if hc.Buf.SourceKind == "DISK" {
				secSz := uint64(hc.Buf.SectorSize())
				offText += fmt.Sprintf(" [DISK LBA:%d (%dB)]", hc.Buf.SourceAddr/secSz, secSz)
			}
			selText = fmt.Sprintf("SEL: %d B (0x%X)", sLen, sStart)
			if !ok {
				byteText = "EOF (새 바이트 입력 가능)"
			} else {
				ch := "·"
				if bVal >= 0x20 && bVal <= 0x7E {
					ch = fmt.Sprintf("'%c'", bVal)
				}
				byteText = fmt.Sprintf("HEX: 0x%02X | DEC: %03d | OCT: %03o | BIN: %08b | %s", bVal, bVal, bVal, bVal, ch)
			}
			dirtyText = fmt.Sprintf("MODIFIED: %d B", hc.Buf.ModifiedCount())
		}
	}

	if ws.btnStatusCancel.Clicked(gtx) && ws.Panels != nil {
		ws.Panels.CancelBackgroundAnalysis()
		ws.StatusBanner = "백그라운드 포렌식 분석이 취소되었습니다."
	}
	analyzing, pct, stage := false, 0, ""
	var structFields []templates.Field
	if ws.Panels != nil {
		analyzing, pct, stage = ws.Panels.AnalysisProgress()
		structFields = ws.Panels.StructFieldsSnapshot()
	}
	hoverSummary := formatHoverSummary(hc, structFields)

	layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return DrawMonoLabel(gtx, th, offText, unit.Sp(11), p.SignalAmber, true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawMonoLabel(gtx, th, selText, unit.Sp(11), p.TextAlabaster, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawMonoLabel(gtx, th, byteText, unit.Sp(11), p.DiagTeal, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				if analyzing {
					progTxt := fmt.Sprintf("[분석 중 %d%%]", pct)
					if stage != "" {
						progTxt = fmt.Sprintf("[분석 중 %d%% · %s]", pct, stage)
					}
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawMonoLabel(gtx, th, progTxt, unit.Sp(10.5), p.DiagTeal, true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ws.btnStatusCancel, "취소", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Flexed(1, func(gtx C) D {
							if hoverSummary != "" {
								return DrawMonoLabel(gtx, th, hoverSummary, unit.Sp(10.5), p.SignalAmber, true)
							}
							return DrawLabel(gtx, th, ws.StatusBanner, unit.Sp(10.5), p.StatusOK, false)
						}),
					)
				}
				if hoverSummary != "" {
					return DrawMonoLabel(gtx, th, hoverSummary, unit.Sp(10.5), p.SignalAmber, true)
				}
				return DrawLabel(gtx, th, ws.StatusBanner, unit.Sp(10.5), p.StatusOK, false)
			}),
			layout.Rigid(func(gtx C) D {
				return DrawMonoLabel(gtx, th, dirtyText, unit.Sp(11), p.TextSilver, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				if hc == nil || hc.Buf == nil || hc.Buf.SourceKind != "RAM" {
					return D{}
				}
				return layout.Inset{Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnWriteRAM, "RAM에 쓰기", true, false)
				})
			}),
			layout.Rigid(func(gtx C) D {
				if hc == nil || hc.Buf == nil {
					return D{}
				}
				return DrawInstrumentButton(gtx, th, &ws.btnToggleMode, modeText, false, isOvr)
			}),
		)
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutVerticalSplitter(gtx C, tag *int, which int) D {
	p := InstrumentColors
	w := gtx.Dp(unit.Dp(5))
	h := gtx.Constraints.Max.Y
	sz := image.Pt(w, h)

	defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
	pointer.CursorColResize.Add(gtx.Ops)
	event.Op(gtx.Ops, tag)

	hasDrag := false
	var lastDragX float32
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: tag,
			Kinds:  pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel,
		})
		if !ok {
			break
		}
		pe, isP := ev.(pointer.Event)
		if !isP {
			continue
		}
		switch pe.Kind {
		case pointer.Press:
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				ws.draggingSplit = which
				ws.splitStartCoord = pe.Position.X
				if which == 1 && ws.lastEffLeftW > 0 {
					ws.Settings.LeftDockWidth = ws.lastEffLeftW
				} else if which == 2 && ws.lastEffRightW > 0 {
					ws.Settings.RightDockWidth = ws.lastEffRightW
				}
				gtx.Execute(pointer.GrabCmd{Tag: tag, ID: pe.PointerID})
			}
		case pointer.Drag:
			if ws.draggingSplit == which {
				hasDrag = true
				lastDragX = pe.Position.X
			}
		case pointer.Release, pointer.Cancel:
			if ws.draggingSplit == which {
				ws.draggingSplit = 0
				hasDrag = false
				_ = ws.saveSettings()
			}
		}
	}
	if hasDrag && ws.draggingSplit == which {
		dxDp := int((lastDragX - ws.splitStartCoord) / gtx.Metric.PxPerDp)
		if dxDp != 0 {
			if which == 1 {
				maxLeft := 540
				if ws.lastAvailDp > 0 && ws.lastAvailDp < 1200 {
					maxLeft = 210
				}
				ws.Settings.LeftDockWidth += dxDp
				if ws.Settings.LeftDockWidth < 180 {
					ws.Settings.LeftDockWidth = 180
				} else if ws.Settings.LeftDockWidth > maxLeft {
					ws.Settings.LeftDockWidth = maxLeft
				}
			} else if which == 2 {
				maxRight := 540
				if ws.lastAvailDp > 0 && ws.lastAvailDp < 1200 {
					maxRight = 235
				}
				ws.Settings.RightDockWidth -= dxDp
				if ws.Settings.RightDockWidth < 220 {
					ws.Settings.RightDockWidth = 220
				} else if ws.Settings.RightDockWidth > maxRight {
					ws.Settings.RightDockWidth = maxRight
				}
			}
		}
	}

	FillRect(gtx, sz, p.ChassisSlate)
	lineCol := p.HairlineRule
	if ws.draggingSplit == which {
		lineCol = p.SignalAmber
	}
	FillBox(gtx, image.Rect(w/2, 0, w/2+1, h), lineCol)
	return D{Size: sz}
}

func (ws *WorkstationApp) layoutHorizontalSplitter(gtx C, tag *int) D {
	p := InstrumentColors
	h := gtx.Dp(unit.Dp(5))
	w := gtx.Constraints.Max.X
	sz := image.Pt(w, h)

	defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
	pointer.CursorRowResize.Add(gtx.Ops)
	event.Op(gtx.Ops, tag)

	hasDrag := false
	var lastDragY float32
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: tag,
			Kinds:  pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel,
		})
		if !ok {
			break
		}
		pe, isP := ev.(pointer.Event)
		if !isP {
			continue
		}
		switch pe.Kind {
		case pointer.Press:
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				ws.draggingSplit = 3
				ws.splitStartCoord = pe.Position.Y
				gtx.Execute(pointer.GrabCmd{Tag: tag, ID: pe.PointerID})
			}
		case pointer.Drag:
			if ws.draggingSplit == 3 {
				hasDrag = true
				lastDragY = pe.Position.Y
			}
		case pointer.Release, pointer.Cancel:
			if ws.draggingSplit == 3 {
				ws.draggingSplit = 0
				hasDrag = false
				_ = ws.saveSettings()
			}
		}
	}
	if hasDrag && ws.draggingSplit == 3 {
		dy := lastDragY - ws.splitStartCoord
		if dy != 0 {
			scale := float32(ws.lastWorkspaceH)
			if scale < 240 {
				scale = gtx.Metric.PxPerDp * 680.0
				if scale < 400 {
					scale = 400
				}
			}
			ws.Settings.BottomDockRatio -= dy / scale
			if ws.Settings.BottomDockRatio < 0.14 {
				ws.Settings.BottomDockRatio = 0.14
			} else if ws.Settings.BottomDockRatio > 0.62 {
				ws.Settings.BottomDockRatio = 0.62
			}
		}
	}

	FillRect(gtx, sz, p.ChassisSlate)
	lineCol := p.HairlineRule
	if ws.draggingSplit == 3 {
		lineCol = p.SignalAmber
	}
	FillBox(gtx, image.Rect(0, h/2, w, h/2+1), lineCol)
	return D{Size: sz}
}

func (ws *WorkstationApp) toggleSplitDiff(targetIdx int) {
	if ws.SplitDiffMode {
		ws.SplitDiffMode = false
		for _, c := range ws.Canvases {
			c.DiffOffsets = nil
		}
		ws.StatusBanner = "좌우 분할 비교 모드를 종료했습니다."
		return
	}
	if len(ws.Canvases) < 2 {
		ws.StatusBanner = "좌우 분할 비교를 사용하려면 2개 이상의 파일 탭이 열려 있어야 합니다."
		return
	}
	if targetIdx < 0 || targetIdx >= len(ws.Canvases) || targetIdx == ws.ActiveTab {
		targetIdx = (ws.ActiveTab + 1) % len(ws.Canvases)
	}
	ws.SplitDiffTargetIdx = targetIdx
	ws.SplitDiffMode = true
	ws.SplitDiffSyncScroll = true
	ws.SplitDiffShiftBytes = 0
	ws.refreshSplitDiffOffsets()
	ws.StatusBanner = fmt.Sprintf("좌우 분할 비교 활성화: %s <-> %s",
		ws.Canvases[ws.ActiveTab].Buf.DisplayName(),
		ws.Canvases[ws.SplitDiffTargetIdx].Buf.DisplayName())
}

func (ws *WorkstationApp) refreshSplitDiffOffsets() {
	if !ws.SplitDiffMode || len(ws.Canvases) < 2 {
		return
	}
	left := ws.ActiveCanvas()
	if ws.SplitDiffTargetIdx < 0 || ws.SplitDiffTargetIdx >= len(ws.Canvases) {
		ws.SplitDiffTargetIdx = (ws.ActiveTab + 1) % len(ws.Canvases)
	}
	right := ws.Canvases[ws.SplitDiffTargetIdx]
	if left == nil || right == nil || left == right {
		return
	}
	shift := ws.SplitDiffShiftBytes
	if shift == 0 {
		entries := diff.CompareReader(left.Buf, int64(left.Buf.Len()), right.Buf, int64(right.Buf.Len()), 500)
		diffMap := make(map[int]bool, 512)
		for _, e := range entries {
			limit := e.Length
			if limit > 256 {
				limit = 256
			}
			for k := 0; k < limit; k++ {
				diffMap[e.Offset+k] = true
			}
		}
		left.DiffOffsets = diffMap
		right.DiffOffsets = diffMap
	} else {
		// Byte-shifted aligned comparison: compare left[i] against right[i + shift] (capped to 256 KiB scan window for interactive responsiveness)
		leftDiff := make(map[int]bool, 512)
		rightDiff := make(map[int]bool, 512)
		lLen, rLen := left.Buf.Len(), right.Buf.Len()
		const maxShiftScan = 256 * 1024
		const maxDiffMarks = 16384
		lStart := 0
		if shift < 0 {
			for i := 0; i < -shift && i < lLen && len(leftDiff) < maxDiffMarks; i++ {
				leftDiff[i] = true
			}
			lStart = -shift
		} else {
			for j := 0; j < shift && j < rLen && len(rightDiff) < maxDiffMarks; j++ {
				rightDiff[j] = true
			}
		}
		scanEnd := lStart + maxShiftScan
		if scanEnd > lLen {
			scanEnd = lLen
		}
		for i := lStart; i < scanEnd && len(leftDiff) < maxDiffMarks; i++ {
			j := i + shift
			if j < 0 || j >= rLen {
				leftDiff[i] = true
				continue
			}
			lb, lok := left.Buf.GetByte(i)
			rb, rok := right.Buf.GetByte(j)
			if !lok || !rok || lb != rb {
				leftDiff[i] = true
				rightDiff[j] = true
			}
		}
		left.DiffOffsets = leftDiff
		right.DiffOffsets = rightDiff
	}
	if ws.splitDiffLeftBuf != left.Buf || ws.splitDiffRightBuf != right.Buf {
		right.TopRow = left.TopRow
	}
	ws.splitDiffLeftBuf = left.Buf
	ws.splitDiffRightBuf = right.Buf
	ws.splitDiffLeftRev = left.Buf.GetRevision()
	ws.splitDiffRightRev = right.Buf.GetRevision()
	ws.splitDiffLastShift = shift
}

// focusedCanvas returns the HexCanvas currently holding keyboard focus.
// In Split Diff mode, clicking the right pane routes keyboard navigation/editing to the right canvas.
func (ws *WorkstationApp) focusedCanvas(gtx C) *HexCanvas {
	if ws.SplitDiffMode && len(ws.Canvases) >= 2 &&
		ws.SplitDiffTargetIdx >= 0 && ws.SplitDiffTargetIdx < len(ws.Canvases) &&
		ws.SplitDiffTargetIdx != ws.ActiveTab {
		rightHC := ws.Canvases[ws.SplitDiffTargetIdx]
		if rightHC != nil && gtx.Source.Focused(rightHC.FocusTag()) {
			return rightHC
		}
	}
	return ws.ActiveCanvas()
}

func (ws *WorkstationApp) layoutCenterHexArea(gtx C, w *app.Window, hc *HexCanvas) D {
	if hc == nil {
		return D{}
	}
	p := InstrumentColors
	th := ws.Theme

	hc.CheckExternalChange(false)
	if hc.HoverValid && hc.Buf != nil && ws.Panels != nil {
		ann := resolveOffsetAnnotation(hc.HoverOffset, hc.Buf.BookmarksSnapshot(), ws.Panels.StructFieldsSnapshot())
		if xAnn := ws.Panels.ResolveXRefAnnotation(hc.Buf, hc.HoverOffset); xAnn != "" {
			if ann != "" {
				ann += " · " + xAnn
			} else {
				ann = xAnn
			}
		}
		hc.HoverAnnotation = ann
	} else {
		hc.HoverAnnotation = ""
	}
	extAlert := hc.extChangeDetected
	extBannerH := 0
	renderCanvasBody := func(gtx C) D {
		if ws.SplitDiffMode {
			if len(ws.Canvases) < 2 {
				ws.SplitDiffMode = false
				ws.SplitDiffTargetIdx = 0
				hc.DiffOffsets = nil
			} else {
				if ws.SplitDiffTargetIdx < 0 || ws.SplitDiffTargetIdx >= len(ws.Canvases) || ws.SplitDiffTargetIdx == ws.ActiveTab {
					ws.SplitDiffTargetIdx = (ws.ActiveTab + 1) % len(ws.Canvases)
				}
				rightHC := ws.Canvases[ws.SplitDiffTargetIdx]
				if rightHC != nil && hc.Buf != nil && rightHC.Buf != nil {
					if ws.splitDiffLeftBuf != hc.Buf || ws.splitDiffRightBuf != rightHC.Buf ||
						ws.splitDiffLeftRev != hc.Buf.GetRevision() || ws.splitDiffRightRev != rightHC.Buf.GetRevision() ||
						ws.splitDiffLastShift != ws.SplitDiffShiftBytes {
						ws.refreshSplitDiffOffsets()
					}
				}
			}
		}

		if ws.SplitDiffMode && len(ws.Canvases) >= 2 && ws.SplitDiffTargetIdx >= 0 && ws.SplitDiffTargetIdx < len(ws.Canvases) && ws.SplitDiffTargetIdx != ws.ActiveTab {
			rightHC := ws.Canvases[ws.SplitDiffTargetIdx]
			if ws.btnExitSplitDiff.Clicked(gtx) {
				ws.toggleSplitDiff(ws.SplitDiffTargetIdx)
				return hc.layoutWithSync(gtx, th, ws, w)
			}
			if ws.btnSplitToggleSync.Clicked(gtx) {
				ws.SplitDiffSyncScroll = !ws.SplitDiffSyncScroll
			}
			shiftChanged := false
			if ws.btnSplitShiftM16.Clicked(gtx) {
				ws.SplitDiffShiftBytes -= 16
				shiftChanged = true
			}
			if ws.btnSplitShiftM1.Clicked(gtx) {
				ws.SplitDiffShiftBytes--
				shiftChanged = true
			}
			if ws.btnSplitShiftZero.Clicked(gtx) {
				ws.SplitDiffShiftBytes = 0
				shiftChanged = true
			}
			if ws.btnSplitShiftP1.Clicked(gtx) {
				ws.SplitDiffShiftBytes++
				shiftChanged = true
			}
			if ws.btnSplitShiftP16.Clicked(gtx) {
				ws.SplitDiffShiftBytes += 16
				shiftChanged = true
			}
			if shiftChanged {
				ws.refreshSplitDiffOffsets()
				if ws.SplitDiffSyncScroll && hc.BytesPerRow > 0 {
					rTop := hc.TopRow + ws.SplitDiffShiftBytes/hc.BytesPerRow
					if rTop < 0 {
						rTop = 0
					}
					rightHC.TopRow = rTop
				}
			}
			leftScrolled := false
			bannerH := gtx.Dp(unit.Dp(36))
			leftW := 0

			dims := layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Split Diff Banner
				layout.Rigid(func(gtx C) D {
					bw := gtx.Constraints.Max.X
					FillRect(gtx, image.Pt(bw, bannerH), p.HeaderStrip)
					FillBox(gtx, image.Rect(0, bannerH-1, bw, bannerH), p.AlertRust)
					gtxBanner := gtx
					gtxBanner.Constraints.Min = image.Pt(bw, bannerH)
					gtxBanner.Constraints.Max = image.Pt(bw, bannerH)
					layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxBanner, func(gtx C) D {
						syncLbl := "스크롤 동기화: ON"
						if !ws.SplitDiffSyncScroll {
							syncLbl = "독립 스크롤"
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								title := fmt.Sprintf("분할 비교: %s  vs  %s (시프트 %+d B)",
									hc.Buf.DisplayName(), rightHC.Buf.DisplayName(), ws.SplitDiffShiftBytes)
								return DrawLabel(gtx, th, title, unit.Sp(10.5), p.SignalAmber, true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitToggleSync, syncLbl, false, ws.SplitDiffSyncScroll)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitShiftM16, "-16", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitShiftM1, "-1", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitShiftZero, "0", false, ws.SplitDiffShiftBytes == 0)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitShiftP1, "+1", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnSplitShiftP16, "+16", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnExitSplitDiff, "종료", false, false)
							}),
						)
					})
					return D{Size: image.Pt(bw, bannerH)}
				}),
				// Side-by-side synchronized or independent HexCanvases
				layout.Flexed(1, func(gtx C) D {
					if rightHC.HoverValid && rightHC.Buf != nil {
						rightHC.HoverAnnotation = resolveOffsetAnnotation(rightHC.HoverOffset, rightHC.Buf.BookmarksSnapshot(), nil)
					} else {
						rightHC.HoverAnnotation = ""
					}
					shiftRows := 0
					if hc.BytesPerRow > 0 {
						shiftRows = ws.SplitDiffShiftBytes / hc.BytesPerRow
					}
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Flexed(0.5, func(gtx C) D {
							prevOff, prevSelS, prevSelE := hc.CursorOffset, hc.SelStart, hc.SelEnd
							d, mod := hc.Layout(gtx, th)
							leftW = d.Size.X
							if hc.lastFrameScrolled && ws.SplitDiffSyncScroll {
								leftScrolled = true
								rTop := hc.TopRow + shiftRows
								if rTop < 0 {
									rTop = 0
								}
								rightHC.TopRow = rTop
							}
							if mod {
								ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
								ws.refreshSplitDiffOffsets()
							}
							if mod || hc.CursorOffset != prevOff || hc.SelStart != prevSelS || hc.SelEnd != prevSelE {
								ws.Panels.SyncWithNotify(hc, func() {
									if w != nil {
										w.Invalidate()
									}
								})
							}
							return d
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.SignalAmber) }),
						layout.Flexed(0.5, func(gtx C) D {
							d, mod := rightHC.Layout(gtx, th)
							if !leftScrolled && rightHC.lastFrameScrolled && ws.SplitDiffSyncScroll {
								lTop := rightHC.TopRow - shiftRows
								if lTop < 0 {
									lTop = 0
								}
								hc.TopRow = lTop
							}
							if mod {
								ws.ChecksumModal.ClearAppliedForBuf(rightHC.Buf)
								ws.refreshSplitDiffOffsets()
							}
							return d
						}),
					)
				}),
			)

			ws.lastRightCanvasOrigin = image.Pt(ws.lastCanvasOrigin.X+leftW+1, ws.lastCanvasOrigin.Y+extBannerH+bannerH)
			if hc.ContextMenuRequested {
				hc.ContextMenuRequested = false
				ws.showCtxMenu = true
				ws.ctxMenuTarget = hc
				ws.ctxMenuPos = f32.Pt(
					hc.ContextMenuPos.X+float32(ws.lastCanvasOrigin.X),
					hc.ContextMenuPos.Y+float32(ws.lastCanvasOrigin.Y+extBannerH+bannerH),
				)
			} else if rightHC.ContextMenuRequested {
				rightHC.ContextMenuRequested = false
				ws.showCtxMenu = true
				ws.ctxMenuTarget = rightHC
				ws.ctxMenuPos = f32.Pt(
					rightHC.ContextMenuPos.X+float32(ws.lastRightCanvasOrigin.X),
					rightHC.ContextMenuPos.Y+float32(ws.lastRightCanvasOrigin.Y),
				)
			}
			return dims
		}

		dims := hc.layoutWithSync(gtx, th, ws, w)
		if hc.ContextMenuRequested {
			hc.ContextMenuRequested = false
			ws.showCtxMenu = true
			ws.ctxMenuTarget = hc
			ws.ctxMenuPos = f32.Pt(
				hc.ContextMenuPos.X+float32(ws.lastCanvasOrigin.X),
				hc.ContextMenuPos.Y+float32(ws.lastCanvasOrigin.Y+extBannerH),
			)
		}
		return dims
	}

	if !extAlert {
		return renderCanvasBody(gtx)
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			d := ws.layoutExternalChangeBanner(gtx, hc)
			extBannerH = d.Size.Y
			return d
		}),
		layout.Flexed(1, renderCanvasBody),
	)
}

func (hc *HexCanvas) layoutWithSync(gtx C, th *WorkstationTheme, ws *WorkstationApp, w *app.Window) D {
	prevOff, prevSelS, prevSelE := hc.CursorOffset, hc.SelStart, hc.SelEnd
	dims, mod := hc.Layout(gtx, th)
	if mod {
		ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
	}
	if mod || hc.CursorOffset != prevOff || hc.SelStart != prevSelS || hc.SelEnd != prevSelE {
		ws.Panels.SyncWithNotify(hc, func() {
			if w != nil {
				w.Invalidate()
			}
		})
	}
	return dims
}

// RunWindowLoop executes the main Gio GPU frame loop for the given Window.
func (ws *WorkstationApp) RunWindowLoop(w *app.Window, selfTest bool) error {
	defer ws.closeAllBuffers()

	var ops op.Ops
	var postViewFrames atomic.Int64
	seenViewEvent := false
	var activeHWND uintptr
	var activeHWNDAtom atomic.Uintptr
	icoPath := filepath.Join(ws.RootDir, "assets", "icons", "app_icon.ico")
	screenshotDir := os.Getenv("AGY_SCREENSHOT_DIR")
	var selfTestDone atomic.Bool
	if selfTest && screenshotDir != "" {
		// Run async screenshot stepper so PrintWindow never deadlocks Gio's FrameEvent pump.
		go func() {
			waitForFrame := func(minFrames int64) {
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					w.Invalidate()
					time.Sleep(80 * time.Millisecond)
					if postViewFrames.Load() >= minFrames && activeHWNDAtom.Load() != 0 {
						return
					}
				}
			}
			snap := func(name string) {
				hwnd := activeHWNDAtom.Load()
				if hwnd == 0 {
					return
				}
				if err := platform.CaptureWindowPNG(hwnd, filepath.Join(screenshotDir, name)); err != nil {
					fmt.Fprintf(os.Stderr, "self-test capture %s error: %v\n", name, err)
				}
			}
			waitForFrame(2)
			snap("01_start_screen.png")

			ws.asyncActions <- func() {
				demoPath := filepath.Join(ws.RootDir, "assets", "samples", "demo_firmware.bin")
				demoA := buffer.CreateDemoFirmware(demoPath)
				rawB := append([]byte{0x90}, demoA.Bytes()...)
				demoB := buffer.New(rawB, "")
				demoB.CustomTitle = "demo_shifted.bin"
				ws.AddBufferTab(demoA)
				ws.AddBufferTab(demoB)
				ws.ActiveTab = 0
				ws.ShowExtraTools = true
				ws.Settings.ShowBottomDock = true
				ws.emptyDockOverride = true
				ws.Panels.selectBottomTab(5) // Diff tab (Categorized + Resync)
				ws.Panels.ResyncDiffMode = true
				ws.Panels.diffTargetIdx = 1
				ws.Panels.Sync(ws.ActiveCanvas())
				ws.Panels.runDiffComparison(ws.ActiveCanvas(), demoB)
				if hc := ws.ActiveCanvas(); hc != nil {
					hc.HoverValid = true
					hc.HoverOffset = 0
					hc.HoverPos = f32.Pt(185, 85)
				}
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("02_editor_tabs.png")

			ws.asyncActions <- func() {
				if hc := ws.ActiveCanvas(); hc != nil && hc.Buf != nil {
					hc.Buf.WriteByte(0x04, 0x02, "버전 패치 (Major=2)")
					hc.HoverValid = false
				}
				ws.Panels.showHistoryView = true
				ws.Panels.selectBottomTab(8) // Crypto Pipeline
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("03_history_crypto.png")

			ws.asyncActions <- func() {
				ws.ShowSettingsView = true
				ws.SettingsUI.ActiveCategory = 1
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("04_settings_color.png")

			// v4.1 Visual QA captures: Select Block, Jump History, Disasm branch jump + CFG,
			// Command Palette, Shortcut Help, Visual Studio, Strings Filter, RAM Scanner, and 1100x680 min-width.
			ws.asyncActions <- func() {
				ws.ShowSettingsView = false
				ws.ShowHomeView = false
				ws.Panels.showHistoryView = false
				// Create an x86-64 machine code sample with call/je/jmp/ret for real branch-jump & CFG inspection
				codeSample := []byte{
					0x55,                         // push rbp
					0x48, 0x89, 0xE5,             // mov rbp, rsp
					0xE8, 0x09, 0x00, 0x00, 0x00, // call +9 (0x12)
					0x85, 0xC0,                   // test eax, eax
					0x74, 0x04,                   // je +4 (0x11)
					0x31, 0xC0,                   // xor eax, eax
					0xEB, 0x01,                   // jmp +1 (0x12)
					0x90,                         // nop
					0x5D,                         // pop rbp
					0xC3,                         // ret
					0x48, 0x83, 0xEC, 0x20,       // sub rsp, 0x20
					0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
					0x48, 0x83, 0xC4, 0x20,       // add rsp, 0x20
					0xC3,                         // ret
				}
				codeBuf := buffer.New(codeSample, "")
				codeBuf.CustomTitle = "sample_x64.bin"
				ws.AddBufferTab(codeBuf)
				if hc := ws.ActiveCanvas(); hc != nil {
					hc.SelectRange(0x00, 4, hc.VisRows())
					hc.SelectRange(0x04, 5, hc.VisRows()) // populate JumpHistory
				}
				ws.ShowExtraTools = true
				ws.ActiveDrawer = DrawerSelectBlock
				ws.selBlockStartEd.SetText("0x04")
				ws.selBlockLenEd.SetText("12")
				ws.Settings.ShowBottomDock = true
				ws.Panels.selectBottomTab(3) // Disasm
				ws.Panels.disasmShowCFG = false
				ws.Panels.Sync(ws.ActiveCanvas())
			}
			w.Invalidate()
			time.Sleep(350 * time.Millisecond)
			snap("05_selectblock_disasm_branch.png")

			ws.asyncActions <- func() {
				ws.Panels.disasmShowCFG = true
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("06_disasm_cfg_blocks.png")

			ws.asyncActions <- func() {
				ws.ActiveDrawer = DrawerNone
				ws.CommandPalette.Visible = true
				ws.CommandPalette.HelpMode = false
				ws.CommandPalette.queryEd.SetText("")
				ws.CommandPalette.selected = 0
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("07_command_palette.png")

			ws.asyncActions <- func() {
				ws.CommandPalette.Visible = true
				ws.CommandPalette.HelpMode = true
				ws.CommandPalette.queryEd.SetText("")
			}
			w.Invalidate()
			time.Sleep(250 * time.Millisecond)
			snap("08_shortcut_help.png")

			ws.asyncActions <- func() {
				ws.CommandPalette.Visible = false
				ws.ActiveTab = 0 // demo_firmware.bin
				ws.Panels.selectBottomTab(13) // Visual Studio
				ws.Panels.Visual.zoomIdx = 1  // 2x
				ws.Panels.Sync(ws.ActiveCanvas())
			}
			w.Invalidate()
			time.Sleep(350 * time.Millisecond)
			snap("09_visual_studio_2x.png")

			ws.asyncActions <- func() {
				ws.Panels.selectBottomTab(2) // Strings Extractor
				ws.Panels.Sync(ws.ActiveCanvas())
			}
			w.Invalidate()
			time.Sleep(350 * time.Millisecond)
			snap("10_strings_filter_export.png")

			ws.asyncActions <- func() {
				ws.openSystemModal()
				ws.SystemModal.ActiveTab = 2 // RAM Value Scanner
				ws.SystemModal.scanValueEd.SetText("100")
			}
			w.Invalidate()
			time.Sleep(350 * time.Millisecond)
			snap("11_ram_scanner_modal.png")

			ws.asyncActions <- func() {
				ws.SystemModal.Visible = false
				ws.ActiveTab = len(ws.Canvases) - 1 // sample_x64.bin
				ws.ActiveDrawer = DrawerSelectBlock
				ws.Panels.selectBottomTab(3) // Disasm
				ws.Panels.disasmShowCFG = false
				ws.Panels.Sync(ws.ActiveCanvas())
				w.Option(app.Size(unit.Dp(1100), unit.Dp(680)))
			}
			w.Invalidate()
			time.Sleep(450 * time.Millisecond)
			snap("12_min_width_1100.png")

			selfTestDone.Store(true)
			w.Invalidate()
		}()
	}

	for {
		ev := w.Event()
		if ws.handlePlatformWindowEvent(ev, w, icoPath, &activeHWND, &activeHWNDAtom) {
			seenViewEvent = true
			if selfTest {
				go func() {
					time.Sleep(50 * time.Millisecond)
					w.Invalidate()
				}()
			}
			continue
		}
		switch e := ev.(type) {
		case app.DestroyEvent:
			return e.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			ws.Layout(gtx, w)
			if selfTest && seenViewEvent {
				gtx.Execute(op.InvalidateCmd{})
			}
			e.Frame(gtx.Ops)

			if selfTest && seenViewEvent {
				curFrames := postViewFrames.Add(1)
				if screenshotDir != "" {
					if selfTestDone.Load() {
						return nil
					}
					continue
				}
				switch curFrames {
				case 2:
					demoPath := filepath.Join(ws.RootDir, "assets", "samples", "demo_firmware.bin")
					ws.AddBufferTab(buffer.CreateDemoFirmware(demoPath))
					ws.createNewUntitledTab()
				case 4:
					ws.ShowSettingsView = true
					ws.SettingsUI.ActiveCategory = 1 // Colors & Theme Studio
				case 6:
					ws.SettingsUI.ActiveCategory = 0 // Viewport & Layout
				case 8:
					return nil
				}
			}
		}
	}
}

func (ws *WorkstationApp) handleDroppedPaths(w *app.Window, paths []string) {
	go func(dropped []string) {
		var loaded []*buffer.BinaryBuffer
		var loadedProj *project.Project
		var loadedProjPath string
		var loadedTplName string
		var loadedTplRaw []byte
		var loadedYARAName string
		var loadedYARARaw string
		var firstErr error
		failed := 0
		skippedDirs := 0
		for _, p := range dropped {
			if st, serr := os.Stat(p); serr == nil && st.IsDir() {
				skippedDirs++
				continue
			}
			ext := strings.ToLower(filepath.Ext(p))
			switch ext {
			case ".agyproj":
				if pr, err := project.Load(p); err == nil {
					loadedProj = pr
					loadedProjPath = p
				} else {
					failed++
					if firstErr == nil {
						firstErr = err
					}
				}
			case ".hexpat", ".bt", ".h":
				if raw, err := readCappedDropFile(p, 2*1024*1024); err == nil {
					loadedTplName = filepath.Base(p)
					loadedTplRaw = raw
				} else {
					failed++
					if firstErr == nil {
						firstErr = err
					}
				}
			case ".yar", ".yara":
				if raw, err := readCappedDropFile(p, 2*1024*1024); err == nil {
					loadedYARAName = filepath.Base(p)
					loadedYARARaw = string(raw)
				} else {
					failed++
					if firstErr == nil {
						firstErr = err
					}
				}
			default:
				if buf, err := buffer.FromFile(p); err == nil {
					loaded = append(loaded, buf)
				} else {
					failed++
					if firstErr == nil {
						firstErr = err
					}
				}
			}
		}
		ws.asyncActions <- func() {
			if ws.isAnyModalOpen() {
				for _, b := range loaded {
					b.Close()
				}
				ws.StatusBanner = "열린 대화상자를 먼저 닫은 뒤 파일을 드롭해 주세요."
				return
			}
			var msgs []string
			for _, b := range loaded {
				ws.AddBufferTab(b)
			}
			if len(loaded) > 0 {
				msgs = append(msgs, fmt.Sprintf("파일 %d개 열기 완료", len(loaded)))
			}
			if loadedProj != nil {
				opened, warns := ws.restoreProject(loadedProj)
				pMsg := fmt.Sprintf("프로젝트 '%s' 복원(%d탭)", filepath.Base(loadedProjPath), opened)
				if len(warns) > 0 {
					pMsg += fmt.Sprintf(" 경고 %d건", len(warns))
				}
				msgs = append(msgs, pMsg)
			}
			if len(loadedTplRaw) > 0 && ws.Panels != nil {
				if err := ws.Panels.SetCustomTemplate(loadedTplName, loadedTplRaw, ws.ActiveCanvas()); err != nil {
					msgs = append(msgs, "템플릿 적용 실패: "+err.Error())
				} else {
					msgs = append(msgs, "템플릿 적용: "+loadedTplName)
				}
			}
			if loadedYARARaw != "" && ws.Panels != nil {
				ws.Panels.V31.yaraRuleEd.SetText(loadedYARARaw)
				ws.Settings.ShowBottomDock = true
				ws.Panels.selectBottomTab(7)
				msgs = append(msgs, "YARA 룰 로드: "+loadedYARAName)
			}
			if skippedDirs > 0 {
				msgs = append(msgs, fmt.Sprintf("폴더 %d개 건너뜀", skippedDirs))
			}
			if failed > 0 {
				msgs = append(msgs, fmt.Sprintf("실패 %d건 (%v)", failed, firstErr))
			}
			if len(msgs) > 0 {
				ws.StatusBanner = "드래그 앤 드롭: " + strings.Join(msgs, " | ")
			}
		}
		w.Invalidate()
	}(paths)
}

// resolveOffsetAnnotation returns a compact annotation tag for an offset matching any Bookmark or parsed template field.
// When multiple nested template fields overlap off, the deepest (or narrowest) leaf field wins.
func resolveOffsetAnnotation(off int, bms []buffer.Bookmark, fields []templates.Field) string {
	var parts []string
	for _, bm := range bms {
		if bm.Length > 0 && off >= bm.Offset && off < bm.Offset+bm.Length {
			tag := "BM:" + bm.Label
			if bm.Comment != "" {
				c := bm.Comment
				if rs := []rune(c); len(rs) > 24 {
					c = string(rs[:24]) + "…"
				}
				tag += " (" + c + ")"
			}
			parts = append(parts, tag)
			break
		}
	}

	bestIdx := -1
	for i, f := range fields {
		if f.Size <= 0 || off < f.Offset || off >= f.Offset+f.Size {
			continue
		}
		if bestIdx < 0 {
			bestIdx = i
			continue
		}
		cur := fields[bestIdx]
		if f.Depth > cur.Depth || (f.Depth == cur.Depth && f.Size < cur.Size) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		f := fields[bestIdx]
		tag := "Field:" + f.Name
		if f.ValueStr != "" && len(f.ValueStr) <= 24 {
			tag += "=" + f.ValueStr
		}
		parts = append(parts, tag)
	}
	return strings.Join(parts, " · ")
}

// formatHoverSummary formats a single-line status bar telemetry readout for the byte under the mouse cursor.
func formatHoverSummary(hc *HexCanvas, fields []templates.Field) string {
	if hc == nil || hc.Buf == nil || !hc.HoverValid {
		return ""
	}
	off := hc.HoverOffset
	bVal, ok := hc.Buf.GetByte(off)
	if !ok {
		return ""
	}
	ch := "·"
	if bVal >= 0x20 && bVal <= 0x7E {
		ch = fmt.Sprintf("'%c'", bVal)
	}
	base := fmt.Sprintf("HOVER 0x%08X = 0x%02X (%d, %s)", off, bVal, bVal, ch)
	ann := hc.HoverAnnotation
	if ann == "" {
		ann = resolveOffsetAnnotation(off, hc.Buf.BookmarksSnapshot(), fields)
	}
	if ann != "" {
		base += "  [" + ann + "]"
	}
	return base
}

func readCappedDropFile(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("파일 크기 제한 초과 (%d B > %d B)", st.Size(), maxBytes)
	}
	return os.ReadFile(path)
}
