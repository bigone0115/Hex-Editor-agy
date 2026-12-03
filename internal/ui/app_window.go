package ui

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/pkg/exporter"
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
)

const maxRecentFiles = 4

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
	tabClicks        []widget.Clickable
	tabCloseClicks   []widget.Clickable
	tabDragTags      []int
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
	btnNewBuf     widget.Clickable
	btnOpenFile   widget.Clickable
	btnSaveFile   widget.Clickable
	btnSaveAs     widget.Clickable
	btnUndo             widget.Clickable
	btnRedo             widget.Clickable
	btnCopyHex          widget.Clickable
	btnPasteHex         widget.Clickable
	gotoEditor          widget.Editor
	btnGoto             widget.Clickable
	searchEditor        widget.Editor
	btnSearchNext       widget.Clickable
	ShowExtraTools      bool
	btnToggleExtraTools widget.Clickable
	btnEmptyOpen        widget.Clickable
	btnEmptyNew         widget.Clickable
	btnCycleCols        widget.Clickable
	btnCycleBase  widget.Clickable
	btnToggleHeat widget.Clickable
	btnToggleMode widget.Clickable
	btnCopyReport widget.Clickable

	// Engineering Drawer Toggles
	ActiveDrawer    ToolDrawerMode
	btnDrawerBit    widget.Clickable
	btnDrawerExport widget.Clickable
	btnDrawerBM     widget.Clickable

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
	recentFileClicks   [maxRecentFiles]widget.Clickable

	// Workstation Settings State
	Settings   WorkstationSettings
	SettingsUI SettingsUIState

	// Resizable & Collapsible Dock Panel Splitters
	leftSplitTag    int
	rightSplitTag   int
	bottomSplitTag  int
	draggingSplit   int // 0=none, 1=left, 2=right, 3=bottom
	splitStartCoord float32
	splitStartVal   float32
	btnToggleLeft   widget.Clickable
	btnToggleRight  widget.Clickable
	btnToggleBottom widget.Clickable

	// Unsaved Changes Close Confirmation Modal
	showCloseConfirm  bool
	pendingCloseIdx   int
	pendingCloseAll   bool
	modalBackdropBlk  widget.Clickable
	btnConfirmSave    widget.Clickable
	btnConfirmDisc    widget.Clickable
	btnConfirmCancel  widget.Clickable

	// Hex Canvas Right-Click Floating Context Menu
	showCtxMenu    bool
	ctxMenuPos     f32.Point
	ctxBackdropClk widget.Clickable
	ctxMenuBtns    [7]widget.Clickable

	// Checksum Inspection & Repair Modal
	ChecksumModal   ChecksumModalState
	btnChecksumOpen widget.Clickable

	// Side-by-Side Synchronized Split-View Binary Diff
	SplitDiffMode      bool
	SplitDiffTargetIdx int
	btnExitSplitDiff   widget.Clickable

	// Low-Level OS Inspector Modal (Process RAM & Raw Disk Sectors)
	SystemModal      SystemModalState
	btnSystemOpen    widget.Clickable
	btnWelcomeSystem widget.Clickable
	btnWriteRAM      widget.Clickable

	// RAM Live Patch Confirmation Modal
	showRAMConfirm  bool
	pendingRAMSpans []buffer.ModifiedSpan
	btnRAMConfirmOK widget.Clickable
	btnRAMConfirmNo widget.Clickable

	StatusBanner string
	brandIconOp  paint.ImageOp
	hasBrandIcon bool
	asyncActions chan func()
	dialogBusy   atomic.Bool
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
		dragCandidateIdx: -1,
		ShowHomeView:     true,
	}
	ws.tabList.Axis = layout.Horizontal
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

	if len(embeddedBrandIconPNG) > 0 {
		if decoded, err := png.Decode(bytes.NewReader(embeddedBrandIconPNG)); err == nil {
			ws.brandIconOp = paint.NewImageOp(decoded)
			ws.hasBrandIcon = true
		}
	}

	ws.loadRecentFiles()
	ws.loadSettings()
	ws.initSystemModal()

	for _, p := range initialFiles {
		if buf, err := buffer.FromFile(p); err == nil {
			ws.AddBufferTab(buf)
		}
	}
	return ws
}

func (ws *WorkstationApp) recentFilesConfigPath() string {
	return filepath.Join(ws.RootDir, "configs", "recent_files.json")
}

func (ws *WorkstationApp) loadRecentFiles() {
	raw, err := os.ReadFile(ws.recentFilesConfigPath())
	if err != nil {
		return
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return
	}
	cleaned := make([]string, 0, maxRecentFiles)
	for _, p := range list {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		dup := false
		for _, existing := range cleaned {
			if strings.EqualFold(existing, p) {
				dup = true
				break
			}
		}
		if !dup {
			cleaned = append(cleaned, p)
			if len(cleaned) >= maxRecentFiles {
				break
			}
		}
	}
	ws.RecentFiles = cleaned
}

func (ws *WorkstationApp) saveRecentFiles() {
	cfgPath := ws.recentFilesConfigPath()
	if raw, err := json.MarshalIndent(ws.RecentFiles, "", "  "); err == nil {
		_ = patch.WriteFileAtomic(cfgPath, raw)
	}
}

func (ws *WorkstationApp) recordRecentFile(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	next := make([]string, 0, maxRecentFiles)
	next = append(next, path)
	for _, existing := range ws.RecentFiles {
		if !strings.EqualFold(existing, path) {
			next = append(next, existing)
			if len(next) >= maxRecentFiles {
				break
			}
		}
	}
	ws.RecentFiles = next
	ws.saveRecentFiles()
}

func (ws *WorkstationApp) ensureTabClickables(n int) {
	if len(ws.tabClicks) < n {
		ws.tabClicks = append(ws.tabClicks, make([]widget.Clickable, n-len(ws.tabClicks))...)
	}
	if len(ws.tabCloseClicks) < n {
		ws.tabCloseClicks = append(ws.tabCloseClicks, make([]widget.Clickable, n-len(ws.tabCloseClicks))...)
	}
	if len(ws.tabDragTags) < n {
		ws.tabDragTags = append(ws.tabDragTags, make([]int, n-len(ws.tabDragTags))...)
	}
}

func (ws *WorkstationApp) scrollTabIntoView(idx int) {
	if idx < 0 {
		idx = 0
	}
	ws.tabList.Position.First = idx
	ws.tabList.Position.Offset = 0
}

func (ws *WorkstationApp) createNewUntitledTab() {
	ws.untitledSeq++
	sz := ws.Settings.NewBufferSize
	if sz <= 0 {
		sz = 256
	}
	buf := buffer.CreateEmpty(sz)
	buf.CustomTitle = fmt.Sprintf("untitled-%d.bin", ws.untitledSeq)
	ws.ShowSettingsView = false
	ws.ShowHomeView = false
	ws.AddBufferTab(buf)
	ws.StatusBanner = fmt.Sprintf("새 %d-byte 빈 바이너리 버퍼(%s)가 생성되었습니다.", sz, buf.CustomTitle)
}

// ActiveCanvas returns the currently focused HexCanvas tab.
func (ws *WorkstationApp) ActiveCanvas() *HexCanvas {
	if len(ws.Canvases) == 0 {
		return nil
	}
	if ws.ActiveTab < 0 || ws.ActiveTab >= len(ws.Canvases) {
		ws.ActiveTab = 0
	}
	return ws.Canvases[ws.ActiveTab]
}

// AddBufferTab opens a new tab for buf and focuses it.
func (ws *WorkstationApp) AddBufferTab(buf *buffer.BinaryBuffer) {
	if buf.FilePath != "" {
		ws.recordRecentFile(buf.FilePath)
	}
	hc := NewHexCanvas(buf)
	ws.applyCanvasSettings(hc)
	ws.ShowSettingsView = false
	ws.ShowHomeView = false
	ws.Canvases = append(ws.Canvases, hc)
	ws.ActiveTab = len(ws.Canvases) - 1
	ws.ensureTabClickables(len(ws.Canvases))
	ws.scrollTabIntoView(ws.ActiveTab)
	ws.Panels.Sync(hc)
}

func (ws *WorkstationApp) allBuffers() []*buffer.BinaryBuffer {
	out := make([]*buffer.BinaryBuffer, len(ws.Canvases))
	for i, c := range ws.Canvases {
		out[i] = c.Buf
	}
	return out
}

// Layout renders the full workstation frame.
func (ws *WorkstationApp) Layout(gtx C, w *app.Window) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.ChassisSlate)

	ws.handleGlobalActions(gtx, w)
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

		// 2. Start / Welcome View Mode (Top Tab Deck + Center Drag-and-Drop Studio + Status Bar)
		if ws.ShowHomeView || hc == nil {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return ws.layoutTopTabDeck(gtx)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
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
		availDp := int(float32(gtx.Constraints.Max.X) / gtx.Metric.PxPerDp)
		effShowLeft := ws.Settings.ShowLeftDock && !emptyBuf
		effShowRight := ws.Settings.ShowRightDock && !emptyBuf
		effShowBottom := ws.Settings.ShowBottomDock && !emptyBuf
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

		bottomRatio := ws.Settings.BottomDockRatio
		if bottomRatio < 0.14 || bottomRatio > 0.62 {
			bottomRatio = 0.28
		}
		topWeight := float32(1.0)
		if effShowBottom {
			topWeight = 1.0 - bottomRatio
		}

		// 3. Active Binary Editor Workstation Mode
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Row 1: Top Workspace Tab Deck (File Tabs + Drag & Drop + Settings Tab)
			layout.Rigid(func(gtx C) D {
				return ws.layoutTopTabDeck(gtx)
			}),
			layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

			// Row 2: Reorganized Grouped Command Toolbar
			layout.Rigid(func(gtx C) D {
				return ws.layoutCommandToolbar(gtx)
			}),
			layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

			// Row 2b: Optional Collapsible Extra Analysis/Display Tools Strip
			layout.Rigid(func(gtx C) D {
				if !ws.ShowExtraTools {
					return D{}
				}
				return ws.layoutExtraToolsBar(gtx)
			}),

			// Row 3: Optional Secondary Engineering Tool Drawer (Fill / Bitwise / Bookmark / Exporter)
			layout.Rigid(func(gtx C) D {
				if ws.ActiveDrawer == DrawerNone {
					return D{}
				}
				return ws.layoutActiveDrawer(gtx, hc)
			}),

			// Row 3b: Clean Empty-Buffer Guidance Banner (disappears automatically on file open or first byte edit)
			layout.Rigid(func(gtx C) D {
				if !emptyBuf {
					return D{}
				}
				return ws.layoutEmptyBufferBanner(gtx, w)
			}),

			// Row 4: Center 3-Column Workstation (Resizable Left Dock | Center Hex / Split Diff | Resizable Right Dock)
			layout.Flexed(topWeight, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					// Left Dock (Resizable & Collapsible)
					layout.Rigid(func(gtx C) D {
						if !effShowLeft {
							return D{}
						}
						pxW := gtx.Dp(unit.Dp(effLeftW))
						gtx.Constraints.Min.X = pxW
						gtx.Constraints.Max.X = pxW
						return ws.Panels.LayoutLeftDock(gtx, ws.Theme, hc, func() {
							ws.ActiveDrawer = DrawerBookmarkCreator
							if hc != nil {
								s, _ := hc.SelectionRange()
								ws.bmLabelEditor.SetText(fmt.Sprintf("Bookmark_0x%04X", s))
							}
						}, func() {
							ws.openTemplateAction(w)
						})
					}),
					layout.Rigid(func(gtx C) D {
						if !effShowLeft {
							return D{}
						}
						return ws.layoutVerticalSplitter(gtx, &ws.leftSplitTag, 1)
					}),

					// Center GPU Virtual Hex/ASCII Canvas (or Side-by-Side Split Diff) + Right-Click Context Menu
					layout.Flexed(1, func(gtx C) D {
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
				if ws.Panels.Hooks.OpenFileAsync == nil {
					ws.bindBottomDockHooks(w)
				}
				return ws.Panels.LayoutBottomDock(gtx, ws.Theme, hc, ws.allBuffers(), ws.SplitDiffMode, func(targetIdx int) {
					ws.toggleSplitDiff(targetIdx)
				})
			}),
			layout.Rigid(func(gtx C) D {
				if effShowBottom || emptyBuf {
					return D{}
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
					layout.Rigid(func(gtx C) D {
						return ws.Panels.LayoutBottomTabStrip(gtx, ws.Theme, func(tabIdx int) {
							ws.Settings.ShowBottomDock = true
							ws.saveSettings()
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

	if !ws.showCloseConfirm && !ws.SystemModal.Visible && !ws.showRAMConfirm && !ws.ChecksumModal.Visible {
		return renderMain(gtx)
	}

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(renderMain),
		layout.Expanded(func(gtx C) D {
			if ws.showRAMConfirm {
				return ws.layoutRAMConfirmModal(gtx, hc)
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
			return D{}
		}),
	)
}

// layoutTopTabDeck renders the topmost Chrome/VSCode-style Tab Bar containing:
// [Brand Logo] | [홈 Tab] [Draggable File Tabs ...] [+ 새 탭] [⚙ 설정 Tab] | [처음으로 / ◀ / ▶ / 모두 닫기]
func (ws *WorkstationApp) layoutTopTabDeck(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	h := gtx.Dp(unit.Dp(40))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.InputWell)

	ws.ensureTabClickables(len(ws.Canvases))

	// 1. Handle Navigation & Special Tabs
	if ws.btnHomeTab.Clicked(gtx) {
		ws.ShowHomeView = true
		ws.ShowSettingsView = false
		ws.showCtxMenu = false
	}
	if ws.btnSettingsTab.Clicked(gtx) {
		ws.ShowSettingsView = true
		ws.ShowHomeView = false
		ws.showCtxMenu = false
	}
	if ws.btnQuickAddTab.Clicked(gtx) {
		ws.showCtxMenu = false
		ws.createNewUntitledTab()
	}
	if ws.btnTabFirst.Clicked(gtx) && len(ws.Canvases) > 0 {
		ws.ActiveTab = 0
		ws.ShowHomeView = false
		ws.ShowSettingsView = false
		ws.showCtxMenu = false
		ws.scrollTabIntoView(0)
		ws.Panels.Sync(ws.ActiveCanvas())
	}
	if ws.btnTabPrev.Clicked(gtx) && len(ws.Canvases) > 0 {
		if ws.ActiveTab > 0 {
			ws.ActiveTab--
		} else {
			ws.ActiveTab = 0
		}
		ws.ShowHomeView = false
		ws.ShowSettingsView = false
		ws.showCtxMenu = false
		ws.scrollTabIntoView(ws.ActiveTab)
		ws.Panels.Sync(ws.ActiveCanvas())
	}
	if ws.btnTabNext.Clicked(gtx) && len(ws.Canvases) > 0 {
		if ws.ActiveTab < len(ws.Canvases)-1 {
			ws.ActiveTab++
		}
		ws.ShowHomeView = false
		ws.ShowSettingsView = false
		ws.showCtxMenu = false
		ws.scrollTabIntoView(ws.ActiveTab)
		ws.Panels.Sync(ws.ActiveCanvas())
	}
	if ws.btnCloseAll.Clicked(gtx) && len(ws.Canvases) > 0 {
		ws.showCtxMenu = false
		ws.requestCloseAllTabs()
		return D{Size: image.Pt(w, h)}
	}

	// 2. Process File Tab Clicks & Close Buttons
	for i := 0; i < len(ws.Canvases); i++ {
		if ws.tabCloseClicks[i].Clicked(gtx) {
			ws.showCtxMenu = false
			ws.requestCloseTab(i)
			break
		}
		if ws.tabClicks[i].Clicked(gtx) {
			ws.ActiveTab = i
			ws.ShowHomeView = false
			ws.ShowSettingsView = false
			ws.showCtxMenu = false
			ws.Panels.Sync(ws.ActiveCanvas())
		}
	}

	// 3. Process Real-Time Mouse Drag-and-Drop Tab Reordering
	for i := 0; i < len(ws.Canvases); i++ {
		for {
			ev, ok := gtx.Event(pointer.Filter{
				Target: &ws.tabDragTags[i],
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
					ws.ActiveTab = i
					ws.ShowHomeView = false
					ws.ShowSettingsView = false
					ws.dragCandidateIdx = i
					ws.dragStartX = pe.Position.X
					ws.dragCurrentDX = 0
					ws.isTabDragging = false
					ws.Panels.Sync(ws.ActiveCanvas())
				}
			case pointer.Drag:
				if ws.dragCandidateIdx == i {
					dx := pe.Position.X - ws.dragStartX
					ws.dragCurrentDX = dx
					if dx > 8 || dx < -8 {
						ws.isTabDragging = true
					}
					if ws.isTabDragging {
						if dx < -72 && i > 0 {
							ws.swapTabs(i, i-1)
							ws.ActiveTab = i - 1
							ws.dragCandidateIdx = i - 1
							ws.dragStartX = pe.Position.X
							ws.dragCurrentDX = 0
							ws.StatusBanner = fmt.Sprintf("드래그 앤 드롭: 탭 순서를 #%d번으로 이동했습니다.", ws.ActiveTab+1)
						} else if dx > 72 && i < len(ws.Canvases)-1 {
							ws.swapTabs(i, i+1)
							ws.ActiveTab = i + 1
							ws.dragCandidateIdx = i + 1
							ws.dragStartX = pe.Position.X
							ws.dragCurrentDX = 0
							ws.StatusBanner = fmt.Sprintf("드래그 앤 드롭: 탭 순서를 #%d번으로 이동했습니다.", ws.ActiveTab+1)
						}
					}
				}
			case pointer.Release, pointer.Cancel:
				if ws.dragCandidateIdx == i {
					ws.isTabDragging = false
					ws.dragCandidateIdx = -1
					ws.dragCurrentDX = 0
				}
			}
		}
	}

	tabCount := len(ws.Canvases)
	gtx.Constraints.Min.Y = h
	gtx.Constraints.Max.Y = h

	layout.Inset{Top: unit.Dp(6), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.End}.Layout(gtx,
			// 1. Brand Logo & Title
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Right: unit.Dp(14), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							if !ws.hasBrandIcon {
								return D{}
							}
							return layout.Inset{Right: unit.Dp(7)}.Layout(gtx, func(gtx C) D {
								imgW := widget.Image{Src: ws.brandIconOp, Fit: widget.Contain, Scale: 1.0}
								sz := gtx.Dp(unit.Dp(22))
								gtx.Constraints.Min = image.Pt(sz, sz)
								gtx.Constraints.Max = image.Pt(sz, sz)
								return imgW.Layout(gtx)
							})
						}),
						layout.Rigid(func(gtx C) D {
							return DrawMonoLabel(gtx, th, "AGY-HEX", unit.Sp(13), p.SignalAmber, true)
						}),
					)
				})
			}),

			// 2. Fixed "홈 화면" Tab (Unified 34dp Top-Rounded Tab)
			layout.Rigid(func(gtx C) D {
				homeActive := (ws.ShowHomeView || tabCount == 0) && !ws.ShowSettingsView
				return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					return ws.drawTopSystemTab(gtx, &ws.btnHomeTab, "홈 화면", homeActive)
				})
			}),

			// 3. Fixed "환경 설정" Tab (Unified 34dp Top-Rounded Tab, no missing emoji glyph)
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					return ws.drawTopSystemTab(gtx, &ws.btnSettingsTab, "환경 설정", ws.ShowSettingsView)
				})
			}),

			// 4. Quick "+ 새 탭" Tab (Exact same 34dp height & top-rounded design as other tabs!)
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
					return ws.drawTopSystemTab(gtx, &ws.btnQuickAddTab, "+ 새 탭", false)
				})
			}),

			// Subtle vertical divider between fixed tabs and draggable file tabs
			layout.Rigid(func(gtx C) D {
				if tabCount == 0 {
					return D{}
				}
				return layout.Inset{Right: unit.Dp(10), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					sz := image.Pt(1, gtx.Dp(unit.Dp(20)))
					FillRect(gtx, sz, p.HairlineRule)
					return D{Size: sz}
				})
			}),

			// 5. Horizontally Scrollable Drag-and-Drop File Tabs
			layout.Flexed(1, func(gtx C) D {
				if tabCount == 0 {
					return D{}
				}
				return ws.tabList.Layout(gtx, tabCount, func(gtx C, idx int) D {
					return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return ws.drawDraggableFileTab(gtx, idx)
					})
				})
			}),

			// 6. Right Tab Navigation & Management Bar (when tabs are open)
			layout.Rigid(func(gtx C) D {
				if tabCount == 0 {
					return D{}
				}
				posText := fmt.Sprintf("%d / %d", ws.ActiveTab+1, tabCount)
				return layout.Inset{Bottom: unit.Dp(4), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawMonoLabel(gtx, th, posText, unit.Sp(11), p.TextSilver, true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ws.btnTabFirst, "<< 맨 앞", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ws.btnTabPrev, "<", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ws.btnTabNext, ">", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ws.btnCloseAll, "모두 닫기", false, false)
						}),
					)
				})
			}),
		)
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) drawTopSystemTab(gtx C, btn *widget.Clickable, title string, selected bool) D {
	p := InstrumentColors
	th := ws.Theme
	tabH := gtx.Dp(unit.Dp(34))
	minW := gtx.Dp(unit.Dp(92))
	rad := gtx.Dp(unit.Dp(7))

	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				w := gtx.Constraints.Min.X
				if w < minW {
					w = minW
				}
				sz := image.Pt(w, tabH)
				bg := p.BilletPanel
				border := p.HairlineRule
				if selected {
					bg = p.ChassisSlate
					border = p.SignalAmber
				} else if btn.Hovered() {
					bg = p.HeaderStrip
					border = p.TextMuted
				}
				FillTopCardRRect(gtx, image.Rectangle{Max: sz}, rad, bg, border)
				if selected {
					FillBox(gtx, image.Rect(4, 0, sz.X-4, 2), p.SignalAmber)
				}
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				gtx.Constraints.Min = image.Pt(minW, tabH)
				return layout.Center.Layout(gtx, func(gtx C) D {
					return layout.Inset{Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx C) D {
						fg := p.TextSilver
						if selected {
							fg = p.SignalAmber
						} else if btn.Hovered() {
							fg = p.TextAlabaster
						}
						return DrawLabel(gtx, th, title, unit.Sp(11.5), fg, selected)
					})
				})
			}),
		)
	})
}

// drawDraggableFileTab renders a commercial IDE tab card with identical 34dp height,
// top-rounded border, integrated close button, and live horizontal offset while dragging.
func (ws *WorkstationApp) drawDraggableFileTab(gtx C, idx int) D {
	p := InstrumentColors
	th := ws.Theme
	canvas := ws.Canvases[idx]
	selected := (idx == ws.ActiveTab) && !ws.ShowHomeView && !ws.ShowSettingsView
	dragging := ws.isTabDragging && ws.dragCandidateIdx == idx
	tabH := gtx.Dp(unit.Dp(34))
	rad := gtx.Dp(unit.Dp(7))

	title := canvas.Buf.DisplayName()
	prefix := ""
	if dragging {
		prefix = "<-> "
	} else if canvas.Buf.IsDirty() {
		prefix = "* "
	}

	visualDX := 0
	if dragging {
		visualDX = int(ws.dragCurrentDX)
		if visualDX < -42 {
			visualDX = -42
		} else if visualDX > 42 {
			visualDX = 42
		}
	}
	defer op.Offset(image.Pt(visualDX, 0)).Push(gtx.Ops).Pop()

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx C) D {
			sz := image.Pt(gtx.Constraints.Min.X, tabH)
			bg := p.BilletPanel
			border := p.HairlineRule
			if dragging {
				bg = p.HeaderStrip
				border = p.SignalAmber
			} else if selected {
				bg = p.ChassisSlate
				border = p.SignalAmber
			} else if ws.tabClicks[idx].Hovered() || ws.tabCloseClicks[idx].Hovered() {
				bg = p.HeaderStrip
				border = p.TextMuted
			}
			FillTopCardRRect(gtx, image.Rectangle{Max: sz}, rad, bg, border)
			if selected || dragging {
				FillBox(gtx, image.Rect(4, 0, sz.X-4, 2), p.SignalAmber)
			}
			return D{Size: sz}
		}),
		layout.Stacked(func(gtx C) D {
			gtx.Constraints.Min.Y = tabH
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				// Draggable Tab Title Area
				layout.Rigid(func(gtx C) D {
					return ws.tabClicks[idx].Layout(gtx, func(gtx C) D {
						gtx.Constraints.Min.Y = tabH
						dims := layout.Center.Layout(gtx, func(gtx C) D {
							return layout.Inset{Left: unit.Dp(12), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								fg := p.TextSilver
								if dragging {
									fg = p.SignalAmber
								} else if selected {
									fg = p.TextAlabaster
								} else if ws.tabClicks[idx].Hovered() {
									fg = p.TextAlabaster
								}
								return DrawLabel(gtx, th, prefix+title, unit.Sp(11.5), fg, selected || dragging)
							})
						})
						defer clip.Rect{Max: dims.Size}.Push(gtx.Ops).Pop()
						if dragging {
							pointer.CursorGrabbing.Add(gtx.Ops)
						} else {
							pointer.CursorPointer.Add(gtx.Ops)
						}
						event.Op(gtx.Ops, &ws.tabDragTags[idx])
						return dims
					})
				}),
				// Integrated Close 'x' Button inside the tab card (exact 18x18dp centered circle & glyph)
				layout.Rigid(func(gtx C) D {
					return layout.Inset{Right: unit.Dp(7)}.Layout(gtx, func(gtx C) D {
						btnSz := gtx.Dp(unit.Dp(18))
						gtx.Constraints.Min = image.Pt(btnSz, btnSz)
						gtx.Constraints.Max = image.Pt(btnSz, btnSz)
						return ws.tabCloseClicks[idx].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							if ws.tabCloseClicks[idx].Hovered() {
								FillRRect(gtx, image.Rect(0, 0, btnSz, btnSz), btnSz/2, BlendOpaque(p.ChassisSlate, p.AlertRust, 0.30))
							}
							closeFg := p.TextMuted
							if ws.tabCloseClicks[idx].Hovered() {
								closeFg = p.AlertRust
							} else if selected {
								closeFg = p.TextSilver
							}
							layout.Center.Layout(gtx, func(gtx C) D {
								gtx.Constraints.Min = image.Point{}
								return layout.Inset{Bottom: unit.Dp(1)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "x", unit.Sp(11), closeFg, true)
								})
							})
							return D{Size: image.Pt(btnSz, btnSz)}
						})
					})
				}),
			)
		}),
	)
}

// layoutWelcomeScreen renders the Drag-and-Drop Start Studio with [+ 새 파일], [파일 열기], and max 4 Recent Files.
func (ws *WorkstationApp) layoutWelcomeScreen(gtx C, w *app.Window) D {
	p := InstrumentColors
	th := ws.Theme

	if ws.btnWelcomeNew.Clicked(gtx) {
		ws.createNewUntitledTab()
	}
	if ws.btnWelcomeOpen.Clicked(gtx) {
		ws.openFileAction(w)
	}
	if ws.btnWelcomeSystem.Clicked(gtx) {
		ws.openSystemModal()
	}
	if ws.btnWelcomeSettings.Clicked(gtx) {
		ws.ShowSettingsView = true
		ws.ShowHomeView = false
	}
	for i := 0; i < len(ws.RecentFiles) && i < maxRecentFiles; i++ {
		if ws.recentFileClicks[i].Clicked(gtx) {
			targetPath := ws.RecentFiles[i]
			if buf, err := buffer.FromFile(targetPath); err == nil {
				ws.AddBufferTab(buf)
				ws.StatusBanner = fmt.Sprintf("최근 파일 열기 완료: %s (%d bytes)", filepath.Base(targetPath), buf.Len())
			} else {
				ws.StatusBanner = "최근 파일 열기 실패: " + err.Error()
			}
			break
		}
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(660))
		if cardW > gtx.Constraints.Max.X-40 {
			cardW = gtx.Constraints.Max.X - 40
		}
		gtx.Constraints.Min.X = cardW
		gtx.Constraints.Max.X = cardW
		rad := gtx.Dp(unit.Dp(12))

		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, p.BilletPanel, p.HairlineRule)
				FillBox(gtx, image.Rect(rad, 0, sz.X-rad, 2), p.SignalAmber)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(28), Bottom: unit.Dp(26), Left: unit.Dp(32), Right: unit.Dp(32)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
						// 1. Headline & Subtitle
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "AGY-HEX 바이너리 분석 워크스테이션", unit.Sp(18), p.TextAlabaster, true)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "탐색기에서 파일을 이 창으로 드래그 앤 드롭하거나 아래 버튼으로 시작하세요.", unit.Sp(12), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(22)}.Layout),

						// 2. Interactive Drag & Drop Zone + Center Action Buttons ([+ 새 파일] & [파일 열기])
						layout.Rigid(func(gtx C) D {
							dropW := gtx.Constraints.Max.X
							dropH := gtx.Dp(unit.Dp(108))
							dropRad := gtx.Dp(unit.Dp(10))
							return layout.Stack{}.Layout(gtx,
								layout.Expanded(func(gtx C) D {
									FillCardRRect(gtx, image.Rect(0, 0, dropW, dropH), dropRad, p.InputWell, p.HairlineRule)
									return D{Size: image.Pt(dropW, dropH)}
								}),
								layout.Stacked(func(gtx C) D {
									gtx.Constraints.Min = image.Pt(dropW, dropH)
									return layout.Center.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												return DrawLabel(gtx, th, "파일 드래그 앤 드롭 지원 (Windows 탐색기에서 창으로 끌어놓기)", unit.Sp(11), p.SignalAmber, true)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
											layout.Rigid(func(gtx C) D {
												return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx C) D {
														return DrawInstrumentButton(gtx, th, &ws.btnWelcomeNew, "  + 새 파일 만들기 (Ctrl+N)  ", true, false)
													}),
													layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
													layout.Rigid(func(gtx C) D {
														return DrawInstrumentButton(gtx, th, &ws.btnWelcomeOpen, "  파일 열기... (Ctrl+O)  ", false, true)
													}),
												)
											}),
										)
									})
								}),
							)
						}),

						layout.Rigid(layout.Spacer{Height: unit.Dp(24)}.Layout),

						// 3. Recent Files Section Header (Max 4)
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawLabel(gtx, th, "최근에 열었던 파일", unit.Sp(12.5), p.TextAlabaster, true)
								}),
								layout.Rigid(func(gtx C) D {
									cntStr := fmt.Sprintf("최대 %d개 기록 (%d / %d)", maxRecentFiles, len(ws.RecentFiles), maxRecentFiles)
									return DrawLabel(gtx, th, cntStr, unit.Sp(11), p.TextMuted, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

						// 4. Recent Files Card List (Up to 4 items)
						layout.Rigid(func(gtx C) D {
							if len(ws.RecentFiles) == 0 {
								emptyW := gtx.Constraints.Max.X
								emptyH := gtx.Dp(unit.Dp(54))
								FillCardRRect(gtx, image.Rect(0, 0, emptyW, emptyH), gtx.Dp(unit.Dp(8)), p.InputWell, p.HairlineRule)
								return layout.Center.Layout(gtx, func(gtx C) D {
									gtx.Constraints.Min = image.Pt(emptyW, emptyH)
									return layout.Center.Layout(gtx, func(gtx C) D {
										return DrawLabel(gtx, th, "최근에 열었던 파일 기록이 없습니다.", unit.Sp(11.5), p.TextMuted, false)
									})
								})
							}
							var rows []layout.FlexChild
							for i := 0; i < len(ws.RecentFiles) && i < maxRecentFiles; i++ {
								idx := i
								fPath := ws.RecentFiles[i]
								fName := filepath.Base(fPath)
								metaStr := "열기"
								metaCol := p.DiagTeal
								if st, err := os.Stat(fPath); err == nil {
									metaStr = fmt.Sprintf("%d bytes", st.Size())
								} else {
									metaStr = "파일 없음"
									metaCol = p.AlertRust
								}

								rows = append(rows,
									layout.Rigid(func(gtx C) D {
										return ws.recentFileClicks[idx].Layout(gtx, func(gtx C) D {
											pointer.CursorPointer.Add(gtx.Ops)
											rowH := gtx.Dp(unit.Dp(48))
											rowW := gtx.Constraints.Max.X
											rowRad := gtx.Dp(unit.Dp(8))
											bg := p.InputWell
											border := p.HairlineRule
											if ws.recentFileClicks[idx].Hovered() {
												bg = p.HeaderStrip
												border = p.SignalAmber
											}
											FillCardRRect(gtx, image.Rect(0, 0, rowW, rowH), rowRad, bg, border)

											layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx C) D {
												return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
													layout.Rigid(func(gtx C) D {
														return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
															layout.Rigid(func(gtx C) D {
																title := fmt.Sprintf("%d.  %s", idx+1, fName)
																return DrawLabel(gtx, th, title, unit.Sp(12), p.SignalAmber, true)
															}),
															layout.Rigid(func(gtx C) D {
																return DrawMonoLabel(gtx, th, metaStr, unit.Sp(10.5), metaCol, false)
															}),
														)
													}),
													layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
													layout.Rigid(func(gtx C) D {
														return DrawMonoLabel(gtx, th, fPath, unit.Sp(10), p.TextSilver, false)
													}),
												)
											})
											return D{Size: image.Pt(rowW, rowH)}
										})
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
								)
							}
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
						}),

						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),

						// 5. Separated Elevated System Tools Strip (RAM & Raw Disk)
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawLabel(gtx, th, "시스템 도구 (주의): 실행 중 프로세스 메모리(RAM) · 원시 디스크 섹터 조회", unit.Sp(11), p.TextSilver, false)
								}),
								layout.Rigid(func(gtx C) D {
									return DrawCautionButton(gtx, th, &ws.btnWelcomeSystem, "! 시스템 도구 열기", false)
								}),
							)
						}),
					)
				})
			}),
		)
	})
}

func (ws *WorkstationApp) isEmptyUntitledBuffer(hc *HexCanvas) bool {
	if hc == nil || hc.Buf == nil {
		return false
	}
	return hc.Buf.FilePath == "" && hc.Buf.SourceKind == "" && !hc.Buf.IsDirty()
}

func (ws *WorkstationApp) layoutEmptyBufferBanner(gtx C, w *app.Window) D {
	p := InstrumentColors
	th := ws.Theme
	if ws.btnEmptyOpen.Clicked(gtx) {
		ws.openFileAction(w)
	}
	if ws.btnEmptyNew.Clicked(gtx) {
		ws.createNewUntitledTab()
	}

	h := gtx.Dp(unit.Dp(40))
	bw := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(bw, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, bw, h), p.HairlineRule)
	layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return DrawLabel(gtx, th, "파일을 열거나 새 바이트를 입력해 시작하세요. (바이트를 입력하면 분석 패널이 활성화됩니다)", unit.Sp(11.5), p.TextAlabaster, false)
			}),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnEmptyOpen, "파일 열기", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnEmptyNew, "새 버퍼", false, false)
					}),
				)
			}),
		)
	})
	return D{Size: image.Pt(bw, h)}
}

func (ws *WorkstationApp) layoutCommandToolbar(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	hc := ws.ActiveCanvas()

	h := gtx.Dp(unit.Dp(40))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.BilletPanel)

	isDirty := hc != nil && hc.Buf != nil && hc.Buf.IsDirty()
	extraLbl := "추가 도구 v"
	if ws.ShowExtraTools {
		extraLbl = "추가 도구 ^"
	}

	layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			// 1. 파일 그룹 (Primary: 파일 열기, 저장)
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnOpenFile, "파일 열기", true, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnSaveFile, "저장", isDirty, !isDirty)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnNewBuf, "새 버퍼", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnSaveAs, "다른 이름", false, false)
			}),
			layout.Rigid(DrawToolbarSeparator),

			// 2. 편집 그룹
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnUndo, "실행 취소", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnRedo, "다시 실행", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnCopyHex, "복사", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnPasteHex, "붙여넣기", false, false)
			}),
			layout.Rigid(DrawToolbarSeparator),

			// 3. 탐색 그룹 (Primary: 찾기)
			layout.Rigid(func(gtx C) D {
				return DrawEditorBox(gtx, th, &ws.gotoEditor, "오프셋 (0x100)", unit.Dp(96), true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnGoto, "이동", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawEditorBox(gtx, th, &ws.searchEditor, "패턴 검색 (41 47 ??)", unit.Dp(130), true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnSearchNext, "찾기", true, false)
			}),
			layout.Rigid(DrawToolbarSeparator),

			// 4. 분석/표시 추가 도구 접기/펼치기
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnToggleExtraTools, extraLbl, false, ws.ShowExtraTools)
			}),
			layout.Rigid(DrawToolbarSeparator),

			// 5. 위험 기능 분리: 시스템 도구 (RAM / 원시 디스크)
			layout.Rigid(func(gtx C) D {
				return DrawCautionButton(gtx, th, &ws.btnSystemOpen, "! 시스템 도구", ws.SystemModal.Visible)
			}),

			layout.Flexed(1, func(gtx C) D { return D{} }),

			// 6. 패널 표시 토글
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnToggleLeft, "좌측", false, ws.Settings.ShowLeftDock)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnToggleBottom, "하단", false, ws.Settings.ShowBottomDock)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnToggleRight, "우측", false, ws.Settings.ShowRightDock)
			}),
		)
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutExtraToolsBar(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	hc := ws.ActiveCanvas()

	colsText := "16열"
	baseText := "HEX"
	if hc != nil {
		colsText = fmt.Sprintf("%d열", hc.BytesPerRow)
		baseText = hc.AddressBase
	}

	h := gtx.Dp(unit.Dp(36))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)

	layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return DrawLabel(gtx, th, "표시 설정:", unit.Sp(11), p.TextSilver, true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnCycleCols, colsText, false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnCycleBase, baseText, false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				hmActive := hc != nil && hc.HeatmapMode
				return DrawInstrumentButton(gtx, th, &ws.btnToggleHeat, "히트맵", false, hmActive)
			}),
			layout.Rigid(DrawToolbarSeparator),
			layout.Rigid(func(gtx C) D {
				return DrawLabel(gtx, th, "분석 및 변환:", unit.Sp(11), p.TextSilver, true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnDrawerBit, "채우기/비트연산", false, ws.ActiveDrawer == DrawerFillAndBitwise)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnDrawerExport, "코드 변환", false, ws.ActiveDrawer == DrawerCodeExporter)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnCopyReport, "노션 리포트", false, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnChecksumOpen, "체크섬 검사/복구", false, ws.ChecksumModal.Visible)
			}),
		)
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutActiveDrawer(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	h := gtx.Dp(unit.Dp(36))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.SignalAmber)

	selStart, selLen := 0, 0
	if hc != nil {
		selStart, selLen = hc.SelectionRange()
	}

	layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		switch ws.ActiveDrawer {
		case DrawerFillAndBitwise:
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					info := fmt.Sprintf("선택 영역 [0x%06X, %d B] 패턴 채우기:", selStart, selLen)
					return DrawLabel(gtx, th, info, unit.Sp(11), p.SignalAmber, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnFillZero, "0x00", false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnFillNOP, "0x90 (NOP)", false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnFillFF, "0xFF", false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &ws.fillHexEditor, "Hex 패턴", unit.Dp(90), true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnApplyFill, "채우기 실행", true, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "비트/산술 연산:", unit.Sp(11), p.DiagTeal, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					opName := bitwiseOps[ws.bitwiseOpIdx%len(bitwiseOps)]
					return DrawInstrumentButton(gtx, th, &ws.btnCycleBitOp, "연산: "+opName, false, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &ws.bitOperandEd, "0x5A", unit.Dp(70), true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnApplyBitwise, "비트 연산 적용", true, false)
				}),
			)

		case DrawerBookmarkCreator:
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					info := fmt.Sprintf("새 북마크 추가 [오프셋 0x%06X, 길이 %d B]:", selStart, selLen)
					return DrawLabel(gtx, th, info, unit.Sp(11), p.SignalAmber, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &ws.bmLabelEditor, "북마크 이름", unit.Dp(180), false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					cName := bmColorNames[ws.bmColorIdx%len(bmColorNames)]
					return DrawInstrumentButton(gtx, th, &ws.btnCycleBMColor, "색상: "+cName, false, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnSaveBM, "북마크 저장", true, false)
				}),
			)

		case DrawerCodeExporter:
			fmtName := exportFmts[ws.exportFmtIdx%len(exportFmts)]
			preview := ""
			if hc != nil && hc.Buf != nil {
				slice := hc.SelectedBytes()
				if len(slice) <= 1 {
					slice = hc.Buf.GetSlice(selStart, 32)
				}
				rawOut := exporter.Export(slice, fmtName, selStart)
				preview = strings.ReplaceAll(rawOut, "\n", " ")
				if len(preview) > 85 {
					preview = preview[:85] + " …"
				}
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "코드 변환 포맷:", unit.Sp(11), p.SignalAmber, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCycleExpFmt, "포맷: "+fmtName, false, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCopyExport, "클립보드에 전체 코드 복사", true, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return DrawMonoLabel(gtx, th, preview, unit.Sp(10.5), p.TextSilver, false)
				}),
			)
		}
		return D{}
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutStatusBar(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	h := gtx.Dp(unit.Dp(26))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.BilletPanel)

	offText := "OFFSET: —"
	selText := "SEL: 0 B"
	byteText := "HEX: — | DEC: — | BIN: —"
	dirtyText := "MODIFIED: 0 B"
	modeText := "OVERWRITE"
	isOvr := true

	if hc != nil && hc.Buf != nil && hc.Buf.Len() > 0 {
		off := hc.CursorOffset
		sStart, sLen := hc.SelectionRange()
		bVal, _ := hc.Buf.GetByte(off)
		ch := "·"
		if bVal >= 0x20 && bVal <= 0x7E {
			ch = fmt.Sprintf("'%c'", bVal)
		}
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
		byteText = fmt.Sprintf("HEX: 0x%02X | DEC: %03d | OCT: %03o | BIN: %08b | %s", bVal, bVal, bVal, bVal, ch)
		dirtyText = fmt.Sprintf("MODIFIED: %d B", hc.Buf.ModifiedCount())
		isOvr = hc.OverwriteMode
		if !isOvr {
			modeText = "INSERT"
		}
	}

	layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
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

func (ws *WorkstationApp) handleGlobalActions(gtx C, w *app.Window) {
	for {
		select {
		case fn := <-ws.asyncActions:
			if fn != nil {
				fn()
			}
		default:
			goto asyncDrained
		}
	}
asyncDrained:
	hc := ws.ActiveCanvas()

	// 1. File & Buffer buttons
	if ws.btnNewBuf.Clicked(gtx) {
		ws.createNewUntitledTab()
	}
	if ws.btnOpenFile.Clicked(gtx) {
		ws.openFileAction(w)
	}
	if ws.btnSaveFile.Clicked(gtx) && hc != nil {
		if hc.Buf.FilePath == "" {
			ws.saveAsAction(w, hc)
		} else if saved, err := hc.Buf.Save(""); err == nil {
			ws.recordRecentFile(saved)
			ws.StatusBanner = "저장 완료: " + saved
		} else {
			ws.StatusBanner = "저장 실패: " + err.Error()
		}
	}
	if ws.btnSaveAs.Clicked(gtx) && hc != nil {
		ws.saveAsAction(w, hc)
	}

	// 2. Undo / Redo / Copy
	if ws.btnUndo.Clicked(gtx) && hc != nil {
		if off, l, ok := hc.Buf.Undo(); ok {
			hc.SelectRange(off, l, 18)
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("실행 취소 완료 (0x%08X)", off)
		}
	}
	if ws.btnRedo.Clicked(gtx) && hc != nil {
		if off, l, ok := hc.Buf.Redo(); ok {
			hc.SelectRange(off, l, 18)
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("다시 실행 완료 (0x%08X)", off)
		}
	}
	if ws.btnCopyHex.Clicked(gtx) && hc != nil {
		raw := hc.SelectedBytes()
		hexStr := exporter.Export(raw, "RAW_HEX", 0)
		platform.SetClipboardText(hexStr)
		ws.StatusBanner = fmt.Sprintf("선택 영역 %d 바이트를 Hex 문자열로 클립보드에 복사했습니다.", len(raw))
	}
	if ws.btnPasteHex.Clicked(gtx) && hc != nil {
		ws.pasteFromClipboard(hc)
	}
	if ws.btnToggleExtraTools.Clicked(gtx) {
		ws.ShowExtraTools = !ws.ShowExtraTools
	}

	// 3. Offset Jump
	doGoto := ws.btnGoto.Clicked(gtx)
	for {
		ev, ok := ws.gotoEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			doGoto = true
		}
	}
	if doGoto && hc != nil {
		ws.executeGoto(hc, ws.gotoEditor.Text())
	}

	// 4. Wildcard Pattern & Text Search
	doSearch := ws.btnSearchNext.Clicked(gtx)
	for {
		ev, ok := ws.searchEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			doSearch = true
		}
	}
	if doSearch && hc != nil {
		ws.executeSearch(hc, ws.searchEditor.Text())
	}

	// 5. Columns / Base / Overwrite Mode Toggles
	if ws.btnCycleCols.Clicked(gtx) && hc != nil {
		switch hc.BytesPerRow {
		case 8:
			hc.BytesPerRow = 16
		case 16:
			hc.BytesPerRow = 24
		case 24:
			hc.BytesPerRow = 32
		default:
			hc.BytesPerRow = 8
		}
	}
	if ws.btnCycleBase.Clicked(gtx) && hc != nil {
		switch hc.AddressBase {
		case "HEX":
			hc.AddressBase = "DEC"
		case "DEC":
			hc.AddressBase = "OCT"
		default:
			hc.AddressBase = "HEX"
		}
	}
	if ws.btnToggleMode.Clicked(gtx) && hc != nil {
		hc.OverwriteMode = !hc.OverwriteMode
	}
	if ws.btnToggleHeat.Clicked(gtx) && hc != nil {
		hc.HeatmapMode = !hc.HeatmapMode
		if hc.HeatmapMode {
			ws.StatusBanner = "바이트 크기 히트맵 오버레이 활성화"
		} else {
			ws.StatusBanner = "기본 시맨틱 바이트 컬러링 모드로 전환"
		}
	}
	if ws.btnCopyReport.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ws.generateAndCopyForensicReport(hc)
	}
	if ws.btnChecksumOpen.Clicked(gtx) {
		ws.openChecksumModal()
	}
	if ws.btnSystemOpen.Clicked(gtx) {
		ws.openSystemModal()
	}
	if ws.btnWriteRAM.Clicked(gtx) && hc != nil && hc.Buf != nil && hc.Buf.SourceKind == "RAM" {
		spans := hc.Buf.ModifiedSpans()
		if len(spans) == 0 {
			ws.StatusBanner = "RAM에 기록할 수정된 바이트가 없습니다."
		} else {
			ws.pendingRAMSpans = spans
			ws.showRAMConfirm = true
		}
	}
	if ws.btnToggleLeft.Clicked(gtx) {
		ws.Settings.ShowLeftDock = !ws.Settings.ShowLeftDock
		ws.saveSettings()
	}
	if ws.btnToggleRight.Clicked(gtx) {
		ws.Settings.ShowRightDock = !ws.Settings.ShowRightDock
		ws.saveSettings()
	}
	if ws.btnToggleBottom.Clicked(gtx) {
		ws.Settings.ShowBottomDock = !ws.Settings.ShowBottomDock
		ws.saveSettings()
	}

	// 6. Drawer Toggles & Actions
	if ws.btnDrawerBit.Clicked(gtx) {
		if ws.ActiveDrawer == DrawerFillAndBitwise {
			ws.ActiveDrawer = DrawerNone
		} else {
			ws.ActiveDrawer = DrawerFillAndBitwise
		}
	}
	if ws.btnDrawerExport.Clicked(gtx) {
		if ws.ActiveDrawer == DrawerCodeExporter {
			ws.ActiveDrawer = DrawerNone
		} else {
			ws.ActiveDrawer = DrawerCodeExporter
		}
	}

	if ws.btnFillZero.Clicked(gtx) {
		ws.fillHexEditor.SetText("00")
	}
	if ws.btnFillNOP.Clicked(gtx) {
		ws.fillHexEditor.SetText("90")
	}
	if ws.btnFillFF.Clicked(gtx) {
		ws.fillHexEditor.SetText("FF")
	}
	applyFill := ws.btnApplyFill.Clicked(gtx)
	for {
		ev, ok := ws.fillHexEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applyFill = true
		}
	}
	if applyFill && hc != nil {
		tokens, err := search.ParseHexPattern(ws.fillHexEditor.Text())
		if err != nil {
			ws.StatusBanner = "채우기 패턴 오류: " + err.Error()
		} else {
			pat := make([]byte, 0, len(tokens))
			for _, t := range tokens {
				if !t.IsWildcard {
					pat = append(pat, t.Value)
				}
			}
			s, l := hc.SelectionRange()
			if hc.Buf.FillRange(s, l, pat) {
				ws.Panels.Sync(hc)
				ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 영역 패턴 채우기 완료", s, l)
			}
		}
	}

	if ws.btnCycleBitOp.Clicked(gtx) {
		ws.bitwiseOpIdx = (ws.bitwiseOpIdx + 1) % len(bitwiseOps)
	}
	applyBit := ws.btnApplyBitwise.Clicked(gtx)
	for {
		ev, ok := ws.bitOperandEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applyBit = true
		}
	}
	if applyBit && hc != nil {
		opName := bitwiseOps[ws.bitwiseOpIdx%len(bitwiseOps)]
		v, _ := strconv.ParseUint(strings.TrimSpace(ws.bitOperandEd.Text()), 0, 8)
		s, l := hc.SelectionRange()
		if hc.Buf.ApplyBitwise(s, l, opName, byte(v)) {
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 영역에 %s (0x%02X) 연산 적용 완료", s, l, opName, byte(v))
		}
	}

	if ws.btnCycleBMColor.Clicked(gtx) {
		ws.bmColorIdx = (ws.bmColorIdx + 1) % len(bmColorPool)
	}
	saveBM := ws.btnSaveBM.Clicked(gtx)
	for {
		ev, ok := ws.bmLabelEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			saveBM = true
		}
	}
	if saveBM && hc != nil {
		s, l := hc.SelectionRange()
		lbl := strings.TrimSpace(ws.bmLabelEditor.Text())
		if lbl == "" {
			lbl = fmt.Sprintf("Region_0x%04X", s)
		}
		hc.Buf.Bookmarks = append(hc.Buf.Bookmarks, buffer.Bookmark{
			Offset: s,
			Length: l,
			Label:  lbl,
			Color:  bmColorPool[ws.bmColorIdx%len(bmColorPool)],
		})
		ws.ActiveDrawer = DrawerNone
		ws.StatusBanner = fmt.Sprintf("북마크 추가됨: %s (0x%06X, %d B)", lbl, s, l)
	}

	if ws.btnCycleExpFmt.Clicked(gtx) {
		ws.exportFmtIdx = (ws.exportFmtIdx + 1) % len(exportFmts)
	}
	if ws.btnCopyExport.Clicked(gtx) && hc != nil && hc.Buf != nil {
		fmtName := exportFmts[ws.exportFmtIdx%len(exportFmts)]
		s, l := hc.SelectionRange()
		slice := hc.SelectedBytes()
		if l <= 1 {
			slice = hc.Buf.GetSlice(s, minInt(64, hc.Buf.Len()-s))
		}
		code := exporter.Export(slice, fmtName, s)
		platform.SetClipboardText(code)
		ws.StatusBanner = fmt.Sprintf("%s 코드 (%d bytes)가 클립보드에 복사되었습니다.", fmtName, len(slice))
	}

	// 7. Global Keyboard Navigation & Hex Editing when no text box is focused
	editorFocused := gtx.Source.Focused(&ws.gotoEditor) ||
		gtx.Source.Focused(&ws.searchEditor) ||
		gtx.Source.Focused(&ws.fillHexEditor) ||
		gtx.Source.Focused(&ws.bitOperandEd) ||
		gtx.Source.Focused(&ws.bmLabelEditor) ||
		gtx.Source.Focused(&ws.Panels.patchEditor) ||
		gtx.Source.Focused(&ws.Panels.strFilterEditor) ||
		gtx.Source.Focused(&ws.Panels.findQueryEd) ||
		gtx.Source.Focused(&ws.Panels.replaceValEd) ||
		ws.Panels.IsV31EditorFocused(gtx) ||
		ws.Panels.IsIOCEditorFocused(gtx) ||
		ws.isColorEditorFocused(gtx) ||
		ws.isSystemModalEditorFocused(gtx)

	if !editorFocused {
		for {
			ev, ok := gtx.Event(
				key.Filter{Optional: key.ModCtrl | key.ModShift | key.ModAlt},
				key.Filter{Name: key.NameTab, Optional: key.ModShift},
			)
			if !ok {
				break
			}
			switch ke := ev.(type) {
			case key.Event:
				if ke.State != key.Press {
					continue
				}
				if ke.Name == key.NameEscape {
					if ws.showRAMConfirm {
						ws.showRAMConfirm = false
						ws.pendingRAMSpans = nil
						continue
					}
					if ws.ChecksumModal.Visible {
						ws.ChecksumModal.Visible = false
						continue
					}
					if ws.SystemModal.Visible {
						ws.SystemModal.Visible = false
						continue
					}
					if ws.showCloseConfirm {
						ws.showCloseConfirm = false
						continue
					}
					if ws.showCtxMenu {
						ws.showCtxMenu = false
						continue
					}
					if ws.ActiveDrawer != DrawerNone {
						ws.ActiveDrawer = DrawerNone
						continue
					}
					if ws.ShowSettingsView {
						ws.ShowSettingsView = false
						if len(ws.Canvases) == 0 {
							ws.ShowHomeView = true
						}
						continue
					}
				}

				// Block all other keyboard shortcuts / hex typing while a modal dialog is open
				if ws.SystemModal.Visible || ws.ChecksumModal.Visible || ws.showCloseConfirm || ws.showRAMConfirm {
					continue
				}

				if ke.Modifiers.Contain(key.ModCtrl) {
					switch ke.Name {
					case "N":
						ws.createNewUntitledTab()
						continue
					case "O":
						ws.openFileAction(w)
						continue
					case "W":
						if len(ws.Canvases) > 0 && !ws.ShowHomeView && !ws.ShowSettingsView {
							ws.requestCloseTab(ws.ActiveTab)
						}
						continue
					}
					if hc == nil || ws.ShowHomeView || ws.ShowSettingsView {
						continue
					}
					switch ke.Name {
					case "F":
						ws.Settings.ShowBottomDock = true
						ws.Panels.ActiveBottomTab = 4 // Switch to Search/Replace tab
						ws.StatusBanner = "패턴 검색 및 일괄 치환 탭으로 전환했습니다 (Ctrl+F)"
					case "Z":
						if off, l, uok := hc.Buf.Undo(); uok {
							hc.SelectRange(off, l, 18)
							ws.Panels.Sync(hc)
							ws.StatusBanner = "실행 취소 (Ctrl+Z)"
						}
					case "Y":
						if off, l, rok := hc.Buf.Redo(); rok {
							hc.SelectRange(off, l, 18)
							ws.Panels.Sync(hc)
							ws.StatusBanner = "다시 실행 (Ctrl+Y)"
						}
					case "S":
						if hc.Buf.FilePath != "" {
							if saved, err := hc.Buf.Save(""); err == nil {
								ws.recordRecentFile(saved)
							}
							ws.StatusBanner = "저장 완료 (Ctrl+S)"
						} else {
							ws.saveAsAction(w, hc)
						}
					case "A":
						hc.SelectRange(0, hc.Buf.Len(), 18)
					case "C":
						raw := hc.SelectedBytes()
						platform.SetClipboardText(exporter.Export(raw, "RAW_HEX", 0))
						ws.StatusBanner = "선택 영역 Hex 복사 완료 (Ctrl+C)"
					case "V":
						ws.pasteFromClipboard(hc)
					case "R":
						ws.generateAndCopyForensicReport(hc)
					}
					continue
				}

				if hc == nil || ws.ShowHomeView || ws.ShowSettingsView {
					continue
				}

				if hc.HandleKeyPress(ke.Name, ke.Modifiers, 18) {
					ws.Panels.Sync(hc)
				} else if len(ke.Name) == 1 {
					ch := string(ke.Name)
					if !ke.Modifiers.Contain(key.ModShift) && hc.ActivePane == "ASCII" {
						ch = strings.ToLower(ch)
					}
					if hc.HandleTextInput(ch, 18) {
						ws.Panels.Sync(hc)
					}
				}
			}
		}
	}
}

func (ws *WorkstationApp) openFileAction(w *app.Window) {
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	ws.StatusBanner = "파일 열기 대화상자 실행 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.OpenFileDialog("AGY-HEX — 바이너리 파일 열기")
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "파일 열기가 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		buf, err := buffer.FromFile(path)
		ws.asyncActions <- func() {
			if err == nil {
				ws.AddBufferTab(buf)
				ws.StatusBanner = fmt.Sprintf("파일 열기 완료: %s (%d bytes)", filepath.Base(path), buf.Len())
			} else {
				ws.StatusBanner = "파일 열기 오류: " + err.Error()
			}
		}
		if w != nil {
			w.Invalidate()
		}
	}()
}

func (ws *WorkstationApp) saveAsAction(w *app.Window, hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	defaultName := hc.Buf.DisplayName()
	targetBuf := hc.Buf
	ws.StatusBanner = "다른 이름으로 저장 대화상자 실행 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.SaveFileDialog("AGY-HEX — 다른 이름으로 저장", defaultName)
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "파일 저장이 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		ws.asyncActions <- func() {
			if saved, err := targetBuf.Save(path); err == nil {
				ws.recordRecentFile(saved)
				ws.StatusBanner = "저장 완료: " + saved
			} else {
				ws.StatusBanner = "저장 오류: " + err.Error()
			}
		}
		if w != nil {
			w.Invalidate()
		}
	}()
}

func (ws *WorkstationApp) bindBottomDockHooks(w *app.Window) {
	ws.Panels.Hooks = BottomDockHooks{
		OpenFileAsync: func(title string, onSelected func(path string)) {
			if !ws.dialogBusy.CompareAndSwap(false, true) {
				return
			}
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				defer ws.dialogBusy.Store(false)

				path, ok := platform.OpenFileDialog(title)
				if !ok || path == "" {
					if w != nil {
						w.Invalidate()
					}
					return
				}
				ws.asyncActions <- func() {
					if onSelected != nil {
						onSelected(path)
					}
				}
				if w != nil {
					w.Invalidate()
				}
			}()
		},
		SaveFileAsync: func(title, defaultName string, onSelected func(path string)) {
			if !ws.dialogBusy.CompareAndSwap(false, true) {
				return
			}
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				defer ws.dialogBusy.Store(false)

				path, ok := platform.SaveFileDialog(title, defaultName)
				if !ok || path == "" {
					if w != nil {
						w.Invalidate()
					}
					return
				}
				ws.asyncActions <- func() {
					if onSelected != nil {
						onSelected(path)
					}
				}
				if w != nil {
					w.Invalidate()
				}
			}()
		},
		BrowseFolderAsync: func(title string, onSelected func(dirPath string)) {
			if !ws.dialogBusy.CompareAndSwap(false, true) {
				return
			}
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				defer ws.dialogBusy.Store(false)

				dirPath, ok := platform.BrowseFolderDialog(title)
				if !ok || dirPath == "" {
					if w != nil {
						w.Invalidate()
					}
					return
				}
				ws.asyncActions <- func() {
					if onSelected != nil {
						onSelected(dirPath)
					}
				}
				if w != nil {
					w.Invalidate()
				}
			}()
		},
		OpenNewTab: func(title string, data []byte) {
			buf := buffer.New(data, "")
			buf.CustomTitle = title
			ws.AddBufferTab(buf)
			ws.ShowHomeView = false
			ws.ShowSettingsView = false
		},
		SetStatus: func(msg string) {
			ws.StatusBanner = msg
		},
		Invalidate: func() {
			if w != nil {
				w.Invalidate()
			}
		},
		ChecksumOptions: func() checksum.InspectOptions {
			return ws.Settings.ChecksumOptionsSnapshot()
		},
		RootDir: func() string {
			return ws.RootDir
		},
		JumpStructDiff: func(targetIdx int, leftOff, leftLen, rightOff, rightLen int) {
			if targetIdx >= 0 && targetIdx < len(ws.Canvases) {
				rightHC := ws.Canvases[targetIdx]
				if rightHC != nil && rightOff >= 0 {
					if rightLen <= 0 {
						rightLen = 1
					}
					rightHC.SetHighlight(rightOff, rightLen, 0xFF56B6C2, 18)
				}
			}
		},
	}
}

func (ws *WorkstationApp) executeGoto(hc *HexCanvas, raw string) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" || hc.Buf.Len() == 0 {
		return
	}
	var target int64
	var err error
	if strings.HasPrefix(cleaned, "+") {
		d, e := strconv.ParseInt(strings.TrimSpace(cleaned[1:]), 0, 64)
		target, err = int64(hc.CursorOffset)+d, e
	} else if strings.HasPrefix(cleaned, "-") {
		d, e := strconv.ParseInt(strings.TrimSpace(cleaned[1:]), 0, 64)
		target, err = int64(hc.CursorOffset)-d, e
	} else if strings.HasPrefix(strings.ToLower(cleaned), "0x") {
		target, err = strconv.ParseInt(cleaned, 0, 64)
	} else if strings.ContainsAny(strings.ToUpper(cleaned), "ABCDEF") {
		target, err = strconv.ParseInt(cleaned, 16, 64)
	} else {
		target, err = strconv.ParseInt(cleaned, 10, 64)
	}
	if err != nil {
		ws.StatusBanner = "오프셋 형식 오류: 0x100 또는 10진수를 입력하세요."
		return
	}
	hc.SelectRange(int(target), 1, 18)
	ws.Panels.Sync(hc)
	ws.StatusBanner = fmt.Sprintf("오프셋 0x%08X 위치로 이동했습니다.", hc.CursorOffset)
}

func (ws *WorkstationApp) executeSearch(hc *HexCanvas, query string) {
	q := strings.TrimSpace(query)
	if q == "" || hc.Buf.Len() == 0 {
		return
	}
	total := hc.Buf.Len()
	matches, err := search.SearchHexPatternReader(hc.Buf, total, q, 250)
	if err != nil || len(matches) == 0 {
		matches = search.SearchTextReader(hc.Buf, total, q, false, 250)
	}
	if len(matches) == 0 {
		ws.StatusBanner = fmt.Sprintf("패턴 불일치: '%s' 결과를 찾을 수 없습니다.", q)
		return
	}
	chosen := matches[0]
	for _, m := range matches {
		if m.Offset > hc.CursorOffset {
			chosen = m
			break
		}
	}
	hc.SelectRange(chosen.Offset, chosen.Length, 18)
	ws.Panels.Sync(hc)
	ws.StatusBanner = fmt.Sprintf("패턴 검색: 총 %d건 중 0x%08X (%d B) 이동", len(matches), chosen.Offset, chosen.Length)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (ws *WorkstationApp) pasteFromClipboard(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	clipText, ok := platform.GetClipboardText()
	if !ok || strings.TrimSpace(clipText) == "" {
		ws.StatusBanner = "클립보드가 비어 있습니다."
		return
	}

	var payload []byte
	if hc.ActivePane == "HEX" {
		if tokens, err := search.ParseHexPattern(clipText); err == nil && len(tokens) > 0 {
			for _, t := range tokens {
				if !t.IsWildcard {
					payload = append(payload, t.Value)
				}
			}
		}
	}
	if len(payload) == 0 {
		payload = []byte(clipText)
	}

	var changed bool
	if hc.OverwriteMode && hc.Buf.Len() > 0 {
		curLen := hc.Buf.Len()
		if hc.CursorOffset >= curLen {
			if hc.canAutoGrow() {
				changed = hc.Buf.InsertBytes(curLen, payload, "Paste append from clipboard")
			}
		} else if hc.CursorOffset+len(payload) > curLen && hc.canAutoGrow() {
			overlap := curLen - hc.CursorOffset
			c1 := hc.Buf.WriteBytes(hc.CursorOffset, payload[:overlap], "Paste overwrite from clipboard")
			c2 := hc.Buf.InsertBytes(curLen, payload[overlap:], "Paste extend from clipboard")
			changed = c1 || c2
		} else {
			changed = hc.Buf.WriteBytes(hc.CursorOffset, payload, "Paste from clipboard")
		}
	} else {
		changed = hc.Buf.InsertBytes(hc.CursorOffset, payload, "Paste insert from clipboard")
	}
	if changed {
		hc.SelectRange(hc.CursorOffset, len(payload), 18)
		ws.Panels.Sync(hc)
		ws.StatusBanner = fmt.Sprintf("클립보드에서 %d 바이트 붙여넣기 완료 (Ctrl+V)", len(payload))
	}
}

func (ws *WorkstationApp) generateAndCopyForensicReport(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	ws.Panels.Sync(hc)
	buf := hc.Buf

	ws.Panels.mu.Lock()
	hashesSnap := ws.Panels.Hashes
	strsSnap := ws.Panels.AllStrings
	sigSnap := ws.Panels.Signature
	entSnap := ws.Panels.EntropyRep
	ws.Panels.mu.Unlock()

	hashes := make([][2]string, len(hashesSnap))
	for i, h := range hashesSnap {
		hashes[i] = [2]string{h.Algorithm, h.Digest}
	}

	bms := make([][3]string, len(buf.Bookmarks))
	for i, bm := range buf.Bookmarks {
		bms[i] = [3]string{fmt.Sprintf("0x%06X", bm.Offset), fmt.Sprintf("%d B", bm.Length), bm.Label}
	}

	strs := make([][3]string, 0, 15)
	for i, s := range strsSnap {
		if i >= 15 {
			break
		}
		strs = append(strs, [3]string{fmt.Sprintf("0x%06X", s.Offset), s.Encoding, s.Text})
	}

	selStart, selLen := hc.SelectionRange()
	dumpLen := selLen
	if dumpLen <= 1 {
		dumpLen = minInt(64, buf.Len()-selStart)
	}
	dumpSlice := buf.GetSlice(selStart, dumpLen)

	csumRep := checksum.InspectWithOptions(buf, int64(buf.Len()), ws.Settings.ChecksumOptionsSnapshot())
	if ws.Panels != nil {
		if tplEntries := ws.Panels.EvaluateCustomTemplateChecksums(buf); len(tplEntries) > 0 {
			csumRep.Entries = append(csumRep.Entries, tplEntries...)
		}
	}
	csumRows := csumRep.ToReportRows()
	for i, e := range csumRep.Entries {
		if i < len(csumRows) {
			if ws.ChecksumModal.AppliedPaths != nil && ws.ChecksumModal.AppliedPaths[e.Path] {
				csumRows[i][4] += " [복구 적용됨]"
			} else {
				csumRows[i][4] += " [미적용]"
			}
		}
	}

	var carvedRows [][5]string
	var highEntRows [][3]string
	var peFindingRows [][5]string
	var peHeurRows [][3]string
	var iocRows [][5]string
	if ws.Panels != nil {
		if cRep, ok := ws.Panels.GetCarveReportSnapshot(buf); ok {
			carvedRows = cRep.ToReportRows()
			highEntRows = cRep.ToEntropyReportRows()
		}
		if peRep, ok := ws.Panels.GetPEReportSnapshot(buf); ok && peRep != nil {
			peFindingRows = peRep.ToReportRows()
			peHeurRows = peRep.ToHeuristicReportRows()
		}
		if iocRep, ok := ws.Panels.GetIOCReportSnapshot(buf); ok {
			iocRows = iocRep.ToReportRows(30)
		} else if buf.Len() <= 16*1024*1024 {
			iocRows = ioc.ScanReader(buf, int64(buf.Len()), ioc.DefaultOptions()).ToReportRows(30)
		}
	}

	repText := exporter.ToNotionMarkdownReport(exporter.ForensicReportInput{
		FileName:         buf.DisplayName(),
		FilePath:         buf.FilePath,
		Size:             buf.Len(),
		ModifiedCount:    buf.ModifiedCount(),
		Signature:        sigSnap,
		Entropy:          entSnap.OverallEntropy,
		Classification:   entSnap.Classification,
		NullRatio:        entSnap.NullByteRatio,
		PrintableRatio:   entSnap.PrintableRatio,
		Hashes:           hashes,
		Checksums:        csumRows,
		Bookmarks:        bms,
		SampleStrings:    strs,
		CarvedItems:      carvedRows,
		HighEntropySpans: highEntRows,
		PEFindings:       peFindingRows,
		PEHeuristics:     peHeurRows,
		IOCFindings:      iocRows,
		HexPreviewDump:   exporter.ToHexDump(dumpSlice, selStart, 16),
	})

	platform.SetClipboardText(repText)
	reportPath := filepath.Join(ws.RootDir, "forensic_report.md")
	_ = patch.WriteFileAtomic(reportPath, []byte(repText))
	ws.StatusBanner = "노션용 마크다운 포렌식 리포트가 클립보드 복사 및 forensic_report.md에 저장되었습니다."
}

func (ws *WorkstationApp) swapTabs(a, b int) {
	if a < 0 || b < 0 || a >= len(ws.Canvases) || b >= len(ws.Canvases) || a == b {
		return
	}
	ws.Canvases[a], ws.Canvases[b] = ws.Canvases[b], ws.Canvases[a]
	if ws.SplitDiffTargetIdx == a {
		ws.SplitDiffTargetIdx = b
	} else if ws.SplitDiffTargetIdx == b {
		ws.SplitDiffTargetIdx = a
	}
	if ws.Panels.diffTargetIdx == a {
		ws.Panels.diffTargetIdx = b
	} else if ws.Panels.diffTargetIdx == b {
		ws.Panels.diffTargetIdx = a
	}
}

// ---------------------------------------------------------------------------
// Unsaved Changes Close Confirmation, Splitters, Context Menu, Split Diff & Custom JSON Template
// ---------------------------------------------------------------------------

func (ws *WorkstationApp) requestCloseTab(idx int) {
	if idx < 0 || idx >= len(ws.Canvases) {
		return
	}
	if ws.Canvases[idx].Buf != nil && ws.Canvases[idx].Buf.IsDirty() {
		ws.pendingCloseIdx = idx
		ws.pendingCloseAll = false
		ws.showCloseConfirm = true
		return
	}
	ws.forceCloseTab(idx)
}

func (ws *WorkstationApp) requestCloseAllTabs() {
	if len(ws.Canvases) == 0 {
		return
	}
	for _, c := range ws.Canvases {
		if c.Buf != nil && c.Buf.IsDirty() {
			ws.pendingCloseAll = true
			ws.pendingCloseIdx = -1
			ws.showCloseConfirm = true
			return
		}
	}
	ws.forceCloseAllTabs()
}

func (ws *WorkstationApp) forceCloseTab(idx int) {
	if idx < 0 || idx >= len(ws.Canvases) {
		return
	}
	wasSplitPartner := ws.SplitDiffMode && (idx == ws.SplitDiffTargetIdx || idx == ws.ActiveTab)
	if ws.Canvases[idx].Buf != nil {
		ws.Canvases[idx].Buf.Close()
	}
	ws.Canvases = append(ws.Canvases[:idx], ws.Canvases[idx+1:]...)
	if idx < ws.ActiveTab {
		ws.ActiveTab--
	}
	if ws.ActiveTab >= len(ws.Canvases) {
		ws.ActiveTab = len(ws.Canvases) - 1
	}
	if ws.ActiveTab < 0 {
		ws.ActiveTab = 0
	}
	if idx < ws.SplitDiffTargetIdx {
		ws.SplitDiffTargetIdx--
	}
	if idx < ws.Panels.diffTargetIdx {
		ws.Panels.diffTargetIdx--
	}
	if len(ws.Canvases) < 2 || wasSplitPartner {
		ws.SplitDiffMode = false
		ws.SplitDiffTargetIdx = 0
		for _, c := range ws.Canvases {
			c.DiffOffsets = nil
		}
	} else if ws.SplitDiffTargetIdx >= len(ws.Canvases) {
		ws.SplitDiffTargetIdx = 0
	}
	if ws.Panels.diffTargetIdx >= len(ws.Canvases) {
		ws.Panels.diffTargetIdx = 0
	}
	if len(ws.Canvases) == 0 && !ws.ShowSettingsView {
		ws.ShowHomeView = true
	}
	ws.isTabDragging = false
	ws.dragCandidateIdx = -1
	ws.showCtxMenu = false
	ws.Panels.Sync(ws.ActiveCanvas())
	ws.StatusBanner = "탭을 닫았습니다."
}

func (ws *WorkstationApp) forceCloseAllTabs() {
	for _, c := range ws.Canvases {
		if c.Buf != nil {
			c.Buf.Close()
		}
	}
	ws.Canvases = nil
	ws.ActiveTab = 0
	ws.SplitDiffMode = false
	ws.ShowHomeView = true
	ws.ShowSettingsView = false
	ws.isTabDragging = false
	ws.dragCandidateIdx = -1
	ws.showCtxMenu = false
	ws.StatusBanner = "모든 파일 탭을 닫고 시작 화면으로 돌아왔습니다."
}

func (ws *WorkstationApp) layoutRAMConfirmModal(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme

	if ws.btnRAMConfirmNo.Clicked(gtx) {
		ws.showRAMConfirm = false
		ws.pendingRAMSpans = nil
		ws.StatusBanner = "RAM 패치 기록이 취소되었습니다."
		return D{Size: gtx.Constraints.Max}
	}
	if ws.btnRAMConfirmOK.Clicked(gtx) {
		ws.showRAMConfirm = false
		spans := ws.pendingRAMSpans
		ws.pendingRAMSpans = nil
		if hc != nil && hc.Buf != nil && hc.Buf.SourceKind == "RAM" && len(spans) > 0 {
			patchSpans := make([]platform.MemoryPatchSpan, len(spans))
			for i, sp := range spans {
				patchSpans[i] = platform.MemoryPatchSpan{
					Offset:   sp.Offset,
					OrigData: sp.OrigData,
					NewData:  sp.NewData,
				}
			}
			written, err := platform.VerifyAndPatchProcessMemory(hc.Buf.SourcePID, hc.Buf.SourceAddr, patchSpans)
			if err != nil {
				ws.StatusBanner = "RAM 쓰기 중단: " + err.Error()
			} else {
				hc.Buf.CommitRAMSpans(spans)
				ws.StatusBanner = fmt.Sprintf("PID %d (0x%X) 메모리에 수정된 %d 바이트(%d개 구간) 안전 기록 완료",
					hc.Buf.SourcePID, hc.Buf.SourceAddr, written, len(spans))
			}
		}
		return D{Size: gtx.Constraints.Max}
	}

	_ = ws.modalBackdropBlk.Clicked(gtx)
	ws.modalBackdropBlk.Layout(gtx, func(gtx C) D {
		FillRect(gtx, gtx.Constraints.Max, ARGB(0xC20A0C10))
		return D{Size: gtx.Constraints.Max}
	})

	var totalBytes int
	for _, sp := range ws.pendingRAMSpans {
		totalBytes += len(sp.NewData)
	}
	var pid uint32
	var baseAddr uint64
	if hc != nil && hc.Buf != nil {
		pid = hc.Buf.SourcePID
		baseAddr = hc.Buf.SourceAddr
	}
	infoLine := fmt.Sprintf("대상 PID: %d  |  기준 주소: 0x%X  |  기록 크기: %d 바이트 (%d개 수정 구간)",
		pid, baseAddr, totalBytes, len(ws.pendingRAMSpans))

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(500))
		gtx.Constraints.Min.X = cardW
		gtx.Constraints.Max.X = cardW
		rad := gtx.Dp(unit.Dp(10))

		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, p.BilletPanel, p.AlertRust)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(18), Left: unit.Dp(22), Right: unit.Dp(22)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "실행 중인 프로세스 메모리(RAM) 직접 기록 확인", unit.Sp(14.5), p.AlertRust, true)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawMonoLabel(gtx, th, infoLine, unit.Sp(11), p.SignalAmber, true)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							warn := "경고: 이 작업은 되돌릴 수 없으며 대상 프로세스가 충돌할 수 있습니다.\n수정된 오프셋만 기록하며, 최초 읽기 이후 메모리가 변경된 경우 쓰기를 자동 취소합니다."
							return DrawLabel(gtx, th, warn, unit.Sp(11), p.TextAlabaster, false)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &ws.btnRAMConfirmOK, "확인 — 수정 바이트만 RAM에 기록", true, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &ws.btnRAMConfirmNo, "취소", false, false)
								}),
							)
						}),
					)
				})
			}),
		)
	})
}

func (ws *WorkstationApp) layoutCloseConfirmModal(gtx C, w *app.Window) D {
	p := InstrumentColors
	th := ws.Theme

	if ws.btnConfirmCancel.Clicked(gtx) {
		ws.showCloseConfirm = false
		return D{Size: gtx.Constraints.Max}
	}
	if ws.btnConfirmDisc.Clicked(gtx) {
		ws.showCloseConfirm = false
		if ws.pendingCloseAll {
			ws.forceCloseAllTabs()
		} else {
			ws.forceCloseTab(ws.pendingCloseIdx)
		}
		return D{Size: gtx.Constraints.Max}
	}
	if ws.btnConfirmSave.Clicked(gtx) {
		ws.showCloseConfirm = false
		if ws.pendingCloseAll {
			for idx, c := range ws.Canvases {
				if c.Buf != nil && c.Buf.IsDirty() {
					if c.Buf.FilePath == "" {
						ws.ActiveTab = idx
						ws.ShowHomeView = false
						ws.ShowSettingsView = false
						ws.saveAsAction(w, c)
						ws.StatusBanner = "제목 없는 수정 탭의 저장 경로를 먼저 지정해 주세요."
						return D{Size: gtx.Constraints.Max}
					}
					if saved, err := c.Buf.Save(""); err == nil {
						ws.recordRecentFile(saved)
					}
				}
			}
			ws.forceCloseAllTabs()
		} else if ws.pendingCloseIdx >= 0 && ws.pendingCloseIdx < len(ws.Canvases) {
			target := ws.Canvases[ws.pendingCloseIdx]
			if target.Buf.FilePath == "" {
				ws.ActiveTab = ws.pendingCloseIdx
				ws.saveAsAction(w, target)
			} else if saved, err := target.Buf.Save(""); err == nil {
				ws.recordRecentFile(saved)
				ws.forceCloseTab(ws.pendingCloseIdx)
			} else {
				ws.StatusBanner = "저장 실패: " + err.Error()
			}
		}
		return D{Size: gtx.Constraints.Max}
	}

	// Drain backdrop clicks so pointer events never pass through to underlying editor controls
	_ = ws.modalBackdropBlk.Clicked(gtx)
	ws.modalBackdropBlk.Layout(gtx, func(gtx C) D {
		FillRect(gtx, gtx.Constraints.Max, ARGB(0xB80A0C10))
		return D{Size: gtx.Constraints.Max}
	})

	msgTitle := "저장하지 않은 변경사항이 있습니다"
	msgBody := "탭을 닫기 전에 수정된 내용을 저장하시겠습니까?"
	if ws.pendingCloseAll {
		msgBody = "수정된 탭이 포함되어 있습니다. 저장 후 모든 탭을 닫으시겠습니까?"
	} else if ws.pendingCloseIdx >= 0 && ws.pendingCloseIdx < len(ws.Canvases) {
		name := ws.Canvases[ws.pendingCloseIdx].Buf.DisplayName()
		msgBody = fmt.Sprintf("'%s' 파일에 저장하지 않은 변경사항이 있습니다.", name)
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(430))
		gtx.Constraints.Min.X = cardW
		gtx.Constraints.Max.X = cardW
		rad := gtx.Dp(unit.Dp(10))

		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, p.BilletPanel, p.SignalAmber)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(18), Left: unit.Dp(22), Right: unit.Dp(22)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, msgTitle, unit.Sp(14.5), p.SignalAmber, true)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, msgBody, unit.Sp(11.5), p.TextAlabaster, false)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &ws.btnConfirmSave, "저장 후 닫기", true, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &ws.btnConfirmDisc, "저장 안 함", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &ws.btnConfirmCancel, "취소", false, false)
								}),
							)
						}),
					)
				})
			}),
		)
	})
}

func (ws *WorkstationApp) layoutVerticalSplitter(gtx C, tag *int, which int) D {
	p := InstrumentColors
	w := gtx.Dp(unit.Dp(5))
	h := gtx.Constraints.Max.Y
	sz := image.Pt(w, h)

	defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
	pointer.CursorColResize.Add(gtx.Ops)
	event.Op(gtx.Ops, tag)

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
			}
		case pointer.Drag:
			if ws.draggingSplit == which {
				dxDp := int((pe.Position.X - ws.splitStartCoord) / gtx.Metric.PxPerDp)
				if dxDp != 0 {
					if which == 1 {
						ws.Settings.LeftDockWidth += dxDp
						if ws.Settings.LeftDockWidth < 180 {
							ws.Settings.LeftDockWidth = 180
						} else if ws.Settings.LeftDockWidth > 540 {
							ws.Settings.LeftDockWidth = 540
						}
					} else if which == 2 {
						ws.Settings.RightDockWidth -= dxDp
						if ws.Settings.RightDockWidth < 220 {
							ws.Settings.RightDockWidth = 220
						} else if ws.Settings.RightDockWidth > 540 {
							ws.Settings.RightDockWidth = 540
						}
					}
				}
			}
		case pointer.Release, pointer.Cancel:
			if ws.draggingSplit == which {
				ws.draggingSplit = 0
				ws.saveSettings()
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
			}
		case pointer.Drag:
			if ws.draggingSplit == 3 {
				dy := pe.Position.Y - ws.splitStartCoord
				if dy != 0 {
					scale := gtx.Metric.PxPerDp * 680.0
					if scale < 400 {
						scale = 400
					}
					ws.Settings.BottomDockRatio -= dy / scale
					if ws.Settings.BottomDockRatio < 0.14 {
						ws.Settings.BottomDockRatio = 0.14
					} else if ws.Settings.BottomDockRatio > 0.62 {
						ws.Settings.BottomDockRatio = 0.62
					}
				}
			}
		case pointer.Release, pointer.Cancel:
			if ws.draggingSplit == 3 {
				ws.draggingSplit = 0
				ws.saveSettings()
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
	const maxSplitDiffWindow = 16 * 1024 * 1024 // 16 MB memory safety cap
	leftSlice := left.Buf.GetSlice(0, minInt(left.Buf.Len(), maxSplitDiffWindow))
	rightSlice := right.Buf.GetSlice(0, minInt(right.Buf.Len(), maxSplitDiffWindow))
	entries := diff.Compare(leftSlice, rightSlice, 500)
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
	right.TopRow = left.TopRow
}

func (ws *WorkstationApp) layoutCenterHexArea(gtx C, w *app.Window, hc *HexCanvas) D {
	if hc == nil {
		return D{}
	}
	p := InstrumentColors
	th := ws.Theme

	renderCanvasContent := func(gtx C) D {
		if ws.SplitDiffMode && len(ws.Canvases) >= 2 && ws.SplitDiffTargetIdx >= 0 && ws.SplitDiffTargetIdx < len(ws.Canvases) && ws.SplitDiffTargetIdx != ws.ActiveTab {
			rightHC := ws.Canvases[ws.SplitDiffTargetIdx]
			if ws.btnExitSplitDiff.Clicked(gtx) {
				ws.toggleSplitDiff(ws.SplitDiffTargetIdx)
			}
			prevLeftTop := hc.TopRow
			prevRightTop := rightHC.TopRow

			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Split Diff Banner
				layout.Rigid(func(gtx C) D {
					bh := gtx.Dp(unit.Dp(26))
					bw := gtx.Constraints.Max.X
					FillRect(gtx, image.Pt(bw, bh), p.HeaderStrip)
					FillBox(gtx, image.Rect(0, bh-1, bw, bh), p.AlertRust)
					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								title := fmt.Sprintf("좌우 동기화 분할 비교 (Split Diff)  |  좌: %s   vs   우: %s",
									hc.Buf.DisplayName(), rightHC.Buf.DisplayName())
								return DrawLabel(gtx, th, title, unit.Sp(10.5), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ws.btnExitSplitDiff, "분할 비교 종료", false, false)
							}),
						)
					})
					return D{Size: image.Pt(bw, bh)}
				}),
				// Side-by-side synchronized HexCanvases
				layout.Flexed(1, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Flexed(0.5, func(gtx C) D {
							dims, mod := hc.Layout(gtx, th)
							if hc.TopRow != prevLeftTop {
								rightHC.TopRow = hc.TopRow
							}
							if mod {
								ws.refreshSplitDiffOffsets()
								ws.Panels.SyncWithNotify(hc, func() {
									if w != nil {
										w.Invalidate()
									}
								})
							}
							return dims
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.SignalAmber) }),
						layout.Flexed(0.5, func(gtx C) D {
							dims, mod := rightHC.Layout(gtx, th)
							if rightHC.TopRow != prevRightTop {
								hc.TopRow = rightHC.TopRow
							}
							if mod {
								ws.refreshSplitDiffOffsets()
							}
							return dims
						}),
					)
				}),
			)
		}

		dims, mod := hc.Layout(gtx, th)
		if mod {
			ws.Panels.SyncWithNotify(hc, func() {
				if w != nil {
					w.Invalidate()
				}
			})
		}
		return dims
	}

	if hc.ContextMenuRequested {
		hc.ContextMenuRequested = false
		ws.showCtxMenu = true
		ws.ctxMenuPos = hc.ContextMenuPos
	}

	if !ws.showCtxMenu {
		return renderCanvasContent(gtx)
	}

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(renderCanvasContent),
		layout.Expanded(func(gtx C) D {
			return ws.layoutHexContextMenu(gtx, hc)
		}),
	)
}

func (ws *WorkstationApp) layoutHexContextMenu(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	maxSz := gtx.Constraints.Max

	menuLabels := [7]string{
		"Hex 복사 (Ctrl+C)",
		"붙여넣기 (Ctrl+V)",
		"선택 영역 0x00 채우기",
		"선택 영역 0x90 (NOP) 패치",
		"현재 위치 북마크 추가",
		"코드 변환 내보내기 열기",
		"체크섬 검사/복구",
	}

	for i := range ws.ctxMenuBtns {
		if ws.ctxMenuBtns[i].Clicked(gtx) {
			ws.showCtxMenu = false
			if hc != nil && hc.Buf != nil {
				s, l := hc.SelectionRange()
				switch i {
				case 0:
					raw := hc.SelectedBytes()
					platform.SetClipboardText(exporter.Export(raw, "RAW_HEX", 0))
					ws.StatusBanner = fmt.Sprintf("선택 영역 %d 바이트를 Hex로 복사했습니다.", len(raw))
				case 1:
					ws.pasteFromClipboard(hc)
				case 2:
					if hc.Buf.FillRange(s, l, []byte{0x00}) {
						ws.Panels.Sync(hc)
						ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 0x00 채우기 완료", s, l)
					}
				case 3:
					if hc.Buf.FillRange(s, l, []byte{0x90}) {
						ws.Panels.Sync(hc)
						ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 0x90 (NOP) 패치 완료", s, l)
					}
				case 4:
					ws.ActiveDrawer = DrawerBookmarkCreator
					ws.bmLabelEditor.SetText(fmt.Sprintf("Bookmark_0x%04X", s))
				case 5:
					ws.ActiveDrawer = DrawerCodeExporter
				case 6:
					ws.openChecksumModal()
				}
			}
			return D{Size: maxSz}
		}
	}

	if ws.ctxBackdropClk.Clicked(gtx) {
		ws.showCtxMenu = false
		return D{Size: maxSz}
	}

	menuW := gtx.Dp(unit.Dp(210))
	rowH := gtx.Dp(unit.Dp(28))
	menuH := rowH*len(menuLabels) + gtx.Dp(unit.Dp(10))

	px := int(ws.ctxMenuPos.X)
	py := int(ws.ctxMenuPos.Y)
	if px+menuW > maxSz.X-8 {
		px = maxSz.X - menuW - 8
	}
	if py+menuH > maxSz.Y-8 {
		py = maxSz.Y - menuH - 8
	}
	if px < 4 {
		px = 4
	}
	if py < 4 {
		py = 4
	}

	// Click-outside catcher behind the popup card
	ws.ctxBackdropClk.Layout(gtx, func(gtx C) D {
		return D{Size: maxSz}
	})

	defer op.Offset(image.Pt(px, py)).Push(gtx.Ops).Pop()
	rad := gtx.Dp(unit.Dp(8))
	FillCardRRect(gtx, image.Rect(0, 0, menuW, menuH), rad, p.BilletPanel, p.SignalAmber)

	gtxMenu := gtx
	gtxMenu.Constraints.Min = image.Pt(menuW, menuH)
	gtxMenu.Constraints.Max = image.Pt(menuW, menuH)

	layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(5), Right: unit.Dp(5)}.Layout(gtxMenu, func(gtx C) D {
		var items []layout.FlexChild
		for i := range menuLabels {
			idx := i
			lbl := menuLabels[i]
			items = append(items, layout.Rigid(func(gtx C) D {
				return ws.ctxMenuBtns[idx].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					itemW := gtx.Constraints.Max.X
					bg := p.BilletPanel
					fg := p.TextAlabaster
					if ws.ctxMenuBtns[idx].Hovered() {
						bg = BlendOpaque(p.BilletPanel, p.SignalAmber, 0.20)
						fg = p.SignalAmber
					}
					FillRRect(gtx, image.Rect(0, 0, itemW, rowH), gtx.Dp(unit.Dp(5)), bg)
					layout.Inset{Top: unit.Dp(5), Left: unit.Dp(10), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, lbl, unit.Sp(11), fg, ws.ctxMenuBtns[idx].Hovered())
					})
					return D{Size: image.Pt(itemW, rowH)}
				})
			}))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
	})
	return D{Size: maxSz}
}

func (ws *WorkstationApp) openTemplateAction(w *app.Window) {
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	ws.StatusBanner = "구조체 템플릿(.hexpat / .bt / .json) 파일 선택 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.OpenFileDialog("AGY-HEX — 구조체 템플릿 열기 (.hexpat / .bt / .json)")
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "템플릿 불러오기가 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		raw, err := os.ReadFile(path)
		ws.asyncActions <- func() {
			if err != nil {
				ws.StatusBanner = "템플릿 파일 읽기 오류: " + err.Error()
				return
			}
			if err := ws.Panels.SetCustomTemplate(filepath.Base(path), raw, ws.ActiveCanvas()); err != nil {
				ws.StatusBanner = "템플릿 파싱 오류: " + err.Error()
				return
			}
			ws.StatusBanner = fmt.Sprintf("커스텀 구조체 템플릿 적용 완료: %s", filepath.Base(path))
		}
		if w != nil {
			w.Invalidate()
		}
	}()
}

// RunWindowLoop executes the main Gio GPU frame loop for the given Window.
func (ws *WorkstationApp) RunWindowLoop(w *app.Window, selfTest bool) error {
	var ops op.Ops
	postViewFrames := 0
	seenViewEvent := false
	var activeHWND uintptr
	icoPath := filepath.Join(ws.RootDir, "assets", "icons", "app_icon.ico")
	screenshotDir := os.Getenv("AGY_SCREENSHOT_DIR")

	for {
		switch e := w.Event().(type) {
		case app.Win32ViewEvent:
			if e.Valid() {
				activeHWND = e.HWND
				hwndCopy := e.HWND
				// Run Win32 window icon & DragAcceptFiles setup asynchronously on Gio's window thread
				// so Win32ViewEvent returns immediately and never deadlocks the message loop.
				go func() {
					platform.ApplyWindowIcon(hwndCopy, icoPath)
					w.Run(func() {
						platform.EnableFileDragDrop(hwndCopy, func(paths []string) {
							go func(dropped []string) {
								ws.asyncActions <- func() {
									opened := 0
									for _, p := range dropped {
										if buf, err := buffer.FromFile(p); err == nil {
											ws.AddBufferTab(buf)
											opened++
										}
									}
									if opened > 0 {
										ws.StatusBanner = fmt.Sprintf("드래그 앤 드롭으로 파일 %d개를 열었습니다.", opened)
									}
								}
								w.Invalidate()
							}(paths)
						})
					})
				}()
				seenViewEvent = true
				if selfTest {
					go func() {
						time.Sleep(50 * time.Millisecond)
						w.Invalidate()
					}()
				}
			}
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
				postViewFrames++
				switch postViewFrames {
				case 2:
					if screenshotDir != "" && activeHWND != 0 {
						_ = platform.CaptureWindowPNG(activeHWND, filepath.Join(screenshotDir, "01_start_screen.png"))
					}
					demoPath := filepath.Join(ws.RootDir, "assets", "samples", "demo_firmware.bin")
					ws.AddBufferTab(buffer.CreateDemoFirmware(demoPath))
					ws.createNewUntitledTab()
				case 4:
					if screenshotDir != "" && activeHWND != 0 {
						_ = platform.CaptureWindowPNG(activeHWND, filepath.Join(screenshotDir, "02_editor_tabs.png"))
					}
					ws.ShowSettingsView = true
					ws.SettingsUI.ActiveCategory = 1 // Colors & Theme Studio
				case 6:
					if screenshotDir != "" && activeHWND != 0 {
						_ = platform.CaptureWindowPNG(activeHWND, filepath.Join(screenshotDir, "03_settings_color.png"))
					}
					ws.SettingsUI.ActiveCategory = 0 // Viewport & Layout
				case 8:
					if screenshotDir != "" && activeHWND != 0 {
						_ = platform.CaptureWindowPNG(activeHWND, filepath.Join(screenshotDir, "04_settings_layout.png"))
					}
					return nil
				}
			}
		}
	}
}
