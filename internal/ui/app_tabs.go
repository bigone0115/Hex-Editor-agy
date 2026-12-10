package ui

import (
	"encoding/json"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gioui.org/app"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/cli"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/project"
	"hex_editor_agy/internal/templates"
	"hex_editor_agy/internal/yara"
)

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
	ws.refreshRecentFileMeta()
}

func (ws *WorkstationApp) refreshRecentFileMeta() {
	meta := make(map[string]recentFileStat, len(ws.RecentFiles))
	for _, p := range ws.RecentFiles {
		if st, err := os.Stat(p); err == nil {
			meta[p] = recentFileStat{exists: true, size: st.Size()}
		} else {
			meta[p] = recentFileStat{exists: false}
		}
	}
	ws.recentFileMeta = meta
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
	ws.refreshRecentFileMeta()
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
	if idx == 0 {
		ws.tabList.Position.First = 0
		ws.tabList.Position.Offset = 0
		return
	}
	pos := ws.tabList.Position
	// Before the first layout pass (Count == 0), keep First at 0 so the initial tabs remain visible.
	if pos.Count <= 0 {
		return
	}
	if idx < pos.First || (idx == pos.First && pos.Offset > 0) {
		ws.tabList.Position.First = idx
		ws.tabList.Position.Offset = 0
		return
	}
	lastVis := pos.First + pos.Count - 1
	if idx > lastVis || (idx == lastVis && pos.OffsetLast < 0) {
		newFirst := idx - (pos.Count - 1)
		if newFirst < 0 {
			newFirst = 0
		}
		ws.tabList.Position.First = newFirst
		ws.tabList.Position.Offset = 0
	}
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

func (ws *WorkstationApp) hasBuffer(target *buffer.BinaryBuffer) bool {
	if target == nil {
		return false
	}
	for _, c := range ws.Canvases {
		if c != nil && c.Buf == target {
			return true
		}
	}
	return false
}

func (ws *WorkstationApp) closeAllBuffers() {
	if ws.Panels != nil {
		ws.Panels.Reset()
	}
	for _, c := range ws.Canvases {
		if c != nil && c.Buf != nil {
			c.Buf.Close()
		}
	}
	ws.Canvases = nil
	ws.tabCloseClicks = nil
	ws.tabHoveredIdx = -1
	ws.bmTargetCanvas = nil
	project.ClearRecovery(ws.RootDir)
}

func (ws *WorkstationApp) maybeAutoSaveRecovery(now time.Time) {
	if ws.pendingRecovery != nil || ws.RootDir == "" {
		return
	}
	if !ws.lastRecoverySave.IsZero() && now.Sub(ws.lastRecoverySave) < 15*time.Second {
		return
	}
	var sigB strings.Builder
	bufs := make([]*buffer.BinaryBuffer, 0, len(ws.Canvases))
	cursors := make([]int, 0, len(ws.Canvases))
	for _, c := range ws.Canvases {
		if c == nil || c.Buf == nil || c.Buf.SourceKind != "" || !c.Buf.IsDirty() {
			continue
		}
		bufs = append(bufs, c.Buf)
		cursors = append(cursors, c.CursorOffset)
		fmt.Fprintf(&sigB, "%s:%d:%d;", c.Buf.DisplayName(), c.Buf.GetRevision(), len(c.Buf.BookmarksSnapshot()))
	}
	curSig := sigB.String()
	ws.lastRecoverySave = now
	if curSig == ws.lastRecoverySig {
		return
	}
	ws.lastRecoverySig = curSig
	if len(bufs) == 0 {
		project.ClearRecovery(ws.RootDir)
		return
	}
	snap := project.BuildRecoverySnapshot(bufs, cursors)
	_ = project.SaveRecovery(ws.RootDir, snap)
}

func (ws *WorkstationApp) layoutRecoveryBanner(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	snap := ws.pendingRecovery
	if snap == nil {
		return D{}
	}
	if ws.btnRecoveryRestore.Clicked(gtx) {
		restored := 0
		for _, rt := range snap.Tabs {
			if buf, err := project.RestoreTab(rt); err == nil {
				ws.AddBufferTab(buf)
				if hc := ws.ActiveCanvas(); hc != nil && rt.CursorOffset > 0 && rt.CursorOffset < buf.Len() {
					hc.SelectRangeNoHistory(rt.CursorOffset, 1, hc.VisRows())
				}
				restored++
			}
		}
		ws.pendingRecovery = nil
		project.ClearRecovery(ws.RootDir)
		ws.StatusBanner = fmt.Sprintf("크래시 복구 완료: 미저장 편집 탭 %d개를 복원했습니다.", restored)
		return D{}
	}
	if ws.btnRecoveryDiscard.Clicked(gtx) {
		ws.pendingRecovery = nil
		project.ClearRecovery(ws.RootDir)
		ws.StatusBanner = "이전 크래시 복구 스냅샷을 삭제했습니다."
		return D{}
	}

	h := gtx.Dp(unit.Dp(36))
	bw := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(bw, h), BlendOpaque(p.BilletPanel, p.SignalAmber, 0.16))
	FillBox(gtx, image.Rect(0, h-1, bw, h), p.SignalAmber)
	gtxB := gtx
	gtxB.Constraints.Min = image.Pt(bw, h)
	gtxB.Constraints.Max = image.Pt(bw, h)
	layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtxB, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx C) D {
				msg := fmt.Sprintf("미저장 크래시 복구 세션 감지 (%d개 탭 · %s) — 이전 편집 내역을 복원할까요?", len(snap.Tabs), snap.SavedAt)
				return DrawLabel(gtx, th, msg, unit.Sp(11), p.SignalAmber, true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnRecoveryRestore, "세션 복구", true, false)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnRecoveryDiscard, "무시", false, false)
			}),
		)
	})
	return D{Size: image.Pt(bw, h)}
}

func (ws *WorkstationApp) exportHTMLReportAction(w *app.Window, hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		ws.StatusBanner = "HTML 리포트를 생성할 열린 파일 탭이 없습니다."
		return
	}
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	fileName := hc.Buf.DisplayName()
	filePath := hc.Buf.FilePath
	size := int64(hc.Buf.Len())

	ws.Panels.mu.Lock()
	sig := ws.Panels.Signature
	hashes := append([]analyzer.HashEntry(nil), ws.Panels.Hashes...)
	ent := ws.Panels.EntropyRep
	fields := append([]templates.Field(nil), ws.Panels.StructFields...)
	iocRep := ws.Panels.IOC.report
	ws.Panels.mu.Unlock()

	ws.Panels.V31.yaraMu.Lock()
	yaraRowsCopy := append([]yaraFlatRow(nil), ws.Panels.V31.yaraRows...)
	ws.Panels.V31.yaraMu.Unlock()
	var yaraMatches []yara.RuleMatch
	ruleIdx := make(map[string]int)
	for _, r := range yaraRowsCopy {
		idx, exists := ruleIdx[r.RuleName]
		if !exists {
			idx = len(yaraMatches)
			ruleIdx[r.RuleName] = idx
			yaraMatches = append(yaraMatches, yara.RuleMatch{RuleName: r.RuleName, Description: r.Desc})
		}
		yaraMatches[idx].Hits = append(yaraMatches[idx].Hits, yara.StringHit{StringID: r.StringID, Offset: r.Offset, Length: r.Length, Preview: r.Preview})
	}

	defName := strings.TrimSuffix(fileName, filepath.Ext(fileName)) + "_report.html"
	ws.StatusBanner = "단일 파일 HTML 포렌식 리포트 저장 위치 선택 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		savePath, ok := platform.SaveFileDialog("AGY-HEX — HTML 포렌식 리포트 저장", defName)
		if !ok || savePath == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "HTML 리포트 저장이 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		if !strings.HasSuffix(strings.ToLower(savePath), ".html") && !strings.HasSuffix(strings.ToLower(savePath), ".htm") {
			savePath += ".html"
		}
		htmlBytes, err := cli.BuildHTMLReportFromUI(fileName, filePath, size, sig, hashes, ent, fields, iocRep, yaraMatches)
		if err == nil {
			err = patch.WriteFileAtomic(savePath, htmlBytes)
		}
		ws.asyncActions <- func() {
			if err != nil {
				ws.StatusBanner = "HTML 리포트 저장 실패: " + err.Error()
			} else {
				ws.StatusBanner = fmt.Sprintf("HTML 포렌식 리포트 저장 완료: %s (%d B)", filepath.Base(savePath), len(htmlBytes))
			}
		}
		if w != nil {
			w.Invalidate()
		}
	}()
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
	}

	// 2. Process File Tab Close Buttons
	for i := 0; i < len(ws.Canvases); i++ {
		if ws.tabCloseClicks[i].Clicked(gtx) {
			ws.showCtxMenu = false
			ws.requestCloseTab(i)
			break
		}
	}

	// 3. Process File Tab Hover, Click & Real-Time Mouse Drag-and-Drop Reordering
	// dragTagIdx tracks the pointer-grabbing tag slot, while dragCandidateIdx tracks the moving tab index.
	swapThreshold := float32(gtx.Dp(unit.Dp(72)))
	if ws.tabHoveredIdx >= len(ws.Canvases) {
		ws.tabHoveredIdx = -1
	}
	for i := 0; i < len(ws.tabDragTags); i++ {
		for {
			ev, ok := gtx.Event(pointer.Filter{
				Target: &ws.tabDragTags[i],
				Kinds:  pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Enter | pointer.Leave,
			})
			if !ok {
				break
			}
			pe, isP := ev.(pointer.Event)
			if !isP {
				continue
			}
			switch pe.Kind {
			case pointer.Enter:
				if i < len(ws.Canvases) {
					ws.tabHoveredIdx = i
				}
			case pointer.Leave:
				if ws.tabHoveredIdx == i {
					ws.tabHoveredIdx = -1
				}
			case pointer.Press:
				if pe.Buttons.Contain(pointer.ButtonPrimary) && i < len(ws.Canvases) {
					ws.ActiveTab = i
					ws.ShowHomeView = false
					ws.ShowSettingsView = false
					ws.showCtxMenu = false
					ws.dragTagIdx = i
					ws.dragCandidateIdx = i
					ws.dragStartX = pe.Position.X
					ws.dragCurrentDX = 0
					ws.isTabDragging = false
					ws.Panels.Sync(ws.ActiveCanvas())
				}
			case pointer.Drag:
				if ws.dragTagIdx == i && ws.dragCandidateIdx >= 0 && ws.dragCandidateIdx < len(ws.Canvases) {
					dx := pe.Position.X - ws.dragStartX
					ws.dragCurrentDX = dx
					if !ws.isTabDragging && (dx > 8 || dx < -8) {
						ws.isTabDragging = true
						gtx.Execute(pointer.GrabCmd{Tag: &ws.tabDragTags[i], ID: pe.PointerID})
					}
					if ws.isTabDragging {
						cur := ws.dragCandidateIdx
						if dx < -swapThreshold && cur > 0 {
							ws.swapTabs(cur, cur-1)
							ws.ActiveTab = cur - 1
							ws.dragCandidateIdx = cur - 1
							ws.dragStartX = pe.Position.X
							ws.dragCurrentDX = 0
							ws.StatusBanner = fmt.Sprintf("드래그 앤 드롭: 탭 순서를 #%d번으로 이동했습니다.", ws.ActiveTab+1)
						} else if dx > swapThreshold && cur < len(ws.Canvases)-1 {
							ws.swapTabs(cur, cur+1)
							ws.ActiveTab = cur + 1
							ws.dragCandidateIdx = cur + 1
							ws.dragStartX = pe.Position.X
							ws.dragCurrentDX = 0
							ws.StatusBanner = fmt.Sprintf("드래그 앤 드롭: 탭 순서를 #%d번으로 이동했습니다.", ws.ActiveTab+1)
						}
					}
				}
			case pointer.Release, pointer.Cancel:
				if ws.dragTagIdx == i {
					ws.isTabDragging = false
					ws.dragTagIdx = -1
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
		maxShift := gtx.Dp(unit.Dp(42))
		if visualDX < -maxShift {
			visualDX = -maxShift
		} else if visualDX > maxShift {
			visualDX = maxShift
		}
	}

	tabHovered := ws.tabHoveredIdx == idx

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx C) D {
			defer op.Offset(image.Pt(visualDX, 0)).Push(gtx.Ops).Pop()
			sz := image.Pt(gtx.Constraints.Min.X, tabH)
			bg := p.BilletPanel
			border := p.HairlineRule
			if dragging {
				bg = p.HeaderStrip
				border = p.SignalAmber
			} else if selected {
				bg = p.ChassisSlate
				border = p.SignalAmber
			} else if tabHovered || ws.tabCloseClicks[idx].Hovered() {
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
				// Draggable Tab Title Area (single unified pointer handler avoids Clickable/Drag tag occlusion)
				layout.Rigid(func(gtx C) D {
					gtx.Constraints.Min.Y = tabH
					var dims D
					{
						oStack := op.Offset(image.Pt(visualDX, 0)).Push(gtx.Ops)
						dims = layout.Center.Layout(gtx, func(gtx C) D {
							return layout.Inset{Left: unit.Dp(12), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								fg := p.TextSilver
								if dragging {
									fg = p.SignalAmber
								} else if selected {
									fg = p.TextAlabaster
								} else if tabHovered {
									fg = p.TextAlabaster
								}
								return DrawLabel(gtx, th, prefix+title, unit.Sp(11.5), fg, selected || dragging)
							})
						})
						oStack.Pop()
					}
					defer clip.Rect{Max: dims.Size}.Push(gtx.Ops).Pop()
					if dragging {
						pointer.CursorGrabbing.Add(gtx.Ops)
					} else {
						pointer.CursorPointer.Add(gtx.Ops)
					}
					event.Op(gtx.Ops, &ws.tabDragTags[idx])
					return dims
				}),
				// Integrated Close 'x' Button inside the tab card (exact 18x18dp centered circle & glyph)
				layout.Rigid(func(gtx C) D {
					defer op.Offset(image.Pt(visualDX, 0)).Push(gtx.Ops).Pop()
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
	ws.saveAsActionWithCallback(w, hc, nil)
}

func (ws *WorkstationApp) saveAsActionWithCallback(w *app.Window, hc *HexCanvas, onSaved func(savedBuf *buffer.BinaryBuffer)) {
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
			if !ws.hasBuffer(targetBuf) || targetBuf.IsClosed() {
				ws.StatusBanner = "저장 취소: 대상 탭이 이미 닫혔습니다."
				return
			}
			if saved, err := targetBuf.Save(path); err == nil {
				for _, c := range ws.Canvases {
					if c != nil && c.Buf == targetBuf {
						c.RefreshDiskStat()
					}
				}
				ws.recordRecentFile(saved)
				ws.StatusBanner = "저장 완료: " + saved
				if onSaved != nil {
					onSaved(targetBuf)
				}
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
					rightHC.SetHighlight(rightOff, rightLen, 0xFF56B6C2, rightHC.VisRows())
				}
			}
		},
		OpenTemplateEditor: func() {
			ws.TemplateEditor.Visible = true
		},
	}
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
	if ws.Panels != nil {
		if ws.Panels.diffTargetIdx == a {
			ws.Panels.diffTargetIdx = b
		} else if ws.Panels.diffTargetIdx == b {
			ws.Panels.diffTargetIdx = a
		}
		if ws.Panels.V31.patchBaseTabIdx == a {
			ws.Panels.V31.patchBaseTabIdx = b
		} else if ws.Panels.V31.patchBaseTabIdx == b {
			ws.Panels.V31.patchBaseTabIdx = a
		}
	}
}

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
	closedBuf := ws.Canvases[idx].Buf
	if closedBuf != nil {
		if ws.Panels != nil {
			ws.Panels.CancelForBuffer(closedBuf)
		}
		ws.ChecksumModal.ClearAppliedForBuf(closedBuf)
		if ws.ChecksumModal.targetBuf == closedBuf {
			ws.ChecksumModal.Visible = false
			ws.ChecksumModal.targetCanvas = nil
			ws.ChecksumModal.targetBuf = nil
		}
		if ws.pendingRAMBuf == closedBuf {
			ws.showRAMConfirm = false
			ws.pendingRAMBuf = nil
			ws.pendingRAMSpans = nil
		}
		closedBuf.Close()
	}
	ws.Canvases = append(ws.Canvases[:idx], ws.Canvases[idx+1:]...)
	if idx < len(ws.tabCloseClicks) {
		ws.tabCloseClicks = append(ws.tabCloseClicks[:idx], ws.tabCloseClicks[idx+1:]...)
	}
	ws.tabHoveredIdx = -1
	if ws.bmTargetCanvas != nil && ws.bmTargetCanvas.Buf == closedBuf {
		ws.bmTargetCanvas = nil
	}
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
	if ws.Panels != nil {
		if idx < ws.Panels.diffTargetIdx {
			ws.Panels.diffTargetIdx--
		}
		if idx < ws.Panels.V31.patchBaseTabIdx {
			ws.Panels.V31.patchBaseTabIdx--
		} else if idx == ws.Panels.V31.patchBaseTabIdx {
			ws.Panels.V31.patchBaseTabIdx = 0
		}
		if ws.Panels.diffTargetIdx >= len(ws.Canvases) {
			ws.Panels.diffTargetIdx = 0
		}
		if ws.Panels.V31.patchBaseTabIdx >= len(ws.Canvases) {
			ws.Panels.V31.patchBaseTabIdx = 0
		}
	}
	if len(ws.Canvases) < 2 || wasSplitPartner {
		ws.SplitDiffMode = false
		ws.SplitDiffTargetIdx = 0
		ws.splitDiffLeftBuf = nil
		ws.splitDiffRightBuf = nil
		for _, c := range ws.Canvases {
			c.DiffOffsets = nil
		}
	} else if ws.SplitDiffTargetIdx >= len(ws.Canvases) {
		ws.SplitDiffTargetIdx = 0
	}
	if len(ws.Canvases) == 0 {
		if !ws.ShowSettingsView {
			ws.ShowHomeView = true
		}
		ws.ActiveDrawer = DrawerNone
		ws.emptyDockOverride = false
		if ws.Panels != nil {
			ws.Panels.Reset()
		}
	} else if ws.Panels != nil {
		ws.Panels.Sync(ws.ActiveCanvas())
	}
	ws.isTabDragging = false
	ws.dragTagIdx = -1
	ws.dragCandidateIdx = -1
	ws.showCtxMenu = false
	ws.ctxMenuTarget = nil
	ws.StatusBanner = "탭을 닫았습니다."
}

func (ws *WorkstationApp) forceCloseAllTabs() {
	for _, c := range ws.Canvases {
		if c != nil && c.Buf != nil {
			ws.ChecksumModal.ClearAppliedForBuf(c.Buf)
			c.Buf.Close()
		}
	}
	ws.Canvases = nil
	ws.tabCloseClicks = nil
	ws.tabHoveredIdx = -1
	ws.bmTargetCanvas = nil
	ws.ActiveTab = 0
	ws.SplitDiffMode = false
	ws.SplitDiffTargetIdx = 0
	ws.splitDiffLeftBuf = nil
	ws.splitDiffRightBuf = nil
	ws.ActiveDrawer = DrawerNone
	ws.emptyDockOverride = false
	ws.showRAMConfirm = false
	ws.pendingRAMBuf = nil
	ws.pendingRAMSpans = nil
	ws.ShowHomeView = true
	ws.ShowSettingsView = false
	ws.isTabDragging = false
	ws.dragTagIdx = -1
	ws.dragCandidateIdx = -1
	ws.showCtxMenu = false
	ws.ctxMenuTarget = nil
	if ws.Panels != nil {
		ws.Panels.Reset()
	}
	ws.StatusBanner = "모든 파일 탭을 닫고 시작 화면으로 돌아왔습니다."
}

func (ws *WorkstationApp) reloadTabFromDisk(hc *HexCanvas) error {
	if hc == nil || hc.Buf == nil || hc.Buf.FilePath == "" {
		return fmt.Errorf("디스크 파일 경로가 없는 버퍼입니다")
	}
	path := hc.Buf.FilePath
	oldBuf := hc.Buf
	prevCursor := hc.CursorOffset
	prevTop := hc.TopRow

	newBuf, err := buffer.FromFile(path)
	if err != nil {
		ws.StatusBanner = "디스크 다시 불러오기 실패: " + err.Error()
		return err
	}
	if ws.Panels != nil {
		ws.Panels.CancelForBuffer(oldBuf)
	}
	ws.ChecksumModal.ClearAppliedForBuf(oldBuf)
	hc.Buf = newBuf
	hc.ClearSearchSpans()
	hc.EntropySpans = nil
	hc.entropySpansRev = 0
	hc.DiffOffsets = nil
	hc.HighlightLen = 0
	if newBuf.Len() > 0 {
		if prevCursor >= newBuf.Len() {
			prevCursor = newBuf.Len() - 1
		}
		if prevCursor < 0 {
			prevCursor = 0
		}
		hc.SelectRange(prevCursor, 1, hc.VisRows())
		hc.TopRow = prevTop
		hc.EnsureVisible(hc.CursorOffset, hc.VisRows())
	} else {
		hc.CursorOffset = 0
		hc.SelStart = 0
		hc.SelEnd = 0
		hc.TopRow = 0
	}
	hc.RefreshDiskStat()
	oldBuf.Close()

	if ws.SplitDiffMode {
		ws.refreshSplitDiffOffsets()
	}
	if ws.Panels != nil {
		ws.Panels.ForceResync()
		ws.Panels.Sync(hc)
	}
	ws.StatusBanner = fmt.Sprintf("디스크에서 파일 다시 불러오기 완료: %s (%d bytes)", filepath.Base(path), newBuf.Len())
	return nil
}

func (ws *WorkstationApp) layoutExternalChangeBanner(gtx C, hc *HexCanvas) D {
	if hc == nil || hc.Buf == nil || !hc.extChangeDetected {
		return D{}
	}
	p := InstrumentColors
	th := ws.Theme

	if ws.btnExtDismiss.Clicked(gtx) {
		hc.DismissExternalChange()
		ws.StatusBanner = "외부 파일 변경 알림을 무시하고 현재 편집 내용을 유지합니다."
		ws.focusCanvas(gtx, hc)
		return D{}
	}
	if !hc.extChangeDeleted && ws.btnExtReload.Clicked(gtx) {
		_ = ws.reloadTabFromDisk(hc)
		ws.focusCanvas(gtx, hc)
		return D{}
	}

	bannerH := gtx.Dp(unit.Dp(36))
	bw := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(bw, bannerH), BlendOpaque(p.HeaderStrip, p.AlertRust, 0.18))
	FillBox(gtx, image.Rect(0, bannerH-1, bw, bannerH), p.AlertRust)
	gtxBanner := gtx
	gtxBanner.Constraints.Min = image.Pt(bw, bannerH)
	gtxBanner.Constraints.Max = image.Pt(bw, bannerH)

	msg := "외부 프로그램에 의해 디스크 파일이 변경되었습니다."
	reloadLbl := "다시 불러오기"
	if hc.extChangeDeleted {
		msg = "외부에서 디스크 파일이 삭제되거나 이동되었습니다 (현재 메모리 버퍼는 유지됨)."
	} else if hc.Buf.IsDirty() {
		msg = "외부에서 디스크 파일이 변경되었습니다 (저장되지 않은 편집 내용이 있습니다)."
		reloadLbl = "변경 버리고 다시 불러오기"
	}

	layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxBanner, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx C) D {
				return DrawLabel(gtx, th, msg, unit.Sp(10.5), p.SignalAmber, true)
			}),
			layout.Rigid(func(gtx C) D {
				if hc.extChangeDeleted {
					return D{}
				}
				return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnExtReload, reloadLbl, true, false)
				})
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, &ws.btnExtDismiss, "현재 내용 유지", false, false)
			}),
		)
	})
	return D{Size: image.Pt(bw, bannerH)}
}

func (ws *WorkstationApp) openTemplateAction(w *app.Window) {
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	ws.StatusBanner = "구조체 템플릿(.hexpat / .bt / .json / .h) 파일 선택 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.OpenFileDialog("AGY-HEX — 구조체 템플릿 열기 (.hexpat / .bt / .json / .h)")
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "템플릿 불러오기가 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		var raw []byte
		var err error
		if st, statErr := os.Stat(path); statErr != nil {
			err = statErr
		} else if st.Size() > maxTemplateBytes {
			err = fmt.Errorf("템플릿 파일 크기 초과 (%d bytes, 최대 %d MiB)", st.Size(), maxTemplateBytes/(1024*1024))
		} else {
			raw, err = os.ReadFile(path)
		}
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

// buildProjectSnapshot serializes the current workstation tabs, bookmarks, template, YARA rules,
// and Split Diff pairing into a portable .agyproj structure using streaming SHA-256 hashes.
func (ws *WorkstationApp) buildProjectSnapshot(name string) *project.Project {
	proj := &project.Project{
		FormatVersion:      project.FormatVersion,
		AppVersion:         "4.2.0",
		Name:               name,
		ActiveTab:          ws.ActiveTab,
		SplitDiffMode:      ws.SplitDiffMode,
		SplitDiffTargetIdx: ws.SplitDiffTargetIdx,
	}
	if ws.Panels != nil {
		proj.DisasmArch = ws.Panels.DisasmArch
		ws.Panels.mu.Lock()
		proj.CustomTemplateName = ws.Panels.CustomTemplateName
		proj.CustomTemplateRaw = string(ws.Panels.CustomTemplateRaw)
		ws.Panels.mu.Unlock()
		proj.YARARules = ws.Panels.V31.yaraRuleEd.Text()
	}
	for _, c := range ws.Canvases {
		if c == nil || c.Buf == nil || c.Buf.FilePath == "" || c.Buf.SourceKind == "RAM" || c.Buf.SourceKind == "DISK" {
			continue
		}
		sz := int64(c.Buf.Len())
		proj.Tabs = append(proj.Tabs, project.TabSession{
			FilePath:     c.Buf.FilePath,
			DisplayName:  c.Buf.DisplayName(),
			FileSHA256:   project.ComputeStreamingSHA256(c.Buf, sz),
			FileSize:     sz,
			CursorOffset: c.CursorOffset,
			SelStart:     c.SelStart,
			SelEnd:       c.SelEnd,
			BytesPerRow:  c.BytesPerRow,
			AddressBase:  c.AddressBase,
			Bookmarks:    c.Buf.BookmarksSnapshot(),
		})
	}
	if proj.ActiveTab >= len(proj.Tabs) {
		proj.ActiveTab = 0
	}
	return proj
}

// restoreProject re-opens tabs from proj, checks SHA-256 integrity, and restores bookmarks,
// custom templates, YARA rules, disassembler architecture, and Split Diff pairing.
func (ws *WorkstationApp) restoreProject(proj *project.Project) (opened int, warnings []string) {
	if proj == nil {
		return 0, []string{"빈 프로젝트입니다"}
	}
	firstNewIdx := len(ws.Canvases)
	for _, ts := range proj.Tabs {
		if ts.FilePath == "" {
			continue
		}
		buf, err := buffer.FromFile(ts.FilePath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s 열기 실패: %v", filepath.Base(ts.FilePath), err))
			continue
		}
		if ts.FileSHA256 != "" {
			curHash := project.ComputeStreamingSHA256(buf, int64(buf.Len()))
			if curHash != "" && !strings.EqualFold(curHash, ts.FileSHA256) {
				warnings = append(warnings, fmt.Sprintf("%s SHA-256 불일치 (저장 이후 디스크 파일 변경됨)", filepath.Base(ts.FilePath)))
			}
		}
		ws.AddBufferTab(buf)
		hc := ws.ActiveCanvas()
		if hc != nil {
			if ts.BytesPerRow == 8 || ts.BytesPerRow == 16 || ts.BytesPerRow == 24 || ts.BytesPerRow == 32 {
				hc.BytesPerRow = ts.BytesPerRow
			}
			if ts.AddressBase == "HEX" || ts.AddressBase == "DEC" || ts.AddressBase == "OCT" {
				hc.AddressBase = ts.AddressBase
			}
			if buf.Len() > 0 {
				off := ts.CursorOffset
				if off < 0 {
					off = 0
				}
				if off >= buf.Len() {
					off = buf.Len() - 1
				}
				selLen := 1
				if ts.SelEnd >= ts.SelStart && ts.SelStart >= 0 {
					selLen = ts.SelEnd - ts.SelStart + 1
					off = ts.SelStart
				}
				hc.SelectRange(off, selLen, hc.VisRows())
			}
			if len(ts.Bookmarks) > 0 {
				addBatchBookmarks(buf, ts.Bookmarks)
			}
		}
		opened++
	}

	if opened > 0 {
		targetActive := firstNewIdx + proj.ActiveTab
		if targetActive >= firstNewIdx && targetActive < len(ws.Canvases) {
			ws.ActiveTab = targetActive
		}
		if ws.Panels != nil {
			if proj.DisasmArch != "" {
				ws.Panels.DisasmArch = proj.DisasmArch
			}
			if proj.YARARules != "" {
				ws.Panels.V31.yaraRuleEd.SetText(proj.YARARules)
			}
			if proj.CustomTemplateRaw != "" {
				tplName := proj.CustomTemplateName
				if tplName == "" {
					tplName = "session_template"
				}
				if err := ws.Panels.SetCustomTemplate(tplName, []byte(proj.CustomTemplateRaw), ws.ActiveCanvas()); err != nil {
					warnings = append(warnings, "커스텀 템플릿 복원 실패: "+err.Error())
				}
			}
			ws.Panels.Sync(ws.ActiveCanvas())
		}
		if proj.SplitDiffMode && opened >= 2 {
			targetDiff := firstNewIdx + proj.SplitDiffTargetIdx
			if targetDiff >= firstNewIdx && targetDiff < len(ws.Canvases) && targetDiff != ws.ActiveTab {
				ws.SplitDiffMode = true
				ws.SplitDiffTargetIdx = targetDiff
				ws.refreshSplitDiffOffsets()
			}
		}
	}
	return opened, warnings
}

func (ws *WorkstationApp) saveProjectAction(w *app.Window) {
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	defaultName := "session.agyproj"
	if hc := ws.ActiveCanvas(); hc != nil && hc.Buf != nil && hc.Buf.FilePath != "" {
		base := strings.TrimSuffix(filepath.Base(hc.Buf.FilePath), filepath.Ext(hc.Buf.FilePath))
		if base != "" {
			defaultName = base + ".agyproj"
		}
	}
	snap := ws.buildProjectSnapshot(strings.TrimSuffix(defaultName, ".agyproj"))
	ws.StatusBanner = "분석 세션 프로젝트(.agyproj) 저장 대화상자 실행 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.SaveFileDialog("AGY-HEX — 분석 세션 프로젝트 저장 (.agyproj)", defaultName)
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "세션 저장이 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		if !strings.EqualFold(filepath.Ext(path), ".agyproj") {
			path += ".agyproj"
		}
		err := project.Save(path, snap)
		ws.asyncActions <- func() {
			if err != nil {
				ws.StatusBanner = "세션 저장 실패: " + err.Error()
				return
			}
			ws.StatusBanner = fmt.Sprintf("분석 세션 저장 완료: %s (탭 %d개)", filepath.Base(path), len(snap.Tabs))
		}
		if w != nil {
			w.Invalidate()
		}
	}()
}

func (ws *WorkstationApp) loadProjectAction(w *app.Window) {
	if !ws.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	ws.StatusBanner = "분석 세션 프로젝트(.agyproj) 열기 대화상자 실행 중..."
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer ws.dialogBusy.Store(false)

		path, ok := platform.OpenFileDialog("AGY-HEX — 분석 세션 프로젝트 열기 (.agyproj)")
		if !ok || path == "" {
			ws.asyncActions <- func() {
				ws.StatusBanner = "세션 열기가 취소되었습니다."
			}
			if w != nil {
				w.Invalidate()
			}
			return
		}
		proj, err := project.Load(path)
		ws.asyncActions <- func() {
			if err != nil {
				ws.StatusBanner = "세션 로드 실패: " + err.Error()
				return
			}
			opened, warnings := ws.restoreProject(proj)
			msg := fmt.Sprintf("분석 세션 복원 완료: %s (탭 %d개 복원)", filepath.Base(path), opened)
			if len(warnings) > 0 {
				msg += fmt.Sprintf(" | 경고 %d건: %s", len(warnings), warnings[0])
			}
			ws.StatusBanner = msg
		}
		if w != nil {
			w.Invalidate()
		}
	}()
}
