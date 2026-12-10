package ui

import (
	"context"
	"fmt"
	"image"
	"strings"
	"sync"
	"sync/atomic"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/platform"
)

const (
	maxIOCResultRow     = 512
	defaultIOCStatusMsg = "[IOC 스캔 실행]을 눌러 URL·IPv4·이메일·도메인·레지스트리·경로·PDB·암호키 아티팩트를 추출하세요 (ASCII & UTF-16 스트리밍)."
)

var iocFilterCategories = [9]string{
	"ALL",
	ioc.CatURL,
	ioc.CatIPv4,
	ioc.CatEmail,
	ioc.CatDomain,
	ioc.CatRegistry,
	ioc.CatPath,
	ioc.CatPDB,
	ioc.CatCrypto,
}

var iocFilterLabels = [9]string{
	"전체",
	"URL",
	"IPv4",
	"Email",
	"Domain",
	"Registry",
	"Path",
	"PDB",
	"Crypto",
}

// IOCTabState holds widget and async streaming scan state for Bottom Dock Tab 11 (IOC & Forensic Artifacts).
type IOCTabState struct {
	mu             sync.Mutex
	gen            atomic.Uint64
	cancel         context.CancelFunc
	progress       int
	busy           bool
	busyBuf        *buffer.BinaryBuffer
	buf            *buffer.BinaryBuffer
	rev            uint64
	report         ioc.Report
	filtered       []ioc.Finding
	activeCategory string
	lastQuery      string
	selectedIdx    int
	statusMsg      string

	btnScan        widget.Clickable
	btnCancel      widget.Clickable
	btnCopyJSON    widget.Clickable
	btnBookmarkAll widget.Clickable
	catPillList    widget.List
	btnCatPills [9]widget.Clickable
	filterEd    widget.Editor
	list        widget.List
	rowClicks   VirtualClickPool
}

func (st *IOCTabState) init() {
	st.activeCategory = "ALL"
	st.selectedIdx = -1
	st.statusMsg = defaultIOCStatusMsg
	st.filterEd.SingleLine = true
	st.catPillList.Axis = layout.Horizontal
	st.catPillList.ScrollAnyAxis = true
	st.list.Axis = layout.Vertical
}

func (st *IOCTabState) reset() {
	st.gen.Add(1)
	st.mu.Lock()
	cancelFn := st.cancel
	st.cancel = nil
	st.progress = 0
	st.busy = false
	st.busyBuf = nil
	st.buf = nil
	st.rev = 0
	st.report = ioc.Report{}
	st.filtered = nil
	st.selectedIdx = -1
	st.statusMsg = defaultIOCStatusMsg
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (st *IOCTabState) cancelIfBuffer(target *buffer.BinaryBuffer) {
	st.mu.Lock()
	if st.busyBuf != target && st.buf != target {
		st.mu.Unlock()
		return
	}
	var cancelFn context.CancelFunc
	if st.busyBuf == target {
		st.gen.Add(1)
		cancelFn = st.cancel
		st.cancel = nil
		st.busy = false
		st.busyBuf = nil
		st.progress = 0
	}
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

// CancelIOCScan cooperatively cancels any active streaming IOC scan.
func (ps *PanelsState) CancelIOCScan() {
	st := &ps.IOC
	st.gen.Add(1)
	st.mu.Lock()
	cancelFn := st.cancel
	st.cancel = nil
	wasBusy := st.busy
	st.busy = false
	st.busyBuf = nil
	st.progress = 0
	if wasBusy {
		st.statusMsg = "사용자에 의해 IOC 스캔이 취소되었습니다."
	}
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// IsIOCEditorFocused reports whether the IOC filter input currently holds keyboard focus.
func (ps *PanelsState) IsIOCEditorFocused(gtx C) bool {
	return gtx.Source.Focused(&ps.IOC.filterEd)
}

// GetIOCReportSnapshot returns a thread-safe snapshot of the latest IOC report if it matches buf.
func (ps *PanelsState) GetIOCReportSnapshot(buf *buffer.BinaryBuffer) (ioc.Report, bool) {
	ps.IOC.mu.Lock()
	defer ps.IOC.mu.Unlock()
	if buf == nil || ps.IOC.buf != buf || ps.IOC.rev != buf.GetRevision() {
		return ioc.Report{}, false
	}
	return ps.IOC.report, true
}

func (st *IOCTabState) rebuildFilteredLocked(q string) {
	cat := st.activeCategory
	q = strings.ToLower(strings.TrimSpace(q))
	st.lastQuery = q
	out := make([]ioc.Finding, 0, len(st.report.Findings))
	for _, f := range st.report.Findings {
		if cat != "" && cat != "ALL" && f.Category != cat {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(f.Value), q) &&
			!strings.Contains(strings.ToLower(f.Detail), q) &&
			!strings.Contains(strings.ToLower(f.Category), q) {
			continue
		}
		out = append(out, f)
	}
	st.filtered = out
	if st.selectedIdx >= len(st.filtered) {
		st.selectedIdx = -1
	}
}

func formatIOCSummary(rep ioc.Report) string {
	msg := fmt.Sprintf(
		"IOC 추출 완료: 총 %d건 (URL %d · IPv4 %d · Domain %d · Email %d · Registry %d · Path %d · PDB %d · Crypto %d)",
		rep.TotalFound,
		rep.Counts[ioc.CatURL],
		rep.Counts[ioc.CatIPv4],
		rep.Counts[ioc.CatDomain],
		rep.Counts[ioc.CatEmail],
		rep.Counts[ioc.CatRegistry],
		rep.Counts[ioc.CatPath],
		rep.Counts[ioc.CatPDB],
		rep.Counts[ioc.CatCrypto],
	)
	if rep.Truncated {
		msg += " [상한 도달]"
	}
	return msg
}

func (ps *PanelsState) startIOCScan(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	buf := hc.Buf
	ps.IOC.mu.Lock()
	if ps.IOC.busy && ps.IOC.busyBuf == buf {
		ps.IOC.mu.Unlock()
		return
	}
	ps.IOC.mu.Unlock()

	// Snapshot widget.Editor text strictly on the UI thread (never read widget.Editor from a goroutine).
	filterQ := strings.ToLower(strings.TrimSpace(ps.IOC.filterEd.Text()))
	size := int64(buf.Len())
	startRev := buf.GetRevision()
	opts := ioc.DefaultOptions()
	myGen := ps.IOC.gen.Add(1)

	if size <= carveAsyncMinBytes {
		rep := ioc.ScanReader(buf, size, opts)
		ps.IOC.mu.Lock()
		if ps.IOC.gen.Load() == myGen {
			ps.IOC.busy = false
			ps.IOC.busyBuf = nil
			if buf.GetRevision() == startRev {
				ps.IOC.buf = buf
				ps.IOC.rev = startRev
				ps.IOC.report = rep
				ps.IOC.selectedIdx = -1
				ps.IOC.rebuildFilteredLocked(filterQ)
				ps.IOC.statusMsg = formatIOCSummary(rep)
			}
		}
		ps.IOC.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	ps.IOC.mu.Lock()
	prevCancel := ps.IOC.cancel
	ps.IOC.cancel = cancel
	ps.IOC.progress = 0
	ps.IOC.busy = true
	ps.IOC.busyBuf = buf
	ps.IOC.statusMsg = "[분석 중 0%] 대용량 바이너리 스트리밍 IOC 및 아티팩트 스캔 진행 중..."
	ps.IOC.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	go func(g uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, rev uint64, sz int64, o ioc.Options, fQ string) {
		defer runCancel()
		pr := newProgressReaderAt(runCtx, targetBuf, sz, 0, 99, func(pct int) {
			ps.IOC.mu.Lock()
			if ps.IOC.gen.Load() == g {
				ps.IOC.progress = pct
				ps.IOC.statusMsg = fmt.Sprintf("[분석 중 %d%%] 대용량 바이너리 스트리밍 IOC 및 아티팩트 스캔 진행 중...", pct)
			}
			ps.IOC.mu.Unlock()
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
		rep := ioc.ScanReader(pr, sz, o)
		ps.IOC.mu.Lock()
		if ps.IOC.gen.Load() == g {
			ps.IOC.busy = false
			ps.IOC.busyBuf = nil
			ps.IOC.cancel = nil
			if runCtx.Err() != nil {
				ps.IOC.progress = 0
				ps.IOC.statusMsg = "사용자에 의해 IOC 스캔이 취소되었습니다."
			} else if targetBuf.GetRevision() == rev {
				ps.IOC.progress = 100
				ps.IOC.buf = targetBuf
				ps.IOC.rev = rev
				ps.IOC.report = rep
				ps.IOC.selectedIdx = -1
				ps.IOC.rebuildFilteredLocked(fQ)
				ps.IOC.statusMsg = formatIOCSummary(rep)
			} else {
				ps.IOC.progress = 0
				ps.IOC.statusMsg = "버퍼가 변경되어 진행 중이던 IOC 스캔이 취소되었습니다. 다시 실행해 주세요."
			}
		}
		ps.IOC.mu.Unlock()
		if ps.Hooks.Invalidate != nil {
			ps.Hooks.Invalidate()
		}
	}(myGen, ctx, cancel, buf, startRev, size, opts, filterQ)
}

func iocCategoryColor(cat string) uint32 {
	switch cat {
	case ioc.CatURL, ioc.CatCrypto:
		return 0xFFE05263 // Alert coral/red
	case ioc.CatIPv4, ioc.CatRegistry:
		return 0xFFE5A93C // Signal amber
	case ioc.CatPDB:
		return 0xFFD19A66 // Copper orange
	case ioc.CatEmail, ioc.CatDomain:
		return 0xFF56B6C2 // Diagnostic teal
	default:
		return 0xFF4A90E2 // Logic blue
	}
}

func (ps *PanelsState) layoutIOCTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.IOC

	if st.btnScan.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.startIOCScan(hc)
	}
	if st.btnCancel.Clicked(gtx) {
		ps.CancelIOCScan()
	}

	for {
		_, ok := st.filterEd.Update(gtx)
		if !ok {
			break
		}
	}
	curQ := strings.ToLower(strings.TrimSpace(st.filterEd.Text()))

	st.mu.Lock()
	matchedBuf := hc != nil && hc.Buf != nil && st.buf == hc.Buf && st.rev == hc.Buf.GetRevision()
	for i, cat := range iocFilterCategories {
		if st.btnCatPills[i].Clicked(gtx) {
			st.activeCategory = cat
			if matchedBuf {
				st.rebuildFilteredLocked(curQ)
			}
		}
	}
	if matchedBuf && curQ != st.lastQuery {
		st.rebuildFilteredLocked(curQ)
	}
	busyForTab := st.busy && hc != nil && st.busyBuf == hc.Buf
	progressPct := st.progress
	rep := st.report
	rows := st.filtered
	activeCat := st.activeCategory
	selIdx := st.selectedIdx
	statusMsg := st.statusMsg
	st.mu.Unlock()

	if !matchedBuf {
		rows = nil
		rep = ioc.Report{}
		selIdx = -1
		if !busyForTab {
			statusMsg = defaultIOCStatusMsg
		}
	}

	if st.btnCopyJSON.Clicked(gtx) && matchedBuf {
		if raw, err := rep.ToJSON(); err == nil {
			var msg string
			if platform.SetClipboardText(string(raw)) {
				msg = fmt.Sprintf("IOC 리포트 JSON (%d bytes, %d건)이 클립보드에 복사되었습니다.", len(raw), rep.TotalFound)
			} else {
				msg = "클립보드 복사 실패: 다른 프로그램이 클립보드를 사용 중일 수 있습니다."
			}
			st.mu.Lock()
			st.statusMsg = msg
			st.mu.Unlock()
			statusMsg = msg
			if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus(msg)
			}
		}
	}

	if st.btnBookmarkAll.Clicked(gtx) && matchedBuf && len(rows) > 0 && hc != nil && hc.Buf != nil {
		items := make([]buffer.Bookmark, 0, len(rows))
		for _, f := range rows {
			bmLen := f.Length
			if bmLen <= 0 {
				bmLen = 1
			}
			items = append(items, buffer.Bookmark{
				Offset:  int(f.Offset),
				Length:  bmLen,
				Label:   fmt.Sprintf("[%s] %s", f.Category, f.Value),
				Color:   iocCategoryColor(f.Category),
				Comment: f.Detail,
			})
		}
		added, skipped := addBatchBookmarks(hc.Buf, items)
		msg := fmt.Sprintf("IOC 일괄 북마크: %d건 추가 (중복/상한 제외 %d건)", added, skipped)
		st.mu.Lock()
		st.statusMsg = msg
		st.mu.Unlock()
		statusMsg = msg
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}

	rowCount := len(rows)
	st.rowClicks.BeginFrame()
	if i, ok := st.rowClicks.Clicked(gtx, rowCount); ok && hc != nil {
		st.mu.Lock()
		st.selectedIdx = i
		st.mu.Unlock()
		selIdx = i
		f := rows[i]
		selLen := f.Length
		if selLen <= 0 {
			selLen = 1
		}
		hc.SelectRange(int(f.Offset), selLen, hc.VisRows())
	}

	catCounts := [9]int{
		rep.TotalFound,
		rep.Counts[ioc.CatURL],
		rep.Counts[ioc.CatIPv4],
		rep.Counts[ioc.CatEmail],
		rep.Counts[ioc.CatDomain],
		rep.Counts[ioc.CatRegistry],
		rep.Counts[ioc.CatPath],
		rep.Counts[ioc.CatPDB],
		rep.Counts[ioc.CatCrypto],
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Toolbar Row
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						lbl := "IOC 스캔 실행"
						if busyForTab {
							lbl = fmt.Sprintf("스캔 %d%%", progressPct)
						}
						return DrawInstrumentButton(gtx, th, &st.btnScan, lbl, true, busyForTab)
					}),
					layout.Rigid(func(gtx C) D {
						if !busyForTab {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCancel, "취소", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if !matchedBuf {
							return D{}
						}
						return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCopyJSON, "JSON 복사", false, false)
						})
					}),
					layout.Rigid(func(gtx C) D {
						if !matchedBuf || len(rows) == 0 {
							return D{}
						}
						return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnBookmarkAll, "일괄 북마크", false, false)
						})
					}),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &st.filterEd, "IOC 검색 필터...", unit.Dp(145), false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return st.catPillList.Layout(gtx, len(iocFilterCategories), func(gtx C, i int) D {
							return layout.Inset{Right: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
								lbl := fmt.Sprintf("%s (%d)", iocFilterLabels[i], catCounts[i])
								return DrawChoicePill(gtx, th, &st.btnCatPills[i], lbl, activeCat == iocFilterCategories[i])
							})
						})
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 2. Status Summary Strip
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return DrawLabel(gtx, th, statusMsg, unit.Sp(10.5), p.SignalAmber, false)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 3. Extracted IOC Table
		layout.Flexed(1, func(gtx C) D {
			if rowCount == 0 {
				return layout.Inset{Top: unit.Dp(14), Left: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
					msg := "표시할 침해지표(IOC) 항목이 없습니다."
					if !matchedBuf && !busyForTab {
						msg = "상단 [IOC 스캔 실행] 버튼을 클릭하면 현재 바이너리 전체에서 네트워크·시스템·심볼·암호 아티팩트를 추출합니다."
					}
					return DrawLabel(gtx, th, msg, unit.Sp(11), p.TextSilver, false)
				})
			}
			return st.list.Layout(gtx, rowCount, func(gtx C, i int) D {
				f := rows[i]
				clk := st.rowClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(24))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == selIdx {
						bg = BlendOpaque(p.BilletPanel, p.SignalAmber, 0.22)
					} else if clk.Hovered() {
						bg = ARGB(0xFF222832)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					catCol := ARGB(iocCategoryColor(f.Category))
					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(92))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(92))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", f.Offset), unit.Sp(11), p.SignalAmber, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(82))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(82))
								return DrawMonoLabel(gtx, th, f.Category, unit.Sp(11), catCol, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(74))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(74))
								return DrawMonoLabel(gtx, th, f.Encoding, unit.Sp(10.5), p.DiagTeal, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, f.Value, unit.Sp(11), p.TextAlabaster, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(165))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(165))
								return DrawLabel(gtx, th, f.Detail, unit.Sp(10.5), p.TextSilver, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}
