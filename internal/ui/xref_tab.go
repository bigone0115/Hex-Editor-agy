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
	"hex_editor_agy/internal/xref"
)

const (
	maxXRefRow          = 256
	defaultXRefStatusMsg = "[XREF·심볼 스캔]을 눌러 PE Export/Import·ELF 함수·문자열 및 역추적 상호 참조(CALL/JMP/LEA/BL/ADRP)를 색인하세요."
)

// XRefTabState holds widget and async indexing state for Bottom Dock Tab 12 (Symbols & XREF).
type XRefTabState struct {
	mu           sync.Mutex
	gen          atomic.Uint64
	cancel       context.CancelFunc
	progress     int
	busy         bool
	busyBuf      *buffer.BinaryBuffer
	buf          *buffer.BinaryBuffer
	rev          uint64
	index        *xref.Index
	filteredSyms []xref.Symbol
	activeRefs   []xref.Reference
	lastQuery    string
	selectedSym  int
	selectedRef  int
	statusMsg    string

	btnScan       widget.Clickable
	btnCancel     widget.Clickable
	btnCursorXRef widget.Clickable
	btnShowAllRef widget.Clickable
	filterEd      widget.Editor
	symList       widget.List
	refList       widget.List
	symClicks     VirtualClickPool
	refClicks     VirtualClickPool
}

func (st *XRefTabState) init() {
	st.selectedSym = -1
	st.selectedRef = -1
	st.statusMsg = defaultXRefStatusMsg
	st.filterEd.SingleLine = true
	st.symList.Axis = layout.Vertical
	st.refList.Axis = layout.Vertical
}

func (st *XRefTabState) reset() {
	st.gen.Add(1)
	st.mu.Lock()
	cancelFn := st.cancel
	st.cancel = nil
	st.progress = 0
	st.busy = false
	st.busyBuf = nil
	st.buf = nil
	st.rev = 0
	st.index = nil
	st.filteredSyms = nil
	st.activeRefs = nil
	st.selectedSym = -1
	st.selectedRef = -1
	st.statusMsg = defaultXRefStatusMsg
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (st *XRefTabState) cancelIfBuffer(target *buffer.BinaryBuffer) {
	st.mu.Lock()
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

// CancelXRefScan cooperatively cancels any active XREF indexing scan.
func (ps *PanelsState) CancelXRefScan() {
	st := &ps.XRef
	st.gen.Add(1)
	st.mu.Lock()
	cancelFn := st.cancel
	st.cancel = nil
	wasBusy := st.busy
	st.busy = false
	st.busyBuf = nil
	st.progress = 0
	if wasBusy {
		st.statusMsg = "사용자에 의해 XREF 스캔이 취소되었습니다."
	}
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// IsXRefEditorFocused reports whether the symbol filter box holds keyboard focus.
func (ps *PanelsState) IsXRefEditorFocused(gtx C) bool {
	return gtx.Source.Focused(&ps.XRef.filterEd)
}

// ResolveXRefAnnotation returns a compact symbol & incoming XREF count tag for off when an
// up-to-date XREF index exists for buf (used by floating canvas hover tooltips and status bar).
func (ps *PanelsState) ResolveXRefAnnotation(buf *buffer.BinaryBuffer, off int) string {
	if ps == nil || buf == nil || off < 0 {
		return ""
	}
	st := &ps.XRef
	st.mu.Lock()
	matched := st.buf == buf && st.rev == buf.GetRevision() && st.index != nil
	idx := st.index
	st.mu.Unlock()
	if !matched || idx == nil {
		return ""
	}

	var parts []string
	off64 := int64(off)
	for _, s := range idx.Symbols {
		if s.FileOffset < 0 {
			continue
		}
		span := s.Size
		if span <= 0 {
			span = 1
		}
		if off64 >= s.FileOffset && off64 < s.FileOffset+span {
			name := s.Name
			if s.DemangledName != "" {
				name = s.DemangledName
			}
			if rs := []rune(name); len(rs) > 26 {
				name = string(rs[:26]) + "…"
			}
			parts = append(parts, "Sym:"+name)
			break
		}
	}
	xrefCount := 0
	for _, r := range idx.Refs {
		if r.ToOffset == off64 {
			xrefCount++
		}
	}
	if xrefCount > 0 {
		parts = append(parts, fmt.Sprintf("XREF:%d건", xrefCount))
	}
	return strings.Join(parts, " · ")
}

func (st *XRefTabState) rebuildFilteredSymsLocked(q string) {
	q = strings.ToLower(strings.TrimSpace(q))
	st.lastQuery = q
	if st.index == nil {
		st.filteredSyms = nil
		return
	}
	out := make([]xref.Symbol, 0, len(st.index.Symbols))
	for _, s := range st.index.Symbols {
		if q != "" &&
			!strings.Contains(strings.ToLower(s.Name), q) &&
			!strings.Contains(strings.ToLower(s.DemangledName), q) &&
			!strings.Contains(strings.ToLower(s.Kind), q) &&
			!strings.Contains(strings.ToLower(s.Section), q) {
			continue
		}
		out = append(out, s)
	}
	st.filteredSyms = out
	if st.selectedSym >= len(st.filteredSyms) {
		st.selectedSym = -1
	}
}

func formatXRefSummary(idx *xref.Index) string {
	if idx == nil {
		return defaultXRefStatusMsg
	}
	return fmt.Sprintf("%s (%s) 색인 완료: 심볼·문자열 %d개 / 상호 참조(XREF) %d건",
		idx.Format, idx.Arch, len(idx.Symbols), len(idx.Refs))
}

func (ps *PanelsState) startXRefScan(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	buf := hc.Buf
	st := &ps.XRef
	st.mu.Lock()
	if st.busy && st.busyBuf == buf {
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()

	filterQ := strings.ToLower(strings.TrimSpace(st.filterEd.Text()))
	size := int64(buf.Len())
	startRev := buf.GetRevision()
	myGen := st.gen.Add(1)

	if size <= carveAsyncMinBytes {
		idx := xref.BuildIndex(buf, size)
		st.mu.Lock()
		if st.gen.Load() == myGen {
			st.busy = false
			st.busyBuf = nil
			if buf.GetRevision() == startRev {
				st.buf = buf
				st.rev = startRev
				st.index = idx
				st.selectedSym = -1
				st.selectedRef = -1
				st.activeRefs = idx.Refs
				st.rebuildFilteredSymsLocked(filterQ)
				st.statusMsg = formatXRefSummary(idx)
			}
		}
		st.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	st.mu.Lock()
	prevCancel := st.cancel
	st.cancel = cancel
	st.progress = 0
	st.busy = true
	st.busyBuf = buf
	st.statusMsg = "[XREF 색인 중 0%] 심볼 및 실행 섹션 상호 참조 분석 중..."
	st.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	go func(g uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, rev uint64, sz int64, fQ string) {
		defer runCancel()
		pr := newProgressReaderAt(runCtx, targetBuf, sz, 0, 99, func(pct int) {
			st.mu.Lock()
			if st.gen.Load() == g {
				st.progress = pct
				st.statusMsg = fmt.Sprintf("[XREF 색인 중 %d%%] 심볼 및 실행 섹션 상호 참조 분석 중...", pct)
			}
			st.mu.Unlock()
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
		idx := xref.BuildIndex(pr, sz)
		st.mu.Lock()
		if st.gen.Load() == g {
			st.busy = false
			st.busyBuf = nil
			st.cancel = nil
			if runCtx.Err() != nil {
				st.progress = 0
				st.statusMsg = "사용자에 의해 XREF 스캔이 취소되었습니다."
			} else if targetBuf.GetRevision() == rev {
				st.progress = 100
				st.buf = targetBuf
				st.rev = rev
				st.index = idx
				st.selectedSym = -1
				st.selectedRef = -1
				st.activeRefs = idx.Refs
				st.rebuildFilteredSymsLocked(fQ)
				st.statusMsg = formatXRefSummary(idx)
			} else {
				st.progress = 0
				st.statusMsg = "버퍼가 변경되어 진행 중이던 XREF 스캔이 취소되었습니다."
			}
		}
		st.mu.Unlock()
		if ps.Hooks.Invalidate != nil {
			ps.Hooks.Invalidate()
		}
	}(myGen, ctx, cancel, buf, startRev, size, filterQ)
}

func xrefKindColor(kind string) uint32 {
	switch kind {
	case "ENTRY", "PE_EXPORT", "ELF_FUNC":
		return 0xFFE5A93C // Signal Amber
	case "PE_IMPORT", "CALL_IAT", "JMP_IAT":
		return 0xFFE05263 // Alert Rust
	case "CALL", "BL":
		return 0xFF4A90E2 // Logic Blue
	case "LEA_RIP", "ADRP_ADD", "STRING":
		return 0xFF56B6C2 // Diag Teal
	default:
		return 0xFF98C379 // Status OK
	}
}

func (ps *PanelsState) layoutXRefTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.XRef

	if st.btnScan.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.startXRefScan(hc)
	}
	if st.btnCancel.Clicked(gtx) {
		ps.CancelXRefScan()
	}

	for {
		_, ok := st.filterEd.Update(gtx)
		if !ok {
			break
		}
	}
	curQ := strings.ToLower(strings.TrimSpace(st.filterEd.Text()))

	st.mu.Lock()
	matchedBuf := hc != nil && hc.Buf != nil && st.buf == hc.Buf && st.rev == hc.Buf.GetRevision() && st.index != nil
	if matchedBuf && curQ != st.lastQuery {
		st.rebuildFilteredSymsLocked(curQ)
	}
	busyForTab := st.busy && hc != nil && st.busyBuf == hc.Buf
	pct := st.progress
	idx := st.index
	syms := st.filteredSyms
	refs := st.activeRefs
	selSym := st.selectedSym
	selRef := st.selectedRef
	statusMsg := st.statusMsg
	st.mu.Unlock()

	if !matchedBuf {
		syms = nil
		refs = nil
		selSym = -1
		selRef = -1
		if !busyForTab {
			statusMsg = defaultXRefStatusMsg
		}
	}

	if st.btnShowAllRef.Clicked(gtx) && matchedBuf {
		st.mu.Lock()
		st.selectedSym = -1
		st.selectedRef = -1
		st.activeRefs = idx.Refs
		st.statusMsg = formatXRefSummary(idx)
		st.mu.Unlock()
		selSym = -1
		refs = idx.Refs
		statusMsg = formatXRefSummary(idx)
	}

	if st.btnCursorXRef.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if !matchedBuf {
			st.gen.Add(1)
			st.mu.Lock()
			prevCancel := st.cancel
			st.cancel = nil
			st.busy = false
			st.busyBuf = nil
			st.progress = 0
			st.mu.Unlock()
			if prevCancel != nil {
				prevCancel()
			}
			idx = xref.BuildIndex(hc.Buf, int64(hc.Buf.Len()))
			st.mu.Lock()
			st.buf = hc.Buf
			st.rev = hc.Buf.GetRevision()
			st.index = idx
			st.rebuildFilteredSymsLocked(curQ)
			syms = st.filteredSyms
			st.mu.Unlock()
			matchedBuf = true
			busyForTab = false
		}
		found := idx.FindRefsToOffset(hc.Buf, int64(hc.Buf.Len()), int64(hc.CursorOffset))
		msg := fmt.Sprintf("커서 0x%08X 대상 XREF %d건 탐지", hc.CursorOffset, len(found))
		st.mu.Lock()
		st.selectedSym = -1
		st.selectedRef = -1
		st.activeRefs = found
		st.statusMsg = msg
		st.mu.Unlock()
		refs = found
		statusMsg = msg
	}

	symCount := len(syms)
	st.symClicks.BeginFrame()
	if i, ok := st.symClicks.Clicked(gtx, symCount); ok && hc != nil {
		sym := syms[i]
		matchedRefs := idx.RefsToSymbol(sym)
		st.mu.Lock()
		st.selectedSym = i
		st.selectedRef = -1
		st.activeRefs = matchedRefs
		st.statusMsg = fmt.Sprintf("심볼 '%s' (0x%08X) 참조 XREF %d건", sym.Name, sym.FileOffset, len(matchedRefs))
		st.mu.Unlock()
		selSym = i
		refs = matchedRefs
		if sym.FileOffset >= 0 {
			jumpLen := int(sym.Size)
			if jumpLen <= 0 || jumpLen > 64 {
				jumpLen = 4
			}
			hc.SetHighlight(int(sym.FileOffset), jumpLen, xrefKindColor(sym.Kind), hc.VisRows())
			ps.Sync(hc)
		}
	}

	refCount := len(refs)
	st.refClicks.BeginFrame()
	if i, ok := st.refClicks.Clicked(gtx, refCount); ok && hc != nil {
		ref := refs[i]
		st.mu.Lock()
		st.selectedRef = i
		st.mu.Unlock()
		selRef = i
		if ref.FromOffset >= 0 {
			hc.SelectRange(int(ref.FromOffset), 5, hc.VisRows())
			ps.Sync(hc)
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						lbl := "XREF·심볼 스캔"
						if busyForTab {
							lbl = fmt.Sprintf("색인 %d%%", pct)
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
						return DrawInstrumentButton(gtx, th, &st.btnCursorXRef, "현재 커서 XREF", false, false)
					}),
					layout.Rigid(func(gtx C) D {
						if !matchedBuf {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnShowAllRef, "전체 XREF", false, selSym == -1)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &st.filterEd, "심볼/함수/문자열 필터...", unit.Dp(160), false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return DrawLabel(gtx, th, statusMsg, unit.Sp(10.5), p.SignalAmber, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				// Left: Symbols & Functions Navigator
				layout.Flexed(0.48, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return DrawLabel(gtx, th, fmt.Sprintf("심볼 · 함수 · 문자열 (%d)", len(syms)), unit.Sp(10.5), p.TextSilver, true)
							})
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Flexed(1, func(gtx C) D {
							if symCount == 0 {
								return layout.Inset{Top: unit.Dp(10), Left: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "표시할 심볼이 없습니다.", unit.Sp(10.5), p.TextMuted, false)
								})
							}
							return st.symList.Layout(gtx, symCount, func(gtx C, i int) D {
								s := syms[i]
								clk := st.symClicks.Get(i)
								return clk.Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									rowH := gtx.Dp(unit.Dp(22))
									w := gtx.Constraints.Max.X
									bg := p.BilletPanel
									if i == selSym {
										bg = ARGB(0xFF24334A)
									} else if clk.Hovered() {
										bg = ARGB(0xFF222832)
									} else if i%2 == 1 {
										bg = ARGB(0xFF171A1F)
									}
									FillRect(gtx, image.Pt(w, rowH), bg)
									layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(82))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", s.FileOffset), unit.Sp(10.5), p.SignalAmber, false)
											}),
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(74))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, s.Kind, unit.Sp(10), ARGB(xrefKindColor(s.Kind)), true)
											}),
											layout.Flexed(1, func(gtx C) D {
												lbl := s.Name
												if s.DemangledName != "" {
													lbl = s.DemangledName
												}
												return DrawMonoLabel(gtx, th, lbl, unit.Sp(10.5), p.TextAlabaster, false)
											}),
										)
									})
									return D{Size: image.Pt(w, rowH)}
								})
							})
						}),
					)
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
				// Right: Cross-References List (click to jump to referencing instruction)
				layout.Flexed(0.52, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return DrawLabel(gtx, th, fmt.Sprintf("상호 참조 XREF (%d) — 클릭 시 참조 명령어로 점프", len(refs)), unit.Sp(10.5), p.DiagTeal, true)
							})
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Flexed(1, func(gtx C) D {
							if refCount == 0 {
								return layout.Inset{Top: unit.Dp(10), Left: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "탐지된 상호 참조(XREF)가 없습니다.", unit.Sp(10.5), p.TextMuted, false)
								})
							}
							return st.refList.Layout(gtx, refCount, func(gtx C, i int) D {
								ref := refs[i]
								clk := st.refClicks.Get(i)
								return clk.Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									rowH := gtx.Dp(unit.Dp(22))
									w := gtx.Constraints.Max.X
									bg := p.BilletPanel
									if i == selRef {
										bg = BlendOpaque(p.BilletPanel, p.SignalAmber, 0.22)
									} else if clk.Hovered() {
										bg = ARGB(0xFF222832)
									} else if i%2 == 1 {
										bg = ARGB(0xFF171A1F)
									}
									FillRect(gtx, image.Pt(w, rowH), bg)
									layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(84))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", ref.FromOffset), unit.Sp(10.5), p.SignalAmber, true)
											}),
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(74))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, ref.Kind, unit.Sp(10), ARGB(xrefKindColor(ref.Kind)), true)
											}),
											layout.Flexed(1, func(gtx C) D {
												return DrawMonoLabel(gtx, th, ref.Detail, unit.Sp(10.5), p.TextAlabaster, false)
											}),
										)
									})
									return D{Size: image.Pt(w, rowH)}
								})
							})
						}),
					)
				}),
			)
		}),
	)
}
