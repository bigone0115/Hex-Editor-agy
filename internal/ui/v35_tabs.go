package ui

import (
	"context"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/carve"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/peanalysis"
	"hex_editor_agy/internal/platform"
)

const (
	maxCarveResultRow     = 256
	maxEntropySpanRow     = 64
	maxPEFindingRow       = 256
	maxPEHeurRow          = 64
	carveAsyncMinBytes    = 256 * 1024
	defaultCarveStatusMsg = "[카빙 스캔 실행]을 눌러 임베디드 파일(ZIP/GZIP/ZLIB/PNG/JPEG/GIF/PDF/SQLite/EVTX/ELF/PE/BMP/SquashFS/7z/RAR/XZ/LZMA) 및 고엔트로피 구간을 탐색하세요."
	defaultPEStatusMsg    = "[PE 정적 분석 실행]을 눌러 Import/Delay-Load/Rich Header·패커 휴리스틱·MITRE ATT&CK 매핑을 수행하세요 (정적 분석 전용)."
)

type peFindingFlatRow struct {
	isHeader    bool
	severity    string
	attackID    string
	category    string
	description string
	evKind      string
	evLabel     string
	offset      int64
	length      int
}

// V35TabsState holds widget and async analysis states for v3.5 Bottom Dock tabs
// (Tab 9: Embedded File Carving, Tab 10: PE Static Behavior & MITRE ATT&CK Analysis).
type V35TabsState struct {
	mu sync.Mutex

	// --- Tab 9: Embedded File Carving & Recursive Extraction ---
	carveGen            atomic.Uint64
	carveCancel         context.CancelFunc
	carveProgress       int
	carveBusy           bool
	carveBusyBuf        *buffer.BinaryBuffer
	carveBuf            *buffer.BinaryBuffer
	carveRev            uint64
	carveReport         carve.Report
	carveFlat           []carve.Result
	carvePendingSpans   bool
	carveSelected       int
	carveStatusMsg      string
	carveList           widget.List
	carveClicks         VirtualClickPool
	carveEntList        widget.List
	carveEntClicks      VirtualClickPool
	btnCarveScan        widget.Clickable
	btnCarveCancel      widget.Clickable
	btnCarveOpenTab     widget.Clickable
	btnCarveExportOne   widget.Clickable
	btnCarveExportAll   widget.Clickable
	btnCarveBookmarkAll widget.Clickable

	// --- Tab 10: PE Suspicious Behavior Analysis & MITRE ATT&CK Mapping ---
	peGen          atomic.Uint64
	peCancel       context.CancelFunc
	peProgress     int
	peBusy         bool
	peBusyBuf      *buffer.BinaryBuffer
	peBuf          *buffer.BinaryBuffer
	peRev          uint64
	peReport       *peanalysis.Report
	peFlatRows     []peFindingFlatRow
	peStatusMsg    string
	btnPEScan      widget.Clickable
	btnPECancel    widget.Clickable
	btnPECopyJSON  widget.Clickable
	peFindingsList widget.List
	peHeurList     widget.List
	peRowClicks    VirtualClickPool
	peHeurClicks   VirtualClickPool
	peRichClick    widget.Clickable
}

func (st *V35TabsState) init() {
	st.carveSelected = -1
	st.carveStatusMsg = defaultCarveStatusMsg
	st.carveList.Axis = layout.Vertical
	st.carveEntList.Axis = layout.Vertical

	st.peStatusMsg = defaultPEStatusMsg
	st.peFindingsList.Axis = layout.Vertical
	st.peHeurList.Axis = layout.Vertical
}

func (st *V35TabsState) reset() {
	st.carveGen.Add(1)
	st.peGen.Add(1)
	st.mu.Lock()
	cCancel := st.carveCancel
	pCancel := st.peCancel
	st.carveCancel = nil
	st.carveProgress = 0
	st.carveBusy = false
	st.carveBusyBuf = nil
	st.carveBuf = nil
	st.carveRev = 0
	st.carveReport = carve.Report{}
	st.carveFlat = nil
	st.carvePendingSpans = false
	st.carveSelected = -1
	st.carveStatusMsg = defaultCarveStatusMsg

	st.peCancel = nil
	st.peProgress = 0
	st.peBusy = false
	st.peBusyBuf = nil
	st.peBuf = nil
	st.peRev = 0
	st.peReport = nil
	st.peFlatRows = nil
	st.peStatusMsg = defaultPEStatusMsg
	st.mu.Unlock()
	if cCancel != nil {
		cCancel()
	}
	if pCancel != nil {
		pCancel()
	}
}

func (st *V35TabsState) cancelIfBuffer(target *buffer.BinaryBuffer) {
	st.mu.Lock()
	var cCancel, pCancel context.CancelFunc
	if st.carveBusyBuf == target {
		st.carveGen.Add(1)
		cCancel = st.carveCancel
		st.carveCancel = nil
		st.carveBusy = false
		st.carveBusyBuf = nil
		st.carveProgress = 0
	}
	if st.peBusyBuf == target {
		st.peGen.Add(1)
		pCancel = st.peCancel
		st.peCancel = nil
		st.peBusy = false
		st.peBusyBuf = nil
		st.peProgress = 0
	}
	st.mu.Unlock()
	if cCancel != nil {
		cCancel()
	}
	if pCancel != nil {
		pCancel()
	}
}

// CancelCarveScan cooperatively cancels any active streaming file carving scan.
func (ps *PanelsState) CancelCarveScan() {
	st := &ps.V35
	st.carveGen.Add(1)
	st.mu.Lock()
	cancelFn := st.carveCancel
	st.carveCancel = nil
	wasBusy := st.carveBusy
	st.carveBusy = false
	st.carveBusyBuf = nil
	st.carveProgress = 0
	if wasBusy {
		st.carveStatusMsg = "사용자에 의해 카빙 스캔이 취소되었습니다."
	}
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// CancelPEAnalysis cooperatively cancels any active streaming PE static analysis.
func (ps *PanelsState) CancelPEAnalysis() {
	st := &ps.V35
	st.peGen.Add(1)
	st.mu.Lock()
	cancelFn := st.peCancel
	st.peCancel = nil
	wasBusy := st.peBusy
	st.peBusy = false
	st.peBusyBuf = nil
	st.peProgress = 0
	if wasBusy {
		st.peStatusMsg = "사용자에 의해 PE 정적 분석이 취소되었습니다."
	}
	st.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// GetCarveReportSnapshot returns a thread-safe snapshot of the latest carve report if it matches buf.
func (ps *PanelsState) GetCarveReportSnapshot(buf *buffer.BinaryBuffer) (carve.Report, bool) {
	ps.V35.mu.Lock()
	defer ps.V35.mu.Unlock()
	if buf == nil || ps.V35.carveBuf != buf || ps.V35.carveRev != buf.GetRevision() {
		return carve.Report{}, false
	}
	return ps.V35.carveReport, true
}

func (ps *PanelsState) currentCarveOptions() carve.Options {
	if ps.Hooks.ChecksumOptions != nil {
		return carve.OptionsFromChecksum(ps.Hooks.ChecksumOptions())
	}
	return carve.OptionsFromChecksum(checksum.DefaultInspectOptions())
}

func (ps *PanelsState) applyCarveMinimapSpans(hc *HexCanvas, spans []carve.HighEntropySpan) {
	if hc == nil {
		return
	}
	out := make([]MinimapSpan, 0, len(spans))
	for _, sp := range spans {
		out = append(out, MinimapSpan{
			Offset:  int(sp.Offset),
			Length:  int(sp.Length),
			Entropy: sp.Entropy,
		})
	}
	hc.EntropySpans = out
	if hc.Buf != nil {
		hc.entropySpansRev = hc.Buf.GetRevision()
	}
}

func (ps *PanelsState) syncCarveMinimapOnUI(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	curRev := hc.Buf.GetRevision()
	if len(hc.EntropySpans) > 0 && hc.entropySpansRev != 0 && hc.entropySpansRev != curRev {
		hc.EntropySpans = nil
		hc.entropySpansRev = 0
	}
	ps.V35.mu.Lock()
	var spans []carve.HighEntropySpan
	apply := false
	if ps.V35.carvePendingSpans && ps.V35.carveBuf == hc.Buf && ps.V35.carveRev == curRev {
		spans = ps.V35.carveReport.HighEntropySpans
		ps.V35.carvePendingSpans = false
		apply = true
	}
	ps.V35.mu.Unlock()
	if apply {
		ps.applyCarveMinimapSpans(hc, spans)
	}
}

func (ps *PanelsState) startCarveScan(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	buf := hc.Buf
	ps.V35.mu.Lock()
	if ps.V35.carveBusy && ps.V35.carveBusyBuf == buf {
		ps.V35.mu.Unlock()
		return
	}
	ps.V35.mu.Unlock()

	size := int64(buf.Len())
	startRev := buf.GetRevision()
	opts := ps.currentCarveOptions()
	gen := ps.V35.carveGen.Add(1)

	if size <= carveAsyncMinBytes {
		rep := carve.Scan(buf, size, opts)
		flat := carve.FlattenResults(rep.Results)
		applied := false
		ps.V35.mu.Lock()
		if ps.V35.carveGen.Load() == gen {
			ps.V35.carveBusy = false
			ps.V35.carveBusyBuf = nil
			if buf.GetRevision() == startRev {
				ps.V35.carveBuf = buf
				ps.V35.carveRev = startRev
				ps.V35.carveReport = rep
				ps.V35.carveFlat = flat
				ps.V35.carvePendingSpans = false
				ps.V35.carveSelected = -1
				if len(flat) > 0 {
					ps.V35.carveSelected = 0
				}
				ps.V35.carveStatusMsg = formatCarveSummary(rep, len(flat))
				applied = true
			}
		}
		ps.V35.mu.Unlock()
		if applied {
			ps.applyCarveMinimapSpans(hc, rep.HighEntropySpans)
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	ps.V35.mu.Lock()
	prevCancel := ps.V35.carveCancel
	ps.V35.carveCancel = cancel
	ps.V35.carveProgress = 0
	ps.V35.carveBusy = true
	ps.V35.carveBusyBuf = buf
	ps.V35.carveStatusMsg = "[분석 중 0%] 대용량 바이너리 스트리밍 카빙 및 재귀 스캔 진행 중..."
	ps.V35.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	go func(myGen uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, rev uint64, sz int64, o carve.Options) {
		defer runCancel()
		pr := newProgressReaderAt(runCtx, targetBuf, sz, 0, 99, func(pct int) {
			ps.V35.mu.Lock()
			if ps.V35.carveGen.Load() == myGen {
				ps.V35.carveProgress = pct
				ps.V35.carveStatusMsg = fmt.Sprintf("[분석 중 %d%%] 대용량 바이너리 스트리밍 카빙 및 재귀 스캔 진행 중...", pct)
			}
			ps.V35.mu.Unlock()
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
		rep := carve.Scan(pr, sz, o)
		flat := carve.FlattenResults(rep.Results)

		ps.V35.mu.Lock()
		if ps.V35.carveGen.Load() == myGen {
			ps.V35.carveBusy = false
			ps.V35.carveBusyBuf = nil
			ps.V35.carveCancel = nil
			if runCtx.Err() != nil {
				ps.V35.carveProgress = 0
				ps.V35.carveStatusMsg = "사용자에 의해 카빙 스캔이 취소되었습니다."
			} else if targetBuf.GetRevision() == rev {
				ps.V35.carveProgress = 100
				ps.V35.carveBuf = targetBuf
				ps.V35.carveRev = rev
				ps.V35.carveReport = rep
				ps.V35.carveFlat = flat
				ps.V35.carvePendingSpans = true
				ps.V35.carveSelected = -1
				if len(flat) > 0 {
					ps.V35.carveSelected = 0
				}
				ps.V35.carveStatusMsg = formatCarveSummary(rep, len(flat))
			} else {
				ps.V35.carveProgress = 0
				ps.V35.carveStatusMsg = "버퍼가 변경되어 진행 중이던 카빙 스캔이 취소되었습니다. 다시 실행해 주세요."
			}
		}
		ps.V35.mu.Unlock()

		if ps.Hooks.Invalidate != nil {
			ps.Hooks.Invalidate()
		}
	}(gen, ctx, cancel, buf, startRev, size, opts)
}

func formatCarveSummary(rep carve.Report, flatCount int) string {
	msg := fmt.Sprintf("카빙 완료: 총 %d개 항목 탐지 (재귀 추출 %d B) | 고엔트로피 의심 구간 %d개",
		flatCount, rep.TotalExtracted, len(rep.HighEntropySpans))
	if len(rep.Warnings) > 0 {
		msg += fmt.Sprintf(" | 경고 %d건: %s", len(rep.Warnings), rep.Warnings[0])
	}
	return msg
}

// ===========================================================================
// Tab 9: Embedded File Carving & Recursive Extraction (파일 카빙)
// ===========================================================================

func (ps *PanelsState) layoutCarveTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.V35

	if st.btnCarveScan.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.startCarveScan(hc)
	}
	if st.btnCarveCancel.Clicked(gtx) {
		ps.CancelCarveScan()
	}
	ps.syncCarveMinimapOnUI(hc)

	st.mu.Lock()
	busyForTab := st.carveBusy && hc != nil && st.carveBusyBuf == hc.Buf
	carvePct := st.carveProgress
	flat := st.carveFlat
	rep := st.carveReport
	selIdx := st.carveSelected
	statusMsg := st.carveStatusMsg
	matchedBuf := hc != nil && hc.Buf != nil && st.carveBuf == hc.Buf && st.carveRev == hc.Buf.GetRevision()
	st.mu.Unlock()

	if !matchedBuf {
		flat = nil
		rep = carve.Report{}
		selIdx = -1
		if !busyForTab {
			statusMsg = defaultCarveStatusMsg
		}
	}

	// Process row clicks before computing selectedItem so highlight & toolbar buttons update in the same frame.
	carveRowCount := len(flat)
	st.carveClicks.BeginFrame()
	if i, ok := st.carveClicks.Clicked(gtx, carveRowCount); ok {
		selIdx = i
		st.mu.Lock()
		st.carveSelected = i
		st.mu.Unlock()
		it := flat[i]
		if hc != nil && hc.Buf != nil && it.RootLength > 0 {
			hc.SetHighlight(int(it.RootOffset), int(it.RootLength), 0xFFE5A93C, hc.VisRows())
		}
	}

	var selectedItem *carve.Result
	if selIdx >= 0 && selIdx < len(flat) {
		it := flat[selIdx]
		selectedItem = &it
	}

	if st.btnCarveOpenTab.Clicked(gtx) && selectedItem != nil && hc != nil && hc.Buf != nil {
		opts := ps.currentCarveOptions()
		payload, err := carve.ExtractItem(hc.Buf, int64(hc.Buf.Len()), *selectedItem, opts)
		if err != nil {
			st.mu.Lock()
			st.carveStatusMsg = "새 탭 추출 실패: " + err.Error()
			st.mu.Unlock()
		} else if ps.Hooks.OpenNewTab != nil {
			tabName := fmt.Sprintf("carved_%s_0x%X%s", strings.ToLower(selectedItem.Format), selectedItem.Offset, selectedItem.Extension)
			ps.Hooks.OpenNewTab(tabName, payload)
			msg := fmt.Sprintf("카빙 항목을 새 탭으로 열었습니다: %s (%d bytes)", tabName, len(payload))
			st.mu.Lock()
			st.carveStatusMsg = msg
			st.mu.Unlock()
			if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus(msg)
			}
		}
	}

	if st.btnCarveExportOne.Clicked(gtx) && selectedItem != nil && hc != nil && hc.Buf != nil {
		opts := ps.currentCarveOptions()
		payload, err := carve.ExtractItem(hc.Buf, int64(hc.Buf.Len()), *selectedItem, opts)
		if err != nil {
			st.mu.Lock()
			st.carveStatusMsg = "내보내기 추출 실패: " + err.Error()
			st.mu.Unlock()
		} else if ps.Hooks.SaveFileAsync != nil {
			defaultName := fmt.Sprintf("carved_%s_0x%X%s", strings.ToLower(selectedItem.Format), selectedItem.Offset, selectedItem.Extension)
			ps.Hooks.SaveFileAsync("AGY-HEX — 카빙 파일 내보내기", defaultName, func(savePath string) {
				if werr := patch.WriteFileAtomic(savePath, payload); werr != nil {
					st.mu.Lock()
					st.carveStatusMsg = "파일 저장 실패: " + werr.Error()
					st.mu.Unlock()
					return
				}
				msg := fmt.Sprintf("카빙 파일 저장 완료: %s (%d bytes, 원자적 저장)", filepath.Base(savePath), len(payload))
				st.mu.Lock()
				st.carveStatusMsg = msg
				st.mu.Unlock()
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(msg)
				}
			})
		}
	}

	if st.btnCarveExportAll.Clicked(gtx) && len(flat) > 0 && hc != nil && hc.Buf != nil && ps.Hooks.BrowseFolderAsync != nil {
		buf := hc.Buf
		startRev := buf.GetRevision()
		sz := int64(buf.Len())
		opts := ps.currentCarveOptions()
		repSnap := rep
		ps.Hooks.BrowseFolderAsync("AGY-HEX — 전체 카빙 결과 추출 폴더 선택", func(dirPath string) {
			if buf.IsClosed() || buf.GetRevision() != startRev {
				msg := "추출 중단: 폴더 선택 중 대상 버퍼가 변경되거나 닫혔습니다."
				st.mu.Lock()
				st.carveStatusMsg = msg
				st.mu.Unlock()
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(msg)
				}
				return
			}
			st.mu.Lock()
			st.carveStatusMsg = "[추출 중...] 카빙된 파일들을 폴더에 원자적으로 저장하는 중..."
			st.mu.Unlock()
			go func() {
				cnt, err := carve.ExtractAllToDir(buf, sz, repSnap, dirPath, opts)
				var msg string
				if err != nil {
					msg = fmt.Sprintf("전체 추출 부분 완료 (%d건): %v", cnt, err)
				} else {
					msg = fmt.Sprintf("전체 추출 완료: %d개 파일을 %s 에 원자적으로 저장했습니다.", cnt, dirPath)
				}
				st.mu.Lock()
				st.carveStatusMsg = msg
				st.mu.Unlock()
				if ps.Hooks.Invalidate != nil {
					ps.Hooks.Invalidate()
				}
			}()
		})
	}

	if st.btnCarveBookmarkAll.Clicked(gtx) && len(flat) > 0 && hc != nil && hc.Buf != nil {
		items := make([]buffer.Bookmark, 0, len(flat))
		for _, it := range flat {
			if it.RootLength <= 0 {
				continue
			}
			items = append(items, buffer.Bookmark{
				Offset:  int(it.RootOffset),
				Length:  int(it.RootLength),
				Label:   fmt.Sprintf("[Carve] %s @0x%X", it.Format, it.Offset),
				Color:   0xFFE5A93C,
				Comment: it.Reason,
			})
		}
		added, skipped := addBatchBookmarks(hc.Buf, items)
		msg := fmt.Sprintf("카빙 일괄 북마크: %d건 추가 (중복/상한 제외 %d건)", added, skipped)
		st.mu.Lock()
		st.carveStatusMsg = msg
		st.mu.Unlock()
		statusMsg = msg
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}

	scanLbl := "카빙 스캔 실행 (Carve)"
	if busyForTab {
		scanLbl = fmt.Sprintf("[카빙 %d%%]", carvePct)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Toolbar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCarveScan, scanLbl, true, busyForTab)
					}),
					layout.Rigid(func(gtx C) D {
						if !busyForTab {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCarveCancel, "취소", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if selectedItem == nil {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnCarveOpenTab, "새 탭으로 열기", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if selectedItem == nil {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnCarveExportOne, "파일로 내보내기", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if len(flat) == 0 {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnCarveExportAll, "전체 추출 (폴더 선택)", false, false)
					}),
					layout.Rigid(func(gtx C) D {
						if len(flat) == 0 {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCarveBookmarkAll, "일괄 북마크", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						col := p.SignalAmber
						if busyForTab {
							col = p.DiagTeal
						}
						return DrawLabel(gtx, th, statusMsg, unit.Sp(10.5), col, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		// Split Body: Left 72% Carve Tree | Right 28% High-Entropy Spans
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(0.72, func(gtx C) D {
					if len(flat) == 0 {
						return layout.Inset{Top: unit.Dp(12), Left: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
							emptyMsg := "카빙 결과가 없습니다. [카빙 스캔 실행]을 눌러 임베디드 파일을 탐색하세요."
							if busyForTab {
								emptyMsg = "[분석 중...] 스트리밍 시그니처 스캔 및 재귀 컨테이너 분석 중입니다..."
							}
							return DrawLabel(gtx, th, emptyMsg, unit.Sp(11), p.TextSilver, false)
						})
					}
					return st.carveList.Layout(gtx, carveRowCount, func(gtx C, i int) D {
						it := flat[i]
						clk := st.carveClicks.Get(i)
						return clk.Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(22))
							w := gtx.Constraints.Max.X
							bg := p.BilletPanel
							if i == selIdx {
								bg = ARGB(0xFF283447)
							} else if clk.Hovered() {
								bg = ARGB(0xFF222832)
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)

							indent := strings.Repeat("  ", it.Depth)
							prefix := ""
							if it.Depth > 0 {
								prefix = indent + "└ "
							}
							lenStr := fmt.Sprintf("%d B", it.Length)
							if !it.LengthConfirmed {
								lenStr = fmt.Sprintf("~%d B (미확정)", it.Length)
							}
							confCol := p.StatusOK
							if it.Confidence < 75 {
								confCol = p.SignalAmber
							}
							if !it.LengthConfirmed {
								confCol = p.AlertRust
							}

							layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										cw := gtx.Dp(unit.Dp(120))
										gtx.Constraints.Min.X = cw
										gtx.Constraints.Max.X = cw
										return DrawMonoLabel(gtx, th, prefix+it.Format, unit.Sp(10.5), p.SignalAmber, true)
									}),
									layout.Rigid(func(gtx C) D {
										cw := gtx.Dp(unit.Dp(86))
										gtx.Constraints.Min.X = cw
										gtx.Constraints.Max.X = cw
										return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", it.Offset), unit.Sp(10.5), p.LogicBlue, false)
									}),
									layout.Rigid(func(gtx C) D {
										cw := gtx.Dp(unit.Dp(112))
										gtx.Constraints.Min.X = cw
										gtx.Constraints.Max.X = cw
										return DrawMonoLabel(gtx, th, lenStr, unit.Sp(10.5), p.TextAlabaster, false)
									}),
									layout.Rigid(func(gtx C) D {
										cw := gtx.Dp(unit.Dp(48))
										gtx.Constraints.Min.X = cw
										gtx.Constraints.Max.X = cw
										return DrawMonoLabel(gtx, th, fmt.Sprintf("%d%%", it.Confidence), unit.Sp(10.5), confCol, true)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawLabel(gtx, th, it.Reason, unit.Sp(10.5), p.TextSilver, false)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
				layout.Flexed(0.28, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return DrawLabel(gtx, th, fmt.Sprintf("고엔트로피 의심 구간 (>7.5, %d건)", len(rep.HighEntropySpans)), unit.Sp(10.5), p.AlertRust, true)
							})
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Flexed(1, func(gtx C) D {
							if len(rep.HighEntropySpans) == 0 {
								return layout.Inset{Top: unit.Dp(8), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "4KB 이상 고엔트로피(>7.5) 구간 없음", unit.Sp(10), p.TextMuted, false)
								})
							}
							st.carveEntClicks.BeginFrame()
							return st.carveEntList.Layout(gtx, len(rep.HighEntropySpans), func(gtx C, i int) D {
								sp := rep.HighEntropySpans[i]
								clk := st.carveEntClicks.Get(i)
								if clk.Clicked(gtx) && hc != nil && hc.Buf != nil {
									hc.SetHighlight(int(sp.Offset), int(sp.Length), 0xFFE05263, hc.VisRows())
								}
								return clk.Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									rowH := gtx.Dp(unit.Dp(21))
									w := gtx.Constraints.Max.X
									bg := p.BilletPanel
									if clk.Hovered() {
										bg = ARGB(0xFF222832)
									} else if i%2 == 1 {
										bg = ARGB(0xFF171A1F)
									}
									FillRect(gtx, image.Pt(w, rowH), bg)
									layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
										txt := fmt.Sprintf("0x%08X  %d B  (%.2f)", sp.Offset, sp.Length, sp.Entropy)
										return DrawMonoLabel(gtx, th, txt, unit.Sp(10), p.AlertRust, false)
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

// ===========================================================================
// Tab 10: PE Suspicious Behavior Analysis & MITRE ATT&CK Mapping (PE 분석)
// ===========================================================================

// GetPEReportSnapshot returns a thread-safe snapshot of the latest static PE analysis report for buf.
func (ps *PanelsState) GetPEReportSnapshot(buf *buffer.BinaryBuffer) (*peanalysis.Report, bool) {
	ps.V35.mu.Lock()
	defer ps.V35.mu.Unlock()
	if buf == nil || ps.V35.peBuf != buf || ps.V35.peRev != buf.GetRevision() || ps.V35.peReport == nil {
		return nil, false
	}
	return ps.V35.peReport, true
}

func flattenPEFindings(rep *peanalysis.Report) []peFindingFlatRow {
	if rep == nil || len(rep.Findings) == 0 {
		return nil
	}
	rows := make([]peFindingFlatRow, 0, len(rep.Findings)*3)
	for _, f := range rep.Findings {
		firstOff := int64(0)
		firstLen := 0
		if len(f.Evidences) > 0 {
			firstOff = f.Evidences[0].Offset
			firstLen = f.Evidences[0].Length
		}
		attackLabel := f.AttackID
		if f.AttackName != "" {
			attackLabel += " (" + f.AttackName + ")"
		}
		rows = append(rows, peFindingFlatRow{
			isHeader:    true,
			severity:    f.Severity,
			attackID:    attackLabel,
			category:    f.Category,
			description: f.Description,
			offset:      firstOff,
			length:      firstLen,
		})
		for _, ev := range f.Evidences {
			rows = append(rows, peFindingFlatRow{
				isHeader: false,
				severity: f.Severity,
				evKind:   ev.Kind,
				evLabel:  ev.Label,
				offset:   ev.Offset,
				length:   ev.Length,
			})
		}
	}
	return rows
}

func (ps *PanelsState) resolvePERulesPath() string {
	candidates := make([]string, 0, 2)
	if ps.Hooks.RootDir != nil {
		if root := strings.TrimSpace(ps.Hooks.RootDir()); root != "" {
			candidates = append(candidates, filepath.Join(root, "configs", "pe_capabilities.json"))
		}
	}
	candidates = append(candidates, filepath.Join("configs", "pe_capabilities.json"))
	for _, cand := range candidates {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return candidates[0]
}

func formatPESummary(rep *peanalysis.Report) string {
	if rep == nil {
		return "PE 분석 결과가 없습니다."
	}
	arch := "PE32"
	if rep.Is64 {
		arch = "PE32+"
	}
	msg := fmt.Sprintf("%s 분석 완료: DLL %d개 / Import %d건 / ATT&CK 탐지 %d건 / 휴리스틱 %d건",
		arch, rep.TotalDLLs, rep.TotalImports, len(rep.Findings), len(rep.Heuristics))
	if rep.RichHeader != nil && rep.RichHeader.Found {
		msg += fmt.Sprintf(" | Rich Key=0x%08X (%d entries)", rep.RichHeader.XORKey, len(rep.RichHeader.Entries))
	}
	return msg
}

func (ps *PanelsState) startPEAnalysis(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	buf := hc.Buf
	ps.V35.mu.Lock()
	if ps.V35.peBusy && ps.V35.peBusyBuf == buf {
		ps.V35.mu.Unlock()
		return
	}
	ps.V35.mu.Unlock()

	size := int64(buf.Len())
	startRev := buf.GetRevision()
	rulesPath := ps.resolvePERulesPath()
	rules, err := peanalysis.LoadRulesOrDefault(rulesPath)
	if err != nil {
		ps.V35.mu.Lock()
		ps.V35.peBusy = false
		ps.V35.peBusyBuf = nil
		ps.V35.peStatusMsg = "규칙 파일 로드 실패: " + err.Error()
		ps.V35.mu.Unlock()
		return
	}

	gen := ps.V35.peGen.Add(1)
	if size <= carveAsyncMinBytes {
		rep, aerr := peanalysis.Analyze(buf, size, rules)
		ps.V35.mu.Lock()
		if ps.V35.peGen.Load() == gen {
			ps.V35.peBusy = false
			ps.V35.peBusyBuf = nil
			if buf.GetRevision() == startRev {
				ps.V35.peBuf = buf
				ps.V35.peRev = startRev
				if aerr != nil {
					ps.V35.peReport = nil
					ps.V35.peFlatRows = nil
					ps.V35.peStatusMsg = "PE 정적 분석 불가: " + aerr.Error()
				} else {
					ps.V35.peReport = rep
					ps.V35.peFlatRows = flattenPEFindings(rep)
					ps.V35.peStatusMsg = formatPESummary(rep)
				}
			}
		}
		ps.V35.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	ps.V35.mu.Lock()
	prevCancel := ps.V35.peCancel
	ps.V35.peCancel = cancel
	ps.V35.peProgress = 0
	ps.V35.peBusy = true
	ps.V35.peBusyBuf = buf
	ps.V35.peStatusMsg = "[분석 중 0%] 대용량 PE Import/Rich Header/ATT&CK 정적 분석 진행 중..."
	ps.V35.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	go func(myGen uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, rev uint64, sz int64, rls []peanalysis.CapabilityRule) {
		defer runCancel()
		pr := newProgressReaderAt(runCtx, targetBuf, sz, 0, 99, func(pct int) {
			ps.V35.mu.Lock()
			if ps.V35.peGen.Load() == myGen {
				ps.V35.peProgress = pct
				ps.V35.peStatusMsg = fmt.Sprintf("[분석 중 %d%%] 대용량 PE Import/Rich Header/ATT&CK 정적 분석 진행 중...", pct)
			}
			ps.V35.mu.Unlock()
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
		rep, aerr := peanalysis.Analyze(pr, sz, rls)
		ps.V35.mu.Lock()
		if ps.V35.peGen.Load() == myGen {
			ps.V35.peBusy = false
			ps.V35.peBusyBuf = nil
			ps.V35.peCancel = nil
			if runCtx.Err() != nil {
				ps.V35.peProgress = 0
				ps.V35.peStatusMsg = "사용자에 의해 PE 정적 분석이 취소되었습니다."
			} else if targetBuf.GetRevision() == rev {
				ps.V35.peProgress = 100
				ps.V35.peBuf = targetBuf
				ps.V35.peRev = rev
				if aerr != nil {
					ps.V35.peReport = nil
					ps.V35.peFlatRows = nil
					ps.V35.peStatusMsg = "PE 정적 분석 불가: " + aerr.Error()
				} else {
					ps.V35.peReport = rep
					ps.V35.peFlatRows = flattenPEFindings(rep)
					ps.V35.peStatusMsg = formatPESummary(rep)
				}
			} else {
				ps.V35.peProgress = 0
				ps.V35.peStatusMsg = "버퍼가 변경되어 진행 중이던 PE 정적 분석이 취소되었습니다. 다시 실행해 주세요."
			}
		}
		ps.V35.mu.Unlock()
		if ps.Hooks.Invalidate != nil {
			ps.Hooks.Invalidate()
		}
	}(gen, ctx, cancel, buf, startRev, size, rules)
}

func peSeverityColor(sev string) (colIdx uint32) {
	switch strings.ToUpper(sev) {
	case peanalysis.SeverityCritical, peanalysis.SeverityHigh:
		return 0xFFE05263
	case peanalysis.SeverityMedium:
		return 0xFFE5A93C
	default:
		return 0xFF56B6C2
	}
}

func (ps *PanelsState) layoutPEAnalysisTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.V35

	if st.btnPEScan.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.startPEAnalysis(hc)
	}
	if st.btnPECancel.Clicked(gtx) {
		ps.CancelPEAnalysis()
	}

	st.mu.Lock()
	busyForTab := st.peBusy && hc != nil && st.peBusyBuf == hc.Buf
	pePct := st.peProgress
	rep := st.peReport
	flatRows := st.peFlatRows
	statusMsg := st.peStatusMsg
	matchedBuf := hc != nil && hc.Buf != nil && st.peBuf == hc.Buf && st.peRev == hc.Buf.GetRevision()
	st.mu.Unlock()

	if !matchedBuf {
		rep = nil
		flatRows = nil
		if !busyForTab {
			statusMsg = defaultPEStatusMsg
		}
	}

	if st.btnPECopyJSON.Clicked(gtx) && rep != nil {
		if raw, err := rep.ToJSON(); err == nil {
			var msg string
			if platform.SetClipboardText(string(raw)) {
				msg = fmt.Sprintf("PE 분석 리포트 JSON (%d bytes)을 클립보드에 복사했습니다.", len(raw))
			} else {
				msg = "클립보드 복사 실패: 다른 프로그램이 클립보드를 사용 중일 수 있습니다."
			}
			st.mu.Lock()
			st.peStatusMsg = msg
			st.mu.Unlock()
			statusMsg = msg
			if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus(msg)
			}
		} else {
			statusMsg = "JSON 직렬화 실패: " + err.Error()
		}
	}

	scanLbl := "PE 정적 분석 실행 (ATT&CK)"
	if busyForTab {
		scanLbl = fmt.Sprintf("[분석 %d%%]", pePct)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Toolbar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnPEScan, scanLbl, true, busyForTab)
					}),
					layout.Rigid(func(gtx C) D {
						if !busyForTab {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnPECancel, "취소", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if rep == nil {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnPECopyJSON, "JSON 복사 (CLI 호환)", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						col := p.SignalAmber
						if busyForTab {
							col = p.DiagTeal
						}
						return DrawLabel(gtx, th, statusMsg, unit.Sp(10.5), col, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		// Body: Left 58% ATT&CK Findings & Evidence | Right 42% Rich Header & Heuristics
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(0.58, func(gtx C) D {
					if len(flatRows) == 0 {
						return layout.Inset{Top: unit.Dp(12), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
							msg := "탐지된 MITRE ATT&CK 의심 행위가 없습니다. PE 파일에서 [PE 정적 분석 실행]을 클릭하세요."
							if busyForTab {
								msg = "[분석 중...] Import Table·문자열·ATT&CK 규칙 평가 중..."
							} else if rep != nil {
								msg = "의심 API/문자열 규칙에 매칭된 항목이 없습니다 (정적 분석 기준)."
							}
							return DrawLabel(gtx, th, msg, unit.Sp(11), p.TextSilver, false)
						})
					}
					st.peRowClicks.BeginFrame()
					return st.peFindingsList.Layout(gtx, len(flatRows), func(gtx C, i int) D {
						row := flatRows[i]
						clk := st.peRowClicks.Get(i)
						if clk.Clicked(gtx) && hc != nil && hc.Buf != nil && row.offset >= 0 {
							jumpLen := row.length
							if jumpLen <= 0 {
								jumpLen = 1
							}
							hc.SetHighlight(int(row.offset), jumpLen, peSeverityColor(row.severity), hc.VisRows())
						}
						return clk.Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(22))
							w := gtx.Constraints.Max.X
							bg := p.BilletPanel
							if clk.Hovered() {
								bg = ARGB(0xFF252D3A)
							} else if row.isHeader {
								bg = ARGB(0xFF1E242E)
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)

							sevCol := ARGB(peSeverityColor(row.severity))
							if row.isHeader {
								layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											cw := gtx.Dp(unit.Dp(68))
											gtx.Constraints.Min.X = cw
											gtx.Constraints.Max.X = cw
											return DrawMonoLabel(gtx, th, "["+row.severity+"]", unit.Sp(10), sevCol, true)
										}),
										layout.Rigid(func(gtx C) D {
											cw := gtx.Dp(unit.Dp(132))
											gtx.Constraints.Min.X = cw
											gtx.Constraints.Max.X = cw
											return DrawMonoLabel(gtx, th, row.attackID, unit.Sp(10), p.SignalAmber, true)
										}),
										layout.Rigid(func(gtx C) D {
											cw := gtx.Dp(unit.Dp(96))
											gtx.Constraints.Min.X = cw
											gtx.Constraints.Max.X = cw
											return DrawLabel(gtx, th, row.category, unit.Sp(10), p.TextAlabaster, true)
										}),
										layout.Flexed(1, func(gtx C) D {
											return DrawLabel(gtx, th, row.description, unit.Sp(10), p.TextSilver, false)
										}),
									)
								})
							} else {
								layout.Inset{Top: unit.Dp(3), Left: unit.Dp(24), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											cw := gtx.Dp(unit.Dp(66))
											gtx.Constraints.Min.X = cw
											gtx.Constraints.Max.X = cw
											return DrawMonoLabel(gtx, th, "└ "+row.evKind, unit.Sp(10), p.DiagTeal, false)
										}),
										layout.Rigid(func(gtx C) D {
											cw := gtx.Dp(unit.Dp(88))
											gtx.Constraints.Min.X = cw
											gtx.Constraints.Max.X = cw
											return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", row.offset), unit.Sp(10), p.LogicBlue, false)
										}),
										layout.Flexed(1, func(gtx C) D {
											return DrawMonoLabel(gtx, th, row.evLabel, unit.Sp(10), p.TextAlabaster, false)
										}),
									)
								})
							}
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
				layout.Flexed(0.42, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// Rich Header banner (if present)
						layout.Rigid(func(gtx C) D {
							if rep == nil || rep.RichHeader == nil || !rep.RichHeader.Found {
								return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "패커 · 엔트로피 · 타임스탬프 휴리스틱", unit.Sp(10.5), p.SignalAmber, true)
								})
							}
							rh := rep.RichHeader
							if st.peRichClick.Clicked(gtx) && hc != nil && hc.Buf != nil && rh.RichOffset > rh.DanSOffset {
								hc.SetHighlight(int(rh.DanSOffset), int(rh.RichOffset-rh.DanSOffset+8), 0xFF56B6C2, hc.VisRows())
							}
							return st.peRichClick.Layout(gtx, func(gtx C) D {
								pointer.CursorPointer.Add(gtx.Ops)
								compSummary := fmt.Sprintf("Rich Header @ 0x%X | XOR=0x%08X | CompID %d건",
									rh.DanSOffset, rh.XORKey, len(rh.Entries))
								if len(rh.Entries) > 0 {
									e0 := rh.Entries[0]
									compSummary += fmt.Sprintf(" (예: Prod=%d Build=%d x%d)", e0.ProdID, e0.BuildID, e0.Count)
								}
								return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return DrawMonoLabel(gtx, th, compSummary, unit.Sp(10), p.DiagTeal, true)
								})
							})
						}),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						// Heuristics List
						layout.Flexed(1, func(gtx C) D {
							if rep == nil || len(rep.Heuristics) == 0 {
								return layout.Inset{Top: unit.Dp(8), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									msg := "탐지된 패커/섹션/타임스탬프 이상 징후 없음"
									if rep == nil {
										msg = "PE 정적 분석 대기 중"
									}
									return DrawLabel(gtx, th, msg, unit.Sp(10), p.TextMuted, false)
								})
							}
							st.peHeurClicks.BeginFrame()
							return st.peHeurList.Layout(gtx, len(rep.Heuristics), func(gtx C, i int) D {
								h := rep.Heuristics[i]
								clk := st.peHeurClicks.Get(i)
								if clk.Clicked(gtx) && hc != nil && hc.Buf != nil && h.Offset >= 0 && h.Length > 0 {
									hc.SetHighlight(int(h.Offset), h.Length, peSeverityColor(h.Severity), hc.VisRows())
								}
								return clk.Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									rowH := gtx.Dp(unit.Dp(22))
									w := gtx.Constraints.Max.X
									bg := p.BilletPanel
									if clk.Hovered() {
										bg = ARGB(0xFF222832)
									} else if i%2 == 1 {
										bg = ARGB(0xFF171A1F)
									}
									FillRect(gtx, image.Pt(w, rowH), bg)
									sevCol := ARGB(peSeverityColor(h.Severity))
									layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(62))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, "["+h.Severity+"]", unit.Sp(9.5), sevCol, true)
											}),
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(82))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", h.Offset), unit.Sp(9.5), p.LogicBlue, false)
											}),
											layout.Flexed(1, func(gtx C) D {
												return DrawLabel(gtx, th, h.Title, unit.Sp(10), p.TextAlabaster, false)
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
