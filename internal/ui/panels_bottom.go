package ui

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"image"
	"math"
	"path/filepath"
	"strconv"
	"strings"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/disasm"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/search"
)

var bottomDockTabTitles = [14]string{
	"해시 (Hashes)",
	"엔트로피 (Entropy)",
	"문자열 (Strings)",
	"디스어셈블러",
	"검색·치환",
	"바이너리 비교 (Diff)",
	"패치 (Patch)",
	"YARA 스캐너",
	"복호화 파이프",
	"파일 카빙",
	"PE 분석 (ATT&CK)",
	"IOC 추출",
	"심볼·XREF",
	"시각화 (Visual)",
}

type bottomDockCategory struct {
	Label string
	Tabs  []int
}

var bottomDockCategories = [4]bottomDockCategory{
	{Label: "기본 분석", Tabs: []int{0, 1, 2, 13}},
	{Label: "탐색·비교", Tabs: []int{4, 5, 6}},
	{Label: "역공학", Tabs: []int{3, 12, 10}},
	{Label: "포렌식·보안", Tabs: []int{7, 8, 9, 11}},
}

// bottomTabCategory returns the category index [0..3] owning tabIdx.
func bottomTabCategory(tabIdx int) int {
	for cIdx, cat := range bottomDockCategories {
		for _, t := range cat.Tabs {
			if t == tabIdx {
				return cIdx
			}
		}
	}
	return 0
}

func (ps *PanelsState) selectBottomTab(tabIdx int) {
	if tabIdx < 0 || tabIdx >= len(bottomDockTabTitles) {
		tabIdx = 0
	}
	ps.ActiveBottomTab = tabIdx
	cat := bottomTabCategory(tabIdx)
	ps.bottomCatLastTab[cat] = tabIdx
}

func (ps *PanelsState) layoutBottomHeaderBar(gtx C, th *WorkstationTheme, showActive bool, onExpand func(tabIdx int)) D {
	p := InstrumentColors
	activeCat := bottomTabCategory(ps.ActiveBottomTab)
	if activeCat >= 0 && activeCat < len(ps.bottomCatLastTab) {
		ps.bottomCatLastTab[activeCat] = ps.ActiveBottomTab
	}

	for cIdx := range ps.bottomCatBtns {
		if ps.bottomCatBtns[cIdx].Clicked(gtx) {
			targetTab := ps.bottomCatLastTab[cIdx]
			if bottomTabCategory(targetTab) != cIdx {
				targetTab = bottomDockCategories[cIdx].Tabs[0]
			}
			ps.selectBottomTab(targetTab)
			activeCat = cIdx
			if onExpand != nil {
				onExpand(targetTab)
			}
		}
	}

	tabsInCat := bottomDockCategories[activeCat].Tabs
	for _, tIdx := range tabsInCat {
		if ps.bottomTabBtns[tIdx].Clicked(gtx) {
			ps.selectBottomTab(tIdx)
			if onExpand != nil {
				onExpand(tIdx)
			}
		}
	}

	h := gtx.Dp(unit.Dp(34))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
	gtxBar := gtx
	gtxBar.Constraints.Min = image.Pt(w, h)
	gtxBar.Constraints.Max = image.Pt(w, h)
	layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtxBar,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.bottomCatBtns[0], bottomDockCategories[0].Label, showActive && activeCat == 0)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.bottomCatBtns[1], bottomDockCategories[1].Label, showActive && activeCat == 1)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.bottomCatBtns[2], bottomDockCategories[2].Label, showActive && activeCat == 2)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.bottomCatBtns[3], bottomDockCategories[3].Label, showActive && activeCat == 3)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D {
			divH := gtx.Dp(unit.Dp(18))
			FillRect(gtx, image.Pt(1, divH), p.HairlineRule)
			return D{Size: image.Pt(1, divH)}
		}),
		layout.Flexed(1, func(gtx C) D {
			return ps.bottomTabList.Layout(gtx, len(tabsInCat), func(gtx C, i int) D {
				tIdx := tabsInCat[i]
				return DrawTabButton(gtx, th, &ps.bottomTabBtns[tIdx], bottomDockTabTitles[tIdx], showActive && ps.ActiveBottomTab == tIdx)
			})
		}),
		layout.Rigid(func(gtx C) D {
			if showActive {
				return D{}
			}
			return layout.Inset{Left: unit.Dp(8), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return DrawLabel(gtx, th, "카테고리·탭 클릭 시 열기", unit.Sp(10.5), p.TextSilver, false)
			})
		}),
	)
	return D{Size: image.Pt(w, h)}
}

// LayoutBottomTabStrip renders the compact categorized tab strip when the bottom console is collapsed.
// Clicking any category or tab triggers onExpand(tabIdx) so the user can open any forensic view in one click.
func (ps *PanelsState) LayoutBottomTabStrip(gtx C, th *WorkstationTheme, onExpand func(tabIdx int)) D {
	return ps.layoutBottomHeaderBar(gtx, th, false, onExpand)
}

// LayoutBottomDock renders the categorized 14-Tab Forensics, Reverse-Engineering, Search & Diff Console.
func (ps *PanelsState) LayoutBottomDock(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Categorized Tab Strip Header
		layout.Rigid(func(gtx C) D {
			return ps.layoutBottomHeaderBar(gtx, th, true, nil)
		}),

		// 2. Active Tab Content
		layout.Flexed(1, func(gtx C) D {
			switch ps.ActiveBottomTab {
			case 0:
				return ps.layoutHashesTab(gtx, th, hc)
			case 1:
				return ps.layoutEntropyTab(gtx, th, hc)
			case 2:
				return ps.layoutStringsTab(gtx, th, hc)
			case 3:
				return ps.layoutDisasmTab(gtx, th, hc)
			case 4:
				return ps.layoutSearchReplaceTab(gtx, th, hc)
			case 5:
				return ps.layoutDiffTab(gtx, th, hc, allBuffers, splitDiffActive, onToggleSplitDiff)
			case 6:
				return ps.layoutPatchTab(gtx, th, hc, allBuffers)
			case 7:
				return ps.layoutYARATab(gtx, th, hc)
			case 8:
				return ps.layoutCryptoTab(gtx, th, hc)
			case 9:
				return ps.layoutCarveTab(gtx, th, hc)
			case 10:
				return ps.layoutPEAnalysisTab(gtx, th, hc)
			case 11:
				return ps.layoutIOCTab(gtx, th, hc)
			case 12:
				return ps.layoutXRefTab(gtx, th, hc)
			default:
				return ps.layoutVisualTab(gtx, th, hc)
			}
		}),
	)
}

func (ps *PanelsState) layoutHashesTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	if ps.btnToggleHashMode.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.HashSelectionOnly = !ps.HashSelectionOnly
		s, l := hc.SelectionRange()
		ps.refreshHashes(hc.Buf, s, l)
	}
	if ps.btnCancelAnalysis.Clicked(gtx) {
		ps.CancelBackgroundAnalysis()
	}
	ps.mu.Lock()
	hashes := ps.Hashes
	isAnalyzing := ps.IsAnalyzing
	progressPct := ps.analysisProgress
	progressStage := ps.analysisStage
	ps.mu.Unlock()

	for i := 0; i < len(hashes) && i < len(ps.hashCopyBtns); i++ {
		if ps.hashCopyBtns[i].Clicked(gtx) {
			if platform.SetClipboardText(hashes[i].Digest) {
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(fmt.Sprintf("%s 해시를 클립보드에 복사했습니다.", hashes[i].Algorithm))
				}
			} else if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus("클립보드 복사 실패: 다른 프로그램이 클립보드를 사용 중일 수 있습니다.")
			}
		}
	}

	scopeText := "범위: 전체 버퍼"
	if hc != nil && hc.Buf != nil {
		if ps.HashSelectionOnly {
			s, l := hc.SelectionRange()
			scopeText = fmt.Sprintf("범위: 선택 영역 0x%08X (%d bytes)", s, l)
		} else {
			scopeText = fmt.Sprintf("범위: 전체 버퍼 (%d bytes)", hc.Buf.Len())
		}
	}
	if isAnalyzing {
		if progressStage != "" {
			scopeText += fmt.Sprintf("  [분석 중 %d%% · %s]", progressPct, progressStage)
		} else {
			scopeText += fmt.Sprintf("  [분석 중 %d%%...]", progressPct)
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						btnLbl := "모드: 전체 파일 해시"
						if ps.HashSelectionOnly {
							btnLbl = "모드: 선택 영역만 해시"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleHashMode, btnLbl, false, ps.HashSelectionOnly)
					}),
					layout.Rigid(func(gtx C) D {
						if !isAnalyzing {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ps.btnCancelAnalysis, "분석 취소", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, scopeText, unit.Sp(11), p.SignalAmber, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			hCount := len(hashes)
			if hCount > len(ps.hashCopyBtns) {
				hCount = len(ps.hashCopyBtns)
			}
			return ps.hashList.Layout(gtx, hCount, func(gtx C, i int) D {
				h := hashes[i]
				rowH := gtx.Dp(unit.Dp(32))
				w := gtx.Constraints.Max.X
				bg := p.BilletPanel
				if i%2 == 1 {
					bg = ARGB(0xFF171A1F)
				}
				FillRect(gtx, image.Pt(w, rowH), bg)

				gtxRow := gtx
				gtxRow.Constraints.Min = image.Pt(w, rowH)
				gtxRow.Constraints.Max = image.Pt(w, rowH)
				layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxRow, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							gtx.Constraints.Min.X = gtx.Dp(unit.Dp(180))
							gtx.Constraints.Max.X = gtx.Dp(unit.Dp(180))
							return DrawLabel(gtx, th, h.Algorithm, unit.Sp(11), p.TextSilver, true)
						}),
						layout.Flexed(1, func(gtx C) D {
							return DrawMonoLabel(gtx, th, h.Digest, unit.Sp(11.5), p.TextAlabaster, false)
						}),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ps.hashCopyBtns[i], "복사", false, false)
						}),
					)
				})
				return D{Size: image.Pt(w, rowH)}
			})
		}),
	)
}

func (ps *PanelsState) layoutEntropyTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	ps.mu.Lock()
	rep := ps.EntropyRep
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Statistical Readout Bar (Row 1: Entropy & Byte Distribution, Row 2: Crypto/Compression Randomness Tests)
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								txt := fmt.Sprintf("Shannon Entropy: %.4f / 8.0000 bits", rep.OverallEntropy)
								if isAnalyzing {
									txt += "  [분석 중...]"
								}
								return DrawMonoLabel(gtx, th, txt, unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, "분류: "+rep.Classification, unit.Sp(10.5), p.DiagTeal, true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
							layout.Rigid(func(gtx C) D {
								stats := fmt.Sprintf(
									"0x00: %.1f%%  |  ASCII: %.1f%%  |  최빈: 0x%02X (%d회)",
									rep.NullByteRatio*100, rep.PrintableRatio*100, rep.MostFrequentByte, rep.MostFrequentCount,
								)
								return DrawMonoLabel(gtx, th, stats, unit.Sp(10.5), p.TextSilver, false)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
					layout.Rigid(func(gtx C) D {
						mcStr := "—"
						if rep.MonteCarloPi > 0 {
							mcStr = fmt.Sprintf("%.4f (오차 %.2f%%)", rep.MonteCarloPi, rep.MonteCarloPiErrPct)
						}
						randStats := fmt.Sprintf(
							"Chi²: %.1f  |  평균: %.2f/127.5  |  직렬상관: %+.4f  |  MC Pi: %s",
							rep.ChiSquare, rep.ArithmeticMean, rep.SerialCorrelation, mcStr,
						)
						verdict := rep.RandomnessVerdict
						if verdict == "" {
							verdict = "—"
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawMonoLabel(gtx, th, randStats, unit.Sp(10), p.TextSilver, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return DrawLabel(gtx, th, "판정: "+verdict, unit.Sp(10.5), p.StatusOK, true)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 2. GPU Custom-Painted Block Entropy Heatmap & 256-Bin Byte Histogram
		layout.Flexed(1, func(gtx C) D {
			sz := gtx.Constraints.Max
			if sz.X <= 40 || sz.Y <= 50 {
				return D{Size: sz}
			}
			FillRect(gtx, sz, p.ChassisSlate)

			heatLeft := 14
			heatW := sz.X - 28
			heatTop := 6
			heatH := 18

			// Handle primary click on Block Entropy Heatmap strip
			heatRect := image.Rect(heatLeft, heatTop, heatLeft+heatW, heatTop+heatH)
			{
				hStack := clip.Rect(heatRect).Push(gtx.Ops)
				pointer.CursorPointer.Add(gtx.Ops)
				event.Op(gtx.Ops, &ps.heatmapTag)
				hStack.Pop()
			}
			for {
				ev, ok := gtx.Event(pointer.Filter{
					Target: &ps.heatmapTag,
					Kinds:  pointer.Press,
				})
				if !ok {
					break
				}
				if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press && pe.Buttons.Contain(pointer.ButtonPrimary) {
					px, py := int(pe.Position.X), int(pe.Position.Y)
					if heatW > 0 && py >= heatTop && py <= heatTop+heatH && px >= heatLeft && px <= heatLeft+heatW && len(rep.BlockEntropies) > 0 && hc != nil {
						idx := (px - heatLeft) * len(rep.BlockEntropies) / heatW
						if idx >= 0 && idx < len(rep.BlockEntropies) {
							hc.SelectRange(rep.BlockEntropies[idx].Offset, 16, hc.VisRows())
						}
					}
				}
			}

			// Draw Block Entropy Heatmap Strip
			FillBox(gtx, image.Rect(heatLeft, heatTop, heatLeft+heatW, heatTop+heatH), p.InputWell)
			nBlocks := len(rep.BlockEntropies)
			if nBlocks > 0 {
				for i, blk := range rep.BlockEntropies {
					x0 := heatLeft + (i*heatW)/nBlocks
					x1 := heatLeft + ((i+1)*heatW)/nBlocks
					if x1 <= x0 {
						x1 = x0 + 1
					}
					ratio := blk.Entropy / 8.0
					col := ARGB(0xFF385A7C)
					if ratio >= 0.85 {
						col = p.AlertRust
					} else if ratio >= 0.72 {
						col = p.SignalAmber
					} else if ratio >= 0.45 {
						col = p.DiagTeal
					}
					FillBox(gtx, image.Rect(x0, heatTop+1, x1, heatTop+heatH-1), col)
				}
			}
			StrokeBox1px(gtx, image.Rect(heatLeft, heatTop, heatLeft+heatW, heatTop+heatH), p.HairlineRule)

			// Draw 256-Bin Byte Distribution Histogram
			histTop := heatTop + heatH + 8
			histBottom := sz.Y - 18
			histH := histBottom - histTop
			if histH > 12 && rep.MaxCount > 0 {
				FillBox(gtx, image.Rect(heatLeft, histTop+histH/2, heatLeft+heatW, histTop+histH/2+1), ARGB(0xFF1D2129))
				FillBox(gtx, image.Rect(heatLeft, histBottom, heatLeft+heatW, histBottom+1), p.HairlineRule)

				for bVal := 0; bVal < 256; bVal++ {
					cnt := rep.ByteCounts[bVal]
					if cnt == 0 {
						continue
					}
					x0 := heatLeft + (bVal*heatW)/256
					x1 := heatLeft + ((bVal+1)*heatW)/256
					if x1 <= x0 {
						x1 = x0 + 1
					}
					norm := math.Pow(float64(cnt)/float64(rep.MaxCount), 0.55)
					barH := int(norm * float64(histH))
					if barH < 2 {
						barH = 2
					}
					barCol := ClassifyByteColor(byte(bVal), false)
					if bVal == 0 {
						barCol = ARGB(0xFF4E5666)
					}
					FillBox(gtx, image.Rect(x0, histBottom-barH, x1, histBottom), barCol)
				}
			}

			// Draw X-Axis Ticks (0x00, 0x20, 0x40, 0x7F, 0x80, 0xC0, 0xFF)
			ticks := []int{0x00, 0x20, 0x40, 0x7F, 0x80, 0xC0, 0xFF}
			for _, tk := range ticks {
				tx := heatLeft + (tk*heatW)/255
				if tx > heatLeft+heatW-28 {
					tx = heatLeft + heatW - 28
				}
				lbl := fmt.Sprintf("0x%02X", tk)
				stack := op.Offset(image.Pt(tx, sz.Y-15)).Push(gtx.Ops)
				DrawMonoLabel(gtx, th, lbl, unit.Sp(9.5), p.TextMuted, false)
				stack.Pop()
			}

			return D{Size: sz}
		}),
	)
}

func formatStringsExport(rows []search.ExtractedString, asCSV bool) []byte {
	var buf bytes.Buffer
	if asCSV {
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"Offset", "Length", "Encoding", "Text"})
		for _, s := range rows {
			_ = w.Write([]string{
				fmt.Sprintf("0x%08X", s.Offset),
				strconv.Itoa(s.Length),
				s.Encoding,
				s.Text,
			})
		}
		w.Flush()
		return buf.Bytes()
	}
	for _, s := range rows {
		fmt.Fprintf(&buf, "0x%08X\t%dB\t%s\t%s\n", s.Offset, s.Length, s.Encoding, s.Text)
	}
	return buf.Bytes()
}

func (ps *PanelsState) layoutStringsTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	for {
		_, ok := ps.strFilterEditor.Update(gtx)
		if !ok {
			break
		}
	}
	curFilter := ps.strFilterEditor.Text()

	encChanged := false
	for i := range ps.btnStrEnc {
		if ps.btnStrEnc[i].Clicked(gtx) && ps.strEncFilter != i {
			ps.strEncFilter = i
			encChanged = true
		}
	}

	ps.mu.Lock()
	if curFilter != ps.lastFilterText || encChanged {
		ps.applyStringFilterLocked(curFilter)
	}
	filtered := ps.FilteredStrs
	allCount := len(ps.AllStrings)
	isAnalyzing := ps.IsAnalyzing
	strStatus := ps.strStatusMsg
	ps.mu.Unlock()

	if ps.btnExportStrings.Clicked(gtx) && ps.Hooks.SaveFileAsync != nil {
		if len(filtered) == 0 {
			ps.mu.Lock()
			ps.strStatusMsg = "내보낼 문자열이 없습니다."
			ps.mu.Unlock()
		} else {
			snap := append([]search.ExtractedString(nil), filtered...)
			ps.Hooks.SaveFileAsync("AGY-HEX — 추출 문자열 저장 (.csv / .txt)", "extracted_strings.csv", func(savePath string) {
				isCSV := !strings.EqualFold(filepath.Ext(savePath), ".txt")
				data := formatStringsExport(snap, isCSV)
				var msg string
				if err := patch.WriteFileAtomic(savePath, data); err != nil {
					msg = "문자열 저장 실패: " + err.Error()
				} else {
					msg = fmt.Sprintf("문자열 %d건 저장 완료: %s", len(snap), filepath.Base(savePath))
				}
				ps.mu.Lock()
				ps.strStatusMsg = msg
				ps.mu.Unlock()
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(msg)
				}
				if ps.Hooks.Invalidate != nil {
					ps.Hooks.Invalidate()
				}
			})
		}
	}

	ps.strClicks.BeginFrame()
	if i, ok := ps.strClicks.Clicked(gtx, len(filtered)); ok && hc != nil {
		s := filtered[i]
		hc.SelectRange(s.Offset, s.Length, hc.VisRows())
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "필터:", unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ps.strFilterEditor, "ASCII / UTF-16LE 문자열 검색...", unit.Dp(210), false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.btnStrEnc[0], "전체", ps.strEncFilter == 0)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.btnStrEnc[1], "ASCII", ps.strEncFilter == 1)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChoicePill(gtx, th, &ps.btnStrEnc[2], "UTF-16", ps.strEncFilter == 2)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnExportStrings, "CSV/TXT 저장", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						info := fmt.Sprintf("%d개 표시 (전체 %d개)", len(filtered), allCount)
						if isAnalyzing {
							info += "  [분석 중...]"
						}
						if strStatus != "" {
							info += "  |  " + strStatus
						}
						return DrawLabel(gtx, th, info, unit.Sp(10.5), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return ps.strList.Layout(gtx, len(filtered), func(gtx C, i int) D {
				s := filtered[i]
				clk := ps.strClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if clk.Hovered() {
						bg = ARGB(0xFF232A36)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(95))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(95))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", s.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(60))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(60))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", s.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(75))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(75))
								return DrawMonoLabel(gtx, th, s.Encoding, unit.Sp(10.5), p.DiagTeal, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, s.Text, unit.Sp(11.5), p.TextAlabaster, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

func (ps *PanelsState) layoutDiffTab(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	return ps.layoutDiffTabInner(gtx, th, hc, allBuffers, splitDiffActive, onToggleSplitDiff)
}

func (ps *PanelsState) layoutDisasmTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors

	for i, arch := range disasmArchOptions {
		if ps.btnDisasmArch[i].Clicked(gtx) && ps.DisasmArch != arch {
			ps.DisasmArch = arch
			ps.Sync(hc)
		}
	}

	if ps.btnDisasmEntry.Clicked(gtx) && hc != nil && hc.Buf != nil {
		target := 0x0200
		if target >= hc.Buf.Len() {
			target = 0
		}
		hc.SelectRange(target, 1, hc.VisRows())
		ps.DisasmInsts = nil
		ps.lastOffset = -1
		ps.Sync(hc)
	}

	if ps.btnPatchNOP.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedDisasm < 0 || ps.selectedDisasm >= len(ps.DisasmInsts) {
			ps.disasmStatusMsg = "패치할 명령어가 없습니다."
		} else {
			inst := ps.DisasmInsts[ps.selectedDisasm]
			if inst.Category == "DATA" {
				ps.disasmStatusMsg = "차단: 미확인 데이터(db/.word)는 NOP 패치할 수 없습니다"
			} else if inst.Length <= 0 || inst.Length > 15 || inst.Offset < 0 || inst.Offset+inst.Length > hc.Buf.Len() {
				ps.disasmStatusMsg = "차단: 잘못된 명령어 길이로 NOP 패치가 취소되었습니다"
			} else if (ps.DisasmArch == "ARM64" || ps.DisasmArch == "RISC-V" || ps.DisasmArch == "MIPS32") && inst.Length != 4 {
				ps.disasmStatusMsg = "차단: 32-bit 고정폭 아키텍처는 4바이트 명령어만 NOP 패치 가능합니다"
			} else if hc.Buf.ReadOnly {
				ps.disasmStatusMsg = "차단: 읽기 전용 버퍼에는 NOP 패치를 적용할 수 없습니다"
			} else {
				nopPattern := disasm.NOPBytes(ps.DisasmArch)
				if hc.Buf.FillRange(inst.Offset, inst.Length, nopPattern) {
					ps.disasmStatusMsg = fmt.Sprintf("0x%08X (%d B) NOP 패치 완료", inst.Offset, inst.Length)
					ps.Sync(hc)
				} else {
					ps.disasmStatusMsg = "NOP 패치 미적용: 이미 NOP이거나 쓰기가 거부되었습니다"
				}
			}
		}
	}

	if ps.btnInvertBranch.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedDisasm < 0 || ps.selectedDisasm >= len(ps.DisasmInsts) {
			ps.disasmStatusMsg = "분기 반전할 명령어가 없습니다."
		} else {
			inst := ps.DisasmInsts[ps.selectedDisasm]
			if hc.Buf.ReadOnly {
				ps.disasmStatusMsg = "차단: 읽기 전용 버퍼는 분기 반전 패치를 적용할 수 없습니다"
			} else {
				patched, summary, err := disasm.InvertBranch(ps.DisasmArch, inst.RawBytes)
				if err != nil {
					ps.disasmStatusMsg = "분기 반전 불가: " + err.Error()
				} else if hc.Buf.WriteBytes(inst.Offset, patched, "Invert Branch "+summary) {
					ps.disasmStatusMsg = fmt.Sprintf("0x%08X 분기 반전 완료: %s", inst.Offset, summary)
					ps.Sync(hc)
				}
			}
		}
	}

	if ps.btnForceJump.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedDisasm < 0 || ps.selectedDisasm >= len(ps.DisasmInsts) {
			ps.disasmStatusMsg = "무조건 분기 패치할 명령어가 없습니다."
		} else {
			inst := ps.DisasmInsts[ps.selectedDisasm]
			if hc.Buf.ReadOnly {
				ps.disasmStatusMsg = "차단: 읽기 전용 버퍼는 무조건 분기 패치를 적용할 수 없습니다"
			} else {
				patched, summary, err := disasm.ForceUnconditionalJump(ps.DisasmArch, inst.RawBytes)
				if err != nil {
					ps.disasmStatusMsg = "무조건 분기 불가: " + err.Error()
				} else if hc.Buf.WriteBytes(inst.Offset, patched, "Force Jump "+summary) {
					ps.disasmStatusMsg = fmt.Sprintf("0x%08X 무조건 분기 완료: %s", inst.Offset, summary)
					ps.Sync(hc)
				}
			}
		}
	}

	applyPresetAsm := func(asmStmt, label string) {
		if hc == nil || hc.Buf == nil {
			return
		}
		if hc.Buf.ReadOnly {
			ps.disasmStatusMsg = "차단: 읽기 전용 버퍼는 어셈블리 패치를 적용할 수 없습니다"
			return
		}
		targetOff := hc.CursorOffset
		if ps.selectedDisasm >= 0 && ps.selectedDisasm < len(ps.DisasmInsts) {
			targetOff = ps.DisasmInsts[ps.selectedDisasm].Offset
		}
		code, summary, err := disasm.AssemblePatch(ps.DisasmArch, asmStmt, targetOff, 0)
		if err != nil {
			ps.disasmStatusMsg = label + " 실패: " + err.Error()
			return
		}
		if targetOff < 0 || targetOff+len(code) > hc.Buf.Len() {
			ps.disasmStatusMsg = fmt.Sprintf("차단: 패치 크기(%dB)가 버퍼 끝을 초과합니다", len(code))
			return
		}
		if hc.Buf.WriteBytes(targetOff, code, "Asm Patch "+summary) {
			ps.disasmStatusMsg = fmt.Sprintf("0x%08X 어셈블리 패치 완료 (%dB): %s", targetOff, len(code), summary)
			ps.Sync(hc)
		} else {
			ps.disasmStatusMsg = "변경된 바이트가 없습니다"
		}
	}

	if ps.btnPatchRet0.Clicked(gtx) {
		stmt := "xor eax, eax; ret"
		switch ps.DisasmArch {
		case "ARM64":
			stmt = "mov x0, #0; ret"
		case "RISC-V":
			stmt = "li a0, 0; ret"
		case "MIPS32":
			stmt = "li $v0, 0; jr $ra"
		}
		applyPresetAsm(stmt, "RET 0")
	}
	if ps.btnPatchRet1.Clicked(gtx) {
		stmt := "mov eax, 1; ret"
		switch ps.DisasmArch {
		case "ARM64":
			stmt = "mov x0, #1; ret"
		case "RISC-V":
			stmt = "li a0, 1; ret"
		case "MIPS32":
			stmt = "li $v0, 1; jr $ra"
		}
		applyPresetAsm(stmt, "RET 1")
	}

	runAsmPatch := ps.btnApplyAsmPatch.Clicked(gtx)
	for {
		ev, ok := ps.disasmAsmEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			runAsmPatch = true
		}
	}
	if runAsmPatch && hc != nil && hc.Buf != nil {
		if hc.Buf.ReadOnly {
			ps.disasmStatusMsg = "차단: 읽기 전용 버퍼는 어셈블리 패치를 적용할 수 없습니다"
		} else {
			targetOff := hc.CursorOffset
			slotLen := 0
			if ps.selectedDisasm >= 0 && ps.selectedDisasm < len(ps.DisasmInsts) {
				inst := ps.DisasmInsts[ps.selectedDisasm]
				targetOff = inst.Offset
				if !strings.Contains(ps.disasmAsmEd.Text(), ";") && inst.Category != "DATA" {
					slotLen = inst.Length
				}
			}
			code, summary, err := disasm.AssemblePatch(ps.DisasmArch, ps.disasmAsmEd.Text(), targetOff, slotLen)
			if err != nil {
				ps.disasmStatusMsg = "어셈블리 오류: " + err.Error()
			} else if targetOff < 0 || targetOff+len(code) > hc.Buf.Len() {
				ps.disasmStatusMsg = fmt.Sprintf("차단: 패치 크기(%dB)가 버퍼 끝을 초과합니다", len(code))
			} else if hc.Buf.WriteBytes(targetOff, code, "Inline Asm "+summary) {
				ps.disasmStatusMsg = fmt.Sprintf("0x%08X 어셈블리 패치 완료 (%dB): %s", targetOff, len(code), summary)
				ps.Sync(hc)
			} else {
				ps.disasmStatusMsg = "변경된 바이트가 없습니다"
			}
		}
	}

	if ps.btnCopyDisasm.Clicked(gtx) {
		if len(ps.DisasmInsts) == 0 {
			ps.disasmStatusMsg = "복사할 디스어셈블리 결과가 없습니다."
		} else {
			var sb strings.Builder
			for _, inst := range ps.DisasmInsts {
				sb.WriteString(fmt.Sprintf("0x%08X  %-22s  %-8s %s\n", inst.Offset, inst.HexStr, inst.Mnemonic, inst.Operands))
			}
			if platform.SetClipboardText(sb.String()) {
				ps.disasmStatusMsg = fmt.Sprintf("디스어셈블 목록 %d행을 클립보드에 복사했습니다", len(ps.DisasmInsts))
			} else {
				ps.disasmStatusMsg = "클립보드 복사 실패"
			}
		}
	}

	if ps.btnToggleDisasmCFG.Clicked(gtx) {
		ps.disasmShowCFG = !ps.disasmShowCFG
	}

	ps.disasmBranchClicks.BeginFrame()
	if i, ok := ps.disasmBranchClicks.Clicked(gtx, len(ps.DisasmInsts)); ok && hc != nil && hc.Buf != nil {
		inst := ps.DisasmInsts[i]
		if target, hasTarget := disasm.ExtractBranchTarget(inst); hasTarget && target >= 0 && target < hc.Buf.Len() {
			hc.SelectRange(target, 1, hc.VisRows())
			ps.DisasmInsts = nil
			ps.lastOffset = -1
			ps.Sync(hc)
			ps.disasmStatusMsg = fmt.Sprintf("분기 목적지 0x%08X로 점프했습니다 (Alt+←로 복귀)", target)
			if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus(ps.disasmStatusMsg)
			}
		} else {
			ps.disasmStatusMsg = "분기 대상 오프셋이 현재 파일 범위를 벗어납니다."
		}
	}

	ps.disasmCFGClicks.BeginFrame()
	if i, ok := ps.disasmCFGClicks.Clicked(gtx, len(ps.DisasmBlocks)); ok && hc != nil && hc.Buf != nil {
		bb := ps.DisasmBlocks[i]
		bbLen := bb.EndOffset - bb.StartOffset + 1
		if bbLen <= 0 {
			bbLen = 1
		}
		hc.SetHighlight(bb.StartOffset, bbLen, 0xFFE5A93C, hc.VisRows())
		ps.disasmShowCFG = false
		ps.disasmStatusMsg = fmt.Sprintf("%s (0x%08X, %d insts)로 이동했습니다", bb.Label, bb.StartOffset, bb.InstCount)
	}

	ps.disasmClicks.BeginFrame()
	if i, ok := ps.disasmClicks.Clicked(gtx, len(ps.DisasmInsts)); ok && hc != nil {
		ps.selectedDisasm = i
		inst := ps.DisasmInsts[i]
		hc.SetHighlight(inst.Offset, inst.Length, 0xFFE5A93C, hc.VisRows())
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Row 1: Architecture selector + quick navigation + copy + status readout
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[0], "x86-64", false, ps.DisasmArch == "x86-64")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[1], "x86-32", false, ps.DisasmArch == "x86-32")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[2], "ARM64", false, ps.DisasmArch == "ARM64")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[3], "RISC-V", false, ps.DisasmArch == "RISC-V")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[4], "MIPS32", false, ps.DisasmArch == "MIPS32")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmEntry, "스텁(0x0200)", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnCopyDisasm, "복사", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						cfgLbl := fmt.Sprintf("CFG 블록 (%d)", len(ps.DisasmBlocks))
						return DrawInstrumentButton(gtx, th, &ps.btnToggleDisasmCFG, cfgLbl, false, ps.disasmShowCFG)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						msg := fmt.Sprintf("%s (%d insts)", ps.DisasmArch, len(ps.DisasmInsts))
						if ps.disasmStatusMsg != "" {
							msg = ps.disasmStatusMsg
						}
						return DrawLabel(gtx, th, msg, unit.Sp(10.5), p.SignalAmber, true)
					}),
				)
			})
		}),
		// Row 2: Quick binary patchers + inline assembler (fits comfortably at 1100px min width)
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnPatchNOP, "NOP", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnInvertBranch, "분기 반전", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnForceJump, "무조건 JMP", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnPatchRet0, "RET 0", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnPatchRet1, "RET 1", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return DrawEditorBox(gtx, th, &ps.disasmAsmEd, "인라인 어셈블리 패치 예: mov eax, 1; ret / jmp 0x220", unit.Dp(240), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnApplyAsmPatch, "어셈블리 패치", true, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			if ps.disasmShowCFG {
				if len(ps.DisasmBlocks) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, "표시할 기본 블록(CFG)이 없습니다.", unit.Sp(11), p.TextMuted, false)
					})
				}
				return ps.disasmCFGList.Layout(gtx, len(ps.DisasmBlocks), func(gtx C, i int) D {
					bb := ps.DisasmBlocks[i]
					clk := ps.disasmCFGClicks.Get(i)
					return clk.Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						rowH := gtx.Dp(unit.Dp(25))
						w := gtx.Constraints.Max.X
						bg := p.BilletPanel
						if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						if clk.Hovered() {
							bg = ARGB(0xFF232B38)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)
						layout.Inset{Top: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									cw := gtx.Dp(unit.Dp(58))
									gtx.Constraints.Min.X = cw
									gtx.Constraints.Max.X = cw
									return DrawMonoLabel(gtx, th, bb.Label, unit.Sp(11), p.SignalAmber, true)
								}),
								layout.Rigid(func(gtx C) D {
									cw := gtx.Dp(unit.Dp(178))
									gtx.Constraints.Min.X = cw
									gtx.Constraints.Max.X = cw
									return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%06X..0x%06X (%d)", bb.StartOffset, bb.EndOffset, bb.InstCount), unit.Sp(10.5), p.TextSilver, false)
								}),
								layout.Rigid(func(gtx C) D {
									cw := gtx.Dp(unit.Dp(195))
									gtx.Constraints.Min.X = cw
									gtx.Constraints.Max.X = cw
									return DrawMonoLabel(gtx, th, bb.Terminator, unit.Sp(10.5), p.TextAlabaster, true)
								}),
								layout.Flexed(1, func(gtx C) D {
									return DrawMonoLabel(gtx, th, bb.EdgeSummary, unit.Sp(10.5), p.DiagTeal, false)
								}),
							)
						})
						return D{Size: image.Pt(w, rowH)}
					})
				})
			}
			return ps.disasmList.Layout(gtx, len(ps.DisasmInsts), func(gtx C, i int) D {
				inst := ps.DisasmInsts[i]
				clk := ps.disasmClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedDisasm {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if clk.Hovered() && i != ps.selectedDisasm {
						bg = ARGB(0xFF222832)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					mnCol := p.TextAlabaster
					switch inst.Category {
					case "FLOW":
						mnCol = p.SignalAmber
					case "STACK":
						mnCol = p.LogicBlue
					case "ALU":
						mnCol = p.DiagTeal
					case "NOP":
						mnCol = p.TextMuted
					case "SYS":
						mnCol = p.AlertRust
					}

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(95))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(95))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", inst.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(185))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(185))
								return DrawMonoLabel(gtx, th, inst.HexStr, unit.Sp(11), p.TextSilver, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(75))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(75))
								return DrawMonoLabel(gtx, th, inst.Mnemonic, unit.Sp(11.5), mnCol, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(240))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(240))
								toks := disasm.TokenizeOperands(inst.Operands, inst.Category == "FLOW")
								if len(toks) == 0 {
									return DrawMonoLabel(gtx, th, inst.Operands, unit.Sp(11.5), p.TextAlabaster, false)
								}
								children := make([]layout.FlexChild, 0, len(toks))
								for _, tk := range toks {
									tk := tk
									col := p.TextAlabaster
									switch tk.Kind {
									case disasm.TokReg:
										col = p.DiagTeal
									case disasm.TokImm:
										col = p.SignalAmber
									case disasm.TokAddr:
										col = p.SignalAmber
									case disasm.TokMem:
										col = p.LogicBlue
									default:
										col = p.TextSilver
									}
									children = append(children, layout.Rigid(func(gtx C) D {
										return DrawMonoLabel(gtx, th, tk.Text, unit.Sp(11.5), col, tk.Kind == disasm.TokAddr)
									}))
								}
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(65))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(65))
								return DrawMonoLabel(gtx, th, "["+inst.Category+"]", unit.Sp(10), mnCol, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								if inst.Comment == "" {
									return D{}
								}
								return DrawMonoLabel(gtx, th, "; "+inst.Comment, unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								target, hasTarget := disasm.ExtractBranchTarget(inst)
								if !hasTarget || hc == nil || hc.Buf == nil || target < 0 || target >= hc.Buf.Len() {
									return D{}
								}
								bClk := ps.disasmBranchClicks.Get(i)
								return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
									return bClk.Layout(gtx, func(gtx C) D {
										pointer.CursorPointer.Add(gtx.Ops)
										col := p.DiagTeal
										if bClk.Hovered() {
											col = p.SignalAmber
										}
										return DrawMonoLabel(gtx, th, fmt.Sprintf("→ 0x%X", target), unit.Sp(10), col, true)
									})
								})
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}
