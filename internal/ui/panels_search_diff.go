package ui

import (
	"fmt"
	"image"
	"strings"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/search"
)

const maxBatchBookmarks = 64

func truncateBookmarkLabel(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if s == "" {
		return "Bookmark"
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

// addBatchBookmarks adds up to maxBatchBookmarks non-duplicate bookmarks to buf,
// skipping entries whose exact (Offset, Length) span already exists.
func addBatchBookmarks(buf *buffer.BinaryBuffer, items []buffer.Bookmark) (added int, skipped int) {
	if buf == nil || len(items) == 0 {
		return 0, 0
	}
	type bmSpanKey struct {
		offset int
		length int
	}
	existing := make(map[bmSpanKey]struct{}, 64)
	for _, b := range buf.BookmarksSnapshot() {
		existing[bmSpanKey{offset: b.Offset, length: b.Length}] = struct{}{}
	}
	bufLen := buf.Len()
	for _, bm := range items {
		if bm.Offset < 0 || (bufLen > 0 && bm.Offset >= bufLen) {
			skipped++
			continue
		}
		if bm.Length <= 0 {
			bm.Length = 1
		}
		key := bmSpanKey{offset: bm.Offset, length: bm.Length}
		if _, dup := existing[key]; dup {
			skipped++
			continue
		}
		if added >= maxBatchBookmarks {
			skipped++
			continue
		}
		bm.Label = truncateBookmarkLabel(bm.Label, 48)
		if bm.Color == 0 {
			bm.Color = 0xFF56B6C2
		}
		buf.AddBookmark(bm)
		existing[key] = struct{}{}
		added++
	}
	return added, skipped
}

var searchModeLabels = [9]string{
	"모드: Hex/Text",
	"모드: 정규식",
	"모드: UTF-16LE",
	"모드: UTF-16BE",
	"모드: int32(LE)",
	"모드: uint32(LE)",
	"모드: uint32(BE)",
	"모드: float32(LE)",
	"모드: float64(LE)",
}

// NavigateSearchMatch steps through active SearchMatches by delta (+1=F3 next, -1=Shift+F3 prev)
// and highlights the match on hc.
func (ps *PanelsState) NavigateSearchMatch(hc *HexCanvas, delta int) string {
	if hc == nil || hc.Buf == nil || len(ps.SearchMatches) == 0 || ps.searchBuf != hc.Buf || ps.searchRev != hc.Buf.GetRevision() {
		return "이동할 검색 결과가 없습니다 (Ctrl+F로 먼저 검색하세요)."
	}
	n := len(ps.SearchMatches)
	next := (ps.selectedMatch + delta) % n
	if next < 0 {
		next += n
	}
	ps.selectedMatch = next
	m := ps.SearchMatches[next]
	hc.SelectRange(m.Offset, m.Length, hc.VisRows())
	msg := fmt.Sprintf("검색 일치 %d / %d (0x%08X, %d B)", next+1, n, m.Offset, m.Length)
	ps.searchStatusMsg = msg
	return msg
}

func (ps *PanelsState) layoutSearchReplaceTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors

	if ps.btnSearchRegex.Clicked(gtx) {
		ps.searchModeIdx = (ps.searchModeIdx + 1) % len(searchModeLabels)
		ps.searchUseRegex = ps.searchModeIdx == 1
	}
	if ps.btnFindPrev.Clicked(gtx) && hc != nil {
		msg := ps.NavigateSearchMatch(hc, -1)
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}
	if ps.btnFindNext.Clicked(gtx) && hc != nil {
		msg := ps.NavigateSearchMatch(hc, 1)
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}

	runFind := ps.btnFindAll.Clicked(gtx)
	for {
		ev, ok := ps.findQueryEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			runFind = true
		}
	}

	if runFind && hc != nil && hc.Buf != nil {
		q := strings.TrimSpace(ps.findQueryEd.Text())
		if q == "" {
			ps.SearchMatches = nil
			ps.searchBuf = nil
			hc.ClearSearchSpans()
			ps.searchStatusMsg = "검색할 패턴, 문자열 또는 수치 값을 입력하세요."
		} else {
			total := hc.Buf.Len()
			var matches []search.Match
			var searchErr error
			modeIdx := ps.searchModeIdx % len(searchModeLabels)
			if ps.searchUseRegex && modeIdx == 0 {
				modeIdx = 1
			}
			modeLabel := searchModeLabels[modeIdx]
			switch modeIdx {
			case 1:
				matches, searchErr = search.SearchRegexReader(hc.Buf, total, q, false, 250)
			case 2:
				matches, searchErr = search.SearchUTF16Reader(hc.Buf, total, q, false, false, 250)
			case 3:
				matches, searchErr = search.SearchUTF16Reader(hc.Buf, total, q, true, false, 250)
			case 4:
				matches, searchErr = search.SearchValueReader(hc.Buf, total, "int32", q, false, 0, 250)
			case 5:
				matches, searchErr = search.SearchValueReader(hc.Buf, total, "uint32", q, false, 0, 250)
			case 6:
				matches, searchErr = search.SearchValueReader(hc.Buf, total, "uint32", q, true, 0, 250)
			case 7:
				matches, searchErr = search.SearchValueReader(hc.Buf, total, "float32", q, false, 1e-4, 250)
			case 8:
				matches, searchErr = search.SearchValueReader(hc.Buf, total, "float64", q, false, 1e-6, 250)
			default:
				var hexErr error
				matches, hexErr = search.SearchHexPatternReader(hc.Buf, total, q, 250)
				if hexErr != nil || len(matches) == 0 {
					textMatches := search.SearchTextReader(hc.Buf, total, q, false, 250)
					if hexErr != nil || len(textMatches) > 0 {
						matches = textMatches
					}
				}
			}
			if searchErr != nil {
				ps.SearchMatches = nil
				ps.searchBuf = nil
				ps.selectedMatch = 0
				hc.ClearSearchSpans()
				ps.searchStatusMsg = searchErr.Error()
			} else {
				ps.SearchMatches = matches
				ps.searchBuf = hc.Buf
				ps.searchRev = hc.Buf.GetRevision()
				ps.selectedMatch = 0
				spans := make([]HighlightSpan, 0, len(matches))
				for _, m := range matches {
					spans = append(spans, HighlightSpan{
						Offset: m.Offset,
						Length: m.Length,
					})
				}
				hc.SetSearchSpans(spans)
				ps.searchStatusMsg = fmt.Sprintf("%s 완료: %d건 일치 (F3/Shift+F3 이동)", modeLabel, len(matches))
				if len(matches) > 0 {
					hc.SelectRange(matches[0].Offset, matches[0].Length, hc.VisRows())
				}
			}
		}
	}

	searchMatched := hc != nil && hc.Buf != nil && ps.searchBuf == hc.Buf && ps.searchRev == hc.Buf.GetRevision()
	if !searchMatched && len(ps.SearchMatches) > 0 {
		ps.SearchMatches = nil
		ps.selectedMatch = 0
		if hc != nil {
			hc.ClearSearchSpans()
		}
	}

	if ps.btnBookmarkSearch.Clicked(gtx) && searchMatched && len(ps.SearchMatches) > 0 && hc != nil && hc.Buf != nil {
		q := strings.TrimSpace(ps.findQueryEd.Text())
		items := make([]buffer.Bookmark, 0, len(ps.SearchMatches))
		for _, m := range ps.SearchMatches {
			preview := m.PreviewASCII
			if strings.Trim(preview, ".") == "" {
				preview = m.PreviewHex
			}
			items = append(items, buffer.Bookmark{
				Offset:  m.Offset,
				Length:  m.Length,
				Label:   fmt.Sprintf("[검색] %s", preview),
				Color:   0xFF56B6C2,
				Comment: fmt.Sprintf("Search pattern: %s", q),
			})
		}
		added, skipped := addBatchBookmarks(hc.Buf, items)
		msg := fmt.Sprintf("일괄 북마크: %d건 추가 (중복/상한 제외 %d건)", added, skipped)
		ps.searchStatusMsg = msg
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}

	parseReplacePayload := func() ([]byte, error) {
		rawRep := strings.TrimSpace(ps.replaceValEd.Text())
		if rawRep == "" {
			return nil, fmt.Errorf("치환할 바이트 또는 문자열을 입력하세요")
		}
		tokens, err := search.ParseHexPattern(rawRep)
		if err == nil && len(tokens) > 0 {
			out := make([]byte, 0, len(tokens))
			for _, t := range tokens {
				if t.IsWildcard {
					return nil, fmt.Errorf("치환 값에는 와일드카드(??)를 사용할 수 없습니다")
				}
				out = append(out, t.Value)
			}
			if len(out) > 0 {
				return out, nil
			}
		}
		return []byte(rawRep), nil
	}

	refreshReplacedMatches := func() {
		if hc == nil || hc.Buf == nil {
			return
		}
		spans := make([]HighlightSpan, 0, len(ps.SearchMatches))
		for i := range ps.SearchMatches {
			m := &ps.SearchMatches[i]
			pLen := m.Length
			if pLen > 12 {
				pLen = 12
			}
			if pLen <= 0 {
				pLen = 1
			}
			raw := hc.Buf.GetSlice(m.Offset, pLen)
			var hexB, ascB strings.Builder
			for bi, b := range raw {
				if bi > 0 {
					hexB.WriteByte(' ')
				}
				fmt.Fprintf(&hexB, "%02X", b)
				if b >= 0x20 && b <= 0x7E {
					ascB.WriteByte(b)
				} else {
					ascB.WriteByte('.')
				}
			}
			m.PreviewHex = hexB.String()
			m.PreviewASCII = ascB.String()
			spans = append(spans, HighlightSpan{Offset: m.Offset, Length: m.Length})
		}
		hc.SetSearchSpans(spans)
	}

	doReplaceOne := ps.btnReplaceOne.Clicked(gtx)
	for {
		ev, ok := ps.replaceValEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			doReplaceOne = true
		}
	}

	if doReplaceOne && hc != nil && hc.Buf != nil {
		if !searchMatched {
			ps.searchStatusMsg = "버퍼가 변경되었습니다. [전체 찾기]를 다시 실행하세요."
		} else if hc.Buf.ReadOnly {
			ps.searchStatusMsg = "차단: 읽기 전용 버퍼는 치환할 수 없습니다."
		} else if ps.selectedMatch < 0 || ps.selectedMatch >= len(ps.SearchMatches) {
			ps.searchStatusMsg = "치환할 검색 결과를 목록에서 먼저 선택하세요."
		} else {
			rep, err := parseReplacePayload()
			if err != nil {
				ps.searchStatusMsg = "치환 오류: " + err.Error()
			} else {
				m := ps.SearchMatches[ps.selectedMatch]
				curLen := hc.Buf.Len()
				if m.Offset < 0 || m.Offset >= curLen {
					ps.searchStatusMsg = "차단: 대상 오프셋이 버퍼 범위를 벗어났습니다."
				} else {
					writeLen := len(rep)
					if writeLen > curLen-m.Offset {
						writeLen = curLen - m.Offset
					}
					if hc.Buf.WriteBytes(m.Offset, rep[:writeLen], "Pattern Replace") {
						ps.searchRev = hc.Buf.GetRevision()
						refreshReplacedMatches()
						ps.Sync(hc)
						ps.searchStatusMsg = fmt.Sprintf("0x%08X 위치 %d 바이트 치환 완료", m.Offset, writeLen)
					} else {
						ps.searchStatusMsg = "치환 미적용: 기존 바이트와 동일합니다."
					}
				}
			}
		}
	}

	if ps.btnReplaceAll.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if !searchMatched || len(ps.SearchMatches) == 0 {
			ps.searchStatusMsg = "유효한 검색 결과가 없습니다. [전체 찾기]를 다시 실행하세요."
		} else if hc.Buf.ReadOnly {
			ps.searchStatusMsg = "차단: 읽기 전용 버퍼는 일괄 치환할 수 없습니다."
		} else {
			rep, err := parseReplacePayload()
			if err != nil {
				ps.searchStatusMsg = "치환 오류: " + err.Error()
			} else {
				curLen := hc.Buf.Len()
				ops := make([]buffer.PatchOp, 0, len(ps.SearchMatches))
				lastEnd := 0
				for _, m := range ps.SearchMatches {
					if m.Offset < lastEnd || m.Offset >= curLen {
						continue
					}
					end := m.Offset + len(rep)
					if end > curLen {
						end = curLen
					}
					if end > m.Offset {
						ops = append(ops, buffer.PatchOp{
							Offset: m.Offset,
							Data:   rep[:end-m.Offset],
						})
						lastEnd = end
					}
				}
				if hc.Buf.WriteBatch(ops, "Batch Replace All") {
					ps.searchRev = hc.Buf.GetRevision()
					refreshReplacedMatches()
					ps.Sync(hc)
					ps.searchStatusMsg = fmt.Sprintf("일괄 치환 완료: 총 %d건 원자적 패치됨 (단일 Undo 지원)", len(ops))
				} else {
					ps.searchStatusMsg = "일괄 치환: 변경된 바이트가 없습니다"
				}
			}
		}
	}

	ps.searchClicks.BeginFrame()
	if i, ok := ps.searchClicks.Clicked(gtx, len(ps.SearchMatches)); ok && hc != nil {
		ps.selectedMatch = i
		m := ps.SearchMatches[i]
		hc.SelectRange(m.Offset, m.Length, hc.VisRows())
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				queryHint := "Hex (41 47 ??) / Text"
				modeIdx := ps.searchModeIdx % len(searchModeLabels)
				switch modeIdx {
				case 1:
					queryHint = `정규식 예: https?://[\w.-]+`
				case 2, 3:
					queryHint = "UTF-16 문자열 (한글/영문)"
				case 4, 5, 6:
					queryHint = "정수 예: 1337 또는 0xDEADBEEF"
				case 7, 8:
					queryHint = "실수 예: 3.14159"
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Row 1: Pattern query, search mode, navigation, batch bookmark & status
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, "패턴:", unit.Sp(11), p.TextSilver, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawEditorBox(gtx, th, &ps.findQueryEd, queryHint, unit.Dp(210), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnSearchRegex, searchModeLabels[modeIdx], false, modeIdx != 0)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnFindAll, "전체 검색", true, false)
							}),
							layout.Rigid(func(gtx C) D {
								if !searchMatched || len(ps.SearchMatches) == 0 {
									return D{}
								}
								return layout.Inset{Left: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &ps.btnFindPrev, "◀", false, false)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &ps.btnFindNext, "F3 ▶", false, false)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &ps.btnBookmarkSearch, "일괄 북마크", false, false)
										}),
									)
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return DrawLabel(gtx, th, ps.searchStatusMsg, unit.Sp(10.5), p.SignalAmber, true)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					// Row 2: Replace controls (never clips at 1100px min width)
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, "치환:", unit.Sp(11), p.TextSilver, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawEditorBox(gtx, th, &ps.replaceValEd, "치환 Hex / Text 값", unit.Dp(210), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnReplaceOne, "선택 치환", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnReplaceAll, "일괄 치환", false, true)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return ps.searchList.Layout(gtx, len(ps.SearchMatches), func(gtx C, i int) D {
				m := ps.SearchMatches[i]
				clk := ps.searchClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedMatch {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if clk.Hovered() && i != ps.selectedMatch {
						bg = ARGB(0xFF222832)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(105))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(105))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", m.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(70))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(70))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", m.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(320))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(320))
								return DrawMonoLabel(gtx, th, m.PreviewHex, unit.Sp(11), p.TextAlabaster, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "|"+m.PreviewASCII+"|", unit.Sp(11), p.DiagTeal, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

// runDiffComparison executes streaming byte diff (1:1 or sliding-window resync), similarity stats, and structure-aware diff.
func (ps *PanelsState) runDiffComparison(hc *HexCanvas, target *buffer.BinaryBuffer) {
	if hc == nil || hc.Buf == nil || target == nil {
		return
	}
	leftLen := hc.Buf.Len()
	rightLen := target.Len()
	if ps.ResyncDiffMode {
		ps.ResyncDiff = diff.CompareResyncReader(hc.Buf, int64(leftLen), target, int64(rightLen), diff.DefaultResyncOptions())
		ps.DiffStats = ps.ResyncDiff.Stats
		ps.DiffEntries = nil
	} else {
		ps.ResyncDiff = diff.ResyncResult{}
		ps.DiffEntries = diff.CompareReader(hc.Buf, int64(leftLen), target, int64(rightLen), 1000)
		ps.DiffStats = diff.ComputeStatsReader(hc.Buf, int64(leftLen), target, int64(rightLen))
	}
	ps.StructDiff = diff.CompareStructures(hc.Buf, int64(leftLen), target, int64(rightLen))
	ps.diffLeftBuf = hc.Buf
	ps.diffLeftRev = hc.Buf.GetRevision()
	ps.diffRightBuf = target
	ps.diffRightRev = target.GetRevision()
	if ps.StructDiff.Fallback && ps.StructDiffView {
		ps.StructDiffView = false
	}
	if ps.StructDiffView {
		if len(ps.StructDiff.Entries) > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = -1
		}
	} else if ps.ResyncDiffMode {
		if len(ps.ResyncDiff.Entries) > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = -1
		}
	} else {
		if len(ps.DiffEntries) > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = -1
		}
	}
}

// NavigateDiffEntry jumps to the next (delta=+1) or previous (delta=-1) diff entry (F7 / Shift+F7).
func (ps *PanelsState) NavigateDiffEntry(hc *HexCanvas, delta int) string {
	if hc == nil || hc.Buf == nil {
		return "활성 버퍼가 없습니다."
	}
	if delta == 0 {
		delta = 1
	}
	if ps.StructDiffView && len(ps.StructDiff.Entries) > 0 {
		n := len(ps.StructDiff.Entries)
		if ps.selectedDiff < 0 || ps.selectedDiff >= n {
			if delta > 0 {
				ps.selectedDiff = 0
			} else {
				ps.selectedDiff = n - 1
			}
		} else {
			ps.selectedDiff = (ps.selectedDiff + delta + n) % n
		}
		se := ps.StructDiff.Entries[ps.selectedDiff]
		lOff, lLen := int(se.LeftOffset), int(se.LeftLength)
		rOff, rLen := int(se.RightOffset), int(se.RightLength)
		if lOff >= 0 {
			if lLen <= 0 {
				lLen = 1
			}
			hc.SetHighlight(lOff, lLen, 0xFFE5A93C, hc.VisRows())
		}
		if ps.Hooks.JumpStructDiff != nil {
			ps.Hooks.JumpStructDiff(ps.diffTargetIdx, lOff, lLen, rOff, rLen)
		}
		return fmt.Sprintf("구조 차이 [%d/%d] %s (%s)", ps.selectedDiff+1, n, se.Path, se.Kind)
	}
	if ps.ResyncDiffMode {
		if len(ps.ResyncDiff.Entries) == 0 {
			return "이동할 재동기화 Diff 항목이 없습니다 (먼저 Diff 탭에서 비교를 실행하세요)."
		}
		n := len(ps.ResyncDiff.Entries)
		if ps.selectedDiff < 0 || ps.selectedDiff >= n {
			if delta > 0 {
				ps.selectedDiff = 0
			} else {
				ps.selectedDiff = n - 1
			}
		} else {
			ps.selectedDiff = (ps.selectedDiff + delta + n) % n
		}
		re := ps.ResyncDiff.Entries[ps.selectedDiff]
		lLen := re.LeftLength
		if lLen <= 0 {
			lLen = 1
		}
		hc.SelectRange(re.LeftOffset, lLen, hc.VisRows())
		if ps.Hooks.JumpStructDiff != nil {
			rLen := re.RightLength
			if rLen <= 0 {
				rLen = 1
			}
			ps.Hooks.JumpStructDiff(ps.diffTargetIdx, re.LeftOffset, lLen, re.RightOffset, rLen)
		}
		return fmt.Sprintf("재동기화 차이 [%d/%d] L:0x%08X(%dB) ↔ R:0x%08X(%dB) [%s]", ps.selectedDiff+1, n, re.LeftOffset, re.LeftLength, re.RightOffset, re.RightLength, re.Kind)
	}
	if len(ps.DiffEntries) == 0 {
		return "이동할 Diff 항목이 없습니다 (먼저 Diff 탭에서 비교를 실행하세요)."
	}
	n := len(ps.DiffEntries)
	if ps.selectedDiff < 0 || ps.selectedDiff >= n {
		if delta > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = n - 1
		}
	} else {
		ps.selectedDiff = (ps.selectedDiff + delta + n) % n
	}
	d := ps.DiffEntries[ps.selectedDiff]
	hc.SelectRange(d.Offset, d.Length, hc.VisRows())
	if ps.Hooks.JumpStructDiff != nil {
		ps.Hooks.JumpStructDiff(ps.diffTargetIdx, d.Offset, d.Length, d.Offset, d.Length)
	}
	return fmt.Sprintf("바이트 차이 [%d/%d] 0x%08X (%d B, %s)", ps.selectedDiff+1, n, d.Offset, d.Length, d.Kind)
}

// MergeSelectedDiffHunk copies the currently selected byte diff hunk between left and right buffers as a single Undo transaction.
func (ps *PanelsState) MergeSelectedDiffHunk(hc *HexCanvas, target *buffer.BinaryBuffer, rightToLeft bool) string {
	if hc == nil || hc.Buf == nil || target == nil {
		return "병합할 대상 버퍼가 없습니다."
	}
	const maxHunkMergeBytes = 4 * 1024 * 1024
	if ps.ResyncDiffMode {
		if ps.selectedDiff < 0 || ps.selectedDiff >= len(ps.ResyncDiff.Entries) {
			return "먼저 병합할 재동기화 차이 항목을 선택하세요."
		}
		re := ps.ResyncDiff.Entries[ps.selectedDiff]
		if re.LeftLength > maxHunkMergeBytes || re.RightLength > maxHunkMergeBytes {
			return "헝크 병합 크기 제한 초과 (최대 4 MiB)"
		}
		if rightToLeft {
			if hc.Buf.ReadOnly {
				return "현재 탭이 읽기 전용이라 우→좌 병합을 적용할 수 없습니다."
			}
			switch re.Kind {
			case "INSERTED":
				if hc.Buf.SourceKind == "RAM" {
					return "RAM 스냅샷에는 길이가 변하는 삽입 병합을 적용할 수 없습니다."
				}
				payload := target.GetSlice(re.RightOffset, re.RightLength)
				if len(payload) != re.RightLength || !hc.Buf.InsertBytes(re.LeftOffset, payload, fmt.Sprintf("Resync 병합(삽입) 0x%X (%dB)", re.LeftOffset, re.RightLength)) {
					return "우→좌 삽입 병합 실패"
				}
			case "DELETED":
				if hc.Buf.SourceKind == "RAM" {
					return "RAM 스냅샷에는 길이가 변하는 삭제 병합을 적용할 수 없습니다."
				}
				if !hc.Buf.DeleteRange(re.LeftOffset, re.LeftLength, fmt.Sprintf("Resync 병합(삭제) 0x%X (%dB)", re.LeftOffset, re.LeftLength)) {
					return "우→좌 삭제 병합 실패"
				}
			case "MODIFIED":
				if re.LeftLength != re.RightLength {
					return "길이가 다른 MODIFIED 블록은 1:1 인플레이스 병합 대상이 아닙니다."
				}
				payload := target.GetSlice(re.RightOffset, re.RightLength)
				if len(payload) != re.RightLength || !hc.Buf.WriteBytes(re.LeftOffset, payload, fmt.Sprintf("Resync 병합(수정) 0x%X (%dB)", re.LeftOffset, re.RightLength)) {
					return "우→좌 수정 병합 실패"
				}
			}
			ps.runDiffComparison(hc, target)
			ps.Sync(hc)
			return fmt.Sprintf("우→좌 재동기화 병합 완료 (%s, L:0x%08X) — Ctrl+Z로 되돌릴 수 있습니다.", re.Kind, re.LeftOffset)
		}
		if target.ReadOnly {
			return "대상 탭이 읽기 전용이라 좌→우 병합을 적용할 수 없습니다."
		}
		switch re.Kind {
		case "DELETED":
			if target.SourceKind == "RAM" {
				return "RAM 스냅샷에는 길이가 변하는 삽입 병합을 적용할 수 없습니다."
			}
			payload := hc.Buf.GetSlice(re.LeftOffset, re.LeftLength)
			if len(payload) != re.LeftLength || !target.InsertBytes(re.RightOffset, payload, fmt.Sprintf("Resync 병합(좌→우 삽입) 0x%X (%dB)", re.RightOffset, re.LeftLength)) {
				return "좌→우 삽입 병합 실패"
			}
		case "INSERTED":
			if target.SourceKind == "RAM" {
				return "RAM 스냅샷에는 길이가 변하는 삭제 병합을 적용할 수 없습니다."
			}
			if !target.DeleteRange(re.RightOffset, re.RightLength, fmt.Sprintf("Resync 병합(좌→우 삭제) 0x%X (%dB)", re.RightOffset, re.RightLength)) {
				return "좌→우 삭제 병합 실패"
			}
		case "MODIFIED":
			if re.LeftLength != re.RightLength {
				return "길이가 다른 MODIFIED 블록은 1:1 인플레이스 병합 대상이 아닙니다."
			}
			payload := hc.Buf.GetSlice(re.LeftOffset, re.LeftLength)
			if len(payload) != re.LeftLength || !target.WriteBytes(re.RightOffset, payload, fmt.Sprintf("Resync 병합(좌→우 수정) 0x%X (%dB)", re.RightOffset, re.LeftLength)) {
				return "좌→우 수정 병합 실패"
			}
		}
		ps.runDiffComparison(hc, target)
		return fmt.Sprintf("좌→우 재동기화 병합 완료 (%s, R:0x%08X) — 대상 탭에서 Ctrl+Z로 되돌릴 수 있습니다.", re.Kind, re.RightOffset)
	}

	if ps.selectedDiff < 0 || ps.selectedDiff >= len(ps.DiffEntries) {
		return "먼저 병합할 바이트 차이 항목을 선택하세요."
	}
	d := ps.DiffEntries[ps.selectedDiff]
	if d.Kind != "MODIFIED" {
		return "동일 길이 수정 블록(MODIFIED)만 안전하게 인플레이스 병합할 수 있습니다."
	}
	if d.Length <= 0 || d.Length > maxHunkMergeBytes {
		return fmt.Sprintf("헝크 병합 크기 제한 초과: %d B (최대 4 MiB)", d.Length)
	}
	if d.Offset < 0 || d.Offset+d.Length > hc.Buf.Len() || d.Offset+d.Length > target.Len() {
		return "헝크 범위가 버퍼 크기를 벗어납니다. 비교를 다시 실행하세요."
	}
	if rightToLeft {
		if hc.Buf.ReadOnly {
			return "현재 탭이 읽기 전용이라 우→좌 병합을 적용할 수 없습니다."
		}
		payload := target.GetSlice(d.Offset, d.Length)
		if len(payload) != d.Length {
			return "대상 버퍼 읽기 실패"
		}
		if !hc.Buf.WriteBytes(d.Offset, payload, fmt.Sprintf("Diff 병합(우→좌) 0x%X (%dB)", d.Offset, d.Length)) {
			return "우→좌 병합 적용 실패"
		}
		ps.runDiffComparison(hc, target)
		ps.Sync(hc)
		return fmt.Sprintf("우→좌 병합 완료: 0x%08X (%d B) — Ctrl+Z로 되돌릴 수 있습니다.", d.Offset, d.Length)
	}
	if target.ReadOnly {
		return "대상 탭이 읽기 전용이라 좌→우 병합을 적용할 수 없습니다."
	}
	payload := hc.Buf.GetSlice(d.Offset, d.Length)
	if len(payload) != d.Length {
		return "현재 버퍼 읽기 실패"
	}
	if !target.WriteBytes(d.Offset, payload, fmt.Sprintf("Diff 병합(좌→우) 0x%X (%dB)", d.Offset, d.Length)) {
		return "좌→우 병합 적용 실패"
	}
	ps.runDiffComparison(hc, target)
	return fmt.Sprintf("좌→우 병합 완료: 0x%08X (%d B) — 대상 탭에서 Ctrl+Z로 되돌릴 수 있습니다.", d.Offset, d.Length)
}

func (ps *PanelsState) layoutDiffTabInner(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	p := InstrumentColors
	if len(allBuffers) > 0 && (ps.diffTargetIdx < 0 || ps.diffTargetIdx >= len(allBuffers)) {
		ps.diffTargetIdx = 0
	}
	// If multiple tabs are open and no comparison has run yet, default the target away from the active buffer.
	if len(allBuffers) > 1 && hc != nil && hc.Buf != nil && ps.diffRightBuf == nil && allBuffers[ps.diffTargetIdx] == hc.Buf {
		for idx, b := range allBuffers {
			if b != hc.Buf {
				ps.diffTargetIdx = idx
				break
			}
		}
	}
	if ps.btnNextTarget.Clicked(gtx) && len(allBuffers) > 0 {
		next := (ps.diffTargetIdx + 1) % len(allBuffers)
		if len(allBuffers) > 1 && hc != nil && hc.Buf != nil && allBuffers[next] == hc.Buf {
			next = (next + 1) % len(allBuffers)
		}
		ps.diffTargetIdx = next
	}
	if ps.btnDiffModeByte.Clicked(gtx) {
		ps.StructDiffView = false
		if ps.ResyncDiffMode {
			if len(ps.ResyncDiff.Entries) > 0 {
				ps.selectedDiff = 0
			} else {
				ps.selectedDiff = -1
			}
		} else if len(ps.DiffEntries) > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = -1
		}
	}
	if ps.btnDiffModeStruct.Clicked(gtx) {
		ps.StructDiffView = true
		if len(ps.StructDiff.Entries) > 0 {
			ps.selectedDiff = 0
		} else {
			ps.selectedDiff = -1
		}
	}
	if ps.btnToggleResync.Clicked(gtx) {
		ps.ResyncDiffMode = !ps.ResyncDiffMode
		ps.StructDiffView = false
		ps.diffNoticeMsg = ""
		if hc != nil && hc.Buf != nil && len(allBuffers) > 0 {
			if ps.diffTargetIdx >= len(allBuffers) {
				ps.diffTargetIdx = 0
			}
			ps.runDiffComparison(hc, allBuffers[ps.diffTargetIdx])
		}
	}
	if ps.btnRunDiff.Clicked(gtx) && hc != nil && hc.Buf != nil && len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		ps.diffNoticeMsg = ""
		ps.runDiffComparison(hc, allBuffers[ps.diffTargetIdx])
	}
	if ps.btnDiffPrev.Clicked(gtx) && hc != nil {
		msg := ps.NavigateDiffEntry(hc, -1)
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}
	if ps.btnDiffNext.Clicked(gtx) && hc != nil {
		msg := ps.NavigateDiffEntry(hc, 1)
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}
	if ps.btnMergeR2L.Clicked(gtx) && hc != nil && len(allBuffers) > 0 && ps.diffTargetIdx >= 0 && ps.diffTargetIdx < len(allBuffers) {
		msg := ps.MergeSelectedDiffHunk(hc, allBuffers[ps.diffTargetIdx], true)
		ps.diffNoticeMsg = " | " + msg
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}
	if ps.btnMergeL2R.Clicked(gtx) && hc != nil && len(allBuffers) > 0 && ps.diffTargetIdx >= 0 && ps.diffTargetIdx < len(allBuffers) {
		msg := ps.MergeSelectedDiffHunk(hc, allBuffers[ps.diffTargetIdx], false)
		ps.diffNoticeMsg = " | " + msg
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(msg)
		}
	}
	if ps.btnToggleSplitDiff.Clicked(gtx) && onToggleSplitDiff != nil && len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		onToggleSplitDiff(ps.diffTargetIdx)
	}

	diffFresh := hc != nil && hc.Buf != nil && len(allBuffers) > 0 &&
		ps.diffTargetIdx >= 0 && ps.diffTargetIdx < len(allBuffers) &&
		ps.diffLeftBuf == hc.Buf && ps.diffLeftRev == hc.Buf.GetRevision() &&
		ps.diffRightBuf == allBuffers[ps.diffTargetIdx] && ps.diffRightRev == allBuffers[ps.diffTargetIdx].GetRevision()
	if !diffFresh && (len(ps.DiffEntries) > 0 || len(ps.ResyncDiff.Entries) > 0 || len(ps.StructDiff.Entries) > 0 || ps.DiffStats.LeftSize > 0 || ps.DiffStats.RightSize > 0) {
		ps.DiffEntries = nil
		ps.ResyncDiff = diff.ResyncResult{}
		ps.DiffStats = diff.DiffStats{}
		ps.StructDiff = diff.StructDiffResult{}
		ps.selectedDiff = -1
	}

	ps.diffClicks.BeginFrame()
	if ps.ResyncDiffMode {
		if i, ok := ps.diffClicks.Clicked(gtx, len(ps.ResyncDiff.Entries)); ok && hc != nil {
			ps.selectedDiff = i
			re := ps.ResyncDiff.Entries[i]
			lLen := re.LeftLength
			if lLen <= 0 {
				lLen = 1
			}
			hc.SelectRange(re.LeftOffset, lLen, hc.VisRows())
			if ps.Hooks.JumpStructDiff != nil {
				rLen := re.RightLength
				if rLen <= 0 {
					rLen = 1
				}
				ps.Hooks.JumpStructDiff(ps.diffTargetIdx, re.LeftOffset, lLen, re.RightOffset, rLen)
			}
		}
	} else {
		if i, ok := ps.diffClicks.Clicked(gtx, len(ps.DiffEntries)); ok && hc != nil {
			ps.selectedDiff = i
			d := ps.DiffEntries[i]
			hc.SelectRange(d.Offset, d.Length, hc.VisRows())
			if ps.Hooks.JumpStructDiff != nil {
				ps.Hooks.JumpStructDiff(ps.diffTargetIdx, d.Offset, d.Length, d.Offset, d.Length)
			}
		}
	}
	ps.structDiffClicks.BeginFrame()
	if i, ok := ps.structDiffClicks.Clicked(gtx, len(ps.StructDiff.Entries)); ok && hc != nil {
		ps.selectedDiff = i
		se := ps.StructDiff.Entries[i]
		lOff, lLen := int(se.LeftOffset), int(se.LeftLength)
		rOff, rLen := int(se.RightOffset), int(se.RightLength)
		if lOff >= 0 {
			if lLen <= 0 {
				lLen = 1
			}
			hc.SetHighlight(lOff, lLen, 0xFFE5A93C, hc.VisRows())
		}
		if ps.Hooks.JumpStructDiff != nil {
			ps.Hooks.JumpStructDiff(ps.diffTargetIdx, lOff, lLen, rOff, rLen)
		}
	}

	targetName := "열린 탭 없음"
	if len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		dispName := truncateBookmarkLabel(allBuffers[ps.diffTargetIdx].DisplayName(), 22)
		targetName = fmt.Sprintf("대상 [%d]: %s (%d B)", ps.diffTargetIdx+1, dispName, allBuffers[ps.diffTargetIdx].Len())
	}

	structTabLbl := "구조 Diff"
	if ps.StructDiff.Supported {
		structTabLbl = fmt.Sprintf("구조 Diff (%s: %d건)", ps.StructDiff.Format, len(ps.StructDiff.Entries))
	}
	byteDiffCount := len(ps.DiffEntries)
	canMerge := false
	if ps.ResyncDiffMode {
		byteDiffCount = len(ps.ResyncDiff.Entries)
		if !ps.StructDiffView && diffFresh && ps.selectedDiff >= 0 && ps.selectedDiff < len(ps.ResyncDiff.Entries) {
			re := ps.ResyncDiff.Entries[ps.selectedDiff]
			canMerge = re.Kind == "INSERTED" || re.Kind == "DELETED" || (re.Kind == "MODIFIED" && re.LeftLength == re.RightLength)
		}
	} else {
		canMerge = !ps.StructDiffView && diffFresh && ps.selectedDiff >= 0 && ps.selectedDiff < len(ps.DiffEntries) && ps.DiffEntries[ps.selectedDiff].Kind == "MODIFIED"
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Row 1: Target selector, Compare, F7 Navigation, Split Diff, and Hunk Merge
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnNextTarget, targetName, false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnRunDiff, "비교 실행", true, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnDiffPrev, "◀", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnDiffNext, "F7 ▶", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								lbl := "분할 비교"
								if splitDiffActive {
									lbl = "분할 종료"
								}
								return DrawInstrumentButton(gtx, th, &ps.btnToggleSplitDiff, lbl, false, splitDiffActive)
							}),
							layout.Rigid(func(gtx C) D {
								if !canMerge {
									return D{}
								}
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D {
										return DrawInstrumentButton(gtx, th, &ps.btnMergeR2L, "우→좌 병합", false, false)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
									layout.Rigid(func(gtx C) D {
										return DrawInstrumentButton(gtx, th, &ps.btnMergeL2R, "좌→우 병합", false, false)
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					// Row 2: Diff Mode pills + full-width similarity & structure telemetry (fits cleanly at 1100px)
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnDiffModeByte, fmt.Sprintf("바이트 (%d)", byteDiffCount), false, !ps.StructDiffView)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								rLbl := "재동기화:OFF"
								if ps.ResyncDiffMode {
									rLbl = "재동기화:ON"
								}
								return DrawInstrumentButton(gtx, th, &ps.btnToggleResync, rLbl, false, ps.ResyncDiffMode)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnDiffModeStruct, structTabLbl, false, ps.StructDiffView)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								msg := ""
								if diffFresh {
									modeTag := ""
									if ps.ResyncDiffMode {
										modeTag = "[Resync] "
									}
									statsStr := fmt.Sprintf("%s유사도 %.1f%% (일치 %dB · 차이 %dB)", modeTag, ps.DiffStats.SimilarityPct, ps.DiffStats.MatchingBytes, ps.DiffStats.DifferentBytes)
									if ps.ResyncDiffMode && ps.ResyncDiff.TruncatedNote != "" {
										msg = statsStr + " | " + ps.ResyncDiff.TruncatedNote + ps.diffNoticeMsg
									} else if ps.StructDiff.Fallback && ps.StructDiff.FallbackNote != "" {
										msg = statsStr + " | " + ps.StructDiff.FallbackNote
									} else if ps.StructDiff.Supported && len(ps.StructDiff.Entries) == 0 && byteDiffCount > 0 {
										msg = fmt.Sprintf("%s | %s 구조 차이 0건 (패딩 %d건)%s", statsStr, ps.StructDiff.Format, byteDiffCount, ps.diffNoticeMsg)
									} else if ps.StructDiff.Partial {
										msg = fmt.Sprintf("%s | %s 부분 구조 (%d건)%s", statsStr, ps.StructDiff.Format, len(ps.StructDiff.Entries), ps.diffNoticeMsg)
									} else {
										msg = fmt.Sprintf("%s%s", statsStr, ps.diffNoticeMsg)
									}
								} else {
									msg = "비교 실행 버튼을 눌러 바이트·구조 차이와 유사도를 계산하세요 (F7/Shift+F7 탐색)."
								}
								return DrawLabel(gtx, th, msg, unit.Sp(10.5), p.SignalAmber, true)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			if ps.StructDiffView {
				if ps.StructDiff.Fallback {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, ps.StructDiff.FallbackNote, unit.Sp(11), p.TextSilver, false)
					})
				}
				if len(ps.StructDiff.Entries) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, "구조적 차이가 없습니다 (비교 실행을 누르거나 바이트 Diff에서 원시 패딩 차이를 확인하세요).", unit.Sp(11), p.TextMuted, false)
					})
				}
				return ps.structDiffList.Layout(gtx, len(ps.StructDiff.Entries), func(gtx C, i int) D {
					se := ps.StructDiff.Entries[i]
					clk := ps.structDiffClicks.Get(i)
					return clk.Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						rowH := gtx.Dp(unit.Dp(24))
						w := gtx.Constraints.Max.X
						bg := p.BilletPanel
						if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						if ps.selectedDiff == i {
							bg = ARGB(0xFF2B2418)
						} else if clk.Hovered() {
							bg = ARGB(0xFF243040)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)

						kindCol := p.SignalAmber
						switch se.Kind {
						case diff.ChangeAdded:
							kindCol = p.StatusOK
						case diff.ChangeRemoved:
							kindCol = p.AlertRust
						case diff.ChangeMoved:
							kindCol = p.DiagTeal
						}
						offInfo := fmt.Sprintf("L:0x%X(%dB) R:0x%X(%dB)", max(0, int(se.LeftOffset)), se.LeftLength, max(0, int(se.RightOffset)), se.RightLength)
						if se.LeftOffset < 0 {
							offInfo = fmt.Sprintf("L:-  R:0x%X(%dB)", se.RightOffset, se.RightLength)
						} else if se.RightOffset < 0 {
							offInfo = fmt.Sprintf("L:0x%X(%dB)  R:-", se.LeftOffset, se.LeftLength)
						}

						layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(78))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(78))
									return DrawLabel(gtx, th, string(se.Kind), unit.Sp(10.5), kindCol, true)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(245))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(245))
									return DrawMonoLabel(gtx, th, se.Path, unit.Sp(10.5), p.TextAlabaster, true)
								}),
								layout.Flexed(1, func(gtx C) D {
									return DrawMonoLabel(gtx, th, fmt.Sprintf("%s  ->  %s", se.LeftValue, se.RightValue), unit.Sp(10.5), p.DiagTeal, false)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(195))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(195))
									return DrawMonoLabel(gtx, th, offInfo, unit.Sp(10), p.TextMuted, false)
								}),
							)
						})
						return D{Size: image.Pt(w, rowH)}
					})
				})
			}

			if ps.ResyncDiffMode {
				return ps.diffList.Layout(gtx, len(ps.ResyncDiff.Entries), func(gtx C, i int) D {
					re := ps.ResyncDiff.Entries[i]
					clk := ps.diffClicks.Get(i)
					return clk.Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						rowH := gtx.Dp(unit.Dp(23))
						w := gtx.Constraints.Max.X
						bg := p.BilletPanel
						if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						if ps.selectedDiff == i {
							bg = ARGB(0xFF2B2418)
						} else if clk.Hovered() {
							bg = ARGB(0xFF282226)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)

						kindCol := p.SignalAmber
						switch re.Kind {
						case "INSERTED":
							kindCol = p.StatusOK
						case "DELETED":
							kindCol = p.AlertRust
						}
						layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(74))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(74))
									return DrawMonoLabel(gtx, th, re.Kind, unit.Sp(10.5), kindCol, true)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(195))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(195))
									return DrawMonoLabel(gtx, th, fmt.Sprintf("L:0x%X(%dB) ↔ R:0x%X(%dB)", re.LeftOffset, re.LeftLength, re.RightOffset, re.RightLength), unit.Sp(10), p.TextSilver, false)
								}),
								layout.Flexed(0.5, func(gtx C) D {
									return DrawMonoLabel(gtx, th, "현재: "+re.LeftHex, unit.Sp(10.5), p.TextAlabaster, false)
								}),
								layout.Flexed(0.5, func(gtx C) D {
									return DrawMonoLabel(gtx, th, "대상: "+re.RightHex, unit.Sp(10.5), p.DiagTeal, false)
								}),
							)
						})
						return D{Size: image.Pt(w, rowH)}
					})
				})
			}

			return ps.diffList.Layout(gtx, len(ps.DiffEntries), func(gtx C, i int) D {
				d := ps.DiffEntries[i]
				structPath := ""
				if ps.StructDiff.Supported {
					structPath = diff.FindPathAtOffset(ps.StructDiff.LeftNodes, int64(d.Offset))
				}
				clk := ps.diffClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.selectedDiff == i {
						bg = ARGB(0xFF2B2418)
					} else if clk.Hovered() {
						bg = ARGB(0xFF282226)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(90))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(90))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", d.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(52))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(52))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", d.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								if structPath == "" {
									return D{}
								}
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(185))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(185))
								return DrawMonoLabel(gtx, th, "["+structPath+"]", unit.Sp(10), p.StatusOK, false)
							}),
							layout.Flexed(0.5, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "현재: "+d.LeftHex, unit.Sp(10.5), p.TextAlabaster, false)
							}),
							layout.Flexed(0.5, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "대상: "+d.RightHex, unit.Sp(10.5), p.DiagTeal, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}
