package ui

import (
	"fmt"
	"image"
	"strings"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
)

// ChecksumModalState manages the interactive Checksum Inspection & Repair modal.
// Auto-apply is strictly OFF by default; users explicitly select items and review
// offset + old->new previews before applying a single atomic Undo transaction.
type ChecksumModalState struct {
	Visible        bool
	targetCanvas   *HexCanvas
	targetBuf      *buffer.BinaryBuffer
	targetRev      uint64
	Report         checksum.Report
	Selected       []bool
	AppliedPaths   map[string]bool
	appliedByBuf   map[*buffer.BinaryBuffer]map[string]bool
	StatusMsg      string
	list           widget.List
	backdropTag    int
	rowToggleBtns  []widget.Clickable
	rowJumpBtns    []widget.Clickable
	btnRescan      widget.Clickable
	btnSelectBad   widget.Clickable
	btnClearSel    widget.Clickable
	btnApplyRepair widget.Clickable
	btnClose       widget.Clickable
}

// IsPathApplied reports whether path was repaired via the checksum modal for buf.
func (cm *ChecksumModalState) IsPathApplied(buf *buffer.BinaryBuffer, path string) bool {
	if buf == nil || cm.appliedByBuf == nil {
		return false
	}
	return cm.appliedByBuf[buf][path]
}

// ClearAppliedForBuf clears recorded applied checksum paths for buf (e.g. on Undo/Redo or tab close).
func (cm *ChecksumModalState) ClearAppliedForBuf(buf *buffer.BinaryBuffer) {
	if buf == nil {
		return
	}
	if cm.appliedByBuf != nil {
		delete(cm.appliedByBuf, buf)
	}
	if cm.targetBuf == buf {
		cm.AppliedPaths = nil
	}
}

func (cm *ChecksumModalState) ensureRowClickables(n int) {
	if len(cm.rowToggleBtns) < n {
		cm.rowToggleBtns = append(cm.rowToggleBtns, make([]widget.Clickable, n-len(cm.rowToggleBtns))...)
	}
	if len(cm.rowJumpBtns) < n {
		cm.rowJumpBtns = append(cm.rowJumpBtns, make([]widget.Clickable, n-len(cm.rowJumpBtns))...)
	}
}

func (ws *WorkstationApp) openChecksumModal() {
	ws.openChecksumModalFor(ws.ActiveCanvas())
}

func (ws *WorkstationApp) openChecksumModalFor(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		ws.StatusBanner = "체크섬을 검사할 열린 파일이 없습니다."
		return
	}
	ws.ChecksumModal.list.Axis = layout.Vertical
	ws.ChecksumModal.Visible = true
	ws.ChecksumModal.targetCanvas = hc
	ws.rescanChecksumModal(hc)
}

func (ws *WorkstationApp) rescanChecksumModal(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	// Take an immutable snapshot of ZIP Deflate safety limits at inspection start
	opts := ws.Settings.ChecksumOptionsSnapshot()
	rep := checksum.InspectWithOptions(hc.Buf, int64(hc.Buf.Len()), opts)

	// Append dynamic template-declared checksum entries (JSON / .hexpat) if a custom template is loaded
	if ws.Panels != nil {
		tplEntries := ws.Panels.EvaluateCustomTemplateChecksums(hc.Buf)
		if len(tplEntries) > 0 {
			rep.Entries = append(rep.Entries, tplEntries...)
			if rep.Format == "UNKNOWN" || rep.Format == "" {
				rep.Format = "TEMPLATE (" + ws.Panels.CustomTemplateName + ")"
				rep.Warnings = nil
			} else {
				rep.Format = rep.Format + " + TEMPLATE"
			}
		}
	}

	ws.ChecksumModal.targetBuf = hc.Buf
	ws.ChecksumModal.targetRev = hc.Buf.GetRevision()
	ws.ChecksumModal.Report = rep
	ws.ChecksumModal.Selected = make([]bool, len(rep.Entries)) // All unchecked by default (no auto-apply)
	ws.ChecksumModal.ensureRowClickables(len(rep.Entries))
	if ws.ChecksumModal.appliedByBuf != nil {
		ws.ChecksumModal.AppliedPaths = ws.ChecksumModal.appliedByBuf[hc.Buf]
	} else {
		ws.ChecksumModal.AppliedPaths = nil
	}

	okCnt, badCnt, errCnt := 0, 0, 0
	for _, e := range rep.Entries {
		switch e.Status {
		case checksum.StatusOK:
			okCnt++
		case checksum.StatusMismatch:
			badCnt++
		default:
			errCnt++
		}
	}
	if len(rep.Entries) == 0 && len(rep.Warnings) > 0 {
		ws.ChecksumModal.StatusMsg = rep.Warnings[0]
	} else {
		limitInfo := ""
		if strings.HasPrefix(rep.Format, "ZIP") {
			limitInfo = fmt.Sprintf("  |  ZIP 한도: %d MiB / %d:1", rep.AppliedOptions.ZIPMaxDecompBytes/(1024*1024), rep.AppliedOptions.ZIPMaxCompRatio)
		}
		ws.ChecksumModal.StatusMsg = fmt.Sprintf(
			"포맷: %s  |  정상 %d건 · 수정 필요 %d건 · 미지원/오류 %d건%s",
			rep.Format, okCnt, badCnt, errCnt, limitInfo,
		)
	}
}

func (ws *WorkstationApp) layoutChecksumModal(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	cm := &ws.ChecksumModal
	if cm.targetCanvas != nil && cm.targetCanvas.Buf == cm.targetBuf {
		hc = cm.targetCanvas
	}

	if cm.btnClose.Clicked(gtx) {
		cm.Visible = false
		ws.focusCanvas(gtx, hc)
		return D{Size: gtx.Constraints.Max}
	}
	if cm.btnRescan.Clicked(gtx) && hc != nil {
		ws.rescanChecksumModal(hc)
	}
	if cm.btnSelectBad.Clicked(gtx) {
		for i, e := range cm.Report.Entries {
			if i < len(cm.Selected) && e.CanRepair && e.Status == checksum.StatusMismatch {
				cm.Selected[i] = true
			}
		}
	}
	if cm.btnClearSel.Clicked(gtx) {
		for i := range cm.Selected {
			cm.Selected[i] = false
		}
	}

	// Handle per-row selection toggle and offset jump
	rowCount := len(cm.Report.Entries)
	cm.ensureRowClickables(rowCount)
	for i := 0; i < rowCount; i++ {
		if cm.rowToggleBtns[i].Clicked(gtx) {
			e := cm.Report.Entries[i]
			if e.CanRepair && e.Status == checksum.StatusMismatch && i < len(cm.Selected) {
				cm.Selected[i] = !cm.Selected[i]
			}
		}
		if cm.rowJumpBtns[i].Clicked(gtx) && hc != nil && hc.Buf == cm.targetBuf {
			e := cm.Report.Entries[i]
			// Highlight calculation target range in LogicBlue and select checksum field in SignalAmber
			if e.RangeLength > 0 && e.RangeOffset >= 0 {
				hc.SetHighlight(int(e.RangeOffset), int(e.RangeLength), 0xFF4A90E2, hc.VisRows())
			}
			l := e.FieldLength
			if l <= 0 {
				l = 4
			}
			if e.FieldOffset >= 0 {
				hc.SelectRange(int(e.FieldOffset), l, hc.VisRows())
				cm.StatusMsg = fmt.Sprintf("오프셋 0x%X (%s)로 이동했습니다 — 닫기(Esc) 후 캔버스에서 확인하세요.", e.FieldOffset, e.Path)
			}
		}
	}

	// Build preview of selected repairs (including multi-field targets for ZIP LFH/CD/DD)
	var previewParts []string
	selectedCount := 0
	for i, e := range cm.Report.Entries {
		if i < len(cm.Selected) && cm.Selected[i] && e.CanRepair && e.Status == checksum.StatusMismatch {
			selectedCount++
			if len(previewParts) < 3 {
				if len(e.Targets) > 0 {
					var tStrs []string
					for _, t := range e.Targets {
						tStrs = append(tStrs, fmt.Sprintf("%s@0x%X", t.Label, t.Offset))
					}
					previewParts = append(previewParts, fmt.Sprintf("%s[%s](%s->%s)", e.Path, strings.Join(tStrs, "+"), e.CurrentHex, e.ExpectedHex))
				} else {
					previewParts = append(previewParts, fmt.Sprintf("0x%X(%s -> %s)", e.FieldOffset, e.CurrentHex, e.ExpectedHex))
				}
			}
		}
	}
	if selectedCount > 3 {
		previewParts = append(previewParts, fmt.Sprintf("외 %d건", selectedCount-3))
	}

	if cm.btnApplyRepair.Clicked(gtx) {
		if selectedCount == 0 {
			cm.StatusMsg = "먼저 복구할 항목을 선택하세요 ([수정 필요 항목 선택] 또는 행의 [ ] 버튼 클릭)."
		} else if hc == nil || hc.Buf == nil {
			cm.StatusMsg = "차단: 대상 버퍼가 닫혔습니다."
		} else if cm.targetBuf != hc.Buf || cm.targetRev != hc.Buf.GetRevision() {
			cm.StatusMsg = "차단: 검사 이후 활성 탭 또는 버퍼가 변경되었습니다. [다시 검사]를 먼저 실행하세요."
		} else if hc.Buf.ReadOnly {
			cm.StatusMsg = "차단: 읽기 전용 버퍼에는 체크섬 복구를 적용할 수 없습니다."
		} else {
			applied, err := checksum.ApplyRepairs(hc.Buf, cm.Report.Entries, cm.Selected)
			if err != nil {
				cm.StatusMsg = "체크섬 복구 실패: " + err.Error()
			} else {
				if cm.appliedByBuf == nil {
					cm.appliedByBuf = make(map[*buffer.BinaryBuffer]map[string]bool)
				}
				if cm.appliedByBuf[hc.Buf] == nil {
					cm.appliedByBuf[hc.Buf] = make(map[string]bool)
				}
				for i, e := range cm.Report.Entries {
					if i < len(cm.Selected) && cm.Selected[i] && e.CanRepair && e.Status == checksum.StatusMismatch {
						cm.appliedByBuf[hc.Buf][e.Path] = true
					}
				}
				cm.AppliedPaths = cm.appliedByBuf[hc.Buf]
				ws.Panels.Sync(hc)
				ws.rescanChecksumModal(hc)
				ws.StatusBanner = fmt.Sprintf("체크섬 %d건 복구 완료 (단일 Undo 묶음 — Ctrl+Z로 되돌리기 가능, 자동 저장 안 함)", applied)
				cm.StatusMsg = ws.StatusBanner
			}
		}
	}

	// Absorb all pointer events (clicks, right-clicks, scroll) so nothing passes through to background.
	backdropSz := gtx.Constraints.Max
	if backdropSz.X > 0 && backdropSz.Y > 0 {
		bStack := clip.Rect{Max: backdropSz}.Push(gtx.Ops)
		event.Op(gtx.Ops, &cm.backdropTag)
		for {
			_, ok := gtx.Event(pointer.Filter{
				Target:  &cm.backdropTag,
				Kinds:   pointer.Press | pointer.Release | pointer.Drag | pointer.Scroll | pointer.Move,
				ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
				ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			})
			if !ok {
				break
			}
		}
		FillRect(gtx, backdropSz, ARGB(0xC20A0C10))
		bStack.Pop()
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(860))
		if maxW := gtx.Constraints.Max.X - 40; cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
		}
		cardH := gtx.Dp(unit.Dp(520))
		if maxH := gtx.Constraints.Max.Y - 40; cardH > maxH {
			cardH = maxH
		}
		if cardH < 0 {
			cardH = 0
		}
		gtx.Constraints.Min = image.Pt(cardW, cardH)
		gtx.Constraints.Max = image.Pt(cardW, cardH)
		rad := gtx.Dp(unit.Dp(10))

		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				FillCardRRect(gtx, image.Rectangle{Max: image.Pt(cardW, cardH)}, rad, p.BilletPanel, p.SignalAmber)
				return D{Size: image.Pt(cardW, cardH)}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(14), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// Header
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawLabel(gtx, th, "체크섬 검사 및 선택 복구 (Checksum Inspector & Repair)", unit.Sp(14.5), p.SignalAmber, true)
								}),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &cm.btnClose, "닫기 (Esc)", false, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, cm.StatusMsg, unit.Sp(11), p.TextAlabaster, false)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),

						// Action bar
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &cm.btnRescan, "다시 검사", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &cm.btnSelectBad, "수정 필요 항목 선택", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &cm.btnClearSel, "선택 해제", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
								layout.Flexed(1, func(gtx C) D {
									return DrawLabel(gtx, th, "자동 적용 비활성 · 단일 Undo 트랜잭션 적용 · 자동 저장 안 함", unit.Sp(10.5), p.TextMuted, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

						// Entries List
						layout.Flexed(1, func(gtx C) D {
							if rowCount == 0 {
								return layout.Center.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "표시할 체크섬 필드가 없습니다 (지원 포맷: PNG, PE/MZ, ZIP/ZIP64 및 커스텀 템플릿).", unit.Sp(11.5), p.TextMuted, false)
								})
							}
							return cm.list.Layout(gtx, rowCount, func(gtx C, i int) D {
								e := cm.Report.Entries[i]
								isSel := i < len(cm.Selected) && cm.Selected[i]
								rowH := gtx.Dp(unit.Dp(42))
								w := gtx.Constraints.Max.X
								bg := p.ChassisSlate
								if isSel {
									bg = ARGB(0xFF263448)
								} else if i%2 == 1 {
									bg = ARGB(0xFF171A1F)
								}
								FillRect(gtx, image.Pt(w, rowH), bg)
								FillBox(gtx, image.Rect(0, rowH-1, w, rowH), p.HairlineRule)

								stCol := p.StatusOK
								stLbl := "정상"
								switch e.Status {
								case checksum.StatusMismatch:
									stCol = p.SignalAmber
									stLbl = "수정 필요"
								case checksum.StatusUnsupported:
									stCol = p.TextSilver
									stLbl = "미지원"
								case checksum.StatusError:
									stCol = p.AlertRust
									stLbl = "오류"
								}

								layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										// Checkbox / Select button (only repairable mismatches are interactive)
										layout.Rigid(func(gtx C) D {
											canToggle := e.CanRepair && e.Status == checksum.StatusMismatch
											if canToggle {
												lbl := "[ ]"
												if isSel {
													lbl = "[v]"
												}
												return DrawInstrumentButton(gtx, th, &cm.rowToggleBtns[i], lbl, false, isSel)
											}
											badgeW := gtx.Dp(unit.Dp(34))
											badgeH := gtx.Dp(unit.Dp(24))
											gtx.Constraints.Min = image.Pt(badgeW, badgeH)
											gtx.Constraints.Max = image.Pt(badgeW, badgeH)
											badgeTxt := " - "
											badgeCol := p.TextMuted
											if e.Status == checksum.StatusOK {
												badgeTxt = "OK"
												badgeCol = p.StatusOK
											}
											return layout.Center.Layout(gtx, func(gtx C) D {
												return DrawMonoLabel(gtx, th, badgeTxt, unit.Sp(10.5), badgeCol, e.Status == checksum.StatusOK)
											})
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										// Path + Range + Reason
										layout.Flexed(1, func(gtx C) D {
											return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
												layout.Rigid(func(gtx C) D {
													hdr := fmt.Sprintf("%s  (%s)", e.Path, e.Algorithm)
													return DrawMonoLabel(gtx, th, hdr, unit.Sp(11), p.TextAlabaster, true)
												}),
												layout.Rigid(func(gtx C) D {
													sub := fmt.Sprintf("대상: 0x%X (+%d B) | %s", e.RangeOffset, e.RangeLength, e.Reason)
													if len(e.Targets) > 0 {
														var tList []string
														for _, t := range e.Targets {
															tList = append(tList, fmt.Sprintf("%s@0x%X", t.Label, t.Offset))
														}
														sub = fmt.Sprintf("변경 필드: %s | %s", strings.Join(tList, ", "), e.Reason)
													}
													return DrawLabel(gtx, th, sub, unit.Sp(10), p.TextSilver, false)
												}),
											)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										// Current -> Expected
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(185))
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(185))
											valTxt := fmt.Sprintf("%s -> %s", e.CurrentHex, e.ExpectedHex)
											return DrawMonoLabel(gtx, th, valTxt, unit.Sp(10.5), stCol, e.Status == checksum.StatusMismatch)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										// Status badge
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(64))
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(64))
											return DrawLabel(gtx, th, stLbl, unit.Sp(10.5), stCol, true)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										// Jump button
										layout.Rigid(func(gtx C) D {
											if e.FieldOffset < 0 {
												return DrawMonoLabel(gtx, th, "-", unit.Sp(10.5), p.TextMuted, false)
											}
											return cm.rowJumpBtns[i].Layout(gtx, func(gtx C) D {
												pointer.CursorPointer.Add(gtx.Ops)
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%X", e.FieldOffset), unit.Sp(10.5), p.DiagTeal, false)
											})
										}),
									)
								})
								return D{Size: image.Pt(w, rowH)}
							})
						}),

						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),

						// Preview + Apply footer
						layout.Rigid(func(gtx C) D {
							previewTxt := "적용 예정 변경 없음 — 복구할 항목의 [ ] 버튼을 눌러 선택하세요."
							if selectedCount > 0 {
								previewTxt = fmt.Sprintf("미리보기 (%d건): %s", selectedCount, strings.Join(previewParts, ", "))
							}
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									return DrawMonoLabel(gtx, th, previewTxt, unit.Sp(10.5), p.SignalAmber, selectedCount > 0)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
								layout.Rigid(func(gtx C) D {
									lbl := fmt.Sprintf("선택 항목 복구 적용 (%d건)", selectedCount)
									return DrawInstrumentButton(gtx, th, &cm.btnApplyRepair, lbl, selectedCount > 0, false)
								}),
							)
						}),
					)
				})
			}),
		)
	})
}
