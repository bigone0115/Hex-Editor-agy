package ui

import (
	"fmt"
	"image"
	"image/color"
	"path/filepath"

	"gioui.org/app"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/platform"
)

func (ws *WorkstationApp) isAnyModalOpen() bool {
	return ws.CommandPalette.Visible || ws.TemplateEditor.Visible || ws.SystemModal.Visible || ws.ChecksumModal.Visible || ws.showCloseConfirm || ws.showRAMConfirm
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
		if maxW := gtx.Constraints.Max.X - gtx.Dp(unit.Dp(40)); cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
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
								if st, ok := ws.recentFileMeta[fPath]; ok {
									if st.exists {
										metaStr = fmt.Sprintf("%d bytes", st.size)
									} else {
										metaStr = "파일 없음"
										metaCol = p.AlertRust
									}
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

func (ws *WorkstationApp) layoutModalBackdrop(gtx C, bg color.NRGBA) {
	maxSz := gtx.Constraints.Max
	FillRect(gtx, maxSz, bg)
	defer clip.Rect{Max: maxSz}.Push(gtx.Ops).Pop()
	event.Op(gtx.Ops, &ws.modalBackdropTag)
	for {
		_, ok := gtx.Event(pointer.Filter{
			Target:  &ws.modalBackdropTag,
			Kinds:   pointer.Press | pointer.Release | pointer.Drag | pointer.Scroll | pointer.Move,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
	}
}

func (ws *WorkstationApp) layoutRAMConfirmModal(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme

	if ws.btnRAMConfirmNo.Clicked(gtx) {
		ws.showRAMConfirm = false
		ws.pendingRAMBuf = nil
		ws.pendingRAMSpans = nil
		ws.StatusBanner = "RAM 패치 기록이 취소되었습니다."
		ws.focusCanvas(gtx, hc)
		return D{Size: gtx.Constraints.Max}
	}
	if ws.btnRAMConfirmOK.Clicked(gtx) {
		ws.showRAMConfirm = false
		targetBuf := ws.pendingRAMBuf
		targetRev := ws.pendingRAMRev
		targetPID := ws.pendingRAMPID
		targetAddr := ws.pendingRAMAddr
		spans := ws.pendingRAMSpans
		ws.pendingRAMBuf = nil
		ws.pendingRAMSpans = nil
		ws.focusCanvas(gtx, hc)

		if targetBuf == nil || targetBuf.IsClosed() || !ws.hasBuffer(targetBuf) {
			ws.StatusBanner = "RAM 쓰기 중단: 대상 RAM 탭이 닫혔습니다."
			return D{Size: gtx.Constraints.Max}
		}
		if targetBuf.SourceKind != "RAM" || targetBuf.SourcePID != targetPID || targetBuf.SourceAddr != targetAddr {
			ws.StatusBanner = "RAM 쓰기 중단: 대상 프로세스 정보가 변경되었습니다."
			return D{Size: gtx.Constraints.Max}
		}
		if targetBuf.GetRevision() != targetRev || targetBuf.Len() != len(targetBuf.SourceOrig) {
			ws.StatusBanner = "RAM 쓰기 중단: 확인 중 버퍼 내용이 변경되었습니다. 다시 시도해 주세요."
			return D{Size: gtx.Constraints.Max}
		}
		if len(spans) > 0 {
			patchSpans := make([]platform.MemoryPatchSpan, len(spans))
			for i, sp := range spans {
				patchSpans[i] = platform.MemoryPatchSpan{
					Offset:   sp.Offset,
					OrigData: sp.OrigData,
					NewData:  sp.NewData,
				}
			}
			written, err := platform.VerifyAndPatchProcessMemory(targetPID, targetAddr, patchSpans)
			if err != nil {
				ws.StatusBanner = "RAM 쓰기 중단: " + err.Error()
			} else {
				targetBuf.CommitRAMSpans(spans)
				ws.StatusBanner = fmt.Sprintf("PID %d (0x%X) 메모리에 수정된 %d 바이트(%d개 구간) 안전 기록 완료",
					targetPID, targetAddr, written, len(spans))
			}
		}
		return D{Size: gtx.Constraints.Max}
	}

	ws.layoutModalBackdrop(gtx, ARGB(0xC20A0C10))

	var totalBytes int
	for _, sp := range ws.pendingRAMSpans {
		totalBytes += len(sp.NewData)
	}
	infoLine := fmt.Sprintf("대상 PID: %d  |  기준 주소: 0x%X  |  기록 크기: %d 바이트 (%d개 수정 구간)",
		ws.pendingRAMPID, ws.pendingRAMAddr, totalBytes, len(ws.pendingRAMSpans))

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(520))
		if maxW := gtx.Constraints.Max.X - gtx.Dp(unit.Dp(32)); cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
		}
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
							return DrawWrappedLabel(gtx, th, warn, unit.Sp(11), p.TextAlabaster, false)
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
		ws.focusCanvas(gtx, ws.ActiveCanvas())
		return D{Size: gtx.Constraints.Max}
	}
	if ws.btnConfirmDisc.Clicked(gtx) {
		ws.showCloseConfirm = false
		if ws.pendingCloseAll {
			ws.forceCloseAllTabs()
		} else {
			ws.forceCloseTab(ws.pendingCloseIdx)
		}
		ws.focusCanvas(gtx, ws.ActiveCanvas())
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
					saved, err := c.Buf.Save("")
					if err != nil {
						ws.ActiveTab = idx
						ws.ShowHomeView = false
						ws.ShowSettingsView = false
						ws.StatusBanner = fmt.Sprintf("저장 실패 (%s): %s", c.Buf.DisplayName(), err.Error())
						return D{Size: gtx.Constraints.Max}
					}
					ws.recordRecentFile(saved)
				}
			}
			ws.forceCloseAllTabs()
		} else if ws.pendingCloseIdx >= 0 && ws.pendingCloseIdx < len(ws.Canvases) {
			target := ws.Canvases[ws.pendingCloseIdx]
			if target.Buf.FilePath == "" {
				ws.ActiveTab = ws.pendingCloseIdx
				ws.ShowHomeView = false
				ws.ShowSettingsView = false
				ws.saveAsActionWithCallback(w, target, func(savedBuf *buffer.BinaryBuffer) {
					for i, c := range ws.Canvases {
						if c != nil && c.Buf == savedBuf {
							ws.forceCloseTab(i)
							break
						}
					}
				})
			} else if saved, err := target.Buf.Save(""); err == nil {
				ws.recordRecentFile(saved)
				ws.forceCloseTab(ws.pendingCloseIdx)
				ws.focusCanvas(gtx, ws.ActiveCanvas())
			} else {
				ws.StatusBanner = "저장 실패: " + err.Error()
			}
		}
		return D{Size: gtx.Constraints.Max}
	}

	ws.layoutModalBackdrop(gtx, ARGB(0xB80A0C10))

	msgTitle := "저장하지 않은 변경사항이 있습니다"
	msgBody := "탭을 닫기 전에 수정된 내용을 저장하시겠습니까?"
	if ws.pendingCloseAll {
		msgBody = "수정된 탭이 포함되어 있습니다. 저장 후 모든 탭을 닫으시겠습니까?"
	} else if ws.pendingCloseIdx >= 0 && ws.pendingCloseIdx < len(ws.Canvases) {
		name := ws.Canvases[ws.pendingCloseIdx].Buf.DisplayName()
		msgBody = fmt.Sprintf("'%s' 파일에 저장하지 않은 변경사항이 있습니다.", name)
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(440))
		if maxW := gtx.Constraints.Max.X - gtx.Dp(unit.Dp(32)); cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
		}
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
							return DrawWrappedLabel(gtx, th, msgBody, unit.Sp(11.5), p.TextAlabaster, false)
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

func (ws *WorkstationApp) layoutHexContextMenu(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	maxSz := gtx.Constraints.Max

	menuLabels := [11]string{
		"Hex 복사 (Ctrl+C)",
		"ASCII 텍스트 복사",
		"붙여넣기 (Ctrl+V)",
		"범위 지정 선택...",
		"선택 영역 0x00 채우기",
		"선택 영역 0x90 (NOP) 패치",
		"선택 영역 새 탭으로 분리",
		"선택 영역 파일로 추출...",
		"현재 위치 북마크 추가 (Ctrl+D)",
		"코드 변환 내보내기 열기",
		"체크섬 검사/복구",
	}

	for i := range ws.ctxMenuBtns {
		if ws.ctxMenuBtns[i].Clicked(gtx) {
			ws.showCtxMenu = false
			ws.ctxMenuTarget = nil
			if hc != nil && hc.Buf != nil {
				s, l := hc.SelectionRange()
				switch i {
				case 0:
					ws.copySelectionHex(hc, "선택 영역 %d 바이트를 Hex로 복사했습니다.")
				case 1:
					ws.copySelectionASCII(hc)
				case 2:
					ws.pasteFromClipboard(hc)
				case 3:
					ws.openSelectBlockDrawer(gtx, hc)
				case 4:
					if hc.Buf.ReadOnly {
						ws.StatusBanner = "읽기 전용 버퍼에는 채우기 연산을 적용할 수 없습니다."
					} else if hc.Buf.FillRange(s, l, []byte{0x00}) {
						ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
						if ws.SplitDiffMode {
							ws.refreshSplitDiffOffsets()
						}
						ws.Panels.Sync(ws.ActiveCanvas())
						ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 0x00 채우기 완료", s, l)
					} else {
						ws.StatusBanner = "0x00 채우기 실패 (선택 범위 또는 크기 제한 확인)"
					}
				case 5:
					if hc.Buf.ReadOnly {
						ws.StatusBanner = "읽기 전용 버퍼에는 패치할 수 없습니다."
					} else if hc.Buf.FillRange(s, l, []byte{0x90}) {
						ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
						if ws.SplitDiffMode {
							ws.refreshSplitDiffOffsets()
						}
						ws.Panels.Sync(ws.ActiveCanvas())
						ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 0x90 (NOP) 패치 완료", s, l)
					} else {
						ws.StatusBanner = "0x90 (NOP) 패치 실패 (선택 범위 또는 크기 제한 확인)"
					}
				case 6:
					ws.openSelectionInNewTab(hc)
				case 7:
					ws.exportSelectionToFile(hc)
				case 8:
					ws.openBookmarkDrawerFor(gtx, hc)
				case 9:
					ws.ActiveDrawer = DrawerCodeExporter
				case 10:
					ws.openChecksumModalFor(hc)
				}
				if i == 0 || i == 1 || i == 2 || i == 4 || i == 5 {
					ws.focusCanvas(gtx, hc)
				}
			}
			return D{Size: maxSz}
		}
	}

	// Drain clicks/scrolls inside the menu card padding so they do not fall through to ctxBackdropTag.
	for {
		_, ok := gtx.Event(pointer.Filter{
			Target:  &ws.ctxMenuCardTag,
			Kinds:   pointer.Press | pointer.Release | pointer.Scroll,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
	}

	// Dismiss menu on any outside click, right-click, or scroll event.
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  &ws.ctxBackdropTag,
			Kinds:   pointer.Press | pointer.Scroll,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
		if _, isP := ev.(pointer.Event); isP {
			ws.showCtxMenu = false
			ws.ctxMenuTarget = nil
			ws.focusCanvas(gtx, hc)
			return D{Size: maxSz}
		}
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

	// Full-window click/right-click/scroll catcher behind the popup card
	{
		bStack := clip.Rect{Max: maxSz}.Push(gtx.Ops)
		event.Op(gtx.Ops, &ws.ctxBackdropTag)
		bStack.Pop()
	}

	defer op.Offset(image.Pt(px, py)).Push(gtx.Ops).Pop()
	rad := gtx.Dp(unit.Dp(8))
	FillCardRRect(gtx, image.Rect(0, 0, menuW, menuH), rad, p.BilletPanel, p.SignalAmber)
	{
		cStack := clip.Rect{Max: image.Pt(menuW, menuH)}.Push(gtx.Ops)
		event.Op(gtx.Ops, &ws.ctxMenuCardTag)
		cStack.Pop()
	}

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
