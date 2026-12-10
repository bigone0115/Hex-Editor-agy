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
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/inspector"
	"hex_editor_agy/internal/templates"
)

// LayoutLeftDock renders the Structure Templates Tree (top) and Bookmark Manager (bottom).
func (ps *PanelsState) LayoutLeftDock(gtx C, th *WorkstationTheme, hc *HexCanvas, onAddBookmark func(), onLoadTemplate func()) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	ps.mu.Lock()
	sig := ps.Signature
	structFields := ps.StructFields
	customTplName := ps.CustomTemplateName
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	// Process clicks
	if ps.btnLoadTemplate.Clicked(gtx) && onLoadTemplate != nil {
		onLoadTemplate()
	}
	if ps.btnEditTemplate.Clicked(gtx) && ps.Hooks.OpenTemplateEditor != nil {
		ps.Hooks.OpenTemplateEditor()
	}
	if ps.btnClearTemplate.Clicked(gtx) {
		ps.ClearCustomTemplate(hc)
		ps.selectedStruct = -1
		ps.structEditMsg = ""
	}
	if ps.btnToggleAutoCS.Clicked(gtx) {
		ps.structAutoChecksum = !ps.structAutoChecksum
	}
	if ps.selectedStruct >= len(structFields) {
		ps.selectedStruct = -1
	}
	ps.structClicks.BeginFrame()
	if i, ok := ps.structClicks.Clicked(gtx, len(structFields)); ok && hc != nil {
		f := structFields[i]
		ps.selectedStruct = i
		hc.SetHighlight(f.Offset, f.Size, f.Color, hc.VisRows())
		if hc.Buf != nil {
			raw := hc.Buf.GetSlice(f.Offset, f.Size)
			if editText, info := templates.FormatFieldForEdit(f, raw); info.Editable {
				ps.structEditEd.SetText(editText)
				edTag := "LE"
				if info.BigEndian {
					edTag = "BE"
				}
				ps.structEditMsg = fmt.Sprintf("%s (%s, %s) 편집 준비됨", f.Name, info.CanonicalTyp, edTag)
			} else {
				ps.structEditEd.SetText("")
				ps.structEditMsg = fmt.Sprintf("%s 항목은 구조체 컨테이너/읽기 전용입니다", f.Name)
			}
		}
	}

	// Process inline struct field edit submit (Enter or [적용])
	submitStructEdit := ps.btnApplyStructEdit.Clicked(gtx)
	for {
		ev, ok := ps.structEditEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submitStructEdit = true
		}
	}
	if submitStructEdit && hc != nil && hc.Buf != nil && ps.selectedStruct >= 0 && ps.selectedStruct < len(structFields) {
		f := structFields[ps.selectedStruct]
		info := templates.InspectFieldEditability(f)
		if !info.Editable {
			ps.structEditMsg = "오류: " + f.Name + " 항목은 인라인 편집을 지원하지 않습니다"
		} else if hc.Buf.ReadOnly {
			ps.structEditMsg = "차단: 읽기 전용 버퍼는 편집할 수 없습니다"
		} else {
			encoded, err := templates.EncodeFieldValue(f, ps.structEditEd.Text())
			if err != nil {
				ps.structEditMsg = "인코딩 오류: " + err.Error()
			} else {
				op := buffer.PatchOp{Offset: f.Offset, Data: encoded}
				desc := fmt.Sprintf("Template Field Edit: %s", f.Name)
				if ps.structAutoChecksum {
					csOpts := checksum.DefaultInspectOptions()
					if ps.Hooks.ChecksumOptions != nil {
						csOpts = ps.Hooks.ChecksumOptions()
					}
					ps.mu.Lock()
					tplSpecs := append([]checksum.ChecksumSpec(nil), ps.CustomTemplateSpecs...)
					ps.mu.Unlock()
					repaired, skipped, applied, aerr := checksum.ApplyEditWithCascade(hc.Buf, []buffer.PatchOp{op}, tplSpecs, csOpts, desc)
					if aerr != nil {
						ps.structEditMsg = "적용 오류: " + aerr.Error()
					} else if !applied {
						ps.structEditMsg = "변경된 바이트가 없습니다"
					} else {
						if len(repaired) > 0 {
							ps.structEditMsg = fmt.Sprintf("%s 수정 + 체크섬 %d건 자동 복구 (단일 Undo)", f.Name, len(repaired))
						} else if len(skipped) > 0 {
							ps.structEditMsg = fmt.Sprintf("%s 수정 완료 (체크섬 보류: %s)", f.Name, skipped[0])
						} else {
							ps.structEditMsg = fmt.Sprintf("%s (%dB) 수정 완료", f.Name, len(encoded))
						}
						ps.Sync(hc)
						if ps.Hooks.SetStatus != nil {
							ps.Hooks.SetStatus(ps.structEditMsg)
						}
					}
				} else if hc.Buf.WriteBytes(f.Offset, encoded, desc) {
					ps.structEditMsg = fmt.Sprintf("%s (%dB) 수정 완료 (자동 체크섬 꺼짐)", f.Name, len(encoded))
					ps.Sync(hc)
					if ps.Hooks.SetStatus != nil {
						ps.Hooks.SetStatus(ps.structEditMsg)
					}
				} else {
					ps.structEditMsg = "변경된 바이트가 없거나 편집이 거부되었습니다"
				}
			}
		}
	}
	setBMStatus := func(msg string) {
		ps.mu.Lock()
		ps.bmStatusMsg = msg
		ps.mu.Unlock()
	}
	var bms []buffer.Bookmark
	ps.bookmarkClicks.BeginFrame()
	if hc != nil && hc.Buf != nil {
		bms = hc.Buf.BookmarksSnapshot()
		if ps.selectedBookmark >= len(bms) {
			ps.selectedBookmark = -1
		}
		if i, ok := ps.bookmarkClicks.Clicked(gtx, len(bms)); ok {
			ps.selectedBookmark = i
			bm := bms[i]
			ps.bmEditLabelEd.SetText(bm.Label)
			ps.bmEditCommentEd.SetText(bm.Comment)
			setBMStatus("")
			hc.SetHighlight(bm.Offset, bm.Length, bm.Color, hc.VisRows())
		}
	}
	if ps.btnAddBookmark.Clicked(gtx) && onAddBookmark != nil {
		onAddBookmark()
	}
	if ps.btnDelBookmark.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedBookmark >= 0 && hc.Buf.RemoveBookmark(ps.selectedBookmark) {
			ps.selectedBookmark = -1
			setBMStatus("")
			hc.HighlightLen = 0
			bms = hc.Buf.BookmarksSnapshot()
		} else {
			setBMStatus("삭제할 북마크를 목록에서 먼저 선택하세요")
		}
	}
	if ps.btnExportBM.Clicked(gtx) && hc != nil && hc.Buf != nil && ps.Hooks.SaveFileAsync != nil {
		snap := hc.Buf.BookmarksSnapshot()
		if len(snap) == 0 {
			setBMStatus("내보낼 북마크가 없습니다")
		} else {
			ps.Hooks.SaveFileAsync("북마크 내보내기 (CSV / JSON)", "bookmarks.csv", func(path string) {
				if err := buffer.SaveBookmarksFile(path, snap); err != nil {
					setBMStatus("내보내기 실패: " + err.Error())
				} else {
					setBMStatus(fmt.Sprintf("북마크 %d건 저장 완료", len(snap)))
					if ps.Hooks.SetStatus != nil {
						ps.Hooks.SetStatus("북마크 내보내기 완료: " + path)
					}
				}
				if ps.Hooks.Invalidate != nil {
					ps.Hooks.Invalidate()
				}
			})
		}
	}
	if ps.btnImportBM.Clicked(gtx) && hc != nil && hc.Buf != nil && ps.Hooks.OpenFileAsync != nil {
		targetBuf := hc.Buf
		ps.Hooks.OpenFileAsync("북마크 가져오기 (CSV / JSON)", func(path string) {
			loaded, err := buffer.LoadBookmarksFile(path)
			if err != nil {
				setBMStatus("가져오기 실패: " + err.Error())
			} else {
				added := targetBuf.MergeBookmarks(loaded)
				setBMStatus(fmt.Sprintf("북마크 %d건 병합 완료 (총 %d건)", added, len(loaded)))
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(fmt.Sprintf("북마크 %d건 가져오기 완료: %s", added, path))
				}
			}
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
	}
	saveBMNote := ps.btnSaveBMComment.Clicked(gtx)
	for {
		ev, ok := ps.bmEditLabelEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			saveBMNote = true
		}
	}
	for {
		ev, ok := ps.bmEditCommentEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			saveBMNote = true
		}
	}
	if saveBMNote && hc != nil && hc.Buf != nil && ps.selectedBookmark >= 0 && ps.selectedBookmark < len(bms) {
		curBM := bms[ps.selectedBookmark]
		newLabel := strings.TrimSpace(ps.bmEditLabelEd.Text())
		keptPrevLabel := false
		if newLabel == "" {
			newLabel = curBM.Label
			ps.bmEditLabelEd.SetText(curBM.Label)
			keptPrevLabel = true
		}
		curBM.Label = newLabel
		curBM.Comment = ps.bmEditCommentEd.Text()
		if hc.Buf.UpdateBookmark(ps.selectedBookmark, curBM) {
			bms = hc.Buf.BookmarksSnapshot()
			if keptPrevLabel {
				setBMStatus("라벨은 비워둘 수 없어 기존 이름을 유지했습니다 (주석 저장 완료)")
			} else {
				setBMStatus("북마크 라벨·주석 저장 완료")
			}
			if ps.Hooks.SetStatus != nil {
				ps.Hooks.SetStatus(fmt.Sprintf("북마크 주석 업데이트됨: %s", curBM.Label))
			}
		}
	}
	ps.mu.Lock()
	bmStatusMsg := ps.bmStatusMsg
	ps.mu.Unlock()

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Detected Signature Banner
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						hdr := "파일 형식 (Format)"
						if isAnalyzing {
							hdr = "파일 형식 (Format)  [분석 중...]"
						}
						return DrawLabel(gtx, th, hdr, unit.Sp(10), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						if sig == "" {
							sig = "—"
						}
						return DrawLabel(gtx, th, sig, unit.Sp(11.5), p.StatusOK, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 2. Structure Templates Tree Header with Custom JSON Template Loader
		layout.Rigid(func(gtx C) D {
			h := gtx.Dp(unit.Dp(32))
			w := gtx.Constraints.Max.X
			FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
			FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
			gtxHdr := gtx
			gtxHdr.Constraints.Min = image.Pt(w, h)
			gtxHdr.Constraints.Max = image.Pt(w, h)
			layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtxHdr, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						title := fmt.Sprintf("구조체 템플릿 (%d)", len(structFields))
						if customTplName != "" {
							title = fmt.Sprintf("TPL: %s", customTplName)
						}
						return DrawLabel(gtx, th, title, unit.Sp(10.5), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnEditTemplate, "편집", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnLoadTemplate, "+ 열기", false, customTplName != "")
					}),
					layout.Rigid(func(gtx C) D {
						if customTplName == "" {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ps.btnClearTemplate, "해제", false, false)
						})
					}),
				)
			})
			return D{Size: image.Pt(w, h)}
		}),
		layout.Flexed(0.58, func(gtx C) D {
			return ps.structList.Layout(gtx, len(structFields), func(gtx C, i int) D {
				f := structFields[i]
				clk := ps.structClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedStruct {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if clk.Hovered() && i != ps.selectedStruct {
						bg = ARGB(0xFF232934)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					indent := unit.Dp(6 + f.Depth*12)
					layout.Inset{Top: unit.Dp(3), Left: indent, Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								prefix := "> "
								if f.Depth > 0 {
									prefix = "- "
								}
								return DrawLabel(gtx, th, prefix+f.Name, unit.Sp(11), ARGB(f.Color), f.Depth == 0)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								meta := fmt.Sprintf("0x%04X (%dB) %s", f.Offset, f.Size, f.ValueStr)
								return DrawMonoLabel(gtx, th, meta, unit.Sp(10.5), p.TextAlabaster, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),

		// 2.5 Inline Struct Field Editor (shown when a structure field is selected)
		layout.Rigid(func(gtx C) D {
			if ps.selectedStruct < 0 || ps.selectedStruct >= len(structFields) {
				return D{}
			}
			f := structFields[ps.selectedStruct]
			info := templates.InspectFieldEditability(f)
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(func(gtx C) D {
					return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						edBadge := f.TypeName
						if info.Editable {
							ord := "LE"
							if info.BigEndian {
								ord = "BE"
							}
							edBadge = fmt.Sprintf("%s · %s", info.CanonicalTyp, ord)
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return DrawLabel(gtx, th, fmt.Sprintf("필드 편집: %s [%s]", f.Name, edBadge), unit.Sp(10), p.SignalAmber, true)
									}),
									layout.Rigid(func(gtx C) D {
										csLbl := "자동CS:ON"
										if !ps.structAutoChecksum {
											csLbl = "자동CS:OFF"
										}
										return DrawInstrumentButton(gtx, th, &ps.btnToggleAutoCS, csLbl, false, ps.structAutoChecksum)
									}),
								)
							}),
							layout.Rigid(func(gtx C) D {
								if !info.Editable {
									return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
										return DrawLabel(gtx, th, "컨테이너/읽기 전용 노드입니다 (하위 원시 필드를 선택하세요).", unit.Sp(9.5), p.TextMuted, false)
									})
								}
								return layout.Inset{Top: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Flexed(1, func(gtx C) D {
											return DrawEditorBox(gtx, th, &ps.structEditEd, info.Hint, unit.Dp(180), true)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &ps.btnApplyStructEdit, "적용", true, false)
										}),
									)
								})
							}),
							layout.Rigid(func(gtx C) D {
								if ps.structEditMsg == "" {
									return D{}
								}
								return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, ps.structEditMsg, unit.Sp(9.5), p.DiagTeal, false)
								})
							}),
						)
					})
				}),
			)
		}),

		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 3. Bookmarks Header (clean title + Add/Del) + Secondary CSV/JSON I/O Strip (never crowds narrow dock widths)
		layout.Rigid(func(gtx C) D {
			h := gtx.Dp(unit.Dp(32))
			w := gtx.Constraints.Max.X
			FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
			FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
			gtxHdr := gtx
			gtxHdr.Constraints.Min = image.Pt(w, h)
			gtxHdr.Constraints.Max = image.Pt(w, h)
			layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtxHdr, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return DrawLabel(gtx, th, fmt.Sprintf("북마크 (%d)", len(bms)), unit.Sp(10.5), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnAddBookmark, "+추가", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDelBookmark, "삭제", false, false)
					}),
				)
			})
			return D{Size: image.Pt(w, h)}
		}),
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "주석 공유:", unit.Sp(9.5), p.TextMuted, false)
					}),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnExportBM, "CSV/JSON 저장", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnImportBM, "가져오기", false, false)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 4. Bookmarks List
		layout.Flexed(0.42, func(gtx C) D {
			if hc == nil || hc.Buf == nil {
				return D{}
			}
			return ps.bookmarkList.Layout(gtx, len(bms), func(gtx C, i int) D {
				bm := bms[i]
				clk := ps.bookmarkClicks.Get(i)
				return clk.Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(24))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedBookmark {
						bg = ARGB(0xFF243246)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if clk.Hovered() {
						bg = ARGB(0xFF27303E)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)
					// Color swatch bar on left edge
					FillBox(gtx, image.Rect(0, 2, 4, rowH-2), ARGB(bm.Color))

					dispLbl := bm.Label
					if bm.Comment != "" {
						dispLbl += " — " + bm.Comment
					}
					layout.Inset{Top: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return DrawLabel(gtx, th, dispLbl, unit.Sp(10.5), ARGB(bm.Color), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								info := fmt.Sprintf("0x%06X [%d B]", bm.Offset, bm.Length)
								return DrawMonoLabel(gtx, th, info, unit.Sp(10), p.TextSilver, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),

		// 4.5 Inline Bookmark Comment/Label Editor
		layout.Rigid(func(gtx C) D {
			if (ps.selectedBookmark < 0 || ps.selectedBookmark >= len(bms)) && bmStatusMsg == "" {
				return D{}
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(func(gtx C) D {
					return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								if ps.selectedBookmark < 0 || ps.selectedBookmark >= len(bms) {
									return D{}
								}
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D {
												return DrawEditorBox(gtx, th, &ps.bmEditLabelEd, "북마크 라벨", unit.Dp(180), true)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
											layout.Rigid(func(gtx C) D {
												return DrawInstrumentButton(gtx, th, &ps.btnSaveBMComment, "적용", true, false)
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
									layout.Rigid(func(gtx C) D {
										return DrawEditorBox(gtx, th, &ps.bmEditCommentEd, "주석 / 분석 메모 (CSV/JSON 저장)", unit.Dp(230), true)
									}),
								)
							}),
							layout.Rigid(func(gtx C) D {
								if bmStatusMsg == "" {
									return D{}
								}
								return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, bmStatusMsg, unit.Sp(9.5), p.DiagTeal, false)
								})
							}),
						)
					})
				}),
			)
		}),
	)
}

// LayoutRightDock renders the real-time Data Inspector table and Live Value Patcher.
func (ps *PanelsState) LayoutRightDock(gtx C, th *WorkstationTheme, hc *HexCanvas, onBufferPatched func()) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	if ps.btnToggleEndian.Clicked(gtx) {
		ps.LittleEndian = !ps.LittleEndian
		if hc != nil && hc.Buf != nil {
			inspWindow := hc.Buf.GetSlice(hc.CursorOffset, 64)
			ps.InspectedRows = inspector.DecodeAt(inspWindow, 0, ps.LittleEndian)
			if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
				r := ps.InspectedRows[ps.selectedInspRow]
				if r.Editable && r.ValueStr != "—" {
					ps.patchEditor.SetText(r.ValueStr)
				}
			}
		}
	}

	for i := 0; i < len(ps.InspectedRows) && i < len(ps.inspectorClicks); i++ {
		if ps.inspectorClicks[i].Clicked(gtx) {
			ps.selectedInspRow = i
			r := ps.InspectedRows[i]
			if r.Editable && r.ValueStr != "—" {
				ps.patchEditor.SetText(r.ValueStr)
				ps.patchStatusMsg = fmt.Sprintf("%s 편집 준비됨", r.Label)
			} else {
				ps.patchEditor.SetText("")
				ps.patchStatusMsg = fmt.Sprintf("%s 항목은 읽기 전용입니다", r.Label)
			}
			if hc != nil {
				hc.SetHighlight(hc.CursorOffset, r.ByteSize, 0xFF56B6C2, hc.VisRows())
			}
		}
	}

	// Check Enter key submit or Apply button click on Live Patch Editor
	submitPatch := ps.btnApplyPatch.Clicked(gtx)
	for {
		ev, ok := ps.patchEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submitPatch = true
		}
	}
	if submitPatch && hc != nil && hc.Buf != nil {
		if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
			r := ps.InspectedRows[ps.selectedInspRow]
			if !r.Editable {
				ps.patchStatusMsg = "오류: " + r.Label + " 항목은 직접 편집할 수 없습니다"
			} else if hc.Buf.ReadOnly {
				ps.patchStatusMsg = "차단: 읽기 전용 버퍼는 패치할 수 없습니다"
			} else {
				encoded, err := inspector.EncodeValue(r.TypeID, ps.patchEditor.Text(), ps.LittleEndian)
				if err != nil {
					ps.patchStatusMsg = "오류: " + err.Error()
				} else if hc.Buf.WriteBytes(hc.CursorOffset, encoded, "Inspector Patch "+r.Label) {
					ps.patchStatusMsg = fmt.Sprintf("0x%X에 %s (%dB) 패치 완료", hc.CursorOffset, r.Label, len(encoded))
					ps.Sync(hc)
					if onBufferPatched != nil {
						onBufferPatched()
					}
				} else {
					ps.patchStatusMsg = "변경된 바이트가 없거나 패치가 거부되었습니다"
				}
			}
		}
	}

	if ps.btnToggleHistory.Clicked(gtx) {
		ps.showHistoryView = !ps.showHistoryView
	}

	var histEntries []buffer.HistoryEntry
	histCurDepth := 0
	histSavedDepth := -1
	if hc != nil && hc.Buf != nil {
		histEntries, histCurDepth, histSavedDepth = hc.Buf.HistorySnapshot()
	}

	if ps.showHistoryView && hc != nil && hc.Buf != nil {
		if ps.btnHistoryReset0.Clicked(gtx) {
			if off, l, steps, ok := hc.Buf.RollbackToUndoDepth(0); ok {
				hc.SelectRange(off, max(1, l), hc.VisRows())
				ps.Sync(hc)
				if onBufferPatched != nil {
					onBufferPatched()
				}
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(fmt.Sprintf("초기 상태(#0)로 복원 완료 (%d단계 Undo)", steps))
				}
			}
		}
		ps.historyClicks.BeginFrame()
		if i, ok := ps.historyClicks.Clicked(gtx, len(histEntries)); ok {
			targetDepth := histEntries[i].Depth
			if off, l, steps, rok := hc.Buf.RollbackToUndoDepth(targetDepth); rok {
				hc.SelectRange(off, max(1, l), hc.VisRows())
				ps.Sync(hc)
				if onBufferPatched != nil {
					onBufferPatched()
				}
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(fmt.Sprintf("편집 이력 #%d 상태로 이동 완료 (%d단계 적용)", targetDepth, steps))
				}
			}
		}
	}

	offStr := "0x00000000"
	if hc != nil {
		offStr = fmt.Sprintf("0x%08X", hc.CursorOffset)
	}

	hdrTitle := "데이터 인스펙터 (Data Inspector)"
	if ps.showHistoryView {
		hdrTitle = fmt.Sprintf("편집 이력 타임라인 (%d/%d)", histCurDepth, len(histEntries))
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Header Strip
		layout.Rigid(func(gtx C) D {
			return DrawSectionHeader(gtx, th, hdrTitle, offStr)
		}),

		// 2. Endianness & History View Toggle Bar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						histLbl := fmt.Sprintf("이력 (%d)", len(histEntries))
						if ps.showHistoryView {
							histLbl = "인스펙터 보기"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleHistory, histLbl, false, ps.showHistoryView)
					}),
					layout.Rigid(func(gtx C) D {
						if ps.showHistoryView {
							return D{}
						}
						lbl := "Little Endian (LE)"
						if !ps.LittleEndian {
							lbl = "Big Endian (BE)"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleEndian, lbl, false, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 3. Decoded Data Table OR Undo/Redo History Timeline
		layout.Flexed(1, func(gtx C) D {
			if ps.showHistoryView {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return ps.btnHistoryReset0.Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.BilletPanel
							if histCurDepth == 0 {
								bg = ARGB(0xFF24334A)
							} else if ps.btnHistoryReset0.Hovered() {
								bg = ARGB(0xFF212630)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							FillBox(gtx, image.Rect(0, rowH-1, w, rowH), p.HairlineRule)
							lbl := "#0  초기 상태 (원본)"
							if histSavedDepth == 0 {
								lbl += "  [저장됨]"
							}
							if histCurDepth == 0 {
								lbl += "  ◀ 현재"
							}
							layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return DrawMonoLabel(gtx, th, lbl, unit.Sp(10.5), p.StatusOK, histCurDepth == 0)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					}),
					layout.Flexed(1, func(gtx C) D {
						if len(histEntries) == 0 {
							return layout.Center.Layout(gtx, func(gtx C) D {
								return DrawLabel(gtx, th, "편집 이력이 없습니다 (수정 시 타임라인에 기록됩니다).", unit.Sp(10.5), p.TextMuted, false)
							})
						}
						return ps.historyList.Layout(gtx, len(histEntries), func(gtx C, i int) D {
							he := histEntries[i]
							clk := ps.historyClicks.Get(i)
							return clk.Layout(gtx, func(gtx C) D {
								pointer.CursorPointer.Add(gtx.Ops)
								rowH := gtx.Dp(unit.Dp(24))
								w := gtx.Constraints.Max.X
								isCur := he.Depth == histCurDepth && !he.IsRedo
								bg := p.BilletPanel
								if isCur {
									bg = ARGB(0xFF24334A)
								} else if i%2 == 1 {
									bg = ARGB(0xFF171A1F)
								}
								if clk.Hovered() && !isCur {
									bg = ARGB(0xFF212630)
								}
								FillRect(gtx, image.Pt(w, rowH), bg)

								fg := p.TextAlabaster
								if he.IsRedo {
									fg = p.TextMuted
								} else if isCur {
									fg = p.SignalAmber
								}
								tag := fmt.Sprintf("#%d", he.Depth)
								if he.Depth == histSavedDepth {
									tag += "*"
								}
								meta := fmt.Sprintf("0x%X %s", he.Offset, he.Description)
								if he.IsRedo {
									meta = "(Redo) " + meta
								} else if isCur {
									meta += " ◀"
								}
								layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(38))
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(38))
											return DrawMonoLabel(gtx, th, tag, unit.Sp(10.5), fg, isCur)
										}),
										layout.Flexed(1, func(gtx C) D {
											return DrawMonoLabel(gtx, th, meta, unit.Sp(10.5), fg, isCur)
										}),
									)
								})
								return D{Size: image.Pt(w, rowH)}
							})
						})
					}),
				)
			}
			rowCount := min(len(ps.InspectedRows), len(ps.inspectorClicks))
			return ps.inspectorList.Layout(gtx, rowCount, func(gtx C, i int) D {
				r := ps.InspectedRows[i]
				return ps.inspectorClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(24))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedInspRow {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.inspectorClicks[i].Hovered() && i != ps.selectedInspRow {
						bg = ARGB(0xFF212630)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(120))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(120))
								col := p.TextSilver
								if i == ps.selectedInspRow {
									col = p.SignalAmber
								}
								return DrawLabel(gtx, th, r.Label, unit.Sp(11), col, i == ps.selectedInspRow)
							}),
							layout.Flexed(1, func(gtx C) D {
								valCol := p.TextAlabaster
								if !r.Editable {
									valCol = p.DiagTeal
								}
								return DrawMonoLabel(gtx, th, r.ValueStr, unit.Sp(11.5), valCol, i == ps.selectedInspRow)
							}),
							layout.Rigid(func(gtx C) D {
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%dB", r.ByteSize), unit.Sp(10), p.TextMuted, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),

		layout.Rigid(func(gtx C) D {
			if ps.showHistoryView {
				return D{}
			}
			return DrawRuleH(gtx, p.HairlineRule)
		}),

		// 4. Live Value Patcher Box at Bottom of Data Inspector (hidden in History Timeline mode)
		layout.Rigid(func(gtx C) D {
			if ps.showHistoryView {
				return D{}
			}
			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				selectedType := "int32"
				if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
					selectedType = ps.InspectedRows[ps.selectedInspRow].Label
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						title := fmt.Sprintf("선택 자료형 직접 패치 (%s):", selectedType)
						return DrawLabel(gtx, th, title, unit.Sp(10.5), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return DrawEditorBox(gtx, th, &ps.patchEditor, "새 값 입력 (Dec/0xHex)", unit.Dp(260), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnApplyPatch, "패치 적용", true, false)
							}),
						)
					}),
					layout.Rigid(func(gtx C) D {
						if ps.patchStatusMsg == "" {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, ps.patchStatusMsg, unit.Sp(10), p.DiagTeal, false)
						})
					}),
				)
			})
		}),
	)
}
