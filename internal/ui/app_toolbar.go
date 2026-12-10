package ui

import (
	"fmt"
	"image"
	"path/filepath"
	"strconv"
	"strings"

	"gioui.org/app"
	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/pkg/exporter"
)

func (ws *WorkstationApp) isDockEffectivelyVisible(hc *HexCanvas) (left, right, bottom bool) {
	emptyBuf := ws.isEmptyUntitledBuffer(hc)
	allowDocks := !emptyBuf || ws.emptyDockOverride
	left = ws.Settings.ShowLeftDock && allowDocks
	right = ws.Settings.ShowRightDock && allowDocks
	bottom = ws.Settings.ShowBottomDock && allowDocks
	if ws.lastAvailDp > 0 && ws.lastAvailDp < 960 && left && right {
		left = false
	}
	return left, right, bottom
}

func (ws *WorkstationApp) hasAnyEditorFocused(gtx C) bool {
	if gtx.Source.Focused(&ws.gotoEditor) ||
		gtx.Source.Focused(&ws.searchEditor) ||
		gtx.Source.Focused(&ws.fillHexEditor) ||
		gtx.Source.Focused(&ws.bitOperandEd) ||
		gtx.Source.Focused(&ws.bmLabelEditor) ||
		gtx.Source.Focused(&ws.selBlockStartEd) ||
		gtx.Source.Focused(&ws.selBlockLenEd) ||
		gtx.Source.Focused(&ws.calcEd) ||
		gtx.Source.Focused(&ws.CommandPalette.queryEd) ||
		ws.isTemplateEditorFocused(gtx) ||
		ws.isColorEditorFocused(gtx) ||
		ws.isSystemModalEditorFocused(gtx) {
		return true
	}
	if ws.Panels == nil {
		return false
	}
	return gtx.Source.Focused(&ws.Panels.patchEditor) ||
		gtx.Source.Focused(&ws.Panels.structEditEd) ||
		gtx.Source.Focused(&ws.Panels.bmEditLabelEd) ||
		gtx.Source.Focused(&ws.Panels.bmEditCommentEd) ||
		gtx.Source.Focused(&ws.Panels.disasmAsmEd) ||
		gtx.Source.Focused(&ws.Panels.strFilterEditor) ||
		gtx.Source.Focused(&ws.Panels.findQueryEd) ||
		gtx.Source.Focused(&ws.Panels.replaceValEd) ||
		ws.Panels.IsV31EditorFocused(gtx) ||
		ws.Panels.IsIOCEditorFocused(gtx) ||
		ws.Panels.IsXRefEditorFocused(gtx)
}

func (ws *WorkstationApp) focusCanvas(gtx C, hc *HexCanvas) {
	if hc != nil && hc.FocusTag() != nil {
		gtx.Execute(key.FocusCmd{Tag: hc.FocusTag()})
	} else {
		gtx.Execute(key.FocusCmd{Tag: nil})
	}
}

// translateKeyEventToASCII converts a Gio key.Event (when canvas is not yet focused for WM_CHAR EditEvent)
// into a printable ASCII string, including common US-keyboard shifted symbols.
func translateKeyEventToASCII(name key.Name, mods key.Modifiers) string {
	if name == key.NameSpace {
		return " "
	}
	if len(name) != 1 {
		return ""
	}
	b := name[0]
	shift := mods.Contain(key.ModShift)
	if b >= 'A' && b <= 'Z' {
		if shift {
			return string(b)
		}
		return string(b - 'A' + 'a')
	}
	if shift {
		switch b {
		case '1':
			return "!"
		case '2':
			return "@"
		case '3':
			return "#"
		case '4':
			return "$"
		case '5':
			return "%"
		case '6':
			return "^"
		case '7':
			return "&"
		case '8':
			return "*"
		case '9':
			return "("
		case '0':
			return ")"
		case '-':
			return "_"
		case '+':
			return "+"
		case '[':
			return "{"
		case ']':
			return "}"
		case '\\':
			return "|"
		case ';':
			return ":"
		case '\'':
			return "\""
		case ',':
			return "<"
		case '.':
			return ">"
		case '/':
			return "?"
		case '`':
			return "~"
		}
	} else if b == '+' {
		// Gio Windows convertKeyCode maps VK_OEM_PLUS to "+" even without Shift.
		return "="
	}
	if b >= 0x20 && b <= 0x7E {
		return string(b)
	}
	return ""
}

func (ws *WorkstationApp) isEmptyUntitledBuffer(hc *HexCanvas) bool {
	if hc == nil || hc.Buf == nil {
		return false
	}
	if hc.Buf.FilePath != "" || hc.Buf.SourceKind != "" || hc.Buf.IsDirty() {
		return false
	}
	n := hc.Buf.Len()
	if n == 0 {
		return true
	}
	if n > 4096 {
		return false
	}
	probe := hc.Buf.GetSlice(0, n)
	for _, b := range probe {
		if b != 0 {
			return false
		}
	}
	return true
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
	gtxBar := gtx
	gtxBar.Constraints.Min = image.Pt(w, h)
	gtxBar.Constraints.Max = image.Pt(w, h)

	isDirty := hc != nil && hc.Buf != nil && hc.Buf.IsDirty()
	extraLbl := "추가 도구 v"
	if ws.ShowExtraTools {
		extraLbl = "추가 도구 ^"
	}
	effLeft, effRight, effBottom := ws.isDockEffectivelyVisible(hc)

	layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxBar, func(gtx C) D {
		availW := gtx.Constraints.Max.X
		return ws.toolbarList.Layout(gtx, 1, func(gtx C, _ int) D {
			if availW > 0 {
				gtx.Constraints.Min.X = availW
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				// 1. 파일 그룹 (Primary: 파일 열기, 저장)
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnOpenFile, "파일 열기", true, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnSaveFile, "저장", isDirty, false)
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

				// 3. 탐색 그룹 (점프 히스토리 + 오프셋 이동 + 찾기)
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnJumpBack, "◀", false, hc != nil && hc.CanJumpBack())
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(2)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnJumpFwd, "▶", false, hc != nil && hc.CanJumpForward())
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &ws.gotoEditor, "오프셋 (Ctrl+G)", unit.Dp(96), true)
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

				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),

				// 6. 패널 표시 토글
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnToggleLeft, "좌측", false, effLeft)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnToggleBottom, "하단", false, effBottom)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(3)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnToggleRight, "우측", false, effRight)
				}),
			)
		})
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutExtraToolsBar(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	hc := ws.ActiveCanvas()

	colsText := "16열"
	baseText := "HEX"
	encText := "ASCII"
	if hc != nil {
		colsText = fmt.Sprintf("%d열", hc.BytesPerRow)
		baseText = hc.AddressBase
		if hc.TextEncoding != "" {
			encText = hc.TextEncoding
		}
	}

	h := gtx.Dp(unit.Dp(38))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
	gtxBar := gtx
	gtxBar.Constraints.Min = image.Pt(w, h)
	gtxBar.Constraints.Max = image.Pt(w, h)

	layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(4), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtxBar, func(gtx C) D {
		availW := gtx.Constraints.Max.X
		return ws.extraToolsList.Layout(gtx, 1, func(gtx C, _ int) D {
			if availW > 0 {
				gtx.Constraints.Min.X = availW
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "표시:", unit.Sp(11), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCycleCols, colsText, false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCycleBase, baseText, false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCycleEncoding, encText, false, encText != "ASCII")
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					hmActive := hc != nil && hc.HeatmapMode
					return DrawInstrumentButton(gtx, th, &ws.btnToggleHeat, "히트맵", false, hmActive)
				}),
				layout.Rigid(DrawToolbarSeparator),
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "도구:", unit.Sp(11), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnDrawerBit, "채우기/비트", false, ws.ActiveDrawer == DrawerFillAndBitwise)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnDrawerSelect, "범위 선택", false, ws.ActiveDrawer == DrawerSelectBlock)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnDrawerExport, "코드 변환", false, ws.ActiveDrawer == DrawerCodeExporter)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnDrawerCalc, "계산기", false, ws.ActiveDrawer == DrawerCalculator)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnCopyReport, "리포트", false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnChecksumOpen, "체크섬", false, ws.ChecksumModal.Visible)
				}),
				layout.Rigid(DrawToolbarSeparator),
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "세션:", unit.Sp(11), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnSaveProject, "저장", false, false)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnLoadProject, "열기", false, false)
				}),
				layout.Rigid(DrawToolbarSeparator),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &ws.btnPaletteOpen, "명령어 (F1)", false, ws.CommandPalette.Visible)
				}),
			)
		})
	})
	return D{Size: image.Pt(w, h)}
}

func (ws *WorkstationApp) layoutActiveDrawer(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	h := gtx.Dp(unit.Dp(38))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.SignalAmber)
	gtxBar := gtx
	gtxBar.Constraints.Min = image.Pt(w, h)
	gtxBar.Constraints.Max = image.Pt(w, h)

	drawerHC := hc
	if ws.ActiveDrawer == DrawerBookmarkCreator && ws.bmTargetCanvas != nil && ws.bmTargetCanvas.Buf != nil && ws.hasBuffer(ws.bmTargetCanvas.Buf) {
		drawerHC = ws.bmTargetCanvas
	}
	selStart, selLen := 0, 0
	if drawerHC != nil {
		selStart, selLen = drawerHC.SelectionRange()
	}

	layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxBar, func(gtx C) D {
		availW := gtx.Constraints.Max.X
		return ws.drawerList.Layout(gtx, 1, func(gtx C, _ int) D {
			if availW > 0 {
				gtx.Constraints.Min.X = availW
			}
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
				if hc != nil && hc.Buf != nil && hc.Buf.Len() > 0 {
					previewLen := selLen
					if previewLen <= 1 {
						previewLen = 32
					}
					if previewLen > 32 {
						previewLen = 32
					}
					slice := hc.Buf.GetSlice(selStart, minInt(previewLen, hc.Buf.Len()-selStart))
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
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, preview, unit.Sp(10.5), p.TextSilver, false)
					}),
				)

			case DrawerSelectBlock:
				modeLbl := "기준: 길이 (Bytes)"
				valHint := "길이 / 0x100"
				if ws.selBlockEndMode {
					modeLbl = "기준: 끝 오프셋"
					valHint = "끝 (0x1FF)"
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "범위 선택:", unit.Sp(11), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "시작:", unit.Sp(10.5), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ws.selBlockStartEd, "0x0", unit.Dp(92), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnSelBlockMode, modeLbl, false, ws.selBlockEndMode)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ws.selBlockLenEd, valHint, unit.Dp(108), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnApplySelBlock, "선택 적용", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnOpenSelTab, "새 탭 분리", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnExportSelFile, "선택 파일 추출...", false, false)
					}),
				)

			case DrawerCalculator:
				var sliceAtCur []byte
				curOff, bufLen := 0, 0
				if hc != nil && hc.Buf != nil {
					curOff = hc.CursorOffset
					bufLen = hc.Buf.Len()
					if curOff >= 0 && curOff < bufLen {
						rem := bufLen - curOff
						if rem > 8 {
							rem = 8
						}
						sliceAtCur = hc.Buf.GetSlice(curOff, rem)
					}
				}
				vars := analyzer.BuildCalcContextVars(curOff, selLen, bufLen, sliceAtCur)
				calcRes, calcErr := analyzer.EvalExpression(ws.calcEd.Text(), vars)
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "수식 계산기:", unit.Sp(11), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ws.calcEd, "예: cur + 0x20, (u32 >> 8) & 0xFF", unit.Dp(230), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if calcErr != nil {
							return DrawLabel(gtx, th, calcErr.Error(), unit.Sp(10.5), p.AlertRust, false)
						}
						summary := fmt.Sprintf("HEX: %s  |  DEC: %s  |  BIN: %s  |  BE32: 0x%08X", calcRes.Hex, calcRes.Dec, calcRes.Bin, calcRes.Swap32)
						return DrawMonoLabel(gtx, th, summary, unit.Sp(10.5), p.DiagTeal, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnCalcGoto, "오프셋 이동", calcErr == nil, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ws.btnCalcCopyHex, "HEX 복사", false, false)
					}),
				)
			}
			return D{}
		})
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

	// Process Escape before editor focus checks so modals, menus, drawers, settings,
	// and focused text editors can always be dismissed cleanly.
	dismissedOverlay := false
	for {
		ev, ok := gtx.Event(key.Filter{Name: key.NameEscape})
		if !ok {
			break
		}
		ke, isK := ev.(key.Event)
		if !isK || ke.State != key.Press {
			continue
		}
		if ws.showRAMConfirm {
			ws.showRAMConfirm = false
			ws.pendingRAMBuf = nil
			ws.pendingRAMSpans = nil
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.CommandPalette.Visible {
			ws.CommandPalette.Visible = false
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.TemplateEditor.Visible {
			ws.TemplateEditor.Visible = false
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.ChecksumModal.Visible {
			ws.ChecksumModal.Visible = false
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.SystemModal.Visible {
			ws.closeSystemModal()
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.showCloseConfirm {
			ws.showCloseConfirm = false
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.showCtxMenu {
			ws.showCtxMenu = false
			ws.ctxMenuTarget = nil
			dismissedOverlay = true
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.ActiveDrawer != DrawerNone {
			ws.ActiveDrawer = DrawerNone
			ws.bmTargetCanvas = nil
			ws.focusCanvas(gtx, hc)
			continue
		}
		if ws.ShowSettingsView {
			ws.ShowSettingsView = false
			if len(ws.Canvases) == 0 {
				ws.ShowHomeView = true
			}
			ws.focusCanvas(gtx, ws.ActiveCanvas())
			continue
		}
		if ws.hasAnyEditorFocused(gtx) {
			if hc != nil && !ws.ShowHomeView && !ws.ShowSettingsView {
				ws.focusCanvas(gtx, hc)
			} else {
				gtx.Execute(key.FocusCmd{Tag: nil})
			}
			continue
		}
	}

	// Always register Ctrl+Shift+P / F1 filters so there is never a 1-frame dead window after closing a modal.
	for {
		ev, ok := gtx.Event(
			key.Filter{Name: "P", Required: key.ModCtrl | key.ModShift},
			key.Filter{Name: key.NameF1},
		)
		if !ok {
			break
		}
		ke, isK := ev.(key.Event)
		if !isK || ke.State != key.Press {
			continue
		}
		if dismissedOverlay || ws.showCtxMenu || ws.SystemModal.Visible || ws.ChecksumModal.Visible || ws.showCloseConfirm || ws.showRAMConfirm {
			continue
		}
		if ke.Name == key.NameF1 {
			ws.openCommandPalette(gtx, true)
		} else {
			ws.openCommandPalette(gtx, false)
		}
		return
	}

	// Block all background toolbar, drawer, editor submit, and shortcut actions while any modal or menu is open.
	if ws.isAnyModalOpen() || ws.showCtxMenu || dismissedOverlay {
		return
	}

	if ws.btnPaletteOpen.Clicked(gtx) {
		ws.openCommandPalette(gtx, false)
		return
	}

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
			hc.RefreshDiskStat()
			ws.recordRecentFile(saved)
			ws.StatusBanner = "저장 완료: " + saved
		} else {
			ws.StatusBanner = "저장 실패: " + err.Error()
		}
	}
	if ws.btnSaveAs.Clicked(gtx) && hc != nil {
		ws.saveAsAction(w, hc)
	}

	// 2. Undo / Redo / Copy / Jump History
	if ws.btnJumpBack.Clicked(gtx) && hc != nil {
		if off, ok := hc.JumpBack(hc.VisRows()); ok {
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("이전 탐색 위치로 이동 (Alt+←): 0x%08X", off)
		} else {
			ws.StatusBanner = "돌아갈 이전 탐색 기록이 없습니다."
		}
	}
	if ws.btnJumpFwd.Clicked(gtx) && hc != nil {
		if off, ok := hc.JumpForward(hc.VisRows()); ok {
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("다음 탐색 위치로 이동 (Alt+→): 0x%08X", off)
		} else {
			ws.StatusBanner = "이동할 다음 탐색 기록이 없습니다."
		}
	}
	if ws.btnUndo.Clicked(gtx) && hc != nil {
		if off, l, ok := hc.Buf.Undo(); ok {
			ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
			hc.SelectRangeNoHistory(off, l, hc.VisRows())
			if ws.SplitDiffMode {
				ws.refreshSplitDiffOffsets()
			}
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("실행 취소 완료 (0x%08X)", off)
		} else {
			ws.StatusBanner = "실행 취소할 편집 내역이 없습니다."
		}
	}
	if ws.btnRedo.Clicked(gtx) && hc != nil {
		if off, l, ok := hc.Buf.Redo(); ok {
			ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
			hc.SelectRangeNoHistory(off, l, hc.VisRows())
			if ws.SplitDiffMode {
				ws.refreshSplitDiffOffsets()
			}
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("다시 실행 완료 (0x%08X)", off)
		} else {
			ws.StatusBanner = "다시 실행할 편집 내역이 없습니다."
		}
	}
	if ws.btnCopyHex.Clicked(gtx) && hc != nil {
		ws.copySelectionHex(hc, "선택 영역 %d 바이트를 Hex 문자열로 클립보드에 복사했습니다.")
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
		if ws.executeGoto(hc, ws.gotoEditor.Text()) {
			ws.focusCanvas(gtx, hc)
		}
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
		if ws.executeSearch(hc, ws.searchEditor.Text()) {
			ws.focusCanvas(gtx, hc)
		}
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
		hc.EnsureVisible(hc.CursorOffset, hc.VisRows())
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
	if ws.btnCycleEncoding.Clicked(gtx) && hc != nil {
		hc.TextEncoding = NextTextEncoding(hc.TextEncoding)
		ws.StatusBanner = fmt.Sprintf("텍스트 뷰 인코딩 전환: %s", hc.TextEncoding)
	}
	if ws.btnToggleMode.Clicked(gtx) && hc != nil {
		if hc.Buf != nil && hc.Buf.SourceKind == "RAM" {
			hc.OverwriteMode = true
			ws.StatusBanner = "RAM 스냅샷 버퍼는 고정 길이 OVERWRITE 모드만 지원합니다."
		} else {
			hc.OverwriteMode = !hc.OverwriteMode
		}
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
	if ws.btnSaveProject.Clicked(gtx) {
		ws.saveProjectAction(w)
	}
	if ws.btnLoadProject.Clicked(gtx) {
		ws.loadProjectAction(w)
	}
	if ws.btnSystemOpen.Clicked(gtx) {
		ws.openSystemModal()
	}
	if ws.btnWriteRAM.Clicked(gtx) && hc != nil && hc.Buf != nil && hc.Buf.SourceKind == "RAM" {
		spans := hc.Buf.ModifiedSpans()
		if len(spans) == 0 {
			ws.StatusBanner = "RAM에 기록할 수정된 바이트가 없습니다."
		} else if len(spans) == 1 && spans[0].OrigData == nil {
			ws.StatusBanner = "RAM 쓰기 불가: 버퍼 길이가 원본 스냅샷과 일치하지 않습니다."
		} else {
			ws.pendingRAMBuf = hc.Buf
			ws.pendingRAMRev = hc.Buf.GetRevision()
			ws.pendingRAMPID = hc.Buf.SourcePID
			ws.pendingRAMAddr = hc.Buf.SourceAddr
			ws.pendingRAMSpans = spans
			ws.showRAMConfirm = true
		}
	}
	effLeft, effRight, effBottom := ws.isDockEffectivelyVisible(hc)
	syncEmptyOverride := func() {
		if !ws.emptyDockOverride && ws.isEmptyUntitledBuffer(hc) {
			ws.Settings.ShowLeftDock = effLeft
			ws.Settings.ShowRightDock = effRight
			ws.Settings.ShowBottomDock = effBottom
		}
		ws.emptyDockOverride = true
	}
	if ws.btnToggleLeft.Clicked(gtx) {
		syncEmptyOverride()
		ws.Settings.ShowLeftDock = !effLeft
		_ = ws.saveSettings()
	}
	if ws.btnToggleRight.Clicked(gtx) {
		syncEmptyOverride()
		ws.Settings.ShowRightDock = !effRight
		_ = ws.saveSettings()
	}
	if ws.btnToggleBottom.Clicked(gtx) {
		syncEmptyOverride()
		ws.Settings.ShowBottomDock = !effBottom
		_ = ws.saveSettings()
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
	if ws.btnDrawerSelect.Clicked(gtx) {
		if ws.ActiveDrawer == DrawerSelectBlock {
			ws.ActiveDrawer = DrawerNone
		} else {
			ws.openSelectBlockDrawer(gtx, hc)
		}
	}
	if ws.btnDrawerCalc.Clicked(gtx) {
		if ws.ActiveDrawer == DrawerCalculator {
			ws.ActiveDrawer = DrawerNone
		} else {
			ws.ActiveDrawer = DrawerCalculator
			gtx.Execute(key.FocusCmd{Tag: &ws.calcEd})
		}
	}
	calcSubmit := ws.btnCalcGoto.Clicked(gtx)
	for {
		ev, ok := ws.calcEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			calcSubmit = true
		}
	}
	evalCurrentCalc := func() (analyzer.CalcResult, error) {
		var sliceAtCur []byte
		curOff, selLen, bufLen := 0, 0, 0
		if hc != nil && hc.Buf != nil {
			curOff = hc.CursorOffset
			_, selLen = hc.SelectionRange()
			bufLen = hc.Buf.Len()
			if curOff >= 0 && curOff < bufLen {
				rem := bufLen - curOff
				if rem > 8 {
					rem = 8
				}
				sliceAtCur = hc.Buf.GetSlice(curOff, rem)
			}
		}
		return analyzer.EvalExpression(ws.calcEd.Text(), analyzer.BuildCalcContextVars(curOff, selLen, bufLen, sliceAtCur))
	}
	if calcSubmit {
		if res, err := evalCurrentCalc(); err != nil {
			ws.StatusBanner = "수식 계산 오류: " + err.Error()
		} else if hc == nil || hc.Buf == nil || hc.Buf.Len() == 0 {
			ws.StatusBanner = fmt.Sprintf("계산 결과: %s (%s)", res.Hex, res.Dec)
		} else if res.Value >= uint64(hc.Buf.Len()) {
			ws.StatusBanner = fmt.Sprintf("계산 결과 %s가 파일 크기(0x%X)를 초과합니다.", res.Hex, hc.Buf.Len())
		} else {
			hc.SelectRange(int(res.Value), 1, hc.VisRows())
			ws.Panels.Sync(hc)
			ws.StatusBanner = fmt.Sprintf("계산기 결과 오프셋 이동: %s (%s)", res.Hex, res.Dec)
			ws.focusCanvas(gtx, hc)
		}
	}
	if ws.btnCalcCopyHex.Clicked(gtx) {
		if res, err := evalCurrentCalc(); err != nil {
			ws.StatusBanner = "수식 계산 오류: " + err.Error()
		} else if platform.SetClipboardText(res.Hex) {
			ws.StatusBanner = fmt.Sprintf("계산 결과 HEX 복사 완료: %s (%s)", res.Hex, res.Dec)
		}
	}
	if ws.btnSelBlockMode.Clicked(gtx) {
		ws.selBlockEndMode = !ws.selBlockEndMode
	}
	applySelBlock := ws.btnApplySelBlock.Clicked(gtx)
	for {
		ev, ok := ws.selBlockStartEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applySelBlock = true
		}
	}
	for {
		ev, ok := ws.selBlockLenEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applySelBlock = true
		}
	}
	if applySelBlock && hc != nil {
		if ws.executeSelectBlock(hc) {
			ws.focusCanvas(gtx, hc)
		}
	}
	if ws.btnOpenSelTab.Clicked(gtx) && hc != nil {
		ws.openSelectionInNewTab(hc)
	}
	if ws.btnExportSelFile.Clicked(gtx) && hc != nil {
		ws.exportSelectionToFile(hc)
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
	if applyFill && hc != nil && hc.Buf != nil {
		if hc.Buf.ReadOnly {
			ws.StatusBanner = "읽기 전용 버퍼에는 채우기 연산을 적용할 수 없습니다."
		} else {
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
				if len(pat) == 0 {
					ws.StatusBanner = "채우기 패턴 오류: 와일드카드(??) 외 실제 바이트를 입력하세요."
				} else {
					s, l := hc.SelectionRange()
					if hc.Buf.FillRange(s, l, pat) {
						ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
						if ws.SplitDiffMode {
							ws.refreshSplitDiffOffsets()
						}
						ws.Panels.Sync(hc)
						ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 영역 패턴 채우기 완료", s, l)
						ws.focusCanvas(gtx, hc)
					} else {
						ws.StatusBanner = "채우기 적용 실패 (선택 범위 또는 크기 제한 확인)"
					}
				}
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
	if applyBit && hc != nil && hc.Buf != nil {
		if hc.Buf.ReadOnly {
			ws.StatusBanner = "읽기 전용 버퍼에는 비트 연산을 적용할 수 없습니다."
		} else {
			opName := bitwiseOps[ws.bitwiseOpIdx%len(bitwiseOps)]
			var operand byte
			parseOK := true
			if opName != "NOT" && opName != "REV" {
				rawOp := strings.TrimSpace(ws.bitOperandEd.Text())
				v, err := strconv.ParseUint(rawOp, 0, 8)
				if err != nil {
					parseOK = false
					ws.StatusBanner = fmt.Sprintf("비트 연산 피연산자 오류: '%s' (0x00~0xFF 또는 0~255 입력)", rawOp)
				} else {
					operand = byte(v)
				}
			}
			if parseOK {
				s, l := hc.SelectionRange()
				if hc.Buf.ApplyBitwise(s, l, opName, operand) {
					ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
					if ws.SplitDiffMode {
						ws.refreshSplitDiffOffsets()
					}
					ws.Panels.Sync(hc)
					ws.StatusBanner = fmt.Sprintf("0x%06X (%d B) 영역에 %s (0x%02X) 연산 적용 완료", s, l, opName, operand)
					ws.focusCanvas(gtx, hc)
				} else {
					ws.StatusBanner = "비트 연산 적용 실패 (선택 범위 또는 크기 제한 확인)"
				}
			}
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
	if saveBM {
		bmHC := ws.bmTargetCanvas
		if bmHC == nil || bmHC.Buf == nil || !ws.hasBuffer(bmHC.Buf) {
			bmHC = hc
		}
		if bmHC != nil && bmHC.Buf != nil {
			if bmHC.Buf.Len() == 0 {
				ws.StatusBanner = "빈 버퍼에는 북마크를 추가할 수 없습니다."
			} else {
				s, l := bmHC.SelectionRange()
				lbl := strings.TrimSpace(ws.bmLabelEditor.Text())
				if lbl == "" {
					lbl = fmt.Sprintf("Region_0x%04X", s)
				}
				bmHC.Buf.AddBookmark(buffer.Bookmark{
					Offset: s,
					Length: l,
					Label:  lbl,
					Color:  bmColorPool[ws.bmColorIdx%len(bmColorPool)],
				})
				ws.ActiveDrawer = DrawerNone
				ws.bmTargetCanvas = nil
				ws.focusCanvas(gtx, bmHC)
				ws.StatusBanner = fmt.Sprintf("북마크 추가됨: %s (0x%06X, %d B)", lbl, s, l)
			}
		}
	}

	if ws.btnCycleExpFmt.Clicked(gtx) {
		ws.exportFmtIdx = (ws.exportFmtIdx + 1) % len(exportFmts)
	}
	if ws.btnCopyExport.Clicked(gtx) && hc != nil && hc.Buf != nil {
		fmtName := exportFmts[ws.exportFmtIdx%len(exportFmts)]
		s, l := hc.SelectionRange()
		if l > maxClipboardBytes {
			ws.StatusBanner = fmt.Sprintf("코드 변환 복사 제한 초과: 선택 크기 %d B (최대 %d MiB)", l, maxClipboardBytes/(1024*1024))
		} else {
			slice := hc.SelectedBytes()
			if l <= 1 {
				slice = hc.Buf.GetSlice(s, minInt(64, hc.Buf.Len()-s))
			}
			code := exporter.Export(slice, fmtName, s)
			if platform.SetClipboardText(code) {
				ws.StatusBanner = fmt.Sprintf("%s 코드 (%d bytes)가 클립보드에 복사되었습니다.", fmtName, len(slice))
			} else {
				ws.StatusBanner = "클립보드 복사 실패 (다른 프로그램이 클립보드를 사용 중입니다)."
			}
		}
	}

	// 7. Global Keyboard Navigation & Hex Editing
	editorFocused := ws.hasAnyEditorFocused(gtx)
	inEditorView := hc != nil && !ws.ShowHomeView && !ws.ShowSettingsView
	keyHC := ws.focusedCanvas(gtx)
	if keyHC == nil {
		keyHC = hc
	}

	// Safe global shortcuts that never conflict with widget.Editor text editing (Ctrl+N/O/S/F/G/D/Tab, F3, F7).
	if editorFocused {
		for {
			ev, ok := gtx.Event(
				key.Filter{Name: "N", Required: key.ModCtrl},
				key.Filter{Name: "O", Required: key.ModCtrl},
				key.Filter{Name: "S", Required: key.ModCtrl, Optional: key.ModShift},
				key.Filter{Name: "F", Required: key.ModCtrl},
				key.Filter{Name: "G", Required: key.ModCtrl},
				key.Filter{Name: "D", Required: key.ModCtrl},
				key.Filter{Name: key.NameTab, Required: key.ModCtrl, Optional: key.ModShift},
				key.Filter{Name: key.NameF3, Optional: key.ModShift},
				key.Filter{Name: key.NameF7, Optional: key.ModShift},
			)
			if !ok {
				break
			}
			ke, isK := ev.(key.Event)
			if !isK || ke.State != key.Press {
				continue
			}
			if ke.Modifiers.Contain(key.ModCtrl) {
				switch ke.Name {
				case "N":
					ws.createNewUntitledTab()
				case "O":
					ws.openFileAction(w)
				case "G":
					if inEditorView {
						ws.gotoEditor.SetCaret(0, ws.gotoEditor.Len())
						gtx.Execute(key.FocusCmd{Tag: &ws.gotoEditor})
						ws.StatusBanner = "이동할 오프셋(0x100, +16, 10진수)을 입력하고 Enter를 누르세요 (Ctrl+G)"
					}
				case "D":
					if inEditorView && keyHC != nil {
						ws.openBookmarkDrawerFor(gtx, keyHC)
					}
				case key.NameTab:
					ws.cycleOpenTab(ke.Modifiers.Contain(key.ModShift))
				case "F":
					if inEditorView && ws.Panels != nil {
						ws.emptyDockOverride = true
						ws.Settings.ShowBottomDock = true
						ws.Panels.selectBottomTab(4)
						ws.Panels.findQueryEd.SetCaret(0, ws.Panels.findQueryEd.Len())
						gtx.Execute(key.FocusCmd{Tag: &ws.Panels.findQueryEd})
						ws.StatusBanner = "패턴 검색 및 일괄 치환 탭으로 전환했습니다 (Ctrl+F)"
					}
				case "S":
					if inEditorView && keyHC != nil && keyHC.Buf != nil {
						if ke.Modifiers.Contain(key.ModShift) || keyHC.Buf.FilePath == "" {
							ws.saveAsAction(w, keyHC)
						} else if saved, err := keyHC.Buf.Save(""); err == nil {
							keyHC.RefreshDiskStat()
							ws.recordRecentFile(saved)
							ws.StatusBanner = "저장 완료 (Ctrl+S): " + saved
						} else {
							ws.StatusBanner = "저장 실패: " + err.Error()
						}
					}
				}
				continue
			}
			if !inEditorView || ws.Panels == nil {
				continue
			}
			if ke.Name == key.NameF3 {
				delta := 1
				if ke.Modifiers.Contain(key.ModShift) {
					delta = -1
				}
				ws.StatusBanner = ws.Panels.NavigateSearchMatch(hc, delta)
			} else if ke.Name == key.NameF7 {
				delta := 1
				if ke.Modifiers.Contain(key.ModShift) {
					delta = -1
				}
				ws.StatusBanner = ws.Panels.NavigateDiffEntry(hc, delta)
			}
		}
	}

	if !editorFocused {
		// In Home / Settings views, only handle global file shortcuts so Tab focus navigation works normally.
		if !inEditorView {
			for {
				ev, ok := gtx.Event(
					key.Filter{Name: "N", Required: key.ModCtrl},
					key.Filter{Name: "O", Required: key.ModCtrl},
					key.Filter{Name: key.NameTab, Required: key.ModCtrl, Optional: key.ModShift},
				)
				if !ok {
					break
				}
				ke, isK := ev.(key.Event)
				if !isK || ke.State != key.Press {
					continue
				}
				switch ke.Name {
				case "N":
					ws.createNewUntitledTab()
				case "O":
					ws.openFileAction(w)
				case key.NameTab:
					ws.cycleOpenTab(ke.Modifiers.Contain(key.ModShift))
				}
			}
		} else {
			canvasFocused := keyHC != nil && gtx.Source.Focused(keyHC.FocusTag())
			for {
				ev, ok := gtx.Event(
					key.Filter{Optional: key.ModCtrl | key.ModShift | key.ModAlt},
					key.Filter{Name: key.NameTab, Optional: key.ModCtrl | key.ModShift},
				)
				if !ok {
					break
				}
				switch ke := ev.(type) {
				case key.Event:
					if ke.State != key.Press {
						continue
					}

					if ke.Modifiers.Contain(key.ModAlt) {
						if keyHC != nil && !ke.Modifiers.Contain(key.ModCtrl) {
							if ke.Name == key.NameLeftArrow {
								if off, ok := keyHC.JumpBack(keyHC.VisRows()); ok {
									ws.Panels.Sync(hc)
									ws.StatusBanner = fmt.Sprintf("이전 탐색 위치로 이동 (Alt+←): 0x%08X", off)
								}
							} else if ke.Name == key.NameRightArrow {
								if off, ok := keyHC.JumpForward(keyHC.VisRows()); ok {
									ws.Panels.Sync(hc)
									ws.StatusBanner = fmt.Sprintf("다음 탐색 위치로 이동 (Alt+→): 0x%08X", off)
								}
							}
						}
						// Never leak Alt-modified shortcuts (e.g. Alt+A..F) into Hex/ASCII byte editing.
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
							if len(ws.Canvases) > 0 {
								ws.requestCloseTab(ws.ActiveTab)
							}
							continue
						case key.NameTab:
							ws.cycleOpenTab(ke.Modifiers.Contain(key.ModShift))
							continue
						case "G":
							ws.gotoEditor.SetCaret(0, ws.gotoEditor.Len())
							gtx.Execute(key.FocusCmd{Tag: &ws.gotoEditor})
							ws.StatusBanner = "이동할 오프셋(0x100, +16, 10진수)을 입력하고 Enter를 누르세요 (Ctrl+G)"
							continue
						case "D":
							if keyHC != nil {
								ws.openBookmarkDrawerFor(gtx, keyHC)
							}
							continue
						}
						if keyHC == nil || keyHC.Buf == nil {
							continue
						}
						switch ke.Name {
						case key.NameHome, key.NameEnd:
							keyHC.HandleKeyPress(ke.Name, ke.Modifiers, keyHC.VisRows())
						case "F":
							ws.emptyDockOverride = true
							ws.Settings.ShowBottomDock = true
							if ws.Panels != nil {
								ws.Panels.selectBottomTab(4)
								ws.Panels.findQueryEd.SetCaret(0, ws.Panels.findQueryEd.Len())
								gtx.Execute(key.FocusCmd{Tag: &ws.Panels.findQueryEd})
							}
							ws.StatusBanner = "패턴 검색 및 일괄 치환 탭으로 전환했습니다 (Ctrl+F)"
						case "Z":
							if ke.Modifiers.Contain(key.ModShift) {
								if off, l, rok := keyHC.Buf.Redo(); rok {
									ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
									keyHC.SelectRangeNoHistory(off, l, keyHC.VisRows())
									if ws.SplitDiffMode {
										ws.refreshSplitDiffOffsets()
									}
									ws.Panels.Sync(hc)
									ws.StatusBanner = "다시 실행 (Ctrl+Shift+Z)"
								}
							} else if off, l, uok := keyHC.Buf.Undo(); uok {
								ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
								keyHC.SelectRangeNoHistory(off, l, keyHC.VisRows())
								if ws.SplitDiffMode {
									ws.refreshSplitDiffOffsets()
								}
								ws.Panels.Sync(hc)
								ws.StatusBanner = "실행 취소 (Ctrl+Z)"
							}
						case "Y":
							if off, l, rok := keyHC.Buf.Redo(); rok {
								ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
								keyHC.SelectRangeNoHistory(off, l, keyHC.VisRows())
								if ws.SplitDiffMode {
									ws.refreshSplitDiffOffsets()
								}
								ws.Panels.Sync(hc)
								ws.StatusBanner = "다시 실행 (Ctrl+Y)"
							}
						case "S":
							if ke.Modifiers.Contain(key.ModShift) || keyHC.Buf.FilePath == "" {
								ws.saveAsAction(w, keyHC)
							} else if saved, err := keyHC.Buf.Save(""); err == nil {
								keyHC.RefreshDiskStat()
								ws.recordRecentFile(saved)
								ws.StatusBanner = "저장 완료 (Ctrl+S): " + saved
							} else {
								ws.StatusBanner = "저장 실패: " + err.Error()
							}
						case "A":
							keyHC.SelectRange(0, keyHC.Buf.Len(), keyHC.VisRows())
						case "C":
							ws.copySelectionHex(keyHC, "선택 영역 %d 바이트 Hex 복사 완료 (Ctrl+C)")
						case "V":
							ws.pasteFromClipboard(keyHC)
						case "R":
							ws.generateAndCopyForensicReport(hc)
						}
						continue
					}

					if keyHC == nil {
						continue
					}

					if ke.Name == key.NameF3 && ws.Panels != nil {
						delta := 1
						if ke.Modifiers.Contain(key.ModShift) {
							delta = -1
						}
						ws.StatusBanner = ws.Panels.NavigateSearchMatch(hc, delta)
						continue
					}
					if ke.Name == key.NameF7 && ws.Panels != nil {
						delta := 1
						if ke.Modifiers.Contain(key.ModShift) {
							delta = -1
						}
						ws.StatusBanner = ws.Panels.NavigateDiffEntry(hc, delta)
						continue
					}

					visRows := keyHC.VisRows()
					if keyHC.HandleKeyPress(ke.Name, ke.Modifiers, visRows) {
						ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
						if ws.SplitDiffMode {
							ws.refreshSplitDiffOffsets()
						}
						ws.Panels.Sync(hc)
						continue
					}

					if keyHC.ActivePane == "ASCII" {
						// When the canvas holds keyboard focus, Windows WM_CHAR delivers exact key.EditEvent
						// text (shifted symbols, CapsLock, spacebar) directly to HexCanvas.processEvents.
						// Only fall back to key.Event translation before the canvas acquires focus.
						if !canvasFocused {
							if ch := translateKeyEventToASCII(ke.Name, ke.Modifiers); ch != "" {
								ws.focusCanvas(gtx, keyHC)
								if keyHC.HandleTextInput(ch, visRows) {
									ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
									if ws.SplitDiffMode {
										ws.refreshSplitDiffOffsets()
									}
									ws.Panels.Sync(hc)
								}
							}
						}
					} else if len(ke.Name) == 1 {
						// HEX pane uses physical key events so 0-9 / A-F entry works even with Korean IME active.
						if keyHC.HandleTextInput(string(ke.Name), visRows) {
							ws.ChecksumModal.ClearAppliedForBuf(keyHC.Buf)
							if ws.SplitDiffMode {
								ws.refreshSplitDiffOffsets()
							}
							ws.Panels.Sync(hc)
						}
					}
				}
			}
		}
	}
}

func (ws *WorkstationApp) cycleOpenTab(reverse bool) {
	if len(ws.Canvases) < 2 {
		return
	}
	delta := 1
	if reverse {
		delta = -1
	}
	ws.ShowHomeView = false
	ws.ShowSettingsView = false
	ws.ActiveTab = (ws.ActiveTab + delta + len(ws.Canvases)) % len(ws.Canvases)
	ws.scrollTabIntoView(ws.ActiveTab)
	if ws.Panels != nil {
		ws.Panels.Sync(ws.ActiveCanvas())
	}
}

func (ws *WorkstationApp) openBookmarkDrawerFor(gtx C, target *HexCanvas) {
	if target == nil || target.Buf == nil {
		return
	}
	s, _ := target.SelectionRange()
	ws.bmTargetCanvas = target
	ws.ActiveDrawer = DrawerBookmarkCreator
	ws.bmLabelEditor.SetText(fmt.Sprintf("Bookmark_0x%04X", s))
	ws.bmLabelEditor.SetCaret(0, ws.bmLabelEditor.Len())
	gtx.Execute(key.FocusCmd{Tag: &ws.bmLabelEditor})
}

func (ws *WorkstationApp) openSelectBlockDrawer(gtx C, target *HexCanvas) {
	ws.ActiveDrawer = DrawerSelectBlock
	if target != nil && target.Buf != nil {
		s, l := target.SelectionRange()
		if l <= 0 {
			l = 1
		}
		ws.selBlockStartEd.SetText(fmt.Sprintf("0x%X", s))
		if ws.selBlockEndMode {
			ws.selBlockLenEd.SetText(fmt.Sprintf("0x%X", s+l-1))
		} else {
			ws.selBlockLenEd.SetText(strconv.Itoa(l))
		}
	}
	ws.selBlockStartEd.SetCaret(0, ws.selBlockStartEd.Len())
	gtx.Execute(key.FocusCmd{Tag: &ws.selBlockStartEd})
}

func (ws *WorkstationApp) executeSelectBlock(hc *HexCanvas) bool {
	if hc == nil || hc.Buf == nil || hc.Buf.Len() == 0 {
		ws.StatusBanner = "선택할 데이터가 없습니다."
		return false
	}
	start, err := parseOffsetToken(ws.selBlockStartEd.Text())
	if err != nil || start < 0 {
		ws.StatusBanner = "시작 오프셋 형식 오류: 0x0 또는 0 이상의 정수를 입력하세요."
		return false
	}
	val, err := parseOffsetToken(ws.selBlockLenEd.Text())
	if err != nil || val < 0 {
		ws.StatusBanner = "길이/끝 오프셋 형식 오류: 0 이상의 정수 또는 0xHex를 입력하세요."
		return false
	}
	n := int64(hc.Buf.Len())
	if start >= n {
		start = n - 1
	}
	var length int64
	if ws.selBlockEndMode {
		if val < start {
			start, val = val, start
		}
		if val >= n {
			val = n - 1
		}
		length = val - start + 1
	} else {
		if val <= 0 {
			ws.StatusBanner = "선택 길이는 1 바이트 이상이어야 합니다."
			return false
		}
		length = val
		if start+length > n {
			length = n - start
		}
	}
	hc.SelectRange(int(start), int(length), hc.VisRows())
	if ws.Panels != nil {
		ws.Panels.Sync(hc)
	}
	ws.StatusBanner = fmt.Sprintf("블록 선택 완료: 0x%08X .. 0x%08X (%d B)", start, start+length-1, length)
	return true
}

func (ws *WorkstationApp) copySelectionASCII(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	_, selLen := hc.SelectionRange()
	if selLen <= 0 {
		ws.StatusBanner = "복사할 바이트가 없습니다."
		return
	}
	if selLen > maxClipboardBytes {
		ws.StatusBanner = fmt.Sprintf("클립보드 복사 제한 초과: 선택 크기 %d B (최대 %d MiB)", selLen, maxClipboardBytes/(1024*1024))
		return
	}
	raw := hc.SelectedBytes()
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, b := range raw {
		if (b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\n' || b == '\r' {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('.')
		}
	}
	if platform.SetClipboardText(sb.String()) {
		ws.StatusBanner = fmt.Sprintf("선택 영역 %d 바이트를 ASCII 텍스트로 복사했습니다.", len(raw))
	} else {
		ws.StatusBanner = "클립보드 복사 실패 (다른 프로그램이 클립보드를 사용 중입니다)."
	}
}

func (ws *WorkstationApp) openSelectionInNewTab(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil {
		return
	}
	s, l := hc.SelectionRange()
	if l <= 0 {
		ws.StatusBanner = "새 탭으로 분리할 선택 영역이 없습니다."
		return
	}
	const maxExtractTabBytes = 32 * 1024 * 1024
	if l > maxExtractTabBytes {
		ws.StatusBanner = fmt.Sprintf("새 탭 분리 크기 제한 초과: %d B (최대 %d MiB — 파일로 추출을 사용하세요)", l, maxExtractTabBytes/(1024*1024))
		return
	}
	raw := hc.Buf.GetSlice(s, l)
	buf := buffer.New(raw, "")
	buf.CustomTitle = fmt.Sprintf("%s[0x%X+%dB]", hc.Buf.DisplayName(), s, len(raw))
	ws.AddBufferTab(buf)
	ws.StatusBanner = fmt.Sprintf("선택 블록 0x%08X (%d B)을 새 탭으로 분리했습니다.", s, len(raw))
}

func (ws *WorkstationApp) exportSelectionToFile(hc *HexCanvas) {
	if hc == nil || hc.Buf == nil || ws.Panels == nil || ws.Panels.Hooks.SaveFileAsync == nil {
		return
	}
	s, l := hc.SelectionRange()
	if l <= 0 {
		ws.StatusBanner = "추출할 선택 영역이 없습니다."
		return
	}
	const maxExportBlockBytes = 64 * 1024 * 1024
	if l > maxExportBlockBytes {
		ws.StatusBanner = fmt.Sprintf("블록 추출 제한 초과: %d B (최대 %d MiB)", l, maxExportBlockBytes/(1024*1024))
		return
	}
	raw := hc.Buf.GetSlice(s, l)
	defaultName := fmt.Sprintf("block_0x%X_%dB.bin", s, len(raw))
	ws.Panels.Hooks.SaveFileAsync("AGY-HEX — 선택 영역 파일로 추출", defaultName, func(savePath string) {
		if err := patch.WriteFileAtomic(savePath, raw); err != nil {
			ws.StatusBanner = "선택 영역 파일 추출 실패: " + err.Error()
			return
		}
		ws.StatusBanner = fmt.Sprintf("선택 영역 0x%08X (%d B) 저장 완료: %s", s, len(raw), filepath.Base(savePath))
	})
}

func (ws *WorkstationApp) copySelectionHex(hc *HexCanvas, successFmt string) {
	if hc == nil || hc.Buf == nil {
		return
	}
	_, selLen := hc.SelectionRange()
	if selLen <= 0 {
		ws.StatusBanner = "복사할 바이트가 없습니다."
		return
	}
	if selLen > maxClipboardBytes {
		ws.StatusBanner = fmt.Sprintf("클립보드 복사 제한 초과: 선택 크기 %d B (최대 %d MiB)", selLen, maxClipboardBytes/(1024*1024))
		return
	}
	raw := hc.SelectedBytes()
	hexStr := exporter.Export(raw, "RAW_HEX", 0)
	if platform.SetClipboardText(hexStr) {
		ws.StatusBanner = fmt.Sprintf(successFmt, len(raw))
	} else {
		ws.StatusBanner = "클립보드 복사 실패 (다른 프로그램이 클립보드를 사용 중입니다)."
	}
}

func parseOffsetToken(tok string) (int64, error) {
	s := strings.TrimSpace(tok)
	if s == "" {
		return 0, fmt.Errorf("빈 오프셋")
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		return strconv.ParseInt(s, 0, 64)
	}
	if strings.ContainsAny(strings.ToUpper(s), "ABCDEF") {
		return strconv.ParseInt(s, 16, 64)
	}
	return strconv.ParseInt(s, 10, 64)
}

func (ws *WorkstationApp) executeGoto(hc *HexCanvas, raw string) bool {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" || hc == nil || hc.Buf == nil || hc.Buf.Len() == 0 {
		return false
	}
	var target int64
	var err error
	if strings.HasPrefix(cleaned, "+") {
		d, e := parseOffsetToken(cleaned[1:])
		target, err = int64(hc.CursorOffset)+d, e
	} else if strings.HasPrefix(cleaned, "-") {
		d, e := parseOffsetToken(cleaned[1:])
		target, err = int64(hc.CursorOffset)-d, e
	} else {
		target, err = parseOffsetToken(cleaned)
	}
	if err != nil {
		ws.StatusBanner = "오프셋 형식 오류: 0x100, +16, -0x10 또는 10진수를 입력하세요."
		return false
	}
	if target < 0 {
		target = 0
	}
	if maxOff := int64(hc.Buf.Len() - 1); target > maxOff {
		target = maxOff
	}
	hc.SelectRange(int(target), 1, hc.VisRows())
	ws.Panels.Sync(hc)
	ws.StatusBanner = fmt.Sprintf("오프셋 0x%08X 위치로 이동했습니다.", hc.CursorOffset)
	return true
}

func (ws *WorkstationApp) executeSearch(hc *HexCanvas, query string) bool {
	q := strings.TrimSpace(query)
	if q == "" || hc == nil || hc.Buf == nil || hc.Buf.Len() == 0 {
		return false
	}
	total := hc.Buf.Len()
	matches, err := search.SearchHexPatternReader(hc.Buf, total, q, 250)
	if err != nil || len(matches) == 0 {
		matches = search.SearchTextReader(hc.Buf, total, q, false, 250)
	}
	if len(matches) == 0 {
		ws.StatusBanner = fmt.Sprintf("패턴 불일치: '%s' 결과를 찾을 수 없습니다.", q)
		return false
	}
	chosen := matches[0]
	for _, m := range matches {
		if m.Offset > hc.CursorOffset {
			chosen = m
			break
		}
	}
	hc.SelectRange(chosen.Offset, chosen.Length, hc.VisRows())
	ws.Panels.Sync(hc)
	ws.StatusBanner = fmt.Sprintf("패턴 검색: 총 %d건 중 0x%08X (%d B) 이동", len(matches), chosen.Offset, chosen.Length)
	return true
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
	if hc.Buf.ReadOnly {
		ws.StatusBanner = "읽기 전용 버퍼에는 붙여넣을 수 없습니다."
		return
	}
	clipText, ok := platform.GetClipboardText()
	if !ok || clipText == "" || (hc.ActivePane == "HEX" && strings.TrimSpace(clipText) == "") {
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
	if len(payload) == 0 {
		return
	}
	if len(payload) > maxClipboardBytes {
		ws.StatusBanner = fmt.Sprintf("클립보드 붙여넣기 제한 초과: %d B (최대 %d MiB)", len(payload), maxClipboardBytes/(1024*1024))
		return
	}
	if hc.CursorOffset < 0 {
		hc.CursorOffset = 0
	} else if hc.CursorOffset > hc.Buf.Len() {
		hc.CursorOffset = hc.Buf.Len()
	}

	var changed bool
	isRAM := hc.Buf.SourceKind == "RAM"
	if (hc.OverwriteMode || isRAM) && hc.Buf.Len() > 0 {
		curLen := hc.Buf.Len()
		if hc.CursorOffset >= curLen {
			if hc.canAutoGrow() {
				changed = hc.Buf.InsertBytes(curLen, payload, "Paste append from clipboard")
			}
		} else if hc.CursorOffset+len(payload) > curLen && hc.canAutoGrow() {
			changed = hc.Buf.OverwriteExtend(hc.CursorOffset, payload, "Paste overwrite & extend")
		} else {
			changed = hc.Buf.WriteBytes(hc.CursorOffset, payload, "Paste from clipboard")
		}
	} else if !isRAM {
		changed = hc.Buf.InsertBytes(hc.CursorOffset, payload, "Paste insert from clipboard")
	}
	if changed {
		ws.ChecksumModal.ClearAppliedForBuf(hc.Buf)
		hc.SelectRangeNoHistory(hc.CursorOffset, len(payload), hc.VisRows())
		if ws.SplitDiffMode {
			ws.refreshSplitDiffOffsets()
		}
		ws.Panels.Sync(ws.ActiveCanvas())
		ws.StatusBanner = fmt.Sprintf("클립보드에서 %d 바이트 붙여넣기 완료 (Ctrl+V)", len(payload))
	} else {
		ws.StatusBanner = "붙여넣기 실패 (버퍼 크기 제한 또는 읽기 전용 상태 확인)"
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

	bmSnap := buf.BookmarksSnapshot()
	bms := make([][3]string, len(bmSnap))
	for i, bm := range bmSnap {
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
	if dumpLen > maxReportDumpBytes {
		dumpLen = maxReportDumpBytes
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
			if ws.ChecksumModal.IsPathApplied(buf, e.Path) {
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

	clipOK := platform.SetClipboardText(repText)
	reportPath := filepath.Join(ws.RootDir, "forensic_report.md")
	writeErr := patch.WriteFileAtomic(reportPath, []byte(repText))
	switch {
	case clipOK && writeErr == nil:
		ws.StatusBanner = "노션용 마크다운 포렌식 리포트가 클립보드 복사 및 forensic_report.md에 저장되었습니다."
	case !clipOK && writeErr == nil:
		ws.StatusBanner = "forensic_report.md 저장 완료 (단 클립보드 복사는 실패했습니다)."
	case clipOK && writeErr != nil:
		ws.StatusBanner = "클립보드 복사 완료 (단 forensic_report.md 저장 실패: " + writeErr.Error() + ")"
	default:
		ws.StatusBanner = "리포트 복사 및 저장 실패: " + writeErr.Error()
	}
}
