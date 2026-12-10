package ui

import (
	"fmt"
	"image"
	"strings"

	"gioui.org/app"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
)

type paletteCommand struct {
	Category string
	Title    string
	Keywords string
	Shortcut string
	Run      func(gtx C, w *app.Window, hc *HexCanvas)
}

// CommandPaletteState holds the searchable command palette (Ctrl+Shift+P) & shortcut cheat-sheet (F1).
type CommandPaletteState struct {
	Visible    bool
	HelpMode   bool
	queryEd    widget.Editor
	lastQuery  string
	selected   int
	list       widget.List
	rowClicks  VirtualClickPool
	btnTabCmd  widget.Clickable
	btnTabHelp widget.Clickable
	btnClose   widget.Clickable
	backdrop   int
	cardTag    int
}

type shortcutDocEntry struct {
	Group    string
	Keys     string
	Action   string
	Keywords string
}

var shortcutHelpEntries = []shortcutDocEntry{
	{"파일·탭", "Ctrl+N", "새 빈 바이너리 탭 만들기", "new file tab"},
	{"파일·탭", "Ctrl+O", "바이너리 파일 열기", "open file"},
	{"파일·탭", "Ctrl+S / Ctrl+Shift+S", "저장 / 다른 이름으로 저장", "save as"},
	{"파일·탭", "Ctrl+W", "현재 탭 닫기", "close tab"},
	{"파일·탭", "Ctrl+Tab / Ctrl+Shift+Tab", "열린 탭 다음 / 이전 순환", "switch tab"},
	{"탐색", "Ctrl+G", "오프셋 이동 입력창 포커스 (0x100, +16, 10진수)", "goto offset jump"},
	{"탐색", "Ctrl+F", "하단 패턴 검색·치환 탭 열기 및 검색창 포커스", "find search pattern"},
	{"탐색", "F3 / Shift+F3", "다음 / 이전 검색 일치 항목으로 이동", "next prev search"},
	{"탐색", "F7 / Shift+F7", "다음 / 이전 Binary Diff 차이 항목으로 이동", "next prev diff"},
	{"탐색", "Alt+← / Alt+→", "점프 히스토리 이전 / 다음 탐색 위치로 이동", "back forward history jump"},
	{"탐색", "Home / End / Ctrl+Home / Ctrl+End", "행 시작·끝 / 파일 시작·끝 이동", "home end"},
	{"탐색", "Shift+마우스 휠", "Hex 캔버스 수평 스크롤 (32열/분할 비교)", "horizontal scroll"},
	{"편집", "Tab", "HEX ↔ ASCII 입력 패널 전환", "pane switch hex ascii"},
	{"편집", "Insert", "OVERWRITE ↔ INSERT 바이트 입력 모드 전환", "overwrite insert"},
	{"편집", "Ctrl+Z / Ctrl+Y (Ctrl+Shift+Z)", "실행 취소 / 다시 실행", "undo redo"},
	{"편집", "Ctrl+C / Ctrl+V / Ctrl+A", "Hex 복사 / 클립보드 붙여넣기 / 전체 선택", "copy paste select all"},
	{"편집", "Ctrl+D", "현재 위치 북마크 추가 드로어 열기", "bookmark"},
	{"분석·도구", "Ctrl+R", "노션용 마크다운 포렌식 리포트 복사 및 저장", "report markdown notion"},
	{"분석·도구", "Ctrl+Shift+P / F1", "커맨드 팔레트 / 단축키 도움말 열기", "command palette help"},
	{"분석·도구", "Esc", "모달·메뉴·드로어·설정 닫기 또는 입력창 포커스 해제", "escape close blur"},
}

func (ws *WorkstationApp) initCommandPalette() {
	cp := &ws.CommandPalette
	cp.queryEd.SingleLine = true
	cp.queryEd.Submit = true
	cp.list.Axis = layout.Vertical
}

func (ws *WorkstationApp) openCommandPalette(gtx C, helpMode bool) {
	cp := &ws.CommandPalette
	cp.Visible = true
	cp.HelpMode = helpMode
	cp.selected = 0
	cp.list.Position = layout.Position{}
	cp.queryEd.SetText("")
	cp.lastQuery = ""
	gtx.Execute(key.FocusCmd{Tag: &cp.queryEd})
}

func (ws *WorkstationApp) buildPaletteCommands() []paletteCommand {
	openBottom := func(tabIdx int, title string) func(gtx C, w *app.Window, hc *HexCanvas) {
		return func(gtx C, w *app.Window, hc *HexCanvas) {
			if ws.Panels == nil {
				return
			}
			ws.ShowHomeView = false
			ws.ShowSettingsView = false
			ws.emptyDockOverride = true
			ws.Settings.ShowBottomDock = true
			ws.Panels.selectBottomTab(tabIdx)
			if tabIdx == 4 {
				ws.Panels.findQueryEd.SetCaret(0, ws.Panels.findQueryEd.Len())
				gtx.Execute(key.FocusCmd{Tag: &ws.Panels.findQueryEd})
			} else {
				ws.focusCanvas(gtx, hc)
			}
			ws.StatusBanner = fmt.Sprintf("하단 분석 탭 열기: %s", title)
		}
	}

	cmds := []paletteCommand{
		{"파일", "새 빈 파일 탭 만들기", "new untitled buffer", "Ctrl+N", func(gtx C, w *app.Window, hc *HexCanvas) { ws.createNewUntitledTab() }},
		{"파일", "바이너리 파일 열기...", "open file disk", "Ctrl+O", func(gtx C, w *app.Window, hc *HexCanvas) { ws.openFileAction(w) }},
		{"파일", "현재 파일 저장", "save file", "Ctrl+S", func(gtx C, w *app.Window, hc *HexCanvas) {
			if hc == nil || hc.Buf == nil {
				return
			}
			if hc.Buf.FilePath == "" {
				ws.saveAsAction(w, hc)
			} else if saved, err := hc.Buf.Save(""); err == nil {
				hc.RefreshDiskStat()
				ws.recordRecentFile(saved)
				ws.StatusBanner = "저장 완료: " + saved
			} else {
				ws.StatusBanner = "저장 실패: " + err.Error()
			}
		}},
		{"파일", "다른 이름으로 저장...", "save as export", "Ctrl+Shift+S", func(gtx C, w *app.Window, hc *HexCanvas) { ws.saveAsAction(w, hc) }},
		{"파일", "분석 세션 저장 (.agyproj)", "project session save", "", func(gtx C, w *app.Window, hc *HexCanvas) { ws.saveProjectAction(w) }},
		{"파일", "분석 세션 불러오기 (.agyproj)", "project session load", "", func(gtx C, w *app.Window, hc *HexCanvas) { ws.loadProjectAction(w) }},
		{"탐색", "오프셋으로 이동 (Goto)", "goto jump address offset", "Ctrl+G", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.ShowHomeView = false
			ws.ShowSettingsView = false
			ws.gotoEditor.SetCaret(0, ws.gotoEditor.Len())
			gtx.Execute(key.FocusCmd{Tag: &ws.gotoEditor})
		}},
		{"탐색", "점프 히스토리: 이전 위치로 돌아가기", "jump back previous history", "Alt+←", func(gtx C, w *app.Window, hc *HexCanvas) {
			if hc != nil {
				if off, ok := hc.JumpBack(hc.VisRows()); ok {
					ws.Panels.Sync(hc)
					ws.StatusBanner = fmt.Sprintf("이전 탐색 위치로 이동: 0x%08X", off)
				}
			}
		}},
		{"탐색", "점프 히스토리: 다음 위치로 이동", "jump forward next history", "Alt+→", func(gtx C, w *app.Window, hc *HexCanvas) {
			if hc != nil {
				if off, ok := hc.JumpForward(hc.VisRows()); ok {
					ws.Panels.Sync(hc)
					ws.StatusBanner = fmt.Sprintf("다음 탐색 위치로 이동: 0x%08X", off)
				}
			}
		}},
		{"선택", "범위 지정 선택 드로어 열기 (Select Block)", "select block range length offset", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openSelectBlockDrawer(gtx, hc)
		}},
		{"선택", "선택 영역 새 탭으로 분리", "extract selection new tab slice", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openSelectionInNewTab(hc)
		}},
		{"선택", "선택 영역 바이너리 파일로 추출...", "export block selection save file", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.exportSelectionToFile(hc)
		}},
		{"선택", "선택 영역 ASCII 텍스트 복사", "copy ascii text clipboard", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.copySelectionASCII(hc)
		}},
		{"편집", "현재 위치 북마크 추가", "bookmark add annotation", "Ctrl+D", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openBookmarkDrawerFor(gtx, hc)
		}},
		{"편집", "패턴 채우기 / 비트 연산 드로어 열기", "fill bitwise xor shift add", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.ActiveDrawer = DrawerFillAndBitwise
		}},
		{"편집", "코드 변환 내보내기 드로어 열기 (Go/C/Rust/Python)", "code export array hex dump", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.ActiveDrawer = DrawerCodeExporter
		}},
		{"도구", "수식·진법·비트 계산기 드로어 열기 (Hex/Dec/Bin)", "calculator expression bitwise math hex dec bin", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.ShowHomeView = false
			ws.ShowSettingsView = false
			ws.ActiveDrawer = DrawerCalculator
			gtx.Execute(key.FocusCmd{Tag: &ws.calcEd})
		}},
		{"도구", "내장 구조체 템플릿 라이브 에디터 열기 (.hexpat / C .h)", "template live editor hexpat struct c header code", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openTemplateEditorModal(gtx)
		}},
		{"도구", "체크섬 검사 및 선택 복구 열기", "checksum crc32 repair png pe zip", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openChecksumModalFor(hc)
		}},
		{"도구", "시스템 도구 열기 (프로세스 RAM / 원시 디스크)", "system ram process disk sector", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openSystemModal()
		}},
		{"도구", "프로세스 RAM 값 스캐너 열기 (1차 스캔 / 재검색)", "ram scanner cheat engine value memory search", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openSystemModal()
			ws.SystemModal.ActiveTab = 2
		}},
		{"도구", "좌우 분할 비교 (Split Diff) 토글", "split diff compare side by side", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.toggleSplitDiff(ws.Panels.diffTargetIdx)
		}},
		{"도구", "바이트 히트맵 오버레이 토글", "heatmap overlay color", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			if hc != nil {
				hc.HeatmapMode = !hc.HeatmapMode
			}
		}},
		{"도구", "텍스트 인코딩 전환 (ASCII/UTF-8/UTF-16LE/EBCDIC)", "encoding charset utf8 utf16 ebcdic", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			if hc != nil {
				hc.TextEncoding = NextTextEncoding(hc.TextEncoding)
				ws.StatusBanner = fmt.Sprintf("텍스트 뷰 인코딩 전환: %s", hc.TextEncoding)
			}
		}},
		{"도구", "노션 마크다운 포렌식 리포트 복사/저장", "forensic report markdown notion", "Ctrl+R", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.generateAndCopyForensicReport(hc)
		}},
		{"도구", "단일 파일 HTML 포렌식 리포트 저장...", "html report export svg chart forensic", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.exportHTMLReportAction(w, hc)
		}},
		{"도구", "커스텀 구조체 템플릿 열기 (.hexpat / .bt / .json / .h)", "template struct hexpat header", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.openTemplateAction(w)
		}},
		{"도구", "Protobuf 원시 와이어 강제 디코딩 (선택 영역 또는 전체)", "protobuf proto wire decode struct", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			if n, ok := ws.Panels.ApplyBuiltinPresetTemplate("protobuf", hc); ok {
				ws.Settings.ShowLeftDock = true
				ws.StatusBanner = fmt.Sprintf("Protobuf 원시 와이어 디코딩 완료 (%d 필드)", n)
			}
		}},
		{"도구", "ASN.1 / DER 인증서·TLV 강제 디코딩 (선택 영역 또는 전체)", "asn1 der x509 pkcs oid certificate decode", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			if n, ok := ws.Panels.ApplyBuiltinPresetTemplate("asn1", hc); ok {
				ws.Settings.ShowLeftDock = true
				ws.StatusBanner = fmt.Sprintf("ASN.1/DER 트리 디코딩 완료 (%d 노드)", n)
			}
		}},
		{"도구", "환경 설정 열기", "settings preferences theme font", "", func(gtx C, w *app.Window, hc *HexCanvas) {
			ws.ShowSettingsView = true
			ws.ShowHomeView = false
		}},
	}

	tabKeywords := [14]string{
		"hash md5 sha1 sha256 crc32",
		"entropy histogram distribution",
		"strings ascii utf16 extract",
		"disasm assembly x86 arm64 riscv mips cfg",
		"search find replace regex hex",
		"diff binary compare resync merge",
		"patch ips bps bsdiff script",
		"yara scan rule signature",
		"crypto decrypt xor base64 aes pipeline",
		"carve embedded file signature",
		"pe analysis mitre attack rich header",
		"ioc url ip email domain registry pdb",
		"xref symbol function call reference",
		"visual pixel image digram",
	}
	for i, title := range bottomDockTabTitles {
		shortcut := ""
		if i == 4 {
			shortcut = "Ctrl+F"
		}
		cmds = append(cmds, paletteCommand{
			Category: "분석 탭",
			Title:    "하단 콘솔: " + title,
			Keywords: tabKeywords[i],
			Shortcut: shortcut,
			Run:      openBottom(i, title),
		})
	}
	return cmds
}

func (ws *WorkstationApp) layoutCommandPalette(gtx C, w *app.Window, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	cp := &ws.CommandPalette

	if cp.btnClose.Clicked(gtx) {
		cp.Visible = false
		ws.focusCanvas(gtx, hc)
		return D{Size: gtx.Constraints.Max}
	}
	if cp.btnTabCmd.Clicked(gtx) {
		cp.HelpMode = false
		cp.selected = 0
		cp.list.Position = layout.Position{}
		gtx.Execute(key.FocusCmd{Tag: &cp.queryEd})
	}
	if cp.btnTabHelp.Clicked(gtx) {
		cp.HelpMode = true
		cp.selected = 0
		cp.list.Position = layout.Position{}
		gtx.Execute(key.FocusCmd{Tag: &cp.queryEd})
	}

	submit := false
	for {
		ev, ok := cp.queryEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submit = true
		}
	}

	q := strings.ToLower(strings.TrimSpace(cp.queryEd.Text()))
	if q != cp.lastQuery {
		cp.lastQuery = q
		cp.selected = 0
		cp.list.Position = layout.Position{}
	}

	var filteredCmds []paletteCommand
	var filteredHelp []shortcutDocEntry
	if cp.HelpMode {
		for _, h := range shortcutHelpEntries {
			if q == "" ||
				strings.Contains(strings.ToLower(h.Group), q) ||
				strings.Contains(strings.ToLower(h.Keys), q) ||
				strings.Contains(strings.ToLower(h.Action), q) ||
				strings.Contains(strings.ToLower(h.Keywords), q) {
				filteredHelp = append(filteredHelp, h)
			}
		}
	} else {
		allCmds := ws.buildPaletteCommands()
		for _, cmd := range allCmds {
			if q == "" ||
				strings.Contains(strings.ToLower(cmd.Category), q) ||
				strings.Contains(strings.ToLower(cmd.Title), q) ||
				strings.Contains(strings.ToLower(cmd.Keywords), q) ||
				strings.Contains(strings.ToLower(cmd.Shortcut), q) {
				filteredCmds = append(filteredCmds, cmd)
			}
		}
	}

	itemCount := len(filteredCmds)
	if cp.HelpMode {
		itemCount = len(filteredHelp)
	}
	if cp.selected >= itemCount {
		cp.selected = max(0, itemCount-1)
	}

	// Arrow-key navigation inside the palette list while typing in queryEd
	for {
		ev, ok := gtx.Event(
			key.Filter{Name: key.NameUpArrow},
			key.Filter{Name: key.NameDownArrow},
			key.Filter{Name: key.NameReturn},
			key.Filter{Name: key.NameEnter},
		)
		if !ok {
			break
		}
		ke, isK := ev.(key.Event)
		if !isK || ke.State != key.Press {
			continue
		}
		switch ke.Name {
		case key.NameUpArrow:
			if itemCount > 0 {
				cp.selected = (cp.selected - 1 + itemCount) % itemCount
			}
		case key.NameDownArrow:
			if itemCount > 0 {
				cp.selected = (cp.selected + 1) % itemCount
			}
		case key.NameReturn, key.NameEnter:
			submit = true
		}
	}

	cp.rowClicks.BeginFrame()
	if i, ok := cp.rowClicks.Clicked(gtx, itemCount); ok {
		cp.selected = i
		if !cp.HelpMode {
			submit = true
		}
	}

	if submit && !cp.HelpMode && cp.selected >= 0 && cp.selected < len(filteredCmds) {
		chosen := filteredCmds[cp.selected]
		cp.Visible = false
		if chosen.Run != nil {
			chosen.Run(gtx, w, hc)
		}
		return D{Size: gtx.Constraints.Max}
	}

	// Card click absorber (must be processed before backdrop click dismissal)
	for {
		_, ok := gtx.Event(pointer.Filter{
			Target:  &cp.cardTag,
			Kinds:   pointer.Press | pointer.Release | pointer.Scroll,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
	}
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  &cp.backdrop,
			Kinds:   pointer.Press | pointer.Release | pointer.Drag | pointer.Scroll | pointer.Move,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
		if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press {
			cp.Visible = false
			ws.focusCanvas(gtx, hc)
			return D{Size: gtx.Constraints.Max}
		}
	}

	backdropSz := gtx.Constraints.Max
	if backdropSz.X > 0 && backdropSz.Y > 0 {
		bStack := clip.Rect{Max: backdropSz}.Push(gtx.Ops)
		event.Op(gtx.Ops, &cp.backdrop)
		FillRect(gtx, backdropSz, ARGB(0xB8090B0F))
		bStack.Pop()
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(660))
		if maxW := gtx.Constraints.Max.X - 40; cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
		}
		cardH := gtx.Dp(unit.Dp(470))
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
				FillCardRRect(gtx, image.Rect(0, 0, cardW, cardH), rad, p.BilletPanel, p.SignalAmber)
				cStack := clip.Rect{Max: image.Pt(cardW, cardH)}.Push(gtx.Ops)
				event.Op(gtx.Ops, &cp.cardTag)
				cStack.Pop()
				return D{Size: image.Pt(cardW, cardH)}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// Header
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &cp.btnTabCmd, "커맨드 팔레트 (Ctrl+Shift+P)", false, !cp.HelpMode)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &cp.btnTabHelp, "단축키 도움말 (F1)", false, cp.HelpMode)
										}),
									)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &cp.btnClose, "닫기 (Esc)", false, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						// Search input
						layout.Rigid(func(gtx C) D {
							hint := "실행할 명령·분석 탭 검색 (예: disasm, yara, 체크섬, 북마크, 범위 선택)..."
							if cp.HelpMode {
								hint = "단축키 또는 기능 검색 (예: Ctrl+G, Alt, 점프, 스크롤)..."
							}
							return DrawEditorBox(gtx, th, &cp.queryEd, hint, unit.Dp(628), false)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						// Result list
						layout.Flexed(1, func(gtx C) D {
							if itemCount == 0 {
								return layout.Center.Layout(gtx, func(gtx C) D {
									return DrawLabel(gtx, th, "일치하는 항목이 없습니다.", unit.Sp(11.5), p.TextMuted, false)
								})
							}
							return cp.list.Layout(gtx, itemCount, func(gtx C, i int) D {
								clk := cp.rowClicks.Get(i)
								return clk.Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									rowH := gtx.Dp(unit.Dp(30))
									rw := gtx.Constraints.Max.X
									bg := p.ChassisSlate
									if i == cp.selected {
										bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.22)
									} else if clk.Hovered() {
										bg = p.HeaderStrip
									} else if i%2 == 1 {
										bg = ARGB(0xFF171A1F)
									}
									FillRect(gtx, image.Pt(rw, rowH), bg)
									gtxRow := gtx
									gtxRow.Constraints.Min = image.Pt(rw, rowH)
									gtxRow.Constraints.Max = image.Pt(rw, rowH)
									layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtxRow, func(gtx C) D {
										if cp.HelpMode {
											h := filteredHelp[i]
											return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx C) D {
													cw := gtx.Dp(unit.Dp(74))
													gtx.Constraints.Min.X = cw
													gtx.Constraints.Max.X = cw
													return DrawLabel(gtx, th, "["+h.Group+"]", unit.Sp(10), p.DiagTeal, true)
												}),
												layout.Flexed(1, func(gtx C) D {
													return DrawLabel(gtx, th, h.Action, unit.Sp(11), p.TextAlabaster, i == cp.selected)
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
												layout.Rigid(func(gtx C) D {
													return DrawMonoLabel(gtx, th, h.Keys, unit.Sp(10.5), p.SignalAmber, true)
												}),
											)
										}
										cmd := filteredCmds[i]
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												cw := gtx.Dp(unit.Dp(66))
												gtx.Constraints.Min.X = cw
												gtx.Constraints.Max.X = cw
												return DrawLabel(gtx, th, "["+cmd.Category+"]", unit.Sp(10), p.DiagTeal, true)
											}),
											layout.Flexed(1, func(gtx C) D {
												fg := p.TextAlabaster
												if i == cp.selected {
													fg = p.SignalAmber
												}
												return DrawLabel(gtx, th, cmd.Title, unit.Sp(11.5), fg, i == cp.selected)
											}),
											layout.Rigid(func(gtx C) D {
												if cmd.Shortcut == "" {
													return D{}
												}
												return DrawMonoLabel(gtx, th, cmd.Shortcut, unit.Sp(10.5), p.TextSilver, true)
											}),
										)
									})
									return D{Size: image.Pt(rw, rowH)}
								})
							})
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							tip := "↑/↓ 이동 · Enter 실행 · Esc 닫기"
							if cp.HelpMode {
								tip = "키워드로 단축키 필터링 · Esc 닫기"
							}
							return DrawLabel(gtx, th, tip, unit.Sp(10.5), p.TextMuted, false)
						}),
					)
				})
			}),
		)
	})
}
