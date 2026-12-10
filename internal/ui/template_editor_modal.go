package ui

import (
	"fmt"
	"image"
	"path/filepath"
	"strings"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
)

// TemplateEditorModalState holds state for the built-in live .hexpat / C .h template editor modal.
type TemplateEditorModalState struct {
	Visible   bool
	nameEd    widget.Editor
	codeEd    widget.Editor
	statusMsg string
	isError   bool

	btnPresetC      widget.Clickable
	btnPresetHexpat widget.Clickable
	btnPresetTLV    widget.Clickable
	btnApply        widget.Clickable
	btnSaveFile     widget.Clickable
	btnClose        widget.Clickable

	backdrop int
	cardTag  int
}

const (
	tplSnippetC = `// C Header (.h) — 자동으로 .hexpat로 변환되어 파싱됩니다
#define MAGIC_LEN 4

typedef struct _PACKET_HEADER {
    char     magic[MAGIC_LEN];
    uint16_t version;
    uint16_t flags;
    uint32_t timestamp;
    uint32_t payload_size;
} PACKET_HEADER;
`
	tplSnippetHexpat = `// .hexpat 비트필드 및 구조체 예제
bitfield StatusFlags {
    enabled : 1;
    mode    : 3;
    reserved: 4;
};

struct FirmwareHeader {
    char magic[4];
    u8   ver_major;
    u8   ver_minor;
    u16  build_year;
    u32  timestamp;
    StatusFlags flags;
};

FirmwareHeader hdr @ 0x00;
`
	tplSnippetTLV = `// 가변 길이 TLV 레코드 구조체 예제
struct TLVRecord {
    u8  tag;
    u8  flags;
    u16 length;
    u8  value[length];
};

TLVRecord rec @ 0x00;
`
)

func (ws *WorkstationApp) initTemplateEditorModal() {
	te := &ws.TemplateEditor
	te.nameEd.SingleLine = true
	te.nameEd.Submit = true
	te.nameEd.SetText("live_template.hexpat")
	te.codeEd.SingleLine = false
	te.codeEd.SetText(tplSnippetHexpat)
	te.statusMsg = "코드를 수정한 뒤 [즉시 적용]을 누르면 현재 탭의 구조체 트리에 바로 반영됩니다 (.hexpat / C .h 자동 인식)."
}

func (ws *WorkstationApp) openTemplateEditorModal(gtx C) {
	te := &ws.TemplateEditor
	te.Visible = true
	if strings.TrimSpace(te.codeEd.Text()) == "" {
		te.codeEd.SetText(tplSnippetHexpat)
	}
	if strings.TrimSpace(te.nameEd.Text()) == "" {
		te.nameEd.SetText("live_template.hexpat")
	}
	gtx.Execute(key.FocusCmd{Tag: &te.codeEd})
}

func (ws *WorkstationApp) isTemplateEditorFocused(gtx C) bool {
	if !ws.TemplateEditor.Visible {
		return false
	}
	return gtx.Source.Focused(&ws.TemplateEditor.codeEd) || gtx.Source.Focused(&ws.TemplateEditor.nameEd)
}

func (ws *WorkstationApp) layoutTemplateEditorModal(gtx C, hc *HexCanvas) D {
	p := InstrumentColors
	th := ws.Theme
	te := &ws.TemplateEditor

	if te.btnClose.Clicked(gtx) {
		te.Visible = false
		ws.focusCanvas(gtx, hc)
		return D{Size: gtx.Constraints.Max}
	}
	if te.btnPresetC.Clicked(gtx) {
		te.nameEd.SetText("packet_header.h")
		te.codeEd.SetText(tplSnippetC)
		te.isError = false
		te.statusMsg = "C 헤더(.h) 프리셋이 로드되었습니다."
	}
	if te.btnPresetHexpat.Clicked(gtx) {
		te.nameEd.SetText("firmware_header.hexpat")
		te.codeEd.SetText(tplSnippetHexpat)
		te.isError = false
		te.statusMsg = ".hexpat 비트필드 프리셋이 로드되었습니다."
	}
	if te.btnPresetTLV.Clicked(gtx) {
		te.nameEd.SetText("tlv_record.hexpat")
		te.codeEd.SetText(tplSnippetTLV)
		te.isError = false
		te.statusMsg = "TLV 레코드 프리셋이 로드되었습니다."
	}

	applyNow := te.btnApply.Clicked(gtx)
	for {
		ev, ok := te.nameEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applyNow = true
		}
	}
	for {
		_, ok := te.codeEd.Update(gtx)
		if !ok {
			break
		}
	}
	// Ctrl+Enter quick apply while editing template code
	for {
		ev, ok := gtx.Event(
			key.Filter{Name: key.NameReturn, Required: key.ModShortcut},
			key.Filter{Name: key.NameEnter, Required: key.ModShortcut},
		)
		if !ok {
			break
		}
		if ke, isK := ev.(key.Event); isK && ke.State == key.Press {
			applyNow = true
		}
	}

	if applyNow {
		name := strings.TrimSpace(te.nameEd.Text())
		if name == "" {
			name = "live_template.hexpat"
		}
		src := te.codeEd.Text()
		if strings.TrimSpace(src) == "" {
			te.isError = true
			te.statusMsg = "오류: 템플릿 코드가 비어 있습니다."
		} else if err := ws.Panels.SetCustomTemplate(name, []byte(src), hc); err != nil {
			te.isError = true
			te.statusMsg = "파싱 오류: " + err.Error()
		} else {
			ws.Panels.mu.Lock()
			nFields := len(ws.Panels.StructFields)
			ws.Panels.mu.Unlock()
			te.isError = false
			te.statusMsg = fmt.Sprintf("적용 완료: %s — %d개 구조체 필드 파싱됨 (좌측 패널 반영)", name, nFields)
			ws.StatusBanner = fmt.Sprintf("라이브 템플릿 적용 완료: %s (%d 필드)", name, nFields)
			ws.Settings.ShowLeftDock = true
		}
	}

	if te.btnSaveFile.Clicked(gtx) {
		defName := strings.TrimSpace(te.nameEd.Text())
		if defName == "" {
			defName = "custom_template.hexpat"
		}
		srcBytes := []byte(te.codeEd.Text())
		go func(name string, payload []byte) {
			savePath, ok := platform.SaveFileDialog("AGY-HEX — 구조체 템플릿 저장 (.hexpat / .h)", name)
			if !ok || savePath == "" {
				return
			}
			err := patch.WriteFileAtomic(savePath, payload)
			ws.asyncActions <- func() {
				if err != nil {
					te.isError = true
					te.statusMsg = "저장 실패: " + err.Error()
				} else {
					te.isError = false
					te.statusMsg = fmt.Sprintf("파일 저장 완료: %s (%d B)", filepath.Base(savePath), len(payload))
					ws.StatusBanner = te.statusMsg
				}
			}
			ws.invalidateWin()
		}(defName, srcBytes)
	}

	// Card click absorber before backdrop
	for {
		_, ok := gtx.Event(pointer.Filter{
			Target:  &te.cardTag,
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
			Target:  &te.backdrop,
			Kinds:   pointer.Press | pointer.Release | pointer.Drag | pointer.Scroll | pointer.Move,
			ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
		if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press {
			te.Visible = false
			ws.focusCanvas(gtx, hc)
			return D{Size: gtx.Constraints.Max}
		}
	}

	backdropSz := gtx.Constraints.Max
	if backdropSz.X > 0 && backdropSz.Y > 0 {
		bStack := clip.Rect{Max: backdropSz}.Push(gtx.Ops)
		event.Op(gtx.Ops, &te.backdrop)
		FillRect(gtx, backdropSz, ARGB(0xC2090B0F))
		bStack.Pop()
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		cardW := gtx.Dp(unit.Dp(760))
		if maxW := gtx.Constraints.Max.X - 40; cardW > maxW {
			cardW = maxW
		}
		if cardW < 0 {
			cardW = 0
		}
		cardH := gtx.Dp(unit.Dp(540))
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
				event.Op(gtx.Ops, &te.cardTag)
				cStack.Pop()
				return D{Size: image.Pt(cardW, cardH)}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// Header
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									return DrawLabel(gtx, th, "구조체 템플릿 라이브 에디터 (.hexpat / C .h / JSON)", unit.Sp(13.5), p.SignalAmber, true)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnClose, "닫기 (Esc)", false, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						// Name + Presets + Actions
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawEditorBox(gtx, th, &te.nameEd, "template.hexpat", unit.Dp(170), true)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnPresetC, "C 헤더", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnPresetHexpat, ".hexpat", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnPresetTLV, "TLV", false, false)
								}),
								layout.Flexed(1, func(gtx C) D { return D{} }),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnSaveFile, "파일 저장", false, false)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &te.btnApply, "즉시 적용 (Ctrl+Enter)", true, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						// Multi-line monospace code editor well
						layout.Flexed(1, func(gtx C) D {
							sz := gtx.Constraints.Max
							border := p.HairlineRule
							if gtx.Source.Focused(&te.codeEd) {
								border = p.SignalAmber
							}
							FillCardRRect(gtx, image.Rectangle{Max: sz}, gtx.Dp(unit.Dp(6)), p.InputWell, border)
							return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx C) D {
								me := material.Editor(th.Mat, &te.codeEd, "// 여기에 .hexpat 또는 C struct (.h) 정의를 작성하세요...")
								me.Font = th.MonoFont
								me.TextSize = unit.Sp(12)
								me.Color = p.TextAlabaster
								me.HintColor = p.TextMuted
								me.SelectionColor = WithAlpha(p.LogicBlue, 120)
								return me.Layout(gtx)
							})
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						// Footer status
						layout.Rigid(func(gtx C) D {
							col := p.DiagTeal
							if te.isError {
								col = p.AlertRust
							}
							return DrawWrappedLabel(gtx, th, te.statusMsg, unit.Sp(10.5), col, te.isError)
						}),
					)
				})
			}),
		)
	})
}
