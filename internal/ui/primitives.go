package ui

import (
	"image"
	"image/color"
	"math"

	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

type (
	C = layout.Context
	D = layout.Dimensions
)

// FillRect fills a rectangle of size sz with col.
func FillRect(gtx C, sz image.Point, col color.NRGBA) {
	if sz.X <= 0 || sz.Y <= 0 {
		return
	}
	defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
	paint.ColorOp{Color: col}.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
}

// FillBox fills an arbitrary image.Rectangle with col.
func FillBox(gtx C, r image.Rectangle, col color.NRGBA) {
	if r.Dx() <= 0 || r.Dy() <= 0 {
		return
	}
	defer clip.Rect(r).Push(gtx.Ops).Pop()
	paint.ColorOp{Color: col}.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
}

// FillRRect fills an image.Rectangle with rounded corners of radius px.
func FillRRect(gtx C, r image.Rectangle, radius int, col color.NRGBA) {
	if r.Dx() <= 0 || r.Dy() <= 0 {
		return
	}
	if radius <= 0 {
		FillBox(gtx, r, col)
		return
	}
	rr := clip.RRect{
		Rect: r,
		SE:   radius,
		SW:   radius,
		NW:   radius,
		NE:   radius,
	}
	defer rr.Push(gtx.Ops).Pop()
	paint.ColorOp{Color: col}.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
}

// FillTopRRect fills an image.Rectangle with rounded top corners and flat bottom corners (for commercial tabs).
func FillTopRRect(gtx C, r image.Rectangle, radius int, col color.NRGBA) {
	if r.Dx() <= 0 || r.Dy() <= 0 {
		return
	}
	rr := clip.RRect{
		Rect: r,
		NW:   radius,
		NE:   radius,
		SE:   0,
		SW:   0,
	}
	defer rr.Push(gtx.Ops).Pop()
	paint.ColorOp{Color: col}.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
}

// BlendOpaque linearly blends tint over base and returns a 100% opaque color.
func BlendOpaque(base, tint color.NRGBA, t float32) color.NRGBA {
	if t < 0 {
		t = 0
	}
	if t > 1 {
		t = 1
	}
	inv := 1.0 - t
	return color.NRGBA{
		R: uint8(float32(base.R)*inv + float32(tint.R)*t),
		G: uint8(float32(base.G)*inv + float32(tint.G)*t),
		B: uint8(float32(base.B)*inv + float32(tint.B)*t),
		A: 0xFF,
	}
}

// FillTopCardRRect draws a top-rounded card with a 1px border (flat bottom for seamless tabs).
func FillTopCardRRect(gtx C, r image.Rectangle, radius int, bg, border color.NRGBA) {
	if r.Dx() <= 2 || r.Dy() <= 2 {
		return
	}
	FillTopRRect(gtx, r, radius, border)
	inner := image.Rect(r.Min.X+1, r.Min.Y+1, r.Max.X-1, r.Max.Y)
	innerRad := radius - 1
	if innerRad < 0 {
		innerRad = 0
	}
	FillTopRRect(gtx, inner, innerRad, bg)
}

// FillCardRRect draws a rounded rectangle filled with bg and outlined with a 1px border.
func FillCardRRect(gtx C, r image.Rectangle, radius int, bg, border color.NRGBA) {
	if r.Dx() <= 2 || r.Dy() <= 2 {
		return
	}
	FillRRect(gtx, r, radius, border)
	inner := image.Rect(r.Min.X+1, r.Min.Y+1, r.Max.X-1, r.Max.Y-1)
	innerRad := radius - 1
	if innerRad < 0 {
		innerRad = 0
	}
	// Ensure bg is opaque so the outer border fill never bleeds through!
	bg.A = 0xFF
	FillRRect(gtx, inner, innerRad, bg)
}

// StrokeBox1px draws a 1px solid hairline border around r.
func StrokeBox1px(gtx C, r image.Rectangle, col color.NRGBA) {
	if r.Dx() <= 1 || r.Dy() <= 1 {
		return
	}
	FillBox(gtx, image.Rect(r.Min.X, r.Min.Y, r.Max.X, r.Min.Y+1), col)
	FillBox(gtx, image.Rect(r.Min.X, r.Max.Y-1, r.Max.X, r.Max.Y), col)
	FillBox(gtx, image.Rect(r.Min.X, r.Min.Y, r.Min.X+1, r.Max.Y), col)
	FillBox(gtx, image.Rect(r.Max.X-1, r.Min.Y, r.Max.X, r.Max.Y), col)
}

// DrawRuleH draws a 1px horizontal structural divider across available width.
func DrawRuleH(gtx C, col color.NRGBA) D {
	sz := image.Pt(gtx.Constraints.Max.X, 1)
	FillRect(gtx, sz, col)
	return D{Size: sz}
}

// DrawRuleV draws a 1px vertical structural divider across available height.
func DrawRuleV(gtx C, col color.NRGBA) D {
	sz := image.Pt(1, gtx.Constraints.Max.Y)
	FillRect(gtx, sz, col)
	return D{Size: sz}
}

// DrawLabel renders a crisp UI label with the workstation UI font.
func DrawLabel(gtx C, th *WorkstationTheme, txt string, sp unit.Sp, col color.NRGBA, bold bool) D {
	lbl := material.Label(th.Mat, sp, txt)
	lbl.Font = th.UIFont
	if bold {
		lbl.Font.Weight = font.Bold
	}
	lbl.Color = col
	lbl.MaxLines = 1
	return lbl.Layout(gtx)
}

// DrawWrappedLabel renders a multi-line wrapping UI label for warnings and setting descriptions.
func DrawWrappedLabel(gtx C, th *WorkstationTheme, txt string, sp unit.Sp, col color.NRGBA, bold bool) D {
	lbl := material.Label(th.Mat, sp, txt)
	lbl.Font = th.UIFont
	if bold {
		lbl.Font.Weight = font.Bold
	}
	lbl.Color = col
	lbl.MaxLines = 0
	return lbl.Layout(gtx)
}

func srgbChannelLinear(v uint8) float64 {
	c := float64(v) / 255.0
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

// ContrastTextColor chooses a high-contrast foreground color (dark ink or light alabaster)
// against bg using WCAG 2.1 relative luminance so custom accent colors always remain legible.
func ContrastTextColor(bg color.NRGBA) color.NRGBA {
	lum := 0.2126*srgbChannelLinear(bg.R) +
		0.7152*srgbChannelLinear(bg.G) +
		0.0722*srgbChannelLinear(bg.B)
	if lum > 0.183 {
		return ARGB(0xFF0D0F12)
	}
	return ARGB(0xFFF8FAFC)
}

// DrawMonoLabel renders a fixed-pitch monospace text run.
func DrawMonoLabel(gtx C, th *WorkstationTheme, txt string, sp unit.Sp, col color.NRGBA, bold bool) D {
	lbl := material.Label(th.Mat, sp, txt)
	lbl.Font = th.MonoFont
	if bold {
		lbl.Font.Weight = font.Bold
	}
	lbl.Color = col
	lbl.MaxLines = 1
	return lbl.Layout(gtx)
}

// DrawInstrumentButton renders a crisp instrument-grade action button with high-contrast text.
func DrawInstrumentButton(gtx C, th *WorkstationTheme, btn *widget.Clickable, label string, primary bool, active bool) D {
	rad := gtx.Dp(unit.Dp(4))
	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				bg := InstrumentColors.HeaderStrip
				border := InstrumentColors.HairlineRule
				if primary {
					bg = InstrumentColors.SignalAmber
					border = InstrumentColors.SignalAmber
				} else if active {
					bg = BlendOpaque(InstrumentColors.BilletPanel, InstrumentColors.SignalAmber, 0.16)
					border = InstrumentColors.SignalAmber
				}
				if btn.Hovered() {
					border = InstrumentColors.SignalAmber
					if primary {
						bg = BlendOpaque(InstrumentColors.SignalAmber, ARGB(0xFFFFFFFF), 0.14)
					} else if active {
						bg = BlendOpaque(InstrumentColors.BilletPanel, InstrumentColors.SignalAmber, 0.28)
					} else {
						bg = ARGB(0xFF29303D)
					}
				}
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, bg, border)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{
					Top:    unit.Dp(6),
					Bottom: unit.Dp(6),
					Left:   unit.Dp(10),
					Right:  unit.Dp(10),
				}.Layout(gtx, func(gtx C) D {
					fg := InstrumentColors.TextAlabaster
					if primary {
						fg = ContrastTextColor(InstrumentColors.SignalAmber)
					} else if active {
						fg = InstrumentColors.SignalAmber
					}
					return DrawLabel(gtx, th, label, unit.Sp(11.5), fg, primary || active)
				})
			}),
		)
	})
}

// DrawCautionButton renders a visually separated instrument button for elevated/system tools
// using a subtle AlertRust accent without loud red fills.
func DrawCautionButton(gtx C, th *WorkstationTheme, btn *widget.Clickable, label string, active bool) D {
	rad := gtx.Dp(unit.Dp(4))
	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				bg := InstrumentColors.BilletPanel
				border := BlendOpaque(InstrumentColors.HairlineRule, InstrumentColors.AlertRust, 0.55)
				if active {
					bg = BlendOpaque(InstrumentColors.BilletPanel, InstrumentColors.AlertRust, 0.20)
					border = InstrumentColors.AlertRust
				} else if btn.Hovered() {
					bg = BlendOpaque(InstrumentColors.HeaderStrip, InstrumentColors.AlertRust, 0.14)
					border = InstrumentColors.AlertRust
				}
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, bg, border)
				FillBox(gtx, image.Rect(1, 4, 3, sz.Y-4), InstrumentColors.AlertRust)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{
					Top:    unit.Dp(6),
					Bottom: unit.Dp(6),
					Left:   unit.Dp(10),
					Right:  unit.Dp(10),
				}.Layout(gtx, func(gtx C) D {
					fg := InstrumentColors.TextAlabaster
					if active || btn.Hovered() {
						fg = InstrumentColors.AlertRust
					}
					return DrawLabel(gtx, th, label, unit.Sp(11.5), fg, active)
				})
			}),
		)
	})
}

// DrawToolbarSeparator renders a 1px vertical instrument divider between toolbar command groups.
func DrawToolbarSeparator(gtx C) D {
	return layout.Inset{Left: unit.Dp(7), Right: unit.Dp(7)}.Layout(gtx, func(gtx C) D {
		sz := image.Pt(1, gtx.Dp(unit.Dp(20)))
		FillRect(gtx, sz, InstrumentColors.HairlineRule)
		return D{Size: sz}
	})
}

// DrawChoicePill renders a clean rounded choice segment button for Settings forms.
func DrawChoicePill(gtx C, th *WorkstationTheme, btn *widget.Clickable, label string, selected bool) D {
	rad := gtx.Dp(unit.Dp(6))
	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				bg := InstrumentColors.InputWell
				border := InstrumentColors.HairlineRule
				if selected {
					bg = InstrumentColors.SignalAmber
					border = InstrumentColors.SignalAmber
				} else if btn.Hovered() {
					bg = InstrumentColors.HeaderStrip
					border = InstrumentColors.TextMuted
				}
				FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, bg, border)
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{
					Top:    unit.Dp(6),
					Bottom: unit.Dp(6),
					Left:   unit.Dp(13),
					Right:  unit.Dp(13),
				}.Layout(gtx, func(gtx C) D {
					fg := InstrumentColors.TextSilver
					if selected {
						fg = ContrastTextColor(InstrumentColors.SignalAmber)
					} else if btn.Hovered() {
						fg = InstrumentColors.TextAlabaster
					}
					return DrawLabel(gtx, th, label, unit.Sp(11.5), fg, selected)
				})
			}),
		)
	})
}

// DrawToggleSwitch renders a modern graphical pill ON/OFF toggle switch with a sliding circular knob and status label.
func DrawToggleSwitch(gtx C, th *WorkstationTheme, btn *widget.Clickable, on bool, onText, offText string) D {
	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				txt := offText
				col := InstrumentColors.TextMuted
				if on {
					txt = onText
					col = InstrumentColors.SignalAmber
				}
				return DrawLabel(gtx, th, txt, unit.Sp(11.5), col, on)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				trackW := gtx.Dp(unit.Dp(44))
				trackH := gtx.Dp(unit.Dp(24))
				rad := trackH / 2
				trackBg := InstrumentColors.InputWell
				trackBorder := InstrumentColors.HairlineRule
				if on {
					trackBg = InstrumentColors.SignalAmber
					trackBorder = InstrumentColors.SignalAmber
				} else if btn.Hovered() {
					trackBorder = InstrumentColors.TextSilver
				}
				FillCardRRect(gtx, image.Rect(0, 0, trackW, trackH), rad, trackBg, trackBorder)

				knobSz := trackH - gtx.Dp(unit.Dp(6))
				knobY := (trackH - knobSz) / 2
				knobX := gtx.Dp(unit.Dp(3))
				knobCol := InstrumentColors.TextSilver
				if on {
					knobX = trackW - knobSz - gtx.Dp(unit.Dp(3))
					knobCol = ContrastTextColor(InstrumentColors.SignalAmber)
				}
				FillRRect(gtx, image.Rect(knobX, knobY, knobX+knobSz, knobY+knobSz), knobSz/2, knobCol)
				return D{Size: image.Pt(trackW, trackH)}
			}),
		)
	})
}

// DrawTabButton renders a bottom-dock console tab with a top accent indicator when selected.
func DrawTabButton(gtx C, th *WorkstationTheme, btn *widget.Clickable, title string, selected bool) D {
	rad := gtx.Dp(unit.Dp(5))
	return btn.Layout(gtx, func(gtx C) D {
		pointer.CursorPointer.Add(gtx.Ops)
		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				sz := gtx.Constraints.Min
				bg := InstrumentColors.BilletPanel
				if selected {
					bg = InstrumentColors.ChassisSlate
				} else if btn.Hovered() {
					bg = InstrumentColors.HeaderStrip
				}
				FillTopRRect(gtx, image.Rectangle{Max: sz}, rad, bg)
				if selected {
					FillBox(gtx, image.Rect(2, 0, sz.X-2, 2), InstrumentColors.SignalAmber)
				}
				return D{Size: sz}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{
					Top:    unit.Dp(5),
					Bottom: unit.Dp(5),
					Left:   unit.Dp(12),
					Right:  unit.Dp(12),
				}.Layout(gtx, func(gtx C) D {
					fg := InstrumentColors.TextSilver
					if selected {
						fg = InstrumentColors.SignalAmber
					} else if btn.Hovered() {
						fg = InstrumentColors.TextAlabaster
					}
					return DrawLabel(gtx, th, title, unit.Sp(11.5), fg, selected)
				})
			}),
		)
	})
}

type editorPadTag struct {
	ed *widget.Editor
}

// DrawEditorBox renders a rounded recessed input well containing a single-line widget.Editor.
func DrawEditorBox(gtx C, th *WorkstationTheme, ed *widget.Editor, hint string, widthDp unit.Dp, mono bool) D {
	pxW := gtx.Dp(widthDp)
	if pxW > gtx.Constraints.Max.X {
		pxW = gtx.Constraints.Max.X
	}
	if pxW < 0 {
		pxW = 0
	}
	gtx.Constraints.Min.X = pxW
	gtx.Constraints.Max.X = pxW
	if ed.SingleLine {
		lineH := gtx.Dp(unit.Dp(28))
		if gtx.Constraints.Max.Y > 0 && lineH > gtx.Constraints.Max.Y {
			lineH = gtx.Constraints.Max.Y
		}
		gtx.Constraints.Min.Y = lineH
		gtx.Constraints.Max.Y = lineH
	}
	rad := gtx.Dp(unit.Dp(6))

	padTag := editorPadTag{ed: ed}
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: padTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press {
			gtx.Execute(key.FocusCmd{Tag: ed})
		}
	}

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx C) D {
			sz := gtx.Constraints.Min
			border := InstrumentColors.HairlineRule
			if gtx.Source.Focused(ed) {
				border = InstrumentColors.SignalAmber
			}
			FillCardRRect(gtx, image.Rectangle{Max: sz}, rad, InstrumentColors.InputWell, border)
			if sz.X > 0 && sz.Y > 0 {
				pStack := clip.Rect{Max: sz}.Push(gtx.Ops)
				pointer.CursorText.Add(gtx.Ops)
				event.Op(gtx.Ops, padTag)
				pStack.Pop()
			}
			return D{Size: sz}
		}),
		layout.Stacked(func(gtx C) D {
			if ed.SingleLine {
				lineH := gtx.Dp(unit.Dp(28))
				if gtx.Constraints.Max.Y > 0 && lineH > gtx.Constraints.Max.Y {
					lineH = gtx.Constraints.Max.Y
				}
				gtx.Constraints.Min = image.Pt(pxW, lineH)
				gtx.Constraints.Max = image.Pt(pxW, lineH)
				cStack := clip.Rect{Max: image.Pt(pxW, lineH)}.Push(gtx.Ops)
				layout.Inset{
					Top:    unit.Dp(5),
					Bottom: unit.Dp(5),
					Left:   unit.Dp(8),
					Right:  unit.Dp(8),
				}.Layout(gtx, func(gtx C) D {
					gtx.Constraints.Min.Y = 0
					me := material.Editor(th.Mat, ed, hint)
					if mono {
						me.Font = th.MonoFont
					} else {
						me.Font = th.UIFont
					}
					me.TextSize = unit.Sp(12)
					me.Color = InstrumentColors.TextAlabaster
					me.HintColor = InstrumentColors.TextMuted
					me.SelectionColor = WithAlpha(InstrumentColors.LogicBlue, 120)
					return me.Layout(gtx)
				})
				cStack.Pop()
				return D{Size: image.Pt(pxW, lineH)}
			}
			d := layout.Inset{
				Top:    unit.Dp(5),
				Bottom: unit.Dp(5),
				Left:   unit.Dp(8),
				Right:  unit.Dp(8),
			}.Layout(gtx, func(gtx C) D {
				me := material.Editor(th.Mat, ed, hint)
				if mono {
					me.Font = th.MonoFont
				} else {
					me.Font = th.UIFont
				}
				me.TextSize = unit.Sp(12)
				me.Color = InstrumentColors.TextAlabaster
				me.HintColor = InstrumentColors.TextMuted
				me.SelectionColor = WithAlpha(InstrumentColors.LogicBlue, 120)
				return me.Layout(gtx)
			})
			if d.Size.X < pxW {
				d.Size.X = pxW
			}
			return d
		}),
	)
}

// DrawSectionHeader renders a 26dp billet panel header strip with title and optional right badge.
func DrawSectionHeader(gtx C, th *WorkstationTheme, title, rightText string) D {
	h := gtx.Dp(unit.Dp(26))
	w := gtx.Constraints.Max.X
	sz := image.Pt(w, h)
	FillRect(gtx, sz, InstrumentColors.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), InstrumentColors.HairlineRule)

	layout.Inset{Top: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return DrawLabel(gtx, th, title, unit.Sp(11), InstrumentColors.TextSilver, true)
			}),
			layout.Rigid(func(gtx C) D {
				if rightText == "" {
					return D{}
				}
				return DrawMonoLabel(gtx, th, rightText, unit.Sp(10.5), InstrumentColors.SignalAmber, true)
			}),
		)
	})
	return D{Size: sz}
}
