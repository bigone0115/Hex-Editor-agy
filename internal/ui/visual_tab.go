package ui

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"path/filepath"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/patch"
)

var (
	visualWidthChoices = [4]int{64, 128, 192, 256}
	visualZoomChoices  = [3]int{1, 2, 4}
)

// VisualTabState holds cached GPU texture ops and interactive controls for Bottom Dock Tab 13 (Byte Visualization).
type VisualTabState struct {
	fmtIdx         int
	widthIdx       int
	zoomIdx        int
	fromCursor     bool
	btnCycleFmt    widget.Clickable
	btnCycleWidth  widget.Clickable
	btnCycleZoom   widget.Clickable
	btnToggleStart widget.Clickable
	btnSavePNG     widget.Clickable
	rawClickTag    int
	lastRawRect    image.Rectangle
	lastRawPixW    int
	lastRawPixH    int
	statusMsg      string

	// Cached Raw Pixel Preview texture
	rawBuf    *buffer.BinaryBuffer
	rawRev    uint64
	rawOff    int64
	rawFmt    analyzer.PixelFormat
	rawWidth  int
	rawHeight int
	rawImg    *image.RGBA
	rawOp     paint.ImageOp
	hasRawOp  bool

	// Cached 2D Digram texture
	digBuf   *buffer.BinaryBuffer
	digRev   uint64
	digOff   int64
	digLen   int64
	digImg   *image.RGBA
	digOp    paint.ImageOp
	digStats analyzer.DigramStats
	hasDigOp bool
}

func (st *VisualTabState) init() {
	st.fmtIdx = int(analyzer.PixelHeatmap)
	st.widthIdx = 1 // default 128px width
	st.zoomIdx = 0  // default 1x zoom
}

func (st *VisualTabState) reset() {
	st.rawBuf = nil
	st.rawRev = 0
	st.rawImg = nil
	st.hasRawOp = false
	st.digBuf = nil
	st.digRev = 0
	st.digImg = nil
	st.hasDigOp = false
	st.digStats = analyzer.DigramStats{}
	st.statusMsg = ""
}

func computeContainedRect(bounds image.Rectangle, imgW, imgH int) image.Rectangle {
	bw, bh := bounds.Dx(), bounds.Dy()
	if bw <= 0 || bh <= 0 || imgW <= 0 || imgH <= 0 {
		return image.Rectangle{}
	}
	scaleX := float64(bw) / float64(imgW)
	scaleY := float64(bh) / float64(imgH)
	scale := scaleX
	if scaleY < scale {
		scale = scaleY
	}
	dw := int(float64(imgW)*scale + 0.5)
	dh := int(float64(imgH)*scale + 0.5)
	if dw < 1 {
		dw = 1
	}
	if dh < 1 {
		dh = 1
	}
	ox := bounds.Min.X + (bw-dw)/2
	oy := bounds.Min.Y + (bh-dh)/2
	return image.Rect(ox, oy, ox+dw, oy+dh)
}

func (ps *PanelsState) layoutVisualTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.Visual

	if st.btnCycleFmt.Clicked(gtx) {
		st.fmtIdx = (st.fmtIdx + 1) % 5
	}
	if st.btnCycleWidth.Clicked(gtx) {
		st.widthIdx = (st.widthIdx + 1) % len(visualWidthChoices)
	}
	if st.btnCycleZoom.Clicked(gtx) {
		st.zoomIdx = (st.zoomIdx + 1) % len(visualZoomChoices)
	}
	if st.btnToggleStart.Clicked(gtx) {
		st.fromCursor = !st.fromCursor
	}

	pixFmt := analyzer.PixelFormat(st.fmtIdx % 5)
	baseW := visualWidthChoices[st.widthIdx%len(visualWidthChoices)]
	zoom := visualZoomChoices[st.zoomIdx%len(visualZoomChoices)]
	pixW := max(16, baseW/zoom)
	pixH := max(16, 128/zoom)

	var startOff int64
	var totalLen int64
	if hc != nil && hc.Buf != nil {
		totalLen = int64(hc.Buf.Len())
		if st.fromCursor && hc.CursorOffset >= 0 {
			startOff = int64(hc.CursorOffset)
		}
		curRev := hc.Buf.GetRevision()

		if !st.hasRawOp || st.rawBuf != hc.Buf || st.rawRev != curRev || st.rawOff != startOff || st.rawFmt != pixFmt || st.rawWidth != pixW || st.rawHeight != pixH {
			img := analyzer.RenderRawPixelImage(hc.Buf, startOff, totalLen, pixW, pixH, pixFmt)
			st.rawImg = img
			st.rawOp = paint.NewImageOp(img)
			st.rawBuf = hc.Buf
			st.rawRev = curRev
			st.rawOff = startOff
			st.rawFmt = pixFmt
			st.rawWidth = pixW
			st.rawHeight = pixH
			st.hasRawOp = true
		}

		digLen := totalLen - startOff
		if digLen < 0 {
			digLen = 0
		}
		if !st.hasDigOp || st.digBuf != hc.Buf || st.digRev != curRev || st.digOff != startOff || st.digLen != digLen {
			dImg, dStats := analyzer.RenderDigramImage(hc.Buf, startOff, digLen)
			st.digImg = dImg
			st.digOp = paint.NewImageOp(dImg)
			st.digStats = dStats
			st.digBuf = hc.Buf
			st.digRev = curRev
			st.digOff = startOff
			st.digLen = digLen
			st.hasDigOp = true
		}
	}

	if st.btnSavePNG.Clicked(gtx) && st.rawImg != nil && ps.Hooks.SaveFileAsync != nil {
		imgCopy := image.NewRGBA(st.rawImg.Bounds())
		copy(imgCopy.Pix, st.rawImg.Pix)
		defaultName := fmt.Sprintf("visual_%dx%d_0x%X.png", pixW, pixH, startOff)
		ps.Hooks.SaveFileAsync("AGY-HEX — Raw 픽셀 프리뷰 PNG 저장", defaultName, func(savePath string) {
			var buf bytes.Buffer
			if err := png.Encode(&buf, imgCopy); err != nil {
				st.statusMsg = "PNG 인코딩 실패: " + err.Error()
			} else if err := patch.WriteFileAtomic(savePath, buf.Bytes()); err != nil {
				st.statusMsg = "PNG 저장 실패: " + err.Error()
			} else {
				st.statusMsg = fmt.Sprintf("PNG 저장 완료: %s (%d B)", filepath.Base(savePath), buf.Len())
				if ps.Hooks.SetStatus != nil {
					ps.Hooks.SetStatus(st.statusMsg)
				}
			}
			if ps.Hooks.Invalidate != nil {
				ps.Hooks.Invalidate()
			}
		})
	}

	startLbl := "기준: 파일 처음(0x0)"
	if st.fromCursor {
		startLbl = fmt.Sprintf("기준: 커서(0x%X)", startOff)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Toolbar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCycleFmt, "포맷: "+pixFmt.String(), true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCycleWidth, fmt.Sprintf("폭: %dpx", baseW), false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCycleZoom, fmt.Sprintf("확대: %dx", zoom), false, zoom > 1)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnToggleStart, startLbl, false, st.fromCursor)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx C) D {
						if !st.hasRawOp {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnSavePNG, "PNG 저장", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						info := fmt.Sprintf("2D Digram 밀도: %.1f%% (%d / 65,536 쌍)  |  %s",
							st.digStats.DensityPct, st.digStats.UniquePairs, st.digStats.PatternClass)
						if st.statusMsg != "" {
							info = st.statusMsg
						}
						return DrawMonoLabel(gtx, th, info, unit.Sp(10.5), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		// Body: Left Interactive Raw Pixel Preview | Right 2D Digram Plot
		layout.Flexed(1, func(gtx C) D {
			if hc == nil || hc.Buf == nil || totalLen == 0 {
				return layout.Inset{Top: unit.Dp(12), Left: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
					return DrawLabel(gtx, th, "시각화할 바이너리 데이터가 없습니다.", unit.Sp(11), p.TextSilver, false)
				})
			}
			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(0.52, func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, fmt.Sprintf("Raw 픽셀 프리뷰 (%s, %dx%d @ 0x%X — 클릭 시 오프셋 점프)", pixFmt.String(), pixW, pixH, startOff), unit.Sp(10.5), p.TextSilver, true)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								if !st.hasRawOp {
									return D{}
								}
								return ps.drawInteractiveRawPreview(gtx, hc, startOff, totalLen, pixW, pixH, pixFmt)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(0.48, func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, fmt.Sprintf("2D 바이트 전이 분포 Digram (X=b[i], Y=b[i+1], 샘플 %d B)", st.digStats.SampledBytes), unit.Sp(10.5), p.DiagTeal, true)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								if !st.hasDigOp {
									return D{}
								}
								return drawFramedPreviewImage(gtx, st.digOp, p.HairlineRule)
							}),
						)
					}),
				)
			})
		}),
	)
}

func (ps *PanelsState) drawInteractiveRawPreview(gtx C, hc *HexCanvas, startOff, totalLen int64, pixW, pixH int, pixFmt analyzer.PixelFormat) D {
	p := InstrumentColors
	st := &ps.Visual
	sz := gtx.Constraints.Max
	if sz.X <= 8 || sz.Y <= 8 {
		return D{Size: sz}
	}

	pad := gtx.Dp(unit.Dp(3))
	innerBounds := image.Rect(pad, pad, sz.X-pad, sz.Y-pad)
	imgRect := computeContainedRect(innerBounds, pixW, pixH)
	st.lastRawRect = imgRect
	st.lastRawPixW = pixW
	st.lastRawPixH = pixH

	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &st.rawClickTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press && pe.Buttons.Contain(pointer.ButtonPrimary) {
			if imgRect.Dx() > 0 && imgRect.Dy() > 0 {
				px := (int(pe.Position.X) - imgRect.Min.X) * pixW / imgRect.Dx()
				py := (int(pe.Position.Y) - imgRect.Min.Y) * pixH / imgRect.Dy()
				if off, ok := analyzer.PixelOffsetAt(startOff, totalLen, pixW, pixH, pixFmt, px, py); ok && hc != nil {
					hc.SelectRange(int(off), pixFmt.BytesPerPixel(), hc.VisRows())
					st.statusMsg = fmt.Sprintf("픽셀 (%d,%d) → 오프셋 0x%08X 점프 완료 (Alt+← 복귀)", px, py, off)
					if ps.Hooks.SetStatus != nil {
						ps.Hooks.SetStatus(st.statusMsg)
					}
				}
			}
		}
	}

	FillBox(gtx, image.Rectangle{Max: sz}, p.InputWell)
	StrokeBox1px(gtx, image.Rectangle{Max: sz}, p.HairlineRule)
	if imgRect.Dx() > 0 && imgRect.Dy() > 0 {
		offStack := op.Offset(imgRect.Min).Push(gtx.Ops)
		imgGtx := gtx
		imgGtx.Constraints = layout.Exact(imgRect.Size())
		widget.Image{
			Src: st.rawOp,
			Fit: widget.Fill,
		}.Layout(imgGtx)
		offStack.Pop()

		hStack := clip.Rect(imgRect).Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)
		event.Op(gtx.Ops, &st.rawClickTag)
		hStack.Pop()
	}
	return D{Size: sz}
}

func drawFramedPreviewImage(gtx C, imgOp paint.ImageOp, borderCol interface{ RGBA() (uint32, uint32, uint32, uint32) }) D {
	_ = borderCol
	p := InstrumentColors
	sz := gtx.Constraints.Max
	if sz.X <= 8 || sz.Y <= 8 {
		return D{Size: sz}
	}
	FillBox(gtx, image.Rectangle{Max: sz}, p.InputWell)
	StrokeBox1px(gtx, image.Rectangle{Max: sz}, p.HairlineRule)
	pad := gtx.Dp(unit.Dp(3))
	inner := image.Rect(pad, pad, sz.X-pad, sz.Y-pad)
	imgSz := imgOp.Size()
	imgRect := computeContainedRect(inner, imgSz.X, imgSz.Y)
	if imgRect.Dx() > 0 && imgRect.Dy() > 0 {
		offStack := op.Offset(imgRect.Min).Push(gtx.Ops)
		imgGtx := gtx
		imgGtx.Constraints = layout.Exact(imgRect.Size())
		widget.Image{
			Src: imgOp,
			Fit: widget.Fill,
		}.Layout(imgGtx)
		offStack.Pop()
	}
	return D{Size: sz}
}
