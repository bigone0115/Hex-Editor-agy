package ui

import (
	"fmt"
	"image"
	"strings"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"

	"hex_editor_agy/internal/buffer"
)

const (
	dragNone = iota
	dragSelect
	dragScroll
)

type minimapSample struct {
	val   byte
	dirty bool
}

// MinimapSpan highlights a high-entropy or carved suspicious region on the minimap gutter.
type MinimapSpan struct {
	Offset  int
	Length  int
	Entropy float64
}

// HexCanvas manages the interactive state and GPU virtual rendering of a BinaryBuffer.
type HexCanvas struct {
	Buf *buffer.BinaryBuffer

	BytesPerRow   int
	GroupSize     int
	AddressBase   string // "HEX", "DEC", "OCT"
	LowercaseHex  bool
	ShowASCII     bool
	ShowMinimap   bool
	ShowGridLines bool
	HeatmapMode   bool   // Intensity heatmap background tint (0x00..0xFF)

	CursorOffset  int
	NibbleIndex   int    // 0 = high nibble, 1 = low nibble
	ActivePane    string // "HEX" or "ASCII"
	OverwriteMode bool

	SelAnchor     int
	SelStart      int
	SelEnd        int
	dragMode      int

	mmCacheBuf    *buffer.BinaryBuffer
	mmCacheRev    uint64
	mmCacheTrackH int
	mmSamples     []minimapSample

	HighlightOff   int
	HighlightLen   int
	HighlightColor uint32

	// Optional diff offset highlight set (used in Side-by-Side Split Diff mode)
	DiffOffsets map[int]bool

	// High-entropy suspicious spans overlaid on the minimap gutter (> 7.5 bits/byte)
	EntropySpans []MinimapSpan

	// Right-click floating context menu trigger
	ContextMenuRequested bool
	ContextMenuPos       f32.Point

	TopRow        int
	charW         int
	rowH          int
	headerH       int
	padLeft       int
	addrW         int
	hexStartX     int

	canvasTag     int
}

// NewHexCanvas initializes a virtualized Hex/ASCII viewport controller for buf.
func NewHexCanvas(buf *buffer.BinaryBuffer) *HexCanvas {
	return &HexCanvas{
		Buf:           buf,
		BytesPerRow:   16,
		GroupSize:     4,
		AddressBase:   "HEX",
		ShowASCII:     true,
		ShowMinimap:   true,
		ShowGridLines: true,
		ActivePane:    "HEX",
		OverwriteMode: true,
	}
}

// SelectionRange returns (startOffset, length) normalized and clamped to buffer bounds.
func (hc *HexCanvas) SelectionRange() (int, int) {
	n := hc.Buf.Len()
	if n == 0 {
		return 0, 0
	}
	lo, hi := hc.SelStart, hc.SelEnd
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo < 0 {
		lo = 0
	}
	if hi >= n {
		hi = n - 1
	}
	if lo > hi {
		lo = hi
	}
	return lo, (hi - lo) + 1
}

// SelectedBytes returns a copy of the currently selected byte range.
func (hc *HexCanvas) SelectedBytes() []byte {
	start, length := hc.SelectionRange()
	return hc.Buf.GetSlice(start, length)
}

// SelectRange sets the cursor and selection span and scrolls it into view.
func (hc *HexCanvas) SelectRange(offset, length, visRows int) {
	n := hc.Buf.Len()
	if n == 0 {
		hc.CursorOffset = 0
		hc.SelStart = 0
		hc.SelEnd = 0
		return
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= n {
		offset = n - 1
	}
	if length < 1 {
		length = 1
	}
	end := offset + length - 1
	if end >= n {
		end = n - 1
	}
	hc.CursorOffset = offset
	hc.NibbleIndex = 0
	hc.SelAnchor = offset
	hc.SelStart = offset
	hc.SelEnd = end
	hc.EnsureVisible(offset, visRows)
}

// SetHighlight sets a secondary structure/bookmark highlight overlay and jumps to it.
func (hc *HexCanvas) SetHighlight(offset, length int, color uint32, visRows int) {
	hc.HighlightOff = offset
	hc.HighlightLen = length
	hc.HighlightColor = color
	if length > 0 {
		hc.SelectRange(offset, length, visRows)
	}
}

// TotalRows returns the total number of rows required for the buffer (including an EOF append row if cursor is at EOF).
func (hc *HexCanvas) TotalRows() int {
	n := hc.Buf.Len()
	if n <= 0 {
		return 1
	}
	rows := (n + hc.BytesPerRow - 1) / hc.BytesPerRow
	if hc.CursorOffset >= n && n%hc.BytesPerRow == 0 {
		rows++
	}
	return rows
}

func (hc *HexCanvas) canAutoGrow() bool {
	return hc.Buf != nil && !hc.Buf.ReadOnly && hc.Buf.SourceKind != "RAM"
}

// EnsureVisible adjusts TopRow so that offset is within the visible viewport.
func (hc *HexCanvas) EnsureVisible(offset, visRows int) {
	if hc.BytesPerRow <= 0 {
		hc.BytesPerRow = 16
	}
	if visRows < 1 {
		visRows = 16
	}
	row := offset / hc.BytesPerRow
	if row < hc.TopRow {
		hc.TopRow = row
	} else if row >= hc.TopRow+visRows {
		hc.TopRow = row - visRows + 1
	}
	hc.clampTopRow(visRows)
}

func (hc *HexCanvas) clampTopRow(visRows int) {
	maxTop := hc.TotalRows() - visRows
	if maxTop < 0 {
		maxTop = 0
	}
	if hc.TopRow > maxTop {
		hc.TopRow = maxTop
	}
	if hc.TopRow < 0 {
		hc.TopRow = 0
	}
}

func (hc *HexCanvas) updateMetrics(gtx C, th *WorkstationTheme) {
	spPx := gtx.Sp(th.MonoFontSize)
	hc.charW = int(float32(spPx)*0.62 + 0.5)
	if hc.charW < 7 {
		hc.charW = 7
	}
	hc.rowH = spPx + gtx.Dp(unit.Dp(7))
	if hc.rowH < 18 {
		hc.rowH = 18
	}
	hc.headerH = hc.rowH + gtx.Dp(unit.Dp(4))
	hc.padLeft = gtx.Dp(unit.Dp(10))
	addrChars := 8
	if hc.AddressBase != "HEX" {
		addrChars = 10
	}
	hc.addrW = addrChars*hc.charW + gtx.Dp(unit.Dp(16))
	hc.hexStartX = hc.padLeft + hc.addrW + gtx.Dp(unit.Dp(10))
}

func (hc *HexCanvas) byteX(col int) int {
	gaps := 0
	if hc.GroupSize > 0 {
		gaps = (col / hc.GroupSize) * (hc.charW + 2)
	}
	return hc.hexStartX + col*(3*hc.charW) + gaps
}

func (hc *HexCanvas) asciiStartX() int {
	lastHex := hc.byteX(hc.BytesPerRow-1) + 2*hc.charW
	return lastHex + 22
}

func (hc *HexCanvas) formatAddress(addr int) string {
	switch hc.AddressBase {
	case "DEC":
		return fmt.Sprintf("%010d", addr)
	case "OCT":
		return fmt.Sprintf("%010o", addr)
	default:
		if hc.LowercaseHex {
			return fmt.Sprintf("%08x", addr)
		}
		return fmt.Sprintf("%08X", addr)
	}
}

// Layout processes pointer & scroll events and renders only the visible rows of the Hex/ASCII matrix.
func (hc *HexCanvas) Layout(gtx C, th *WorkstationTheme) (D, bool) {
	hc.updateMetrics(gtx, th)
	size := gtx.Constraints.Max
	if size.X <= 0 || size.Y <= 0 {
		return D{Size: size}, false
	}

	visRows := (size.Y - hc.headerH) / hc.rowH
	if visRows < 1 {
		visRows = 1
	}
	hc.clampTopRow(visRows)

	modified := hc.processEvents(gtx, size, visRows)

	defer clip.Rect{Max: size}.Push(gtx.Ops).Pop()

	// Register pointer input area
	event.Op(gtx.Ops, &hc.canvasTag)

	p := InstrumentColors
	// 1. Base surfaces
	FillRect(gtx, size, p.ChassisSlate)
	gutterRight := hc.padLeft + hc.addrW
	FillBox(gtx, image.Rect(0, hc.headerH, gutterRight, size.Y), p.BilletPanel)

	// 2. Sticky Header Bar
	FillBox(gtx, image.Rect(0, 0, size.X, hc.headerH), p.HeaderStrip)
	hc.drawAt(gtx, hc.padLeft, 4, func(gtx C) D {
		return DrawMonoLabel(gtx, th, fmt.Sprintf("OFFSET (%s)", hc.AddressBase), th.MonoFontSize, p.TextSilver, true)
	})

	activeCol := -1
	if hc.Buf.Len() > 0 {
		activeCol = hc.CursorOffset % hc.BytesPerRow
	}
	for col := 0; col < hc.BytesPerRow; col++ {
		bx := hc.byteX(col)
		if col == activeCol {
			FillBox(gtx, image.Rect(bx-3, 2, bx+2*hc.charW+3, hc.headerH-2), ARGB(0xFF2E281C))
		}
		lbl := fmt.Sprintf("%02X", col)
		if hc.LowercaseHex {
			lbl = fmt.Sprintf("%02x", col)
		}
		if hc.AddressBase != "HEX" {
			lbl = fmt.Sprintf("%02d", col)
		}
		colColor := p.TextSilver
		if col == activeCol {
			colColor = p.SignalAmber
		}
		cX := bx
		hc.drawAt(gtx, cX, 4, func(gtx C) D {
			return DrawMonoLabel(gtx, th, lbl, th.MonoFontSize, colColor, col == activeCol)
		})
	}

	if hc.ShowASCII {
		ax := hc.asciiStartX()
		hc.drawAt(gtx, ax, 4, func(gtx C) D {
			return DrawMonoLabel(gtx, th, "ASCII / TEXT", th.MonoFontSize, p.TextSilver, true)
		})
	}

	// Structural 1px dividers
	FillBox(gtx, image.Rect(0, hc.headerH-1, size.X, hc.headerH), p.HairlineRule)
	FillBox(gtx, image.Rect(gutterRight, 0, gutterRight+1, size.Y), p.HairlineRule)
	if hc.ShowASCII {
		divX := hc.asciiStartX() - 11
		FillBox(gtx, image.Rect(divX, 0, divX+1, size.Y), p.HairlineRule)
	}

	// Vertical group guides
	if hc.ShowGridLines && hc.GroupSize > 0 {
		for col := hc.GroupSize; col < hc.BytesPerRow; col += hc.GroupSize {
			gx := hc.byteX(col) - (hc.charW / 2) - 2
			FillBox(gtx, image.Rect(gx, hc.headerH, gx+1, size.Y), ARGB(0xFF1E222A))
		}
	}

	bufLen := hc.Buf.Len()
	if bufLen == 0 {
		hc.drawAt(gtx, hc.hexStartX, hc.headerH+12, func(gtx C) D {
			return DrawLabel(gtx, th, "빈 버퍼입니다. 16진수 키를 입력하거나 상단 [파일 열기]를 클릭하세요.", unit.Sp(12), p.TextMuted, false)
		})
		return D{Size: size}, modified
	}

	// 3. Render Visible Rows
	totalRows := hc.TotalRows()
	endRow := hc.TopRow + visRows + 1
	if endRow > totalRows {
		endRow = totalRows
	}

	selLo, selLen := hc.SelectionRange()
	selHi := selLo + selLen - 1
	activeRow := hc.CursorOffset / hc.BytesPerRow

	for row := hc.TopRow; row < endRow; row++ {
		yTop := hc.headerH + (row-hc.TopRow)*hc.rowH
		if yTop >= size.Y {
			break
		}
		rowOffset := row * hc.BytesPerRow
		rowBytes := hc.Buf.GetSlice(rowOffset, hc.BytesPerRow)

		if row == activeRow {
			rightLimit := size.X - 10
			if hc.ShowMinimap {
				rightLimit = size.X - 28
			}
			FillBox(gtx, image.Rect(0, yTop, gutterRight, yTop+hc.rowH), ARGB(0xFF252932))
			FillBox(gtx, image.Rect(gutterRight+1, yTop, rightLimit, yTop+hc.rowH), ARGB(0xFF181B20))
		}

		addrCol := p.TextMuted
		if row == activeRow {
			addrCol = p.SignalAmber
		}
		addrStr := hc.formatAddress(rowOffset)
		hc.drawAt(gtx, hc.padLeft, yTop+2, func(gtx C) D {
			return DrawMonoLabel(gtx, th, addrStr, th.MonoFontSize, addrCol, row == activeRow)
		})

		for col := 0; col < hc.BytesPerRow; col++ {
			offset := rowOffset + col
			if offset == bufLen && offset == hc.CursorOffset && hc.canAutoGrow() {
				// Draw EOF append cursor box so the user sees where the next typed byte will be appended
				bx := hc.byteX(col)
				cellRect := image.Rect(bx-2, yTop+1, bx+2*hc.charW+2, yTop+hc.rowH-1)
				ax := hc.asciiStartX() + col*hc.charW
				asciiRect := image.Rect(ax-1, yTop+1, ax+hc.charW+1, yTop+hc.rowH-1)
				if hc.ActivePane == "HEX" {
					FillBox(gtx, cellRect, WithAlpha(p.SignalAmber, 40))
					StrokeBox1px(gtx, cellRect, p.SignalAmber)
					if hc.ShowASCII {
						StrokeBox1px(gtx, asciiRect, WithAlpha(p.SignalAmber, 120))
					}
				} else {
					if hc.ShowASCII {
						FillBox(gtx, asciiRect, WithAlpha(p.SignalAmber, 50))
						StrokeBox1px(gtx, asciiRect, p.SignalAmber)
					}
					StrokeBox1px(gtx, cellRect, WithAlpha(p.SignalAmber, 120))
				}
				break
			}
			if offset >= bufLen || col >= len(rowBytes) {
				break
			}
			bVal := rowBytes[col]
			bx := hc.byteX(col)
			cellRect := image.Rect(bx-2, yTop+1, bx+2*hc.charW+2, yTop+hc.rowH-1)
			ax := hc.asciiStartX() + col*hc.charW
			asciiRect := image.Rect(ax-1, yTop+1, ax+hc.charW+1, yTop+hc.rowH-1)

			// A0. Optional Byte Intensity Heatmap background tint (0x00..0xFF)
			if hc.HeatmapMode && bVal > 0 {
				var hmCol uint32
				switch {
				case bVal < 64:
					hmCol = 0xFF1F3B5C
				case bVal < 128:
					hmCol = 0xFF28666E
				case bVal < 192:
					hmCol = 0xFF9C6B26
				default:
					hmCol = 0xFFB83A4B
				}
				FillBox(gtx, cellRect, WithAlpha(ARGB(hmCol), 70))
			}

			// A. Bookmark region tint
			for _, bm := range hc.Buf.Bookmarks {
				if offset >= bm.Offset && offset < bm.Offset+bm.Length {
					bmCol := ARGB(bm.Color)
					FillBox(gtx, cellRect, WithAlpha(bmCol, 32))
					FillBox(gtx, image.Rect(cellRect.Min.X, cellRect.Max.Y-1, cellRect.Max.X, cellRect.Max.Y), bmCol)
					break
				}
			}

			// B. Structure highlight tint
			if hc.HighlightLen > 0 && offset >= hc.HighlightOff && offset < hc.HighlightOff+hc.HighlightLen {
				hCol := ARGB(hc.HighlightColor)
				FillBox(gtx, cellRect, WithAlpha(hCol, 48))
				if hc.ShowASCII {
					FillBox(gtx, asciiRect, WithAlpha(hCol, 48))
				}
			}

			// B2. Split-Diff mismatch tint
			if hc.DiffOffsets != nil && hc.DiffOffsets[offset] {
				FillBox(gtx, cellRect, WithAlpha(p.AlertRust, 75))
				if hc.ShowASCII {
					FillBox(gtx, asciiRect, WithAlpha(p.AlertRust, 75))
				}
			}

			// C. Selection range tint
			if selLen > 1 && offset >= selLo && offset <= selHi {
				FillBox(gtx, cellRect, WithAlpha(p.LogicBlue, 75))
				if hc.ShowASCII {
					FillBox(gtx, asciiRect, WithAlpha(p.LogicBlue, 75))
				}
			}

			// D. Active Cursor Box
			isCursor := offset == hc.CursorOffset
			if isCursor {
				if hc.ActivePane == "HEX" {
					FillBox(gtx, cellRect, WithAlpha(p.SignalAmber, 60))
					StrokeBox1px(gtx, cellRect, p.SignalAmber)
					nibX := bx
					if hc.NibbleIndex == 1 {
						nibX += hc.charW
					}
					FillBox(gtx, image.Rect(nibX, cellRect.Max.Y-2, nibX+hc.charW, cellRect.Max.Y), p.SignalAmber)
					if hc.ShowASCII {
						StrokeBox1px(gtx, asciiRect, WithAlpha(p.SignalAmber, 160))
					}
				} else {
					if hc.ShowASCII {
						FillBox(gtx, asciiRect, WithAlpha(p.SignalAmber, 70))
						StrokeBox1px(gtx, asciiRect, p.SignalAmber)
					}
					StrokeBox1px(gtx, cellRect, WithAlpha(p.SignalAmber, 160))
				}
			}

			// E. Hex glyph
			isMod := hc.Buf.IsOffsetModified(offset)
			fg := ClassifyByteColor(bVal, isMod)
			if isCursor {
				fg = ARGB(0xFFFFFFFF)
			}
			hexStr := fmt.Sprintf("%02X", bVal)
			if hc.LowercaseHex {
				hexStr = fmt.Sprintf("%02x", bVal)
			}
			hc.drawAt(gtx, bx, yTop+2, func(gtx C) D {
				return DrawMonoLabel(gtx, th, hexStr, th.MonoFontSize, fg, isMod || isCursor)
			})
			if isMod {
				FillBox(gtx, image.Rect(bx, yTop+hc.rowH-2, bx+2*hc.charW, yTop+hc.rowH), p.SignalAmber)
			}

			// F. ASCII glyph
			if hc.ShowASCII {
				chStr := "·"
				chCol := p.ByteNull
				if isMod {
					chCol = p.SignalAmber
				}
				if bVal >= 0x20 && bVal <= 0x7E {
					chStr = string(rune(bVal))
					chCol = fg
				}
				hc.drawAt(gtx, ax, yTop+2, func(gtx C) D {
					return DrawMonoLabel(gtx, th, chStr, th.MonoFontSize, chCol, isMod || isCursor)
				})
			}
		}
	}

	// 4. Right Visual Binary Minimap Gutter (18px) + Vertical Scrollbar Track (10px)
	sbWidth := 10
	mmWidth := 18
	if !hc.ShowMinimap {
		mmWidth = 0
	}
	mmLeft := size.X - sbWidth - mmWidth
	sbLeft := size.X - sbWidth

	FillBox(gtx, image.Rect(mmLeft, hc.headerH, size.X, size.Y), p.BilletPanel)
	FillBox(gtx, image.Rect(mmLeft, hc.headerH, mmLeft+1, size.Y), p.HairlineRule)
	FillBox(gtx, image.Rect(sbLeft, hc.headerH, sbLeft+1, size.Y), p.HairlineRule)

	trackH := size.Y - hc.headerH
	if totalRows > 0 && trackH > 16 {
		if hc.ShowMinimap {
			// 4a. Render Full-File Structural Minimap Strip (cached by buffer revision & track height)
			step := 2
			expectedSamples := (trackH + step - 1) / step
			curRev := hc.Buf.GetRevision()
			if hc.mmCacheBuf != hc.Buf || hc.mmCacheRev != curRev || hc.mmCacheTrackH != trackH || len(hc.mmSamples) != expectedSamples {
				if cap(hc.mmSamples) < expectedSamples {
					hc.mmSamples = make([]minimapSample, expectedSamples)
				} else {
					hc.mmSamples = hc.mmSamples[:expectedSamples]
				}
				idx := 0
				for py := 0; py < trackH; py += step {
					sampleOff := int((int64(py) * int64(bufLen)) / int64(trackH))
					if sampleOff >= bufLen {
						sampleOff = bufLen - 1
					}
					bSample, _ := hc.Buf.GetByte(sampleOff)
					hc.mmSamples[idx] = minimapSample{
						val:   bSample,
						dirty: hc.Buf.IsOffsetModified(sampleOff),
					}
					idx++
				}
				hc.mmCacheBuf = hc.Buf
				hc.mmCacheRev = curRev
				hc.mmCacheTrackH = trackH
			}

			idx := 0
			for py := 0; py < trackH && idx < len(hc.mmSamples); py += step {
				sm := hc.mmSamples[idx]
				idx++
				mmCol := ClassifyByteColor(sm.val, sm.dirty)
				if sm.val == 0 && !sm.dirty {
					mmCol = ARGB(0xFF1E222A)
				}
				FillBox(gtx, image.Rect(mmLeft+2, hc.headerH+py, sbLeft-1, hc.headerH+py+step), WithAlpha(mmCol, 190))
			}

			// Overlay high-entropy suspicious spans (> 7.5 bits/byte) along left edge of minimap
			for _, sp := range hc.EntropySpans {
				if sp.Length <= 0 || sp.Offset < 0 || sp.Offset >= bufLen {
					continue
				}
				spY := hc.headerH + int((int64(sp.Offset)*int64(trackH))/int64(bufLen))
				spH := int((int64(sp.Length) * int64(trackH)) / int64(bufLen))
				if spH < 3 {
					spH = 3
				}
				FillBox(gtx, image.Rect(mmLeft+1, spY, mmLeft+5, min(size.Y, spY+spH)), ARGB(0xFFE05263))
			}

			// Overlay bookmark markers on minimap
			for _, bm := range hc.Buf.Bookmarks {
				bmY := hc.headerH + int((int64(bm.Offset)*int64(trackH))/int64(bufLen))
				bmH := int((int64(bm.Length) * int64(trackH)) / int64(bufLen))
				if bmH < 3 {
					bmH = 3
				}
				FillBox(gtx, image.Rect(mmLeft+1, bmY, sbLeft-1, min(size.Y, bmY+bmH)), ARGB(bm.Color))
			}
		}

		// 4b. Viewport Frame on Minimap & Scrollbar Thumb
		thumbH := int(float64(visRows) / float64(totalRows) * float64(trackH))
		if thumbH < 20 {
			thumbH = 20
		}
		if thumbH > trackH {
			thumbH = trackH
		}
		maxScroll := totalRows - visRows
		thumbY := hc.headerH
		if maxScroll > 0 {
			thumbY += int(float64(hc.TopRow) / float64(maxScroll) * float64(trackH-thumbH))
		}
		if hc.ShowMinimap {
			// Minimap viewport highlight box
			FillBox(gtx, image.Rect(mmLeft+1, thumbY, sbLeft, thumbY+thumbH), WithAlpha(p.SignalAmber, 45))
			StrokeBox1px(gtx, image.Rect(mmLeft+1, thumbY, sbLeft, thumbY+thumbH), p.SignalAmber)
		}
		// Scrollbar thumb
		FillBox(gtx, image.Rect(sbLeft+2, thumbY, size.X-1, thumbY+thumbH), ARGB(0xFF3E4554))
	}

	return D{Size: size}, modified
}

func (hc *HexCanvas) drawAt(gtx C, x, y int, w func(gtx C) D) {
	defer op.Offset(image.Pt(x, y)).Push(gtx.Ops).Pop()
	w(gtx)
}

func (hc *HexCanvas) processEvents(gtx C, size image.Point, visRows int) bool {
	modified := false
	scrollHitWidth := 10
	if hc.ShowMinimap {
		scrollHitWidth = 28
	}
	for {
		ev, ok := gtx.Event(
			pointer.Filter{
				Target:  &hc.canvasTag,
				Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Scroll,
				ScrollY: pointer.ScrollRange{Min: -240, Max: 240},
			},
		)
		if !ok {
			break
		}
		switch e := ev.(type) {
		case pointer.Event:
			switch e.Kind {
			case pointer.Scroll:
				// Windows WM_POINTERWHEEL sends WHEEL_DELTA = ±120 per notch.
				// Normalize so 1 wheel notch scrolls a comfortable 3 rows instead of 360 rows.
				delta := int(e.Scroll.Y / 40)
				if delta == 0 && e.Scroll.Y != 0 {
					if e.Scroll.Y > 0 {
						delta = 3
					} else {
						delta = -3
					}
				}
				hc.TopRow += delta
				hc.clampTopRow(visRows)

			case pointer.Press:
				// Transfer keyboard focus back to HexCanvas so clicking out of any text input box
				// immediately re-enables hex typing and arrow-key navigation.
				gtx.Execute(key.FocusCmd{Tag: &hc.canvasTag})
				if e.Buttons.Contain(pointer.ButtonPrimary) {
					// Check minimap or scrollbar click
					if int(e.Position.X) >= size.X-scrollHitWidth && int(e.Position.Y) >= hc.headerH {
						hc.scrollToY(e.Position.Y, size.Y, visRows)
						hc.dragMode = dragScroll
						continue
					}
					off, pane := hc.hitTest(e.Position)
					if off >= 0 {
						hc.ActivePane = pane
						hc.CursorOffset = off
						hc.NibbleIndex = 0
						if e.Modifiers.Contain(key.ModShift) {
							hc.SelStart = hc.SelAnchor
							hc.SelEnd = off
						} else {
							hc.SelAnchor = off
							hc.SelStart = off
							hc.SelEnd = off
						}
						hc.dragMode = dragSelect
					} else {
						hc.dragMode = dragNone
					}
				} else if e.Buttons.Contain(pointer.ButtonSecondary) {
					off, pane := hc.hitTest(e.Position)
					if off >= 0 {
						selLo, selLen := hc.SelectionRange()
						selHi := selLo + selLen - 1
						if off < selLo || off > selHi {
							hc.ActivePane = pane
							hc.CursorOffset = off
							hc.NibbleIndex = 0
							hc.SelAnchor = off
							hc.SelStart = off
							hc.SelEnd = off
						}
					}
					hc.ContextMenuRequested = true
					hc.ContextMenuPos = e.Position
				}

			case pointer.Drag:
				if hc.dragMode == dragScroll {
					hc.scrollToY(e.Position.Y, size.Y, visRows)
				} else if hc.dragMode == dragSelect {
					off, _ := hc.hitTest(e.Position)
					if off >= 0 && off != hc.CursorOffset {
						hc.CursorOffset = off
						hc.SelEnd = off
						hc.EnsureVisible(off, visRows)
					}
				}

			case pointer.Release, pointer.Cancel:
				hc.dragMode = dragNone
			}
		}
	}
	return modified
}

func (hc *HexCanvas) scrollToY(y float32, totalH int, visRows int) {
	trackH := float32(totalH - hc.headerH)
	if trackH <= 0 {
		return
	}
	ratio := (y - float32(hc.headerH)) / trackH
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	hc.TopRow = int(ratio * float32(hc.TotalRows()-visRows))
	hc.clampTopRow(visRows)
}

func (hc *HexCanvas) hitTest(pos f32.Point) (int, string) {
	n := hc.Buf.Len()
	if n == 0 || int(pos.Y) < hc.headerH {
		return -1, hc.ActivePane
	}
	row := hc.TopRow + (int(pos.Y)-hc.headerH)/hc.rowH
	if row < 0 {
		row = 0
	}
	totalRows := hc.TotalRows()
	if row >= totalRows {
		row = totalRows - 1
	}

	x := int(pos.X)
	if hc.ShowASCII && x >= hc.asciiStartX()-6 {
		col := (x - hc.asciiStartX()) / hc.charW
		if col < 0 {
			col = 0
		}
		if col >= hc.BytesPerRow {
			col = hc.BytesPerRow - 1
		}
		off := row*hc.BytesPerRow + col
		if off >= n {
			off = n - 1
		}
		return off, "ASCII"
	}

	bestCol := 0
	minDist := 999999
	for col := 0; col < hc.BytesPerRow; col++ {
		bx := hc.byteX(col) + hc.charW
		dist := x - bx
		if dist < 0 {
			dist = -dist
		}
		if dist < minDist {
			minDist = dist
			bestCol = col
		}
	}
	off := row*hc.BytesPerRow + bestCol
	if off >= n {
		off = n - 1
	}
	return off, "HEX"
}

// HandleKeyPress handles navigation keys, pane toggle, overwrite toggle, and byte deletion.
func (hc *HexCanvas) HandleKeyPress(name key.Name, mods key.Modifiers, visRows int) bool {
	n := hc.Buf.Len()
	if name == key.NameTab {
		if hc.ActivePane == "HEX" {
			hc.ActivePane = "ASCII"
		} else {
			hc.ActivePane = "HEX"
		}
		hc.NibbleIndex = 0
		return false
	}

	if name == "Insert" {
		hc.OverwriteMode = !hc.OverwriteMode
		return false
	}

	if n == 0 {
		return false
	}

	newOff := -1
	switch name {
	case key.NameLeftArrow:
		newOff = hc.CursorOffset - 1
	case key.NameRightArrow:
		newOff = hc.CursorOffset + 1
	case key.NameUpArrow:
		newOff = hc.CursorOffset - hc.BytesPerRow
	case key.NameDownArrow:
		newOff = hc.CursorOffset + hc.BytesPerRow
	case key.NamePageUp:
		newOff = hc.CursorOffset - visRows*hc.BytesPerRow
	case key.NamePageDown:
		newOff = hc.CursorOffset + visRows*hc.BytesPerRow
	case key.NameHome:
		if mods.Contain(key.ModCtrl) {
			newOff = 0
		} else {
			newOff = (hc.CursorOffset / hc.BytesPerRow) * hc.BytesPerRow
		}
	case key.NameEnd:
		if mods.Contain(key.ModCtrl) {
			newOff = n - 1
		} else {
			newOff = (hc.CursorOffset/hc.BytesPerRow+1)*hc.BytesPerRow - 1
		}
	case key.NameDeleteForward, key.NameDeleteBackward:
		if name == key.NameDeleteBackward && hc.CursorOffset > 0 && hc.SelStart == hc.SelEnd {
			hc.CursorOffset--
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
		}
		start, length := hc.SelectionRange()
		var ok bool
		if hc.OverwriteMode {
			ok = hc.Buf.FillRange(start, length, []byte{0x00})
		} else {
			ok = hc.Buf.DeleteRange(start, length, "Delete selection")
		}
		if ok {
			if hc.CursorOffset >= hc.Buf.Len() && hc.Buf.Len() > 0 {
				hc.CursorOffset = hc.Buf.Len() - 1
			}
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
		}
		return ok
	}

	if newOff != -1 {
		if newOff < 0 {
			newOff = 0
		}
		maxOff := n - 1
		if hc.canAutoGrow() {
			maxOff = n
		}
		if newOff > maxOff {
			newOff = maxOff
		}
		hc.CursorOffset = newOff
		hc.NibbleIndex = 0
		if mods.Contain(key.ModShift) {
			hc.SelEnd = newOff
		} else {
			hc.SelStart = newOff
			hc.SelEnd = newOff
		}
		hc.EnsureVisible(newOff, visRows)
	}
	return false
}

// HandleTextInput processes typed hex nibbles (in HEX pane) or ASCII characters (in ASCII pane).
func (hc *HexCanvas) HandleTextInput(txt string, visRows int) bool {
	if txt == "" {
		return false
	}
	modified := false
	for _, r := range txt {
		if hc.ActivePane == "HEX" {
			upper := strings.ToUpper(string(r))
			if len(upper) == 1 && strings.Contains("0123456789ABCDEF", upper) {
				var nib byte
				if upper[0] >= '0' && upper[0] <= '9' {
					nib = upper[0] - '0'
				} else {
					nib = upper[0] - 'A' + 10
				}
				if hc.inputHexNibble(nib, visRows) {
					modified = true
				}
			}
		} else {
			if r >= 0x20 && r <= 0x7E {
				if hc.inputASCIIChar(byte(r), visRows) {
					modified = true
				}
			}
		}
	}
	return modified
}

func (hc *HexCanvas) inputHexNibble(nib byte, visRows int) bool {
	n := hc.Buf.Len()
	if n == 0 || (hc.CursorOffset >= n && hc.canAutoGrow()) || (!hc.OverwriteMode && hc.NibbleIndex == 0) {
		if hc.CursorOffset > n {
			hc.CursorOffset = n
		}
		val := (nib << 4) & 0xF0
		if hc.Buf.InsertBytes(hc.CursorOffset, []byte{val}, "Insert byte") {
			hc.NibbleIndex = 1
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
			hc.EnsureVisible(hc.CursorOffset, visRows)
			return true
		}
		return false
	}

	cur, ok := hc.Buf.GetByte(hc.CursorOffset)
	if !ok {
		return false
	}
	if hc.NibbleIndex == 0 {
		newVal := (nib << 4) | (cur & 0x0F)
		hc.Buf.WriteByte(hc.CursorOffset, newVal, "Edit high nibble")
		hc.NibbleIndex = 1
	} else {
		newVal := (cur & 0xF0) | (nib & 0x0F)
		hc.Buf.WriteByte(hc.CursorOffset, newVal, "Edit low nibble")
		hc.NibbleIndex = 0
		if hc.CursorOffset < hc.Buf.Len()-1 || hc.canAutoGrow() {
			hc.CursorOffset++
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
			hc.EnsureVisible(hc.CursorOffset, visRows)
		}
	}
	return true
}

func (hc *HexCanvas) inputASCIIChar(b byte, visRows int) bool {
	var ok bool
	n := hc.Buf.Len()
	if n == 0 || !hc.OverwriteMode || (hc.CursorOffset >= n && hc.canAutoGrow()) {
		if hc.CursorOffset > n {
			hc.CursorOffset = n
		}
		ok = hc.Buf.InsertBytes(hc.CursorOffset, []byte{b}, "Insert ASCII")
	} else {
		ok = hc.Buf.WriteByte(hc.CursorOffset, b, "Edit ASCII")
	}
	if ok {
		if hc.CursorOffset < hc.Buf.Len()-1 || hc.canAutoGrow() {
			hc.CursorOffset++
		}
		hc.SelStart = hc.CursorOffset
		hc.SelEnd = hc.CursorOffset
		hc.EnsureVisible(hc.CursorOffset, visRows)
	}
	return ok
}
