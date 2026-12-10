package ui

import (
	"encoding/binary"
	"fmt"
	"image"
	"os"
	"strings"
	"time"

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

// HighlightSpan marks a byte interval [Offset, Offset+Length) highlighted simultaneously on the Hex Canvas.
type HighlightSpan struct {
	Offset int
	Length int
}

// HexCanvas manages the interactive state and GPU virtual rendering of a BinaryBuffer.
type HexCanvas struct {
	Buf *buffer.BinaryBuffer

	BytesPerRow   int
	GroupSize     int
	AddressBase   string // "HEX", "DEC", "OCT"
	TextEncoding  string // "ASCII", "UTF-8", "UTF-16LE", "EBCDIC", "LATIN-1"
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
	EntropySpans    []MinimapSpan
	entropySpansRev uint64

	// Simultaneous multi-match search highlight spans (auto-cleared when buffer revision changes)
	SearchSpans    []HighlightSpan
	searchSpansRev uint64

	// Custom Byte Highlight Rules (Auto-Colorizer)
	HighlightRules *CompiledHighlightRules

	// External disk file modification tracking
	diskModTime       time.Time
	diskSize          int64
	diskTracked       bool
	lastStatCheck     time.Time
	extChangeDetected bool
	extChangeDeleted  bool
	extDismissMod     time.Time
	extDismissSize    int64

	// Right-click floating context menu trigger
	ContextMenuRequested bool
	ContextMenuPos       f32.Point

	// Live mouse hover byte inspection & floating tooltip state
	HoverOffset     int
	HoverValid      bool
	HoverPos        f32.Point
	HoverAnnotation string

	TopRow            int
	scrollX           int
	lastMaxScrollX    int
	lastVisRows       int
	scrollAccum       float32
	lastFrameScrolled bool
	jumpHistory       []int
	jumpCursor        int
	jumpSuppress      bool
	charW             int
	rowH        int
	headerH     int
	padLeft     int
	addrW       int
	hexStartX   int
	asciiGap    int
	sbWidth     int
	mmWidth     int

	canvasTag int
}

// SetSearchSpans registers all active search match spans for simultaneous canvas & minimap highlighting.
func (hc *HexCanvas) SetSearchSpans(spans []HighlightSpan) {
	if hc == nil {
		return
	}
	hc.SearchSpans = spans
	if hc.Buf != nil {
		hc.searchSpansRev = hc.Buf.GetRevision()
	}
}

// ClearSearchSpans clears simultaneous search highlights from the canvas.
func (hc *HexCanvas) ClearSearchSpans() {
	if hc == nil {
		return
	}
	hc.SearchSpans = nil
	hc.searchSpansRev = 0
}

// VisRows returns the last rendered visible row count (or a safe default before first layout).
func (hc *HexCanvas) VisRows() int {
	if hc != nil && hc.lastVisRows > 0 {
		return hc.lastVisRows
	}
	return 18
}

// NewHexCanvas initializes a virtualized Hex/ASCII viewport controller for buf.
func NewHexCanvas(buf *buffer.BinaryBuffer) *HexCanvas {
	hc := &HexCanvas{
		Buf:           buf,
		BytesPerRow:   16,
		GroupSize:     4,
		AddressBase:   "HEX",
		TextEncoding:  "ASCII",
		ShowASCII:     true,
		ShowMinimap:   true,
		ShowGridLines: true,
		ActivePane:    "HEX",
		OverwriteMode: true,
		jumpCursor:    -1,
	}
	hc.RefreshDiskStat()
	return hc
}

// RefreshDiskStat captures the current on-disk ModTime and Size for file-backed buffers
// and clears any active external-modification alert.
func (hc *HexCanvas) RefreshDiskStat() {
	if hc == nil || hc.Buf == nil || hc.Buf.FilePath == "" || hc.Buf.SourceKind == "RAM" || hc.Buf.SourceKind == "DISK" {
		if hc != nil {
			hc.diskTracked = false
			hc.extChangeDetected = false
			hc.extChangeDeleted = false
		}
		return
	}
	fi, err := os.Stat(hc.Buf.FilePath)
	if err != nil {
		hc.diskTracked = false
		hc.extChangeDetected = false
		hc.extChangeDeleted = false
		return
	}
	hc.diskModTime = fi.ModTime()
	hc.diskSize = fi.Size()
	hc.diskTracked = true
	hc.lastStatCheck = time.Now()
	hc.extChangeDetected = false
	hc.extChangeDeleted = false
	hc.extDismissMod = time.Time{}
	hc.extDismissSize = 0
}

// CheckExternalChange checks (throttled to every 2s unless force is true) whether the
// underlying file on disk has been modified or deleted externally.
func (hc *HexCanvas) CheckExternalChange(force bool) bool {
	if hc == nil || !hc.diskTracked || hc.Buf == nil || hc.Buf.FilePath == "" || hc.Buf.SourceKind == "RAM" || hc.Buf.SourceKind == "DISK" {
		return false
	}
	if !force && time.Since(hc.lastStatCheck) < 2*time.Second {
		return hc.extChangeDetected
	}
	hc.lastStatCheck = time.Now()
	fi, err := os.Stat(hc.Buf.FilePath)
	if err != nil {
		if os.IsNotExist(err) {
			if hc.extDismissSize == -1 {
				return false
			}
			hc.extChangeDetected = true
			hc.extChangeDeleted = true
			return true
		}
		return hc.extChangeDetected
	}
	if !fi.ModTime().Equal(hc.diskModTime) || fi.Size() != hc.diskSize {
		if fi.ModTime().Equal(hc.extDismissMod) && fi.Size() == hc.extDismissSize {
			hc.extChangeDetected = false
			hc.extChangeDeleted = false
			return false
		}
		hc.extChangeDetected = true
		hc.extChangeDeleted = false
		return true
	}
	hc.extChangeDetected = false
	hc.extChangeDeleted = false
	return false
}

// DismissExternalChange suppresses the external-change banner for the current on-disk state.
func (hc *HexCanvas) DismissExternalChange() {
	if hc == nil || hc.Buf == nil || hc.Buf.FilePath == "" {
		return
	}
	if fi, err := os.Stat(hc.Buf.FilePath); err == nil {
		hc.extDismissMod = fi.ModTime()
		hc.extDismissSize = fi.Size()
	} else {
		hc.extDismissMod = time.Time{}
		hc.extDismissSize = -1
	}
	hc.extChangeDetected = false
	hc.extChangeDeleted = false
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

const maxJumpHistory = 128

// RecordJump appends a navigation transition (prevOff -> newOff) onto the per-tab jump stack.
func (hc *HexCanvas) RecordJump(prevOff, newOff int) {
	if hc == nil || hc.jumpSuppress || prevOff == newOff || newOff < 0 {
		return
	}
	if prevOff < 0 {
		prevOff = 0
	}
	if len(hc.jumpHistory) == 0 || hc.jumpCursor < 0 {
		hc.jumpHistory = []int{prevOff, newOff}
		hc.jumpCursor = 1
		return
	}
	if hc.jumpCursor < len(hc.jumpHistory)-1 {
		hc.jumpHistory = hc.jumpHistory[:hc.jumpCursor+1]
	}
	if hc.jumpHistory[len(hc.jumpHistory)-1] != prevOff {
		hc.jumpHistory = append(hc.jumpHistory, prevOff)
	}
	if hc.jumpHistory[len(hc.jumpHistory)-1] != newOff {
		hc.jumpHistory = append(hc.jumpHistory, newOff)
	}
	if len(hc.jumpHistory) > maxJumpHistory {
		trim := len(hc.jumpHistory) - maxJumpHistory
		hc.jumpHistory = append([]int(nil), hc.jumpHistory[trim:]...)
	}
	hc.jumpCursor = len(hc.jumpHistory) - 1
}

// CanJumpBack reports whether a previous jump target exists in history.
func (hc *HexCanvas) CanJumpBack() bool {
	return hc != nil && hc.jumpCursor > 0 && len(hc.jumpHistory) > 1
}

// CanJumpForward reports whether a forward jump target exists in history.
func (hc *HexCanvas) CanJumpForward() bool {
	return hc != nil && hc.jumpCursor >= 0 && hc.jumpCursor < len(hc.jumpHistory)-1
}

// JumpBack moves the cursor back to the previous recorded jump offset.
func (hc *HexCanvas) JumpBack(visRows int) (int, bool) {
	if !hc.CanJumpBack() {
		return 0, false
	}
	hc.jumpCursor--
	target := hc.jumpHistory[hc.jumpCursor]
	hc.SelectRangeNoHistory(target, 1, visRows)
	return hc.CursorOffset, true
}

// JumpForward moves the cursor forward to the next recorded jump offset.
func (hc *HexCanvas) JumpForward(visRows int) (int, bool) {
	if !hc.CanJumpForward() {
		return 0, false
	}
	hc.jumpCursor++
	target := hc.jumpHistory[hc.jumpCursor]
	hc.SelectRangeNoHistory(target, 1, visRows)
	return hc.CursorOffset, true
}

// SelectRangeNoHistory updates cursor/selection without modifying jump history (used by Undo/Redo/Back/Forward).
func (hc *HexCanvas) SelectRangeNoHistory(offset, length, visRows int) {
	prev := hc.jumpSuppress
	hc.jumpSuppress = true
	hc.SelectRange(offset, length, visRows)
	hc.jumpSuppress = prev
}

// SelectRange sets the cursor and selection span and scrolls it into view.
func (hc *HexCanvas) SelectRange(offset, length, visRows int) {
	n := hc.Buf.Len()
	if n == 0 {
		hc.CursorOffset = 0
		hc.NibbleIndex = 0
		hc.SelAnchor = 0
		hc.SelStart = 0
		hc.SelEnd = 0
		return
	}
	prevOff := hc.CursorOffset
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
	if !hc.jumpSuppress && prevOff != offset {
		hc.RecordJump(prevOff, offset)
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
	minRowH := gtx.Dp(unit.Dp(18))
	if minRowH < 18 {
		minRowH = 18
	}
	if hc.rowH < minRowH {
		hc.rowH = minRowH
	}
	hc.headerH = hc.rowH + gtx.Dp(unit.Dp(4))
	hc.padLeft = gtx.Dp(unit.Dp(10))
	// Header "OFFSET (HEX)" is 12 chars wide, so reserve at least 12 chars to prevent overlap with col 00.
	addrChars := 12
	if hc.Buf != nil && int64(hc.Buf.Len()) > 0xFFFFFFFF {
		if hc.AddressBase == "HEX" {
			addrChars = 12
		} else {
			addrChars = 14
		}
	}
	hc.addrW = addrChars*hc.charW + gtx.Dp(unit.Dp(16))
	hc.hexStartX = hc.padLeft + hc.addrW + gtx.Dp(unit.Dp(10))
	hc.asciiGap = gtx.Dp(unit.Dp(22))
	if hc.asciiGap < 16 {
		hc.asciiGap = 16
	}
	hc.sbWidth = gtx.Dp(unit.Dp(10))
	if hc.sbWidth < 8 {
		hc.sbWidth = 8
	}
	hc.mmWidth = gtx.Dp(unit.Dp(18))
	if hc.mmWidth < 14 {
		hc.mmWidth = 14
	}
}

func (hc *HexCanvas) byteXRaw(col int) int {
	gaps := 0
	if hc.GroupSize > 0 {
		gaps = (col / hc.GroupSize) * (hc.charW + 2)
	}
	return hc.hexStartX + col*(3*hc.charW) + gaps
}

func (hc *HexCanvas) byteX(col int) int {
	return hc.byteXRaw(col) - hc.scrollX
}

func (hc *HexCanvas) asciiStartX() int {
	gap := hc.asciiGap
	if gap <= 0 {
		gap = 22
	}
	lastHex := hc.byteX(hc.BytesPerRow-1) + 2*hc.charW
	return lastHex + gap
}

func (hc *HexCanvas) unscrolledContentWidth() int {
	gap := hc.asciiGap
	if gap <= 0 {
		gap = 22
	}
	lastHex := hc.byteXRaw(hc.BytesPerRow-1) + 2*hc.charW
	if hc.ShowASCII {
		return lastHex + gap + hc.BytesPerRow*hc.charW + hc.padLeft
	}
	return lastHex + hc.padLeft
}

func (hc *HexCanvas) clampScrollX(viewW int) {
	maxX := hc.unscrolledContentWidth() - viewW
	if maxX < 0 {
		maxX = 0
	}
	hc.lastMaxScrollX = maxX
	if hc.scrollX > maxX {
		hc.scrollX = maxX
	}
	if hc.scrollX < 0 {
		hc.scrollX = 0
	}
}

func (hc *HexCanvas) formatAddress(addr int) string {
	large := hc.Buf != nil && int64(hc.Buf.Len()) > 0xFFFFFFFF
	switch hc.AddressBase {
	case "DEC":
		if large {
			return fmt.Sprintf("%012d", addr)
		}
		return fmt.Sprintf("%010d", addr)
	case "OCT":
		if large {
			return fmt.Sprintf("%013o", addr)
		}
		return fmt.Sprintf("%010o", addr)
	default:
		if large {
			if hc.LowercaseHex {
				return fmt.Sprintf("%012x", addr)
			}
			return fmt.Sprintf("%012X", addr)
		}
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
	hc.lastVisRows = visRows
	hc.clampTopRow(visRows)

	sbWidth := hc.sbWidth
	mmWidth := hc.mmWidth
	if !hc.ShowMinimap {
		mmWidth = 0
	}
	viewW := size.X - sbWidth - mmWidth
	hc.clampScrollX(viewW)

	modified := hc.processEvents(gtx, size, visRows, viewW)

	defer clip.Rect{Max: size}.Push(gtx.Ops).Pop()

	// Register pointer & focus input area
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
	{
		hdrClip := clip.Rect{Min: image.Pt(gutterRight+1, 0), Max: image.Pt(max(gutterRight+1, viewW), hc.headerH)}.Push(gtx.Ops)
		for col := 0; col < hc.BytesPerRow; col++ {
			bx := hc.byteX(col)
			if col == activeCol {
				FillBox(gtx, image.Rect(bx-3, 2, bx+2*hc.charW+3, hc.headerH-2), ARGB(0xFF2E281C))
			}
			var lbl string
			switch hc.AddressBase {
			case "DEC":
				lbl = fmt.Sprintf("%02d", col)
			case "OCT":
				lbl = fmt.Sprintf("%02o", col)
			default:
				if hc.LowercaseHex {
					lbl = fmt.Sprintf("%02x", col)
				} else {
					lbl = fmt.Sprintf("%02X", col)
				}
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
			encHdr := "ASCII / TEXT"
			if hc.TextEncoding != "" && hc.TextEncoding != "ASCII" {
				encHdr = hc.TextEncoding + " / TEXT"
			}
			hc.drawAt(gtx, ax, 4, func(gtx C) D {
				return DrawMonoLabel(gtx, th, encHdr, th.MonoFontSize, p.TextSilver, true)
			})
		}
		hdrClip.Pop()
	}

	// Structural 1px dividers
	FillBox(gtx, image.Rect(0, hc.headerH-1, size.X, hc.headerH), p.HairlineRule)
	FillBox(gtx, image.Rect(gutterRight, 0, gutterRight+1, size.Y), p.HairlineRule)
	{
		divClip := clip.Rect{Min: image.Pt(gutterRight+1, 0), Max: image.Pt(max(gutterRight+1, viewW), size.Y)}.Push(gtx.Ops)
		if hc.ShowASCII {
			divX := hc.asciiStartX() - hc.asciiGap/2
			FillBox(gtx, image.Rect(divX, 0, divX+1, size.Y), p.HairlineRule)
		}

		// Vertical group guides
		if hc.ShowGridLines && hc.GroupSize > 0 {
			for col := hc.GroupSize; col < hc.BytesPerRow; col += hc.GroupSize {
				gx := hc.byteX(col) - (hc.charW / 2) - 2
				FillBox(gtx, image.Rect(gx, hc.headerH, gx+1, size.Y), ARGB(0xFF1E222A))
			}
		}
		divClip.Pop()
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
	bookmarks := hc.Buf.BookmarksSnapshot()

	// Auto-clear stale search highlights when the buffer is mutated
	if len(hc.SearchSpans) > 0 && hc.searchSpansRev != 0 && hc.searchSpansRev != hc.Buf.GetRevision() {
		hc.SearchSpans = nil
		hc.searchSpansRev = 0
	}
	visStartOff := hc.TopRow * hc.BytesPerRow
	visEndOff := endRow * hc.BytesPerRow
	var visSearchSpans []HighlightSpan
	for _, sp := range hc.SearchSpans {
		if sp.Length > 0 && sp.Offset+sp.Length > visStartOff && sp.Offset < visEndOff {
			visSearchSpans = append(visSearchSpans, sp)
		}
	}

	for row := hc.TopRow; row < endRow; row++ {
		yTop := hc.headerH + (row-hc.TopRow)*hc.rowH
		if yTop >= size.Y {
			break
		}
		rowOffset := row * hc.BytesPerRow
		rowBytes := hc.Buf.GetSlice(rowOffset, hc.BytesPerRow)
		var rowTextCells []decodedTextCell
		if hc.ShowASCII {
			rowTextCells = decodeRowTextCells(rowBytes, hc.TextEncoding)
		}

		if row == activeRow {
			rightLimit := size.X - sbWidth - mmWidth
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

		rowDataClip := clip.Rect{Min: image.Pt(gutterRight+1, yTop), Max: image.Pt(max(gutterRight+1, viewW), min(size.Y, yTop+hc.rowH))}.Push(gtx.Ops)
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

			// A1. Custom Byte Highlight Rules (Auto-Colorizer)
			if hc.HighlightRules != nil {
				if ruleCol, matched := hc.HighlightRules.MatchColor(rowBytes, col); matched {
					FillBox(gtx, cellRect, WithAlpha(ruleCol, 56))
					FillBox(gtx, image.Rect(cellRect.Min.X, cellRect.Max.Y-1, cellRect.Max.X, cellRect.Max.Y), ruleCol)
					if hc.ShowASCII {
						FillBox(gtx, asciiRect, WithAlpha(ruleCol, 42))
					}
				}
			}

			// A. Bookmark region tint
			for _, bm := range bookmarks {
				if bm.Length > 0 && offset >= bm.Offset && offset < bm.Offset+bm.Length {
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

			// B1. Simultaneous search match highlight tint
			if len(visSearchSpans) > 0 {
				for _, sp := range visSearchSpans {
					if offset >= sp.Offset && offset < sp.Offset+sp.Length {
						FillBox(gtx, cellRect, WithAlpha(p.DiagTeal, 58))
						FillBox(gtx, image.Rect(cellRect.Min.X, cellRect.Max.Y-1, cellRect.Max.X, cellRect.Max.Y), p.DiagTeal)
						if hc.ShowASCII {
							FillBox(gtx, asciiRect, WithAlpha(p.DiagTeal, 58))
						}
						break
					}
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

			// C2. Subtle paired mouse hover highlight (Hex <-> Text)
			isCursor := offset == hc.CursorOffset
			if hc.HoverValid && offset == hc.HoverOffset && !isCursor {
				FillBox(gtx, cellRect, WithAlpha(p.TextAlabaster, 22))
				StrokeBox1px(gtx, cellRect, WithAlpha(p.DiagTeal, 150))
				if hc.ShowASCII {
					FillBox(gtx, asciiRect, WithAlpha(p.TextAlabaster, 22))
					StrokeBox1px(gtx, asciiRect, WithAlpha(p.DiagTeal, 150))
				}
			}

			// D. Active Cursor Box
			if isCursor {
				if hc.ActivePane == "HEX" {
					FillBox(gtx, cellRect, WithAlpha(p.SignalAmber, 60))
					StrokeBox1px(gtx, cellRect, p.SignalAmber)
					nibX := bx
					if hc.NibbleIndex == 1 {
						nibX += hc.charW
					}
					FillBox(gtx, image.Rect(nibX, cellRect.Max.Y-2, nibX+hc.charW, cellRect.Max.Y), ARGB(0xFFFFFFFF))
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
			if isMod && !(isCursor && hc.ActivePane == "HEX") {
				FillBox(gtx, image.Rect(bx, yTop+hc.rowH-2, bx+2*hc.charW, yTop+hc.rowH), p.SignalAmber)
			}

			// F. Multi-Encoding Text Column glyph (ASCII / UTF-8 / UTF-16LE / EBCDIC / LATIN-1)
			if hc.ShowASCII && col < len(rowTextCells) {
				cell := rowTextCells[col]
				if cell.glyph != "" {
					chCol := p.ByteNull
					if isMod {
						chCol = p.SignalAmber
					}
					if cell.printable {
						chCol = fg
					}
					hc.drawAt(gtx, ax, yTop+2, func(gtx C) D {
						return DrawMonoLabel(gtx, th, cell.glyph, th.MonoFontSize, chCol, isMod || isCursor)
					})
				}
			}
		}
		rowDataClip.Pop()
	}

	// 3b. Subtle horizontal scroll indicator bar when 32-col / narrow viewports overflow horizontally
	if hc.lastMaxScrollX > 0 && viewW > gutterRight+40 {
		hTrackL := gutterRight + 2
		hTrackW := viewW - hTrackL - 2
		hTrackTop := size.Y - 5
		FillBox(gtx, image.Rect(hTrackL, hTrackTop, hTrackL+hTrackW, size.Y), ARGB(0xFF1A1E26))
		totalCW := hc.unscrolledContentWidth()
		thumbW := (hTrackW * viewW) / max(1, totalCW)
		if thumbW < 28 {
			thumbW = 28
		}
		if thumbW > hTrackW {
			thumbW = hTrackW
		}
		thumbX := hTrackL + int(float64(hc.scrollX)/float64(hc.lastMaxScrollX)*float64(hTrackW-thumbW))
		FillBox(gtx, image.Rect(thumbX, hTrackTop+1, thumbX+thumbW, size.Y-1), WithAlpha(p.SignalAmber, 180))
	}

	// 4. Right Visual Binary Minimap Gutter + Vertical Scrollbar Track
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

			// Overlay simultaneous search match markers on minimap
			for _, sp := range hc.SearchSpans {
				if sp.Length <= 0 || sp.Offset < 0 || sp.Offset >= bufLen {
					continue
				}
				spY := hc.headerH + int((int64(sp.Offset)*int64(trackH))/int64(bufLen))
				spH := int((int64(sp.Length) * int64(trackH)) / int64(bufLen))
				if spH < 2 {
					spH = 2
				}
				FillBox(gtx, image.Rect(mmLeft+5, spY, sbLeft-1, min(size.Y, spY+spH)), p.DiagTeal)
			}

			// Overlay bookmark markers on minimap
			for _, bm := range bookmarks {
				if bm.Length <= 0 || bm.Offset < 0 || bm.Offset >= bufLen {
					continue
				}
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

	// 5. Floating Hover Inspection Tooltip Card (auto-flipped away from viewport edges)
	if hc.HoverValid && hc.dragMode == dragNone && hc.HoverOffset >= 0 && hc.HoverOffset < bufLen {
		hc.drawFloatingHoverTooltip(gtx, th, size, sbWidth+mmWidth)
	}

	return D{Size: size}, modified
}

// computeFloatingTooltipRect places a tooltip card near pos while auto-flipping left/up to stay inside canvasSz.
func computeFloatingTooltipRect(pos f32.Point, cardSz, canvasSz image.Point) image.Rectangle {
	const padX, padY, margin = 14, 18, 6
	x := int(pos.X) + padX
	y := int(pos.Y) + padY
	if x+cardSz.X > canvasSz.X-margin {
		x = int(pos.X) - cardSz.X - 12
	}
	if y+cardSz.Y > canvasSz.Y-margin {
		y = int(pos.Y) - cardSz.Y - 12
	}
	if x < margin {
		x = margin
	}
	if y < margin {
		y = margin
	}
	if x+cardSz.X > canvasSz.X-margin && canvasSz.X > cardSz.X+margin {
		x = canvasSz.X - margin - cardSz.X
	}
	if y+cardSz.Y > canvasSz.Y-margin && canvasSz.Y > cardSz.Y+margin {
		y = canvasSz.Y - margin - cardSz.Y
	}
	return image.Rect(x, y, x+cardSz.X, y+cardSz.Y)
}

// buildHoverTooltipLines constructs concise 2-to-3 line hover inspection telemetry for hc.HoverOffset.
func buildHoverTooltipLines(hc *HexCanvas) []string {
	if hc == nil || hc.Buf == nil || !hc.HoverValid {
		return nil
	}
	off := hc.HoverOffset
	raw := hc.Buf.GetSlice(off, 4)
	if len(raw) == 0 {
		return nil
	}
	b0 := raw[0]
	ch := "·"
	if b0 >= 0x20 && b0 <= 0x7E {
		ch = fmt.Sprintf("'%c'", b0)
	}
	line1 := fmt.Sprintf("0x%08X  |  0x%02X (%d)  %s", off, b0, b0, ch)

	var peekParts []string
	if len(raw) >= 2 {
		u16 := binary.LittleEndian.Uint16(raw[:2])
		peekParts = append(peekParts, fmt.Sprintf("u16:%d (0x%04X)", u16, u16))
	}
	if len(raw) >= 4 {
		u32 := binary.LittleEndian.Uint32(raw[:4])
		peekParts = append(peekParts, fmt.Sprintf("u32:0x%08X", u32))
	}
	lines := []string{line1}
	if len(peekParts) > 0 {
		lines = append(lines, strings.Join(peekParts, "  "))
	}
	if ann := strings.TrimSpace(hc.HoverAnnotation); ann != "" {
		if rs := []rune(ann); len(rs) > 44 {
			ann = string(rs[:44]) + "…"
		}
		lines = append(lines, ann)
	}
	return lines
}

func (hc *HexCanvas) drawFloatingHoverTooltip(gtx C, th *WorkstationTheme, size image.Point, rightReserve int) {
	lines := buildHoverTooltipLines(hc)
	if len(lines) == 0 {
		return
	}
	p := InstrumentColors
	maxRunes := 0
	for _, ln := range lines {
		if n := len([]rune(ln)); n > maxRunes {
			maxRunes = n
		}
	}
	lineH := gtx.Dp(unit.Dp(16))
	padX := gtx.Dp(unit.Dp(9))
	padY := gtx.Dp(unit.Dp(6))
	charPx := gtx.Dp(unit.Dp(7))
	if hc.charW > charPx {
		charPx = hc.charW
	}
	cardW := maxRunes*charPx + padX*2
	minW := gtx.Dp(unit.Dp(185))
	maxW := gtx.Dp(unit.Dp(360))
	if cardW < minW {
		cardW = minW
	}
	if cardW > maxW {
		cardW = maxW
	}
	cardH := len(lines)*lineH + padY*2
	availSize := image.Pt(max(cardW+16, size.X-rightReserve), size.Y)
	rc := computeFloatingTooltipRect(hc.HoverPos, image.Pt(cardW, cardH), availSize)

	FillCardRRect(gtx, rc, gtx.Dp(unit.Dp(5)), WithAlpha(ARGB(0xFF101319), 242), WithAlpha(p.SignalAmber, 185))
	for idx, ln := range lines {
		col := p.TextAlabaster
		bold := false
		switch idx {
		case 0:
			col = p.SignalAmber
			bold = true
		case 1:
			col = p.TextSilver
		default:
			col = p.DiagTeal
			bold = true
		}
		hc.drawAt(gtx, rc.Min.X+padX, rc.Min.Y+padY+idx*lineH, func(gtx C) D {
			return DrawMonoLabel(gtx, th, ln, unit.Sp(10), col, bold)
		})
	}
}

func (hc *HexCanvas) drawAt(gtx C, x, y int, w func(gtx C) D) {
	defer op.Offset(image.Pt(x, y)).Push(gtx.Ops).Pop()
	w(gtx)
}

// FocusTag returns the event.Tag used for keyboard focus and text input routing on this canvas.
func (hc *HexCanvas) FocusTag() *int {
	if hc == nil {
		return nil
	}
	return &hc.canvasTag
}

func (hc *HexCanvas) processEvents(gtx C, size image.Point, visRows int, viewW int) bool {
	modified := false
	hc.lastFrameScrolled = false
	didEdgeScroll := false
	scrollHitWidth := hc.sbWidth
	if hc.ShowMinimap {
		scrollHitWidth = hc.sbWidth + hc.mmWidth
	}
	for {
		ev, ok := gtx.Event(
			key.FocusFilter{Target: &hc.canvasTag},
			pointer.Filter{
				Target:  &hc.canvasTag,
				Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Scroll | pointer.Move | pointer.Leave,
				ScrollX: pointer.ScrollRange{Min: -240, Max: 240},
				ScrollY: pointer.ScrollRange{Min: -240, Max: 240},
			},
		)
		if !ok {
			break
		}
		switch e := ev.(type) {
		case key.EditEvent:
			// In ASCII pane, OS-translated WM_CHAR text events deliver exact shifted symbols,
			// CapsLock casing, and spacebar input without keyboard-layout mismatches.
			// In HEX pane, ignore EditEvent so Korean IME does not block 0-9/A-F physical key entry.
			if hc.ActivePane == "ASCII" && e.Text != "" {
				if hc.HandleTextInput(e.Text, visRows) {
					modified = true
				}
			}
		case pointer.Event:
			switch e.Kind {
			case pointer.Scroll:
				hc.HoverValid = false
				// Horizontal scroll via touchpad horizontal swipe or Shift + mouse wheel.
				if e.Scroll.X != 0 || (e.Modifiers.Contain(key.ModShift) && e.Scroll.Y != 0) {
					dx := e.Scroll.X
					if dx == 0 {
						dx = e.Scroll.Y
					}
					hc.scrollX += int(dx)
					hc.clampScrollX(viewW)
					continue
				}
				// Windows WM_POINTERWHEEL sends WHEEL_DELTA = ±120 per notch (3 rows), while
				// precision touchpads send smaller fractional deltas. Accumulate smoothly so
				// neither jumps erratically.
				if e.Scroll.Y != 0 {
					if (hc.scrollAccum > 0 && e.Scroll.Y < 0) || (hc.scrollAccum < 0 && e.Scroll.Y > 0) {
						hc.scrollAccum = 0
					}
					hc.scrollAccum += e.Scroll.Y / 40.0
					delta := int(hc.scrollAccum)
					if delta != 0 {
						hc.scrollAccum -= float32(delta)
						prevTop := hc.TopRow
						hc.TopRow += delta
						hc.clampTopRow(visRows)
						if hc.TopRow != prevTop {
							hc.lastFrameScrolled = true
						} else {
							hc.scrollAccum = 0
						}
					}
				}

			case pointer.Press:
				hc.HoverValid = false
				// Transfer keyboard focus back to HexCanvas so clicking out of any text input box
				// immediately re-enables hex typing and arrow-key navigation.
				gtx.Execute(key.FocusCmd{Tag: &hc.canvasTag})
				if e.Buttons.Contain(pointer.ButtonPrimary) {
					// Check minimap or scrollbar click
					if hc.Buf != nil && hc.Buf.Len() > 0 && int(e.Position.X) >= size.X-scrollHitWidth && int(e.Position.Y) >= hc.headerH {
						prevTop := hc.TopRow
						hc.scrollToY(e.Position.Y, size.Y, visRows)
						if hc.TopRow != prevTop {
							hc.lastFrameScrolled = true
						}
						hc.dragMode = dragScroll
						gtx.Execute(pointer.GrabCmd{Tag: &hc.canvasTag, ID: e.PointerID})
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
						gtx.Execute(pointer.GrabCmd{Tag: &hc.canvasTag, ID: e.PointerID})
					} else {
						hc.dragMode = dragNone
					}
				} else if e.Buttons.Contain(pointer.ButtonSecondary) {
					hc.dragMode = dragNone
					if int(e.Position.Y) < hc.headerH || int(e.Position.X) >= size.X-scrollHitWidth {
						continue
					}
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
					prevTop := hc.TopRow
					hc.scrollToY(e.Position.Y, size.Y, visRows)
					if hc.TopRow != prevTop {
						hc.lastFrameScrolled = true
					}
				} else if hc.dragMode == dragSelect {
					pos := e.Position
					if int(pos.Y) < hc.headerH {
						if !didEdgeScroll {
							prevTop := hc.TopRow
							hc.TopRow--
							hc.clampTopRow(visRows)
							if hc.TopRow != prevTop {
								hc.lastFrameScrolled = true
							}
							didEdgeScroll = true
						}
						pos.Y = float32(hc.headerH)
					} else if int(pos.Y) >= size.Y {
						if !didEdgeScroll {
							prevTop := hc.TopRow
							hc.TopRow++
							hc.clampTopRow(visRows)
							if hc.TopRow != prevTop {
								hc.lastFrameScrolled = true
							}
							didEdgeScroll = true
						}
						pos.Y = float32(size.Y - 1)
					}
					off, _ := hc.hitTestInPane(pos, hc.ActivePane)
					if off >= 0 && off != hc.CursorOffset {
						hc.CursorOffset = off
						hc.SelStart = hc.SelAnchor
						hc.SelEnd = off
						hc.EnsureVisible(off, visRows)
					}
				}

			case pointer.Move:
				off := hc.hitTestHover(e.Position, size.X-scrollHitWidth)
				if off >= 0 {
					hc.HoverOffset = off
					hc.HoverPos = e.Position
					hc.HoverValid = true
				} else {
					hc.HoverValid = false
				}

			case pointer.Leave:
				hc.HoverValid = false

			case pointer.Release, pointer.Cancel:
				hc.dragMode = dragNone
			}
		}
	}
	return modified
}

func (hc *HexCanvas) scrollToY(y float32, totalH int, visRows int) {
	trackH := totalH - hc.headerH
	totalRows := hc.TotalRows()
	maxScroll := totalRows - visRows
	if trackH <= 0 || maxScroll <= 0 {
		hc.TopRow = 0
		return
	}
	thumbH := int(float64(visRows) / float64(totalRows) * float64(trackH))
	if thumbH < 20 {
		thumbH = 20
	}
	if thumbH > trackH {
		thumbH = trackH
	}
	avail := float32(trackH - thumbH)
	if avail <= 0 {
		hc.TopRow = 0
		return
	}
	ratio := (y - float32(hc.headerH) - float32(thumbH)/2) / avail
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	hc.TopRow = int(ratio*float32(maxScroll) + 0.5)
	hc.clampTopRow(visRows)
}

// hitTestHover returns the exact byte offset strictly under pos (inside Hex or Text cells), or -1.
func (hc *HexCanvas) hitTestHover(pos f32.Point, maxX int) int {
	if hc.Buf == nil {
		return -1
	}
	n := hc.Buf.Len()
	x, y := int(pos.X), int(pos.Y)
	gutterRight := hc.padLeft + hc.addrW
	if n == 0 || y < hc.headerH || x <= gutterRight || x >= maxX || hc.rowH <= 0 || hc.charW <= 0 {
		return -1
	}
	row := hc.TopRow + (y-hc.headerH)/hc.rowH
	if row < 0 || row >= hc.TotalRows() {
		return -1
	}
	if hc.ShowASCII {
		ax0 := hc.asciiStartX()
		ax1 := ax0 + hc.BytesPerRow*hc.charW
		if x >= ax0 && x < ax1 {
			col := (x - ax0) / hc.charW
			off := row*hc.BytesPerRow + col
			if off >= 0 && off < n {
				return off
			}
			return -1
		}
	}
	for col := 0; col < hc.BytesPerRow; col++ {
		bx := hc.byteX(col)
		if x >= bx-2 && x <= bx+2*hc.charW+2 {
			off := row*hc.BytesPerRow + col
			if off >= 0 && off < n {
				return off
			}
			return -1
		}
	}
	return -1
}

func (hc *HexCanvas) hitTest(pos f32.Point) (int, string) {
	return hc.hitTestInPane(pos, "")
}

// hitTestInPane maps pointer coordinates to (offset, pane). When lockPane is "HEX" or "ASCII"
// (used during drag selection), coordinates stay clamped to that pane so dragging across the
// HEX/ASCII divider never snaps the selection backwards.
func (hc *HexCanvas) hitTestInPane(pos f32.Point, lockPane string) (int, string) {
	n := hc.Buf.Len()
	if n == 0 || int(pos.Y) < hc.headerH || hc.rowH <= 0 || hc.charW <= 0 {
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
	useASCII := false
	switch lockPane {
	case "ASCII":
		useASCII = hc.ShowASCII
	case "HEX":
		useASCII = false
	default:
		useASCII = hc.ShowASCII && x >= hc.asciiStartX()-6
	}
	if useASCII {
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
	if hc == nil || hc.Buf == nil {
		return false
	}
	n := hc.Buf.Len()
	if name == key.NameTab {
		if !hc.ShowASCII {
			hc.ActivePane = "HEX"
			hc.NibbleIndex = 0
			return false
		}
		if hc.ActivePane == "HEX" {
			hc.ActivePane = "ASCII"
		} else {
			hc.ActivePane = "HEX"
		}
		hc.NibbleIndex = 0
		return false
	}

	if name == "Insert" {
		if hc.Buf.SourceKind == "RAM" {
			hc.OverwriteMode = true
			return false
		}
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
		if hc.Buf.ReadOnly {
			return false
		}
		hasMultiSel := hc.SelStart != hc.SelEnd
		if name == key.NameDeleteForward && !hasMultiSel && hc.CursorOffset >= n {
			return false
		}
		if name == key.NameDeleteBackward && !hasMultiSel {
			if hc.CursorOffset <= 0 {
				return false
			}
			hc.CursorOffset--
			hc.SelAnchor = hc.CursorOffset
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
		}
		start, length := hc.SelectionRange()
		if length <= 0 {
			return false
		}
		var ok bool
		deleted := false
		if hc.OverwriteMode || hc.Buf.SourceKind == "RAM" {
			ok = hc.Buf.FillRange(start, length, []byte{0x00})
		} else {
			ok = hc.Buf.DeleteRange(start, length, "Delete selection")
			deleted = ok
		}
		if ok {
			newLen := hc.Buf.Len()
			if deleted {
				hc.CursorOffset = start
			}
			if newLen == 0 {
				hc.CursorOffset = 0
			} else if hc.CursorOffset >= newLen {
				hc.CursorOffset = newLen - 1
			}
			hc.NibbleIndex = 0
			hc.SelAnchor = hc.CursorOffset
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
			hc.EnsureVisible(hc.CursorOffset, visRows)
		}
		return ok
	}

	if newOff != -1 {
		if newOff < 0 {
			newOff = 0
		}
		maxOff := n - 1
		if name == key.NameRightArrow && hc.canAutoGrow() {
			maxOff = n
		}
		if newOff > maxOff {
			newOff = maxOff
		}
		hc.CursorOffset = newOff
		hc.NibbleIndex = 0
		if mods.Contain(key.ModShift) {
			hc.SelStart = hc.SelAnchor
			hc.SelEnd = newOff
		} else {
			hc.SelAnchor = newOff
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
	if hc == nil || hc.Buf == nil || hc.Buf.ReadOnly {
		return false
	}
	n := hc.Buf.Len()
	isRAM := hc.Buf.SourceKind == "RAM"
	if !isRAM && (n == 0 || (hc.CursorOffset >= n && hc.canAutoGrow()) || (!hc.OverwriteMode && hc.NibbleIndex == 0)) {
		if hc.CursorOffset > n {
			hc.CursorOffset = n
		}
		val := (nib << 4) & 0xF0
		if hc.Buf.InsertBytes(hc.CursorOffset, []byte{val}, "Insert byte") {
			hc.NibbleIndex = 1
			hc.SelAnchor = hc.CursorOffset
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
		hc.SelAnchor = hc.CursorOffset
		hc.SelStart = hc.CursorOffset
		hc.SelEnd = hc.CursorOffset
	} else {
		newVal := (cur & 0xF0) | (nib & 0x0F)
		hc.Buf.WriteByte(hc.CursorOffset, newVal, "Edit low nibble")
		hc.NibbleIndex = 0
		if hc.CursorOffset < hc.Buf.Len()-1 || hc.canAutoGrow() {
			hc.CursorOffset++
			hc.SelAnchor = hc.CursorOffset
			hc.SelStart = hc.CursorOffset
			hc.SelEnd = hc.CursorOffset
			hc.EnsureVisible(hc.CursorOffset, visRows)
		}
	}
	return true
}

func (hc *HexCanvas) inputASCIIChar(b byte, visRows int) bool {
	if hc == nil || hc.Buf == nil || hc.Buf.ReadOnly {
		return false
	}
	n := hc.Buf.Len()
	isRAM := hc.Buf.SourceKind == "RAM"
	var modified bool
	var advance bool
	if !isRAM && (n == 0 || !hc.OverwriteMode || (hc.CursorOffset >= n && hc.canAutoGrow())) {
		if hc.CursorOffset > n {
			hc.CursorOffset = n
		}
		modified = hc.Buf.InsertBytes(hc.CursorOffset, []byte{b}, "Insert ASCII")
		advance = modified
	} else {
		cur, exists := hc.Buf.GetByte(hc.CursorOffset)
		if !exists {
			return false
		}
		if cur == b {
			// Overwriting with identical character still advances the cursor cleanly without a no-op undo entry.
			advance = true
		} else {
			modified = hc.Buf.WriteByte(hc.CursorOffset, b, "Edit ASCII")
			advance = modified
		}
	}
	if advance {
		if hc.CursorOffset < hc.Buf.Len()-1 || hc.canAutoGrow() {
			hc.CursorOffset++
		}
		hc.SelAnchor = hc.CursorOffset
		hc.SelStart = hc.CursorOffset
		hc.SelEnd = hc.CursorOffset
		hc.EnsureVisible(hc.CursorOffset, visRows)
	}
	return modified
}
