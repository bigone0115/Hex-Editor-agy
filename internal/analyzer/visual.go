package analyzer

import (
	"image"
	"image/color"
	"io"
	"math"
)

// PixelFormat specifies how raw binary bytes are interpreted as pixels in Raw Image Preview.
type PixelFormat int

const (
	PixelGray8 PixelFormat = iota
	PixelRGB565
	PixelRGB888
	PixelRGBA8888
	PixelHeatmap
)

// String returns a concise display label for PixelFormat.
func (f PixelFormat) String() string {
	switch f {
	case PixelRGB565:
		return "RGB565 (2B)"
	case PixelRGB888:
		return "RGB888 (3B)"
	case PixelRGBA8888:
		return "RGBA8888 (4B)"
	case PixelHeatmap:
		return "Byte Heatmap"
	default:
		return "Grayscale 8-bit"
	}
}

// BytesPerPixel returns the number of source bytes consumed per rendered pixel.
func (f PixelFormat) BytesPerPixel() int {
	return f.bytesPerPixel()
}

func (f PixelFormat) bytesPerPixel() int {
	switch f {
	case PixelRGB565:
		return 2
	case PixelRGB888:
		return 3
	case PixelRGBA8888:
		return 4
	default:
		return 1
	}
}

// PixelOffsetAt maps a clicked pixel coordinate (px, py) on a rendered raw pixel preview
// back to the corresponding byte offset in the binary source.
func PixelOffsetAt(startOffset, totalSize int64, width, height int, format PixelFormat, px, py int) (int64, bool) {
	if totalSize <= 0 || width <= 0 || height <= 0 || px < 0 || py < 0 || px >= width || py >= height {
		return 0, false
	}
	off := startOffset + (int64(py)*int64(width)+int64(px))*int64(format.BytesPerPixel())
	if off < 0 || off >= totalSize {
		return 0, false
	}
	return off, true
}

const (
	maxVisualDim         = 512
	maxDigramSampleBytes = 8 * 1024 * 1024 // 8 MiB streaming cap for 2D digram
)

// RenderRawPixelImage streams raw bytes from r starting at startOffset and renders a
// bounded (<= 512x512) RGBA preview image using the selected PixelFormat.
func RenderRawPixelImage(r io.ReaderAt, startOffset, totalSize int64, width, height int, format PixelFormat) *image.RGBA {
	if width < 16 {
		width = 16
	}
	if width > maxVisualDim {
		width = maxVisualDim
	}
	if height < 16 {
		height = 16
	}
	if height > maxVisualDim {
		height = maxVisualDim
	}

	img := image.NewRGBA(image.Rect(0, 0, width, height))
	// Dark instrument background for out-of-range pixels
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i] = 0x0F
		img.Pix[i+1] = 0x11
		img.Pix[i+2] = 0x15
		img.Pix[i+3] = 0xFF
	}
	if r == nil || totalSize <= 0 || startOffset < 0 || startOffset >= totalSize {
		return img
	}

	bpp := format.bytesPerPixel()
	needBytes := int64(width) * int64(height) * int64(bpp)
	avail := totalSize - startOffset
	if needBytes > avail {
		needBytes = avail
	}
	if needBytes <= 0 {
		return img
	}

	raw := make([]byte, needBytes)
	n, _ := r.ReadAt(raw, startOffset)
	raw = raw[:n]

	pixCount := n / bpp
	maxPix := width * height
	if pixCount > maxPix {
		pixCount = maxPix
	}

	for p := 0; p < pixCount; p++ {
		off := p * bpp
		dst := p * 4
		switch format {
		case PixelGray8:
			v := raw[off]
			img.Pix[dst] = v
			img.Pix[dst+1] = v
			img.Pix[dst+2] = v
			img.Pix[dst+3] = 0xFF
		case PixelRGB565:
			v := uint16(raw[off]) | (uint16(raw[off+1]) << 8)
			r5 := byte(((v >> 11) & 0x1F) * 255 / 31)
			g6 := byte(((v >> 5) & 0x3F) * 255 / 63)
			b5 := byte((v & 0x1F) * 255 / 31)
			img.Pix[dst] = r5
			img.Pix[dst+1] = g6
			img.Pix[dst+2] = b5
			img.Pix[dst+3] = 0xFF
		case PixelRGB888:
			img.Pix[dst] = raw[off]
			img.Pix[dst+1] = raw[off+1]
			img.Pix[dst+2] = raw[off+2]
			img.Pix[dst+3] = 0xFF
		case PixelRGBA8888:
			img.Pix[dst] = raw[off]
			img.Pix[dst+1] = raw[off+1]
			img.Pix[dst+2] = raw[off+2]
			img.Pix[dst+3] = 0xFF
		case PixelHeatmap:
			c := byteClassColor(raw[off])
			img.Pix[dst] = c.R
			img.Pix[dst+1] = c.G
			img.Pix[dst+2] = c.B
			img.Pix[dst+3] = 0xFF
		}
	}
	return img
}

func byteClassColor(b byte) color.RGBA {
	switch {
	case b == 0x00:
		return color.RGBA{R: 0x18, G: 0x1C, B: 0x24, A: 0xFF}
	case b == 0xFF:
		return color.RGBA{R: 0xE0, G: 0x52, B: 0x63, A: 0xFF}
	case b >= 0x20 && b <= 0x7E:
		return color.RGBA{R: 0x56, G: 0xB6, B: 0xC2, A: 0xFF}
	case b < 0x20:
		return color.RGBA{R: 0x4A, G: 0x90, B: 0xE2, A: 0xFF}
	default:
		return color.RGBA{R: 0xE5, G: 0xA9, B: 0x3C, A: 0xFF}
	}
}

// DigramStats summarizes the 256x256 consecutive byte transition (digram) distribution.
type DigramStats struct {
	SampledBytes int64
	UniquePairs  int
	DensityPct   float64
	MaxPairCount uint32
	PatternClass string
}

// RenderDigramImage computes a 256x256 2D byte-transition (digram) visualization image
// streaming up to 8 MiB from r[startOffset : startOffset+length] without full-file copy.
func RenderDigramImage(r io.ReaderAt, startOffset, length int64) (*image.RGBA, DigramStats) {
	img := image.NewRGBA(image.Rect(0, 0, 256, 256))
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i] = 0x0F
		img.Pix[i+1] = 0x11
		img.Pix[i+2] = 0x15
		img.Pix[i+3] = 0xFF
	}
	var st DigramStats
	if r == nil || length < 2 || startOffset < 0 {
		st.PatternClass = "데이터 부족"
		return img, st
	}
	sampleLen := length
	if sampleLen > maxDigramSampleBytes {
		sampleLen = maxDigramSampleBytes
	}

	var grid [256 * 256]uint32
	buf := make([]byte, 64*1024)
	var pos int64
	hasPrev := false
	var prev byte

	for pos < sampleLen {
		toRead := int64(len(buf))
		if sampleLen-pos < toRead {
			toRead = sampleLen - pos
		}
		n, _ := r.ReadAt(buf[:toRead], startOffset+pos)
		if n <= 0 {
			break
		}
		for i := 0; i < n; i++ {
			b := buf[i]
			if hasPrev {
				idx := int(prev)<<8 | int(b)
				grid[idx]++
			}
			prev = b
			hasPrev = true
		}
		pos += int64(n)
		if int64(n) < toRead {
			break
		}
	}
	st.SampledBytes = pos

	var maxCnt uint32
	unique := 0
	for _, c := range grid {
		if c > 0 {
			unique++
			if c > maxCnt {
				maxCnt = c
			}
		}
	}
	st.UniquePairs = unique
	st.MaxPairCount = maxCnt
	st.DensityPct = (float64(unique) / 65536.0) * 100.0

	switch {
	case st.DensityPct >= 75.0:
		st.PatternClass = "고밀도 압축 / 암호화 / 난수 의심"
	case st.DensityPct >= 18.0:
		st.PatternClass = "기계어 코드 / 혼합 바이너리"
	case st.UniquePairs > 0:
		st.PatternClass = "ASCII 텍스트 / 저엔트로피 구조화 데이터"
	default:
		st.PatternClass = "단일 반복 바이트 / 빈 영역"
	}

	if maxCnt == 0 {
		return img, st
	}
	denom := math.Log1p(float64(maxCnt))
	for y := 0; y < 256; y++ {
		for x := 0; x < 256; x++ {
			c := grid[(x<<8)|y]
			if c == 0 {
				continue
			}
			t := math.Log1p(float64(c)) / denom
			col := digramHeatColor(t)
			dst := (y*256 + x) * 4
			img.Pix[dst] = col.R
			img.Pix[dst+1] = col.G
			img.Pix[dst+2] = col.B
			img.Pix[dst+3] = 0xFF
		}
	}
	return img, st
}

func digramHeatColor(t float64) color.RGBA {
	if t < 0 {
		t = 0
	}
	if t > 1 {
		t = 1
	}
	// 4-stop scientific dark-instrument ramp: Slate-Blue -> Logic Blue -> Diag Teal -> Signal Amber -> White
	switch {
	case t < 0.33:
		u := t / 0.33
		return lerpRGBA(color.RGBA{0x1A, 0x2F, 0x4D, 0xFF}, color.RGBA{0x4A, 0x90, 0xE2, 0xFF}, u)
	case t < 0.66:
		u := (t - 0.33) / 0.33
		return lerpRGBA(color.RGBA{0x4A, 0x90, 0xE2, 0xFF}, color.RGBA{0x56, 0xB6, 0xC2, 0xFF}, u)
	default:
		u := (t - 0.66) / 0.34
		return lerpRGBA(color.RGBA{0x56, 0xB6, 0xC2, 0xFF}, color.RGBA{0xE5, 0xA9, 0x3C, 0xFF}, u)
	}
}

func lerpRGBA(a, b color.RGBA, u float64) color.RGBA {
	return color.RGBA{
		R: byte(float64(a.R) + (float64(b.R)-float64(a.R))*u),
		G: byte(float64(a.G) + (float64(b.G)-float64(a.G))*u),
		B: byte(float64(a.B) + (float64(b.B)-float64(a.B))*u),
		A: 0xFF,
	}
}
