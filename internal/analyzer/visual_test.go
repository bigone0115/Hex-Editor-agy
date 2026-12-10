package analyzer

import (
	"bytes"
	"testing"
)

func TestTrackB6RawPixelPreviewAndDigram(t *testing.T) {
	// 1. Raw RGB888 & Grayscale rendering
	rawRGB := make([]byte, 32*32*3)
	rawRGB[0], rawRGB[1], rawRGB[2] = 0x12, 0x34, 0x56
	img := RenderRawPixelImage(bytes.NewReader(rawRGB), 0, int64(len(rawRGB)), 32, 32, PixelRGB888)
	if img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
		t.Fatalf("unexpected image bounds: %v", img.Bounds())
	}
	if img.Pix[0] != 0x12 || img.Pix[1] != 0x34 || img.Pix[2] != 0x56 || img.Pix[3] != 0xFF {
		t.Fatalf("pixel[0] RGB888 mismatch: %X", img.Pix[:4])
	}

	// Verify RGB565 decoding (pure red 0xF800 LE -> 00 F8)
	rgb565 := []byte{0x00, 0xF8}
	img565 := RenderRawPixelImage(bytes.NewReader(rgb565), 0, int64(len(rgb565)), 16, 16, PixelRGB565)
	if img565.Pix[0] != 255 || img565.Pix[1] != 0 || img565.Pix[2] != 0 {
		t.Fatalf("pixel[0] RGB565 pure red mismatch: %v", img565.Pix[:4])
	}

	// 2. 2D Digram distinguishes structured ASCII vs high-density pseudo-random data
	asciiData := bytes.Repeat([]byte("AGY-HEX BINARY FORENSICS WORKSTATION 2026\r\n"), 200)
	dImg1, st1 := RenderDigramImage(bytes.NewReader(asciiData), 0, int64(len(asciiData)))
	if dImg1.Bounds().Dx() != 256 || dImg1.Bounds().Dy() != 256 {
		t.Fatalf("unexpected digram bounds: %v", dImg1.Bounds())
	}
	if st1.DensityPct >= 10.0 || st1.UniquePairs == 0 {
		t.Fatalf("expected low digram density for ASCII text, got %+v", st1)
	}

	// Pseudo-random LCG stream should achieve high pair density
	randData := make([]byte, 256*1024)
	var seed uint32 = 0x12345678
	for i := range randData {
		seed = seed*1664525 + 1013904223
		randData[i] = byte(seed >> 16)
	}
	_, st2 := RenderDigramImage(bytes.NewReader(randData), 0, int64(len(randData)))
	if st2.DensityPct < 75.0 {
		t.Fatalf("expected high digram density (>=75%%) for pseudo-random bytes, got %.2f%%", st2.DensityPct)
	}
}
