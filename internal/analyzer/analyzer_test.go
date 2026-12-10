package analyzer

import (
	"io"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestDetectSignatureAndEntropy(t *testing.T) {
	demo := buffer.CreateDemoFirmware("")
	sig := DetectFileSignature(demo.Bytes())
	if !strings.Contains(sig, "AGY") {
		t.Fatalf("expected AGY firmware signature, got %s", sig)
	}

	hashes := ComputeHashes([]byte("AGY-HEX"))
	if len(hashes) != 8 {
		t.Fatalf("expected 8 hash rows, got %d", len(hashes))
	}

	rep := AnalyzeDistribution(demo.Bytes(), 64)
	if rep.OverallEntropy <= 3.0 || rep.OverallEntropy > 8.0 {
		t.Fatalf("unexpected entropy value: %f", rep.OverallEntropy)
	}
	if len(rep.BlockEntropies) == 0 {
		t.Fatal("expected block entropies")
	}
}

type errReaderAt struct{}

func (errReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestPhase4AnalyzerFixes(t *testing.T) {
	// 1. Plaintext starting with "MZ" or "BM" must NOT false-positive as PE/BMP
	if sig := DetectFileSignature([]byte("MZ_LOG: diagnostics started at 12:00\n")); !strings.Contains(sig, "Plaintext") {
		t.Errorf("expected plaintext for 'MZ_LOG...', got %q", sig)
	}
	if sig := DetectFileSignature([]byte("BMW 320i specification sheet and telemetry notes\n")); !strings.Contains(sig, "Plaintext") {
		t.Errorf("expected plaintext for 'BMW 320i...', got %q", sig)
	}
	// Real Korean UTF-8 plaintext must be recognized as Plaintext
	if sig := DetectFileSignature([]byte("안녕하세요! AGY-HEX 포렌식 분석 보고서입니다.\n")); !strings.Contains(sig, "Plaintext") {
		t.Errorf("expected UTF-8 Korean plaintext, got %q", sig)
	}
	// Valid BMP header must still detect as BMP
	bmp := make([]byte, 54)
	bmp[0], bmp[1] = 'B', 'M'
	bmp[2] = 54  // bfSize
	bmp[10] = 54 // bfOffBits
	bmp[14] = 40 // BITMAPINFOHEADER
	if sig := DetectFileSignature(bmp); !strings.Contains(sig, "BMP") {
		t.Errorf("expected valid BMP detection, got %q", sig)
	}

	// 2. AnalyzeDistribution block count <= 256 (ceiling division) & exact single-pass histogram
	payload := make([]byte, 257*16+7)
	for i := range payload {
		payload[i] = byte(i & 1) // periodic alternating 0,1
	}
	rep := AnalyzeDistribution(payload, 16)
	if len(rep.BlockEntropies) > 256 {
		t.Errorf("expected <= 256 blocks, got %d", len(rep.BlockEntropies))
	}
	if rep.ByteCounts[0]+rep.ByteCounts[1] != len(payload) {
		t.Errorf("single-pass histogram mismatch: got %d want %d", rep.ByteCounts[0]+rep.ByteCounts[1], len(payload))
	}

	// 3. AnalyzeDistributionReader with failing ReadAt sets "No Data"
	errRep := AnalyzeDistributionReader(errReaderAt{}, 1024, 64)
	if errRep.Classification != "No Data" {
		t.Errorf("expected 'No Data' on 0-byte read error, got %q", errRep.Classification)
	}
}
