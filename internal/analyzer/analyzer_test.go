package analyzer

import (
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
