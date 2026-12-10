package crypto

import (
	"bytes"
	"testing"
)

func TestTrackC5MultiStageCryptoPipeline(t *testing.T) {
	plain := []byte("AGY-HEX_MULTI_STAGE_OBFUSCATED_PAYLOAD_2026!")

	// Forward obfuscation: XOR(0x5A) -> Zlib(Enc) -> Base64(Enc)
	encSteps := []PipelineStep{
		{Alg: AlgXOR, Decrypt: false, KeyRaw: "0x5A"},
		{Alg: AlgZlib, Decrypt: false},
		{Alg: AlgBase64, Decrypt: false},
	}
	obfuscated, encTrace, err := ExecutePipeline(plain, encSteps)
	if err != nil || len(encTrace) != 3 {
		t.Fatalf("forward pipeline failed: trace=%+v err=%v", encTrace, err)
	}

	// Reverse deobfuscation: Base64(Dec) -> Zlib(Dec) -> XOR(0x5A)
	decSteps := []PipelineStep{
		{Alg: AlgBase64, Decrypt: true},
		{Alg: AlgZlib, Decrypt: true},
		{Alg: AlgXOR, Decrypt: true, KeyRaw: "0x5A"},
	}
	recovered, decTrace, err := ExecutePipeline(obfuscated, decSteps)
	if err != nil || len(decTrace) != 3 {
		t.Fatalf("reverse pipeline failed: trace=%+v err=%v", decTrace, err)
	}
	if !bytes.Equal(recovered, plain) {
		t.Fatalf("recovered payload mismatch: got %q want %q", recovered, plain)
	}

	// Step limit guard (> MaxPipelineSteps)
	tooMany := make([]PipelineStep, MaxPipelineSteps+1)
	if _, _, err := ExecutePipeline(plain, tooMany); err == nil {
		t.Fatal("expected error when pipeline exceeds MaxPipelineSteps")
	}

	// Mid-stage error reports exact failing stage
	badSteps := []PipelineStep{
		{Alg: AlgBase64, Decrypt: true},
		{Alg: AlgZlib, Decrypt: true},
	}
	if _, _, err := ExecutePipeline([]byte("!!!not_base64!!!"), badSteps); err == nil {
		t.Fatal("expected error on invalid base64 stage 1")
	}
}
