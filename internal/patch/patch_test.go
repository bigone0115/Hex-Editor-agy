package patch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPSRoundTripAndRLE(t *testing.T) {
	orig := bytes.Repeat([]byte{0x11}, 256)
	target := make([]byte, 300)
	copy(target, orig)
	target[10] = 0xAA
	target[11] = 0xBB
	// RLE run of 32 bytes
	for i := 64; i < 96; i++ {
		target[i] = 0x90
	}
	// Appended tail
	for i := 256; i < 300; i++ {
		target[i] = byte(i & 0xFF)
	}

	p, err := CreateIPS(orig, target)
	if err != nil {
		t.Fatalf("CreateIPS failed: %v", err)
	}
	got, fmtDetected, err := ApplyAuto(orig, p)
	if err != nil {
		t.Fatalf("ApplyAuto(IPS) failed: %v", err)
	}
	if fmtDetected != FormatIPS {
		t.Fatalf("expected FormatIPS, got %v", fmtDetected)
	}
	if !bytes.Equal(got, target) {
		t.Fatalf("IPS round-trip mismatch")
	}

	// Truncation test
	shorter := orig[:100]
	pShort, err := CreateIPS(orig, shorter)
	if err != nil {
		t.Fatalf("CreateIPS truncate failed: %v", err)
	}
	gotShort, err := ApplyIPS(orig, pShort)
	if err != nil {
		t.Fatalf("ApplyIPS truncate failed: %v", err)
	}
	if !bytes.Equal(gotShort, shorter) {
		t.Fatalf("IPS truncation mismatch: got len %d want %d", len(gotShort), len(shorter))
	}
}

func TestBPSRoundTripAndCRCCheck(t *testing.T) {
	orig := []byte("AGY-HEX-ORIGINAL-FIRMWARE-PAYLOAD-1234567890")
	target := []byte("AGY-HEX-PATCHED!-FIRMWARE-PAYLOAD-1234567890-EXTENDED")

	p, err := CreateBPS(orig, target)
	if err != nil {
		t.Fatalf("CreateBPS failed: %v", err)
	}
	got, fmtDetected, err := ApplyAuto(orig, p)
	if err != nil {
		t.Fatalf("ApplyAuto(BPS) failed: %v", err)
	}
	if fmtDetected != FormatBPS {
		t.Fatalf("expected FormatBPS, got %v", fmtDetected)
	}
	if !bytes.Equal(got, target) {
		t.Fatalf("BPS round-trip mismatch")
	}

	// Wrong original file must fail CRC32 check
	badOrig := append([]byte(nil), orig...)
	badOrig[0] ^= 0xFF
	if _, err := ApplyBPS(badOrig, p); err == nil {
		t.Fatalf("expected CRC32 mismatch error for modified source")
	}

	// Corrupted patch must fail patch CRC32 check
	badPatch := append([]byte(nil), p...)
	badPatch[len(badPatch)-1] ^= 0x01
	if _, err := ApplyBPS(orig, badPatch); err == nil {
		t.Fatalf("expected patch CRC32 error")
	}
}

func TestBSDiffRoundTrip(t *testing.T) {
	orig := make([]byte, 512)
	for i := range orig {
		orig[i] = byte(i * 3)
	}
	target := make([]byte, 600)
	copy(target, orig)
	copy(target[40:56], []byte("PATCHED_SECTION!"))
	for i := 512; i < 600; i++ {
		target[i] = byte(0xA0 + (i % 16))
	}

	p, err := CreateBSDiff(orig, target)
	if err != nil {
		t.Fatalf("CreateBSDiff failed: %v", err)
	}
	got, fmtDetected, err := ApplyAuto(orig, p)
	if err != nil {
		t.Fatalf("ApplyAuto(BSDIFF) failed: %v", err)
	}
	if fmtDetected != FormatBSDiff {
		t.Fatalf("expected FormatBSDiff, got %v", fmtDetected)
	}
	if !bytes.Equal(got, target) {
		t.Fatalf("BSDiff round-trip mismatch")
	}
}

func TestStandaloneScriptGeneratorsAndAtomicWrite(t *testing.T) {
	orig := []byte{0x00, 0x01, 0x02, 0x03}
	target := []byte{0x00, 0x90, 0x90, 0x03}

	py := GeneratePythonPatcher(orig, target, "fw.bin")
	if !strings.Contains(py, "PATCH_HUNKS") || !strings.Contains(py, "0x00000001") || !strings.Contains(py, "9090") {
		t.Fatalf("unexpected python patcher output:\n%s", py)
	}

	cSrc := GenerateCPatcher(orig, target, "fw.bin")
	if !strings.Contains(cSrc, "PatchHunk") || !strings.Contains(cSrc, "0x90, 0x90") {
		t.Fatalf("unexpected C patcher output:\n%s", cSrc)
	}

	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "out.ips")
	if err := WriteFileAtomic(outPath, []byte("PATCHEOF")); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil || string(got) != "PATCHEOF" {
		t.Fatalf("WriteFileAtomic readback mismatch: %q (%v)", string(got), err)
	}
}

func TestMalformedPatchesAndEmptyHunksCPatcher(t *testing.T) {
	// 1. Empty hunks (truncation-only) C99 generator must produce valid non-empty array + HUNKS_COUNT 0UL
	cSrc := GenerateCPatcher([]byte{1, 2, 3, 4}, []byte{1, 2}, "trunc.bin")
	if !strings.Contains(cSrc, "#define HUNKS_COUNT 0UL") || !strings.Contains(cSrc, "{ 0UL, NULL, 0UL }") {
		t.Fatalf("expected valid C99 empty-hunk sentinel, got:\n%s", cSrc)
	}

	// 2. BSDiff header overflow (ctrlLen + diffLen wrapping int64) must fail cleanly without panic
	badHeader := make([]byte, 32)
	copy(badHeader[:8], "BSDIFFZ1")
	var b bytes.Buffer
	writeOfftin(&b, 1<<60)
	writeOfftin(&b, 1<<60)
	writeOfftin(&b, 16)
	copy(badHeader[8:32], b.Bytes())
	if _, err := ApplyBSDiff([]byte("orig"), badHeader); err == nil {
		t.Fatalf("expected error on overflowing BSDiff header")
	}

	// 3. BSDiff zero-progress control block DoS must abort cleanly
	var ctrl bytes.Buffer
	for i := 0; i < 1100; i++ {
		writeOfftin(&ctrl, 0)
		writeOfftin(&ctrl, 0)
		writeOfftin(&ctrl, 0)
	}
	ctrlZ, _ := zlibCompress(ctrl.Bytes())
	emptyZ, _ := zlibCompress(nil)
	var dosPatch bytes.Buffer
	dosPatch.WriteString("BSDIFFZ1")
	writeOfftin(&dosPatch, int64(len(ctrlZ)))
	writeOfftin(&dosPatch, int64(len(emptyZ)))
	writeOfftin(&dosPatch, 16)
	dosPatch.Write(ctrlZ)
	dosPatch.Write(emptyZ)
	dosPatch.Write(emptyZ)
	if _, err := ApplyBSDiff([]byte("orig"), dosPatch.Bytes()); err == nil {
		t.Fatalf("expected error on zero-progress BSDiff stream")
	}
}
