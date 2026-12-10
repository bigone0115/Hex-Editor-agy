package patch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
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

func TestPhase4PatchSafetyFixes(t *testing.T) {
	// 1. BSDiff alternating zero-progress blocks must still trigger cumulative limit
	var ctrl bytes.Buffer
	var diff bytes.Buffer
	for i := 0; i < 6; i++ {
		for z := 0; z < 200; z++ {
			writeOfftin(&ctrl, 0)
			writeOfftin(&ctrl, 0)
			writeOfftin(&ctrl, 0)
		}
		writeOfftin(&ctrl, 1)
		writeOfftin(&ctrl, 0)
		writeOfftin(&ctrl, 0)
		diff.WriteByte(0)
	}
	ctrlZ, _ := zlibCompress(ctrl.Bytes())
	diffZ, _ := zlibCompress(diff.Bytes())
	extraZ, _ := zlibCompress(nil)
	var altPatch bytes.Buffer
	altPatch.WriteString("BSDIFFZ1")
	writeOfftin(&altPatch, int64(len(ctrlZ)))
	writeOfftin(&altPatch, int64(len(diffZ)))
	writeOfftin(&altPatch, 6)
	altPatch.Write(ctrlZ)
	altPatch.Write(diffZ)
	altPatch.Write(extraZ)
	if _, err := ApplyBSDiff([]byte("abcdef"), altPatch.Bytes()); err == nil {
		t.Fatal("expected cumulative zero-progress limit error")
	}

	// 2. Corrupted BSDIFFZ1 trailing Adler-32 checksum must be detected
	validBS, err := CreateBSDiff([]byte("HELLO_WORLD"), []byte("HELLO_PATCH"))
	if err != nil {
		t.Fatal(err)
	}
	corruptBS := append([]byte(nil), validBS...)
	corruptBS[len(corruptBS)-1] ^= 0xFF // corrupt extra stream Adler-32
	if _, err := ApplyBSDiff([]byte("HELLO_WORLD"), corruptBS); err == nil {
		t.Fatal("expected Adler-32 integrity error on corrupted BSDIFFZ1")
	}

	// 3. IPS bad EOF trailer & zero-length RLE must fail
	if _, err := ApplyIPS([]byte("ABCD"), []byte("PATCHEOF\x01")); err == nil {
		t.Fatal("expected error for 1-byte trailing garbage after IPS EOF")
	}
	zeroRLE := []byte{'P', 'A', 'T', 'C', 'H', 0, 0, 0, 0, 0, 0, 0, 0xAA, 'E', 'O', 'F'}
	if _, err := ApplyIPS([]byte("ABCD"), zeroRLE); err == nil {
		t.Fatal("expected error for 0-length IPS RLE record")
	}

	// 4. GenerateCPatcher must include CRC32 verification, .bak backup, atomic temp replace, and trigraph escape
	cSrc := GenerateCPatcher([]byte("ORIG"), []byte("MOD!"), "fw??=1.bin")
	if !strings.Contains(cSrc, "ORIG_CRC32") || !strings.Contains(cSrc, "TARGET_CRC32") || !strings.Contains(cSrc, ".bak") || !strings.Contains(cSrc, ".agy_tmp") {
		t.Errorf("C99 patcher missing CRC32/backup/atomic replace safeguards:\n%s", cSrc)
	}
	if strings.Contains(cSrc, `"fw??=1.bin"`) {
		t.Errorf("C99 patcher failed to escape trigraph in filename")
	}
}

func TestTrackA2StreamingPatchReaders(t *testing.T) {
	// 1. Cross-64KiB chunk boundary changes + appended tail: IPS, BPS, BSDiff streaming round-trips
	const baseSz = 135 * 1024
	orig := make([]byte, baseSz)
	for i := range orig {
		orig[i] = byte(i * 7)
	}
	target := append([]byte(nil), orig...)
	for i := 65530; i < 65560; i++ {
		target[i] ^= 0x5A
	}
	target = append(target, []byte("TRAILING_APPEND_DATA")...)

	ips, err := CreateIPSReader(bytes.NewReader(orig), int64(len(orig)), bytes.NewReader(target), int64(len(target)))
	if err != nil {
		t.Fatalf("CreateIPSReader failed: %v", err)
	}
	gotIPS, err := ApplyIPS(orig, ips)
	if err != nil || !bytes.Equal(gotIPS, target) {
		t.Fatalf("IPS streaming round-trip mismatch: err=%v eq=%v", err, bytes.Equal(gotIPS, target))
	}

	bps, err := CreateBPSReader(bytes.NewReader(orig), int64(len(orig)), bytes.NewReader(target), int64(len(target)))
	if err != nil {
		t.Fatalf("CreateBPSReader failed: %v", err)
	}
	gotBPS, err := ApplyBPS(orig, bps)
	if err != nil || !bytes.Equal(gotBPS, target) {
		t.Fatalf("BPS streaming round-trip mismatch: err=%v eq=%v", err, bytes.Equal(gotBPS, target))
	}

	bsd, err := CreateBSDiffReader(bytes.NewReader(orig), int64(len(orig)), bytes.NewReader(target), int64(len(target)))
	if err != nil {
		t.Fatalf("CreateBSDiffReader failed: %v", err)
	}
	gotBSD, err := ApplyBSDiff(orig, bsd)
	if err != nil || !bytes.Equal(gotBSD, target) {
		t.Fatalf("BSDiff streaming round-trip mismatch: err=%v eq=%v", err, bytes.Equal(gotBSD, target))
	}

	// 2. 8MB+ Piece Table zero-materialization verification for BPS & BSDiff streaming patch generation
	const bigSz = 8*1024*1024 + 1024
	bigA := make([]byte, bigSz)
	bigB := make([]byte, bigSz)
	bigB[bigSz-16] = 0xAB
	bigB[bigSz-15] = 0xCD
	ptA := buffer.NewPieceTableBuffer(bigA, "")
	ptB := buffer.NewPieceTableBuffer(bigB, "")

	bigBPS, err := CreateBPSReader(ptA, int64(ptA.Len()), ptB, int64(ptB.Len()))
	if err != nil || len(bigBPS) == 0 {
		t.Fatalf("8MB+ CreateBPSReader failed: err=%v len=%d", err, len(bigBPS))
	}
	bigBSD, err := CreateBSDiffReader(ptA, int64(ptA.Len()), ptB, int64(ptB.Len()))
	if err != nil || len(bigBSD) == 0 {
		t.Fatalf("8MB+ CreateBSDiffReader failed: err=%v len=%d", err, len(bigBSD))
	}
	if ptA.MaterializeCount() != 0 || ptB.MaterializeCount() != 0 {
		t.Fatalf("expected 0 materializations on 8MB+ Piece Table patch generation, got ptA=%d ptB=%d", ptA.MaterializeCount(), ptB.MaterializeCount())
	}
}
