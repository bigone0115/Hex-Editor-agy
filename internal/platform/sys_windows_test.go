//go:build windows

package platform

import (
	"math"
	"os"
	"testing"
	"unsafe"
)

func TestListProcessesAndSelfMemory(t *testing.T) {
	procs, err := ListProcesses()
	if err != nil {
		t.Fatalf("ListProcesses failed: %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected non-empty running process list")
	}

	pid := uint32(os.Getpid())
	regs, err := ListProcessMemoryRegions(pid)
	if err != nil {
		t.Fatalf("ListProcessMemoryRegions(self) failed: %v", err)
	}
	if len(regs) == 0 {
		t.Fatalf("expected at least 1 readable memory region in self process")
	}

	data, err := ReadProcessMemoryRegion(pid, regs[0].BaseAddr, 64)
	if err != nil {
		t.Fatalf("ReadProcessMemoryRegion(self) failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatalf("expected non-empty memory snapshot")
	}
}

func TestListDiskTargets(t *testing.T) {
	targets := ListDiskTargets()
	if len(targets) < 4 {
		t.Fatalf("expected at least 4 physical drive targets, got %d", len(targets))
	}
}

func TestSectorOffsetOverflowAndReadSize(t *testing.T) {
	off, err := CalcSectorByteOffset(10, 4096)
	if err != nil || off != 40960 {
		t.Fatalf("expected 40960, got %d (err=%v)", off, err)
	}
	if _, err := CalcSectorByteOffset(math.MaxUint64, 512); err == nil {
		t.Fatalf("expected overflow error for MaxUint64 LBA")
	}
	if _, err := CalcSectorReadSize(0, 512); err == nil {
		t.Fatalf("expected error for 0 sector count")
	}
	if _, err := CalcSectorReadSize(100000, 4096); err == nil {
		t.Fatalf("expected max size cap error for huge sector count")
	}
}

func TestVerifyAndPatchProcessMemoryConflictDetection(t *testing.T) {
	target := []byte{0x11, 0x22, 0x33, 0x44}
	baseAddr := uint64(uintptr(unsafe.Pointer(&target[0])))
	pid := uint32(os.Getpid())

	// 1. Stale OrigData (simulates external modification in target process) must abort write
	_, err := VerifyAndPatchProcessMemory(pid, baseAddr, []MemoryPatchSpan{
		{Offset: 1, OrigData: []byte{0x99}, NewData: []byte{0xAA}},
	})
	if err == nil {
		t.Fatalf("expected conflict error when live memory differs from OrigData")
	}
	if target[1] != 0x22 {
		t.Fatalf("target memory was unexpectedly modified on conflict: 0x%02X", target[1])
	}

	// 2. Matching OrigData patches ONLY the modified offset
	n, err := VerifyAndPatchProcessMemory(pid, baseAddr, []MemoryPatchSpan{
		{Offset: 1, OrigData: []byte{0x22}, NewData: []byte{0xAA}},
	})
	if err != nil || n != 1 {
		t.Fatalf("expected 1 byte patched cleanly, got n=%d err=%v", n, err)
	}
	if target[0] != 0x11 || target[1] != 0xAA || target[2] != 0x33 || target[3] != 0x44 {
		t.Fatalf("unexpected target bytes after patch: % X", target)
	}

	// 3. Empty NewData spans must return an error instead of (0, nil)
	if _, err := VerifyAndPatchProcessMemory(pid, baseAddr, []MemoryPatchSpan{{Offset: 0}}); err == nil {
		t.Fatalf("expected error when all patch spans have empty NewData")
	}

	// 4. Nil OrigData sentinel (length mismatch) must be rejected cleanly
	if _, err := VerifyAndPatchProcessMemory(pid, baseAddr, []MemoryPatchSpan{{Offset: 0, OrigData: nil, NewData: []byte{0xFF}}}); err == nil {
		t.Fatalf("expected error on nil OrigData length mismatch")
	}
}

func TestCaptureWindowPNGInvalidHandleReturnsError(t *testing.T) {
	if err := CaptureWindowPNG(0, ""); err == nil {
		t.Fatalf("expected error from CaptureWindowPNG with invalid handle/path")
	}
}
