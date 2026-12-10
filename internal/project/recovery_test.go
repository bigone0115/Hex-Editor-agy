package project

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestCrashRecoverySaveLoadRestoreAndClear(t *testing.T) {
	dir := t.TempDir()
	srcFile := filepath.Join(dir, "sample.bin")
	orig := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	if err := os.WriteFile(srcFile, orig, 0644); err != nil {
		t.Fatalf("write sample failed: %v", err)
	}

	bFile, err := buffer.FromFile(srcFile)
	if err != nil {
		t.Fatalf("FromFile failed: %v", err)
	}
	defer bFile.Close()
	bFile.WriteBytes(2, []byte{0xAA, 0xBB}, "unsaved patch")
	bFile.AddBookmark(buffer.Bookmark{Offset: 2, Length: 2, Label: "Patched", Color: 0xFFE5A93C})

	bUntitled := buffer.New([]byte{0xDE, 0xAD, 0xBE, 0xEF}, "")
	bUntitled.CustomTitle = "scratch.bin"
	bUntitled.WriteByte(0, 0xCA, "edit untitled")

	snap := BuildRecoverySnapshot([]*buffer.BinaryBuffer{bFile, bUntitled}, []int{2, 0})
	if snap == nil || len(snap.Tabs) != 2 {
		t.Fatalf("expected 2 tabs in recovery snapshot, got %+v", snap)
	}
	if err := SaveRecovery(dir, snap); err != nil {
		t.Fatalf("SaveRecovery failed: %v", err)
	}

	loaded, err := LoadRecovery(dir)
	if err != nil || loaded == nil || len(loaded.Tabs) != 2 {
		t.Fatalf("LoadRecovery failed: loaded=%+v err=%v", loaded, err)
	}

	restoredFile, err := RestoreTab(loaded.Tabs[0])
	if err != nil {
		t.Fatalf("RestoreTab file failed: %v", err)
	}
	defer restoredFile.Close()
	if !bytes.Equal(restoredFile.Bytes(), []byte{0x10, 0x20, 0xAA, 0xBB, 0x50, 0x60, 0x70, 0x80}) {
		t.Fatalf("unexpected restored file bytes: %x", restoredFile.Bytes())
	}
	if len(restoredFile.BookmarksSnapshot()) != 1 {
		t.Fatalf("expected bookmark restored")
	}

	restoredUnt, err := RestoreTab(loaded.Tabs[1])
	if err != nil {
		t.Fatalf("RestoreTab untitled failed: %v", err)
	}
	if !bytes.Equal(restoredUnt.Bytes(), []byte{0xCA, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("unexpected restored untitled bytes: %x", restoredUnt.Bytes())
	}

	ClearRecovery(dir)
	after, err := LoadRecovery(dir)
	if err != nil || after != nil {
		t.Fatalf("expected nil after ClearRecovery, got %+v err=%v", after, err)
	}
}
