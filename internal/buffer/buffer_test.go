package buffer

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestBufferUndoCapAndClose(t *testing.T) {
	buf := CreateEmpty(64)
	defer buf.Close()

	for i := 0; i < maxUndoHistory+50; i++ {
		buf.WriteByte(i%64, byte(i), "edit")
	}
	if len(buf.undoStack) != maxUndoHistory {
		t.Fatalf("expected undo stack capped at %d, got %d", maxUndoHistory, len(buf.undoStack))
	}
	if !buf.IsDirty() {
		t.Errorf("expected buffer to be dirty after edits")
	}
	buf.Close()
}

func TestPieceTableZeroCopyEditUndoRedoAndStreamSave(t *testing.T) {
	orig := []byte("0123456789ABCDEF")
	buf := NewPieceTableBuffer(orig, "")
	if !buf.IsPieceTable() || buf.Len() != 16 {
		t.Fatalf("expected PieceTable buffer len 16, got %d", buf.Len())
	}

	// Overwrite middle
	buf.WriteBytes(4, []byte("WXYZ"), "overwrite")
	if got := string(buf.GetSlice(0, buf.Len())); got != "0123WXYZ89ABCDEF" {
		t.Fatalf("after overwrite: got %q", got)
	}
	// Original backing must remain completely untouched (zero-copy immutable orig)
	if string(orig) != "0123456789ABCDEF" {
		t.Fatalf("orig backing was mutated: %q", string(orig))
	}

	// Insert
	buf.InsertBytes(2, []byte("++"), "insert")
	if got := string(buf.GetSlice(0, buf.Len())); got != "01++23WXYZ89ABCDEF" {
		t.Fatalf("after insert: got %q", got)
	}

	// Delete
	buf.DeleteRange(6, 4, "delete")
	if got := string(buf.GetSlice(0, buf.Len())); got != "01++2389ABCDEF" {
		t.Fatalf("after delete: got %q", got)
	}

	// Undo delete + insert
	buf.Undo()
	buf.Undo()
	if got := string(buf.GetSlice(0, buf.Len())); got != "0123WXYZ89ABCDEF" {
		t.Fatalf("after 2 undos: got %q", got)
	}

	// Redo insert
	buf.Redo()
	if got := string(buf.GetSlice(0, buf.Len())); got != "01++23WXYZ89ABCDEF" {
		t.Fatalf("after redo: got %q", got)
	}

	// Streaming save to temp file
	tmpFile := filepath.Join(t.TempDir(), "pt_out.bin")
	if _, err := buf.Save(tmpFile); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	saved, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !bytes.Equal(saved, []byte("01++23WXYZ89ABCDEF")) {
		t.Fatalf("saved content mismatch: got %q", string(saved))
	}
}

func TestSafeSavePreservesOriginalAndBackupOnFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sample.bin")
	bakPath := target + ".bak"

	origContent := []byte("ORIGINAL_CONTENT_12345")
	prevBak := []byte("PREVIOUS_BACKUP_DATA")
	if err := os.WriteFile(target, origContent, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bakPath, prevBak, 0644); err != nil {
		t.Fatal(err)
	}

	buf, err := FromFile(target)
	if err != nil {
		t.Fatal(err)
	}
	buf.BackupOnSave = true
	buf.WriteBytes(0, []byte("MODIFIED"), "edit")

	// 1. Simulate mid-write failure: original file, previous .bak, and dirty state must stay intact
	buf.saveWriteHook = func(w io.Writer) error {
		_, _ = w.Write([]byte("PARTIAL"))
		return errors.New("simulated disk full")
	}
	if _, err := buf.Save(""); err == nil {
		t.Fatalf("expected Save to fail when write hook returns error")
	}
	gotOrig, _ := os.ReadFile(target)
	if !bytes.Equal(gotOrig, origContent) {
		t.Fatalf("original file was corrupted on failed save: got %q", string(gotOrig))
	}
	gotBak, _ := os.ReadFile(bakPath)
	if !bytes.Equal(gotBak, prevBak) {
		t.Fatalf("existing backup was corrupted on failed save: got %q", string(gotBak))
	}
	if !buf.IsDirty() || buf.ModifiedCount() == 0 {
		t.Fatalf("dirty state should remain set after failed save")
	}

	// 2. Normal save with BackupOnSave: target updated, .bak updated with origContent, dirty cleared
	buf.saveWriteHook = nil
	if _, err := buf.Save(""); err != nil {
		t.Fatalf("expected Save to succeed, got %v", err)
	}
	gotNew, _ := os.ReadFile(target)
	if !bytes.Equal(gotNew, []byte("MODIFIED_CONTENT_12345")) {
		t.Fatalf("saved file mismatch: got %q", string(gotNew))
	}
	gotNewBak, _ := os.ReadFile(bakPath)
	if !bytes.Equal(gotNewBak, origContent) {
		t.Fatalf("backup file mismatch: got %q, want %q", string(gotNewBak), string(origContent))
	}
	if buf.IsDirty() || buf.ModifiedCount() != 0 {
		t.Fatalf("expected dirty=false and modified=0 after successful save")
	}
}

func TestLargePieceTableZeroMaterializationAndConcurrency(t *testing.T) {
	const size = 8*1024*1024 + 4096 // > 8 MB
	orig := make([]byte, size)
	copy(orig[1024:], []byte("NEEDLE_TOKEN"))
	buf := NewPieceTableBuffer(orig, "")

	// Edit 1 byte in the middle
	if !buf.WriteByte(size/2, 0xAB, "patch 1 byte") {
		t.Fatalf("WriteByte failed")
	}

	// Streaming reads and bounded slices must NOT trigger full Piece Table materialization
	head := buf.GetSlice(0, 64)
	if len(head) != 64 {
		t.Fatalf("expected 64 bytes, got %d", len(head))
	}
	sr := buf.NewSectionReader(size/2-2, 5)
	var tmp [5]byte
	if _, err := io.ReadFull(sr, tmp[:]); err != nil {
		t.Fatalf("SectionReader failed: %v", err)
	}
	if tmp[2] != 0xAB {
		t.Fatalf("expected patched byte 0xAB, got 0x%02X", tmp[2])
	}
	if buf.MaterializeCount() != 0 {
		t.Fatalf("expected 0 full materializations, got %d", buf.MaterializeCount())
	}

	// Concurrent reads and writes (safe under go test -race)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var p [256]byte
		for i := 0; i < 100; i++ {
			_, _ = buf.ReadAt(p[:], int64((i*4096)%(size-256)))
			_ = buf.GetRevision()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			buf.WriteByte(i*16, byte(i+1), "concurrent write")
		}
	}()
	wg.Wait()
}

func TestModifiedSpansForRAM(t *testing.T) {
	orig := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}
	buf := FromMemorySnapshot("RAM:test", orig, "RAM", 1234, 0x1000)
	buf.WriteBytes(1, []byte{0xAA, 0xBB}, "patch1")
	buf.WriteByte(5, 0xFF, "patch2")

	spans := buf.ModifiedSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 disjoint modified spans, got %d", len(spans))
	}
	if spans[0].Offset != 1 || !bytes.Equal(spans[0].OrigData, []byte{0x20, 0x30}) || !bytes.Equal(spans[0].NewData, []byte{0xAA, 0xBB}) {
		t.Fatalf("span[0] mismatch: %+v", spans[0])
	}
	if spans[1].Offset != 5 || !bytes.Equal(spans[1].OrigData, []byte{0x60}) || !bytes.Equal(spans[1].NewData, []byte{0xFF}) {
		t.Fatalf("span[1] mismatch: %+v", spans[1])
	}
}

func TestUndoRedoDirtyStateAfterSave(t *testing.T) {
	target := filepath.Join(t.TempDir(), "state.bin")
	if err := os.WriteFile(target, []byte("ABCDEF"), 0644); err != nil {
		t.Fatal(err)
	}
	buf, err := FromFile(target)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Close()

	if !buf.WriteByte(0, 'X', "edit1") {
		t.Fatal("edit1 failed")
	}
	if _, err := buf.Save(""); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if buf.IsDirty() {
		t.Fatalf("expected clean state right after Save")
	}

	// Undo after Save diverges from disk -> MUST be dirty
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("Undo failed")
	}
	if !buf.IsDirty() {
		t.Fatalf("expected dirty=true after Undo past saved state")
	}

	// Redo back to saved state -> MUST be clean again
	if _, _, ok := buf.Redo(); !ok {
		t.Fatal("Redo failed")
	}
	if buf.IsDirty() {
		t.Fatalf("expected dirty=false after Redo back to saved state")
	}

	// Undo, then branch with a new edit, then Undo -> saved branch is gone so MUST stay dirty
	buf.Undo()
	buf.WriteByte(1, 'Y', "edit2")
	buf.Undo()
	if !buf.IsDirty() {
		t.Fatalf("expected dirty=true after diverging from saved branch and undoing")
	}
}

func TestMmapSaveAsReleasesOldHandleAndOverflowGuards(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "big_src.bin")
	dstPath := filepath.Join(dir, "big_dst.bin")

	bigData := make([]byte, mmapThresholdBytes+128)
	bigData[0] = 0x11
	if err := os.WriteFile(srcPath, bigData, 0644); err != nil {
		t.Fatal(err)
	}

	buf, err := FromFile(srcPath)
	if err != nil {
		t.Fatalf("FromFile failed: %v", err)
	}
	defer buf.Close()
	if !buf.IsMapped {
		t.Fatalf("expected >=8MB file to open with mmap")
	}

	buf.WriteByte(0, 0x99, "patch")
	if _, err := buf.Save(dstPath); err != nil {
		t.Fatalf("Save As failed: %v", err)
	}

	// On Windows, removing srcPath succeeds ONLY if the previous mmap file handle was properly closed.
	if err := os.Remove(srcPath); err != nil {
		t.Fatalf("old mmap file handle was leaked after Save As: %v", err)
	}
	if got, ok := buf.GetByte(0); !ok || got != 0x99 {
		t.Fatalf("unexpected byte[0] after Save As: 0x%02X (ok=%v)", got, ok)
	}

	// Integer overflow guards must not panic
	if got := buf.GetSlice(10, math.MaxInt); len(got) != buf.Len()-10 {
		t.Fatalf("GetSlice overflow clamp failed: got %d", len(got))
	}
	small := New([]byte{1, 2, 3, 4}, "")
	if got := small.GetSlice(2, math.MaxInt); len(got) != 2 {
		t.Fatalf("small GetSlice overflow clamp failed: got %d", len(got))
	}
	if !small.DeleteRange(2, math.MaxInt, "del overflow") || small.Len() != 2 {
		t.Fatalf("DeleteRange overflow clamp failed: len=%d", small.Len())
	}
}
