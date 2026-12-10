package buffer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloseBlocksSaveAndUndo(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "should_not_exist.bin")

	buf := New([]byte("SECRET_DATA"), "")
	buf.WriteByte(0, 'X', "edit")
	revBefore := buf.GetRevision()

	buf.Close()
	if !buf.IsClosed() {
		t.Fatalf("expected IsClosed() == true after Close()")
	}
	if buf.GetRevision() <= revBefore {
		t.Fatalf("expected Revision to increment on Close()")
	}
	if _, err := buf.Save(outPath); err == nil {
		t.Fatalf("expected Save() on closed buffer to return error")
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("closed buffer Save() must not create output file")
	}
	if _, _, ok := buf.Undo(); ok {
		t.Fatalf("Undo() on closed buffer must return false")
	}
	if _, _, ok := buf.Redo(); ok {
		t.Fatalf("Redo() on closed buffer must return false")
	}
	if buf.WriteByte(0, 'Z', "edit after close") {
		t.Fatalf("WriteByte() on closed buffer must return false")
	}
}

func TestReadOnlyBlocksUndoRedo(t *testing.T) {
	buf := New([]byte("ABCDEF"), "")
	defer buf.Close()

	if !buf.WriteByte(0, 'Z', "edit") {
		t.Fatal("WriteByte failed")
	}
	buf.ReadOnly = true
	if _, _, ok := buf.Undo(); ok {
		t.Fatalf("Undo() must be blocked when ReadOnly == true")
	}
	if b, _ := buf.GetByte(0); b != 'Z' {
		t.Fatalf("byte[0] unexpectedly changed under ReadOnly: %c", b)
	}
	buf.ReadOnly = false
	if _, _, ok := buf.Undo(); !ok {
		t.Fatalf("Undo() should succeed once ReadOnly == false")
	}
	buf.ReadOnly = true
	if _, _, ok := buf.Redo(); ok {
		t.Fatalf("Redo() must be blocked when ReadOnly == true")
	}
}

func TestMmapSaveCaseInsensitiveSamePath(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "CaseTestFile.bin")
	altCasePath := filepath.Join(dir, "casetestfile.bin")

	bigData := make([]byte, mmapThresholdBytes+256)
	bigData[0] = 0x10
	bigData[len(bigData)-1] = 0x20
	if err := os.WriteFile(origPath, bigData, 0644); err != nil {
		t.Fatal(err)
	}

	buf, err := FromFile(origPath)
	if err != nil {
		t.Fatalf("FromFile failed: %v", err)
	}
	defer buf.Close()
	if !buf.IsMapped {
		t.Fatalf("expected mmap for >= 8MB file")
	}

	if !buf.WriteByte(0, 0xAB, "patch first byte") {
		t.Fatal("WriteByte failed")
	}
	if _, err := buf.Save(altCasePath); err != nil {
		t.Fatalf("Save with differing case on Windows failed: %v", err)
	}
	if got, ok := buf.GetByte(0); !ok || got != 0xAB {
		t.Fatalf("expected 0xAB after save, got 0x%02X (ok=%v)", got, ok)
	}
	if buf.IsDirty() {
		t.Fatalf("expected clean state after save")
	}
}

func TestRAMBufferSafetyAndUndoModifiedSpans(t *testing.T) {
	orig := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}
	buf := FromMemorySnapshot("RAM:test", orig, "RAM", 1234, 0x1000)
	defer buf.Close()

	// Insert and Delete must be strictly blocked on RAM snapshots
	if buf.InsertBytes(0, []byte{0x99}, "ins") {
		t.Fatalf("InsertBytes must be blocked on RAM snapshot")
	}
	if buf.DeleteRange(0, 1, "del") {
		t.Fatalf("DeleteRange must be blocked on RAM snapshot")
	}
	if buf.Len() != len(orig) {
		t.Fatalf("RAM snapshot length changed: got %d want %d", buf.Len(), len(orig))
	}

	// Edit offset 0 and offset 4, then commit, then Undo offset 4 -> only offset 4 differs from committed RAM
	buf.WriteByte(0, 0xAA, "edit0")
	buf.WriteByte(4, 0xEE, "edit4")
	spans := buf.ModifiedSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans before commit, got %d", len(spans))
	}
	buf.CommitRAMSpans(spans)
	if got := buf.ModifiedSpans(); len(got) != 0 {
		t.Fatalf("expected 0 spans immediately after commit, got %+v", got)
	}

	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("Undo after CommitRAMSpans failed")
	}
	afterUndo := buf.ModifiedSpans()
	if len(afterUndo) != 1 || afterUndo[0].Offset != 4 || !bytes.Equal(afterUndo[0].OrigData, []byte{0xEE}) || !bytes.Equal(afterUndo[0].NewData, []byte{0x50}) {
		t.Fatalf("unexpected RAM spans after Commit+Undo: %+v", afterUndo)
	}

	// If SourceOrig length ever diverges from buffer length, ModifiedSpans returns nil OrigData sentinel
	buf.SourceOrig = buf.SourceOrig[:2]
	badSpans := buf.ModifiedSpans()
	if len(badSpans) != 1 || badSpans[0].OrigData != nil {
		t.Fatalf("expected length-mismatch sentinel with nil OrigData, got %+v", badSpans)
	}
}

func TestDirtySpansAccurateAfterSaveAndUndoRedo(t *testing.T) {
	target := filepath.Join(t.TempDir(), "dirty_save.bin")
	if err := os.WriteFile(target, []byte("0123456789"), 0644); err != nil {
		t.Fatal(err)
	}
	buf, err := FromFile(target)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Close()

	buf.WriteByte(0, 'A', "edit0")
	buf.WriteByte(5, 'F', "edit5")
	if _, err := buf.Save(""); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Undo edit5 -> only offset 5 now diverges from saved file; offset 0 is saved!
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("Undo failed")
	}
	if !buf.IsDirty() || !buf.IsOffsetModified(5) || buf.IsOffsetModified(0) || buf.ModifiedCount() != 1 {
		t.Fatalf("expected only offset 5 dirty after Save+Undo: dirty=%v off0=%v off5=%v cnt=%d",
			buf.IsDirty(), buf.IsOffsetModified(0), buf.IsOffsetModified(5), buf.ModifiedCount())
	}

	// Redo edit5 -> clean again
	if _, _, ok := buf.Redo(); !ok {
		t.Fatal("Redo failed")
	}
	if buf.IsDirty() || buf.ModifiedCount() != 0 {
		t.Fatalf("expected clean state after Redo to saved point: dirty=%v cnt=%d", buf.IsDirty(), buf.ModifiedCount())
	}
}

func TestBytesReturnsImmutableCopyAndEmptyPieceTablePristine(t *testing.T) {
	small := New([]byte("HELLO"), "")
	cp := small.Bytes()
	cp[0] = 'X'
	if b, _ := small.GetByte(0); b != 'H' {
		t.Fatalf("mutating Bytes() corrupted small buffer: got %c", b)
	}

	ptBuf := NewPieceTableBuffer([]byte("WORLD"), "")
	ptCopy := ptBuf.Bytes()
	ptCopy[0] = 'Z'
	if b, _ := ptBuf.GetByte(0); b != 'W' {
		t.Fatalf("mutating Bytes() corrupted pieceTable buffer: got %c", b)
	}

	emptyPT := NewPieceTableBuffer(nil, "")
	_ = emptyPT.Bytes()
	if emptyPT.MaterializeCount() != 0 {
		t.Fatalf("expected empty pristine pieceTable MaterializeCount == 0, got %d", emptyPT.MaterializeCount())
	}

	// Bookmarks thread-safe helpers
	small.AddBookmark(Bookmark{Offset: 1, Length: 2, Label: "BM1"})
	snap := small.BookmarksSnapshot()
	if len(snap) != 1 || !strings.EqualFold(snap[0].Label, "BM1") {
		t.Fatalf("unexpected bookmark snapshot: %+v", snap)
	}
	snap[0].Label = "MUTATED"
	if small.BookmarksSnapshot()[0].Label != "BM1" {
		t.Fatalf("mutating BookmarksSnapshot affected internal slice")
	}
	if !small.RemoveBookmark(0) || len(small.BookmarksSnapshot()) != 0 {
		t.Fatalf("RemoveBookmark failed")
	}
}
