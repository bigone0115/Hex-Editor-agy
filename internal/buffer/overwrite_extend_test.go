package buffer

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestOverwriteExtendSingleUndoInMemoryAndMapped(t *testing.T) {
	// 1. In-memory buffer
	orig := []byte{0x01, 0x02, 0x03, 0x04}
	buf := New(orig, "")
	if !buf.OverwriteExtend(2, []byte{0xAA, 0xBB, 0xCC, 0xDD}, "paste extend") {
		t.Fatal("expected OverwriteExtend to succeed")
	}
	wantAfter := []byte{0x01, 0x02, 0xAA, 0xBB, 0xCC, 0xDD}
	if !bytes.Equal(buf.Bytes(), wantAfter) {
		t.Fatalf("after OverwriteExtend = %X, want %X", buf.Bytes(), wantAfter)
	}
	if entries, curDepth, _ := buf.HistorySnapshot(); len(entries) != 1 || curDepth != 1 {
		t.Fatalf("expected single Undo entry, got len=%d curDepth=%d", len(entries), curDepth)
	}

	// Single Undo restores exact original 4-byte slice
	if _, _, ok := buf.Undo(); !ok {
		t.Fatal("expected Undo to succeed")
	}
	if !bytes.Equal(buf.Bytes(), orig) || buf.IsDirty() {
		t.Fatalf("after single Undo = %X (dirty=%v), want %X", buf.Bytes(), buf.IsDirty(), orig)
	}

	// Single Redo re-applies both overwrite and extension
	if _, _, ok := buf.Redo(); !ok {
		t.Fatal("expected Redo to succeed")
	}
	if !bytes.Equal(buf.Bytes(), wantAfter) {
		t.Fatalf("after Redo = %X, want %X", buf.Bytes(), wantAfter)
	}

	// 2. File-backed buffer (mmap/PieceTable path when available)
	p := filepath.Join(t.TempDir(), "extend.bin")
	if err := os.WriteFile(p, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	fbuf, err := FromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer fbuf.Close()
	if !fbuf.OverwriteExtend(2, []byte{0xAA, 0xBB, 0xCC, 0xDD}, "file paste extend") {
		t.Fatal("expected file-backed OverwriteExtend to succeed")
	}
	if !bytes.Equal(fbuf.Bytes(), wantAfter) {
		t.Fatalf("file-backed after OverwriteExtend = %X, want %X", fbuf.Bytes(), wantAfter)
	}
	if _, _, ok := fbuf.Undo(); !ok || !bytes.Equal(fbuf.Bytes(), orig) {
		t.Fatalf("file-backed single Undo failed: %X", fbuf.Bytes())
	}
	if _, _, ok := fbuf.Redo(); !ok || !bytes.Equal(fbuf.Bytes(), wantAfter) {
		t.Fatalf("file-backed single Redo failed: %X", fbuf.Bytes())
	}

	// 3. RAM buffer must never grow past snapshot length
	ram := FromMemorySnapshot("RAM:test", orig, "RAM", 1, 0x1000)
	if !ram.OverwriteExtend(2, []byte{0xAA, 0xBB, 0xCC, 0xDD}, "ram capped") {
		t.Fatal("expected RAM OverwriteExtend to overwrite in-bounds tail")
	}
	if ram.Len() != 4 || !bytes.Equal(ram.Bytes(), []byte{0x01, 0x02, 0xAA, 0xBB}) {
		t.Fatalf("RAM buffer must remain fixed length 4, got len=%d bytes=%X", ram.Len(), ram.Bytes())
	}
}
