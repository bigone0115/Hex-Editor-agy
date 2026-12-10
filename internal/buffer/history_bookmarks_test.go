package buffer

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestTrackC8HistoryTimelineAndRollback(t *testing.T) {
	orig := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	b := New(orig, "")

	if !b.WriteByte(0, 0xAA, "step1-byte") {
		t.Fatal("step1 failed")
	}
	if !b.WriteBytes(2, []byte{0xBB, 0xCC}, "step2-bytes") {
		t.Fatal("step2 failed")
	}
	if !b.InsertBytes(6, []byte{0xDD, 0xEE}, "step3-insert") {
		t.Fatal("step3 failed")
	}

	entries, curDepth, savedDepth := b.HistorySnapshot()
	if curDepth != 3 || savedDepth != 0 || len(entries) != 3 {
		t.Fatalf("unexpected initial snapshot: cur=%d saved=%d len=%d entries=%+v", curDepth, savedDepth, len(entries), entries)
	}
	if entries[0].Depth != 1 || entries[0].Description != "step1-byte" || entries[0].IsRedo {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[2].Depth != 3 || entries[2].Kind != EditInsert || entries[2].NewLen != 2 {
		t.Fatalf("unexpected entry[2]: %+v", entries[2])
	}

	// Rollback from depth 3 -> depth 1
	_, _, steps, ok := b.RollbackToUndoDepth(1)
	if !ok || steps != 2 {
		t.Fatalf("rollback 3->1 failed: steps=%d ok=%v", steps, ok)
	}
	wantDepth1 := []byte{0xAA, 0x11, 0x22, 0x33, 0x44, 0x55}
	if !bytes.Equal(b.Bytes(), wantDepth1) {
		t.Fatalf("depth 1 bytes mismatch: got %X want %X", b.Bytes(), wantDepth1)
	}

	entries2, cur2, _ := b.HistorySnapshot()
	if cur2 != 1 || len(entries2) != 3 {
		t.Fatalf("snapshot at depth 1 mismatch: cur=%d len=%d", cur2, len(entries2))
	}
	if entries2[0].IsRedo || !entries2[1].IsRedo || !entries2[2].IsRedo {
		t.Fatalf("expected entries[1..2] marked IsRedo=true: %+v", entries2)
	}
	if entries2[1].Depth != 2 || entries2[1].Description != "step2-bytes" || entries2[2].Depth != 3 || entries2[2].Description != "step3-insert" {
		t.Fatalf("redo chronological order mismatch: %+v", entries2)
	}

	// Roll forward depth 1 -> depth 3
	_, _, stepsFwd, okFwd := b.RollbackToUndoDepth(3)
	if !okFwd || stepsFwd != 2 {
		t.Fatalf("rollforward 1->3 failed: steps=%d ok=%v", stepsFwd, okFwd)
	}
	wantDepth3 := []byte{0xAA, 0x11, 0xBB, 0xCC, 0x44, 0x55, 0xDD, 0xEE}
	if !bytes.Equal(b.Bytes(), wantDepth3) {
		t.Fatalf("depth 3 bytes mismatch: got %X want %X", b.Bytes(), wantDepth3)
	}

	// Rollback all the way to initial state depth 0 -> IsDirty must become false
	_, _, stepsZero, okZero := b.RollbackToUndoDepth(0)
	if !okZero || stepsZero != 3 || b.IsDirty() || !bytes.Equal(b.Bytes(), orig) {
		t.Fatalf("rollback to depth 0 mismatch: steps=%d dirty=%v bytes=%X", stepsZero, b.IsDirty(), b.Bytes())
	}

	// ReadOnly guard
	b.ReadOnly = true
	if _, _, _, roOK := b.RollbackToUndoDepth(2); roOK {
		t.Fatal("expected RollbackToUndoDepth to be blocked when ReadOnly=true")
	}
}

func TestTrackC8BookmarkUpdateAndJSONCSVIO(t *testing.T) {
	b := New(make([]byte, 128), "")
	b.AddBookmark(Bookmark{Offset: 0x10, Length: 4, Label: "Header", Color: 0xFFE5A93C, Comment: "initial"})
	b.AddBookmark(Bookmark{Offset: 0x20, Length: 16, Label: "Key, \"AES\"", Color: 0xFF56B6C2, Comment: "comma, and \"quotes\""})

	if !b.UpdateBookmark(0, Bookmark{Offset: 0x10, Length: 4, Label: "MagicHeader", Color: 0xFF98C379, Comment: "updated note"}) {
		t.Fatal("UpdateBookmark failed")
	}
	snap := b.BookmarksSnapshot()
	if snap[0].Label != "MagicHeader" || snap[0].Comment != "updated note" || snap[0].Color != 0xFF98C379 {
		t.Fatalf("unexpected updated bookmark: %+v", snap[0])
	}

	// JSON file round-trip
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "bms.json")
	if err := SaveBookmarksFile(jsonPath, snap); err != nil {
		t.Fatalf("SaveBookmarksFile JSON failed: %v", err)
	}
	loadedJSON, err := LoadBookmarksFile(jsonPath)
	if err != nil {
		t.Fatalf("LoadBookmarksFile JSON failed: %v", err)
	}
	if len(loadedJSON) != 2 || loadedJSON[0].Comment != "updated note" || loadedJSON[1].Label != `Key, "AES"` {
		t.Fatalf("JSON round-trip mismatch: %+v", loadedJSON)
	}

	// CSV file round-trip (RFC 4180 quotes/commas)
	csvPath := filepath.Join(dir, "bms.csv")
	if err := SaveBookmarksFile(csvPath, snap); err != nil {
		t.Fatalf("SaveBookmarksFile CSV failed: %v", err)
	}
	loadedCSV, err := LoadBookmarksFile(csvPath)
	if err != nil {
		t.Fatalf("LoadBookmarksFile CSV failed: %v", err)
	}
	if len(loadedCSV) != 2 || loadedCSV[0].Offset != 0x10 || loadedCSV[1].Comment != `comma, and "quotes"` || loadedCSV[1].Color != 0xFF56B6C2 {
		t.Fatalf("CSV round-trip mismatch: %+v", loadedCSV)
	}

	// MergeBookmarks deduplicates existing and adds new ones
	loadedCSV = append(loadedCSV, Bookmark{Offset: 0x40, Length: 8, Label: "Footer", Color: 0xFFE06C75, Comment: "new"})
	added := b.MergeBookmarks(loadedCSV)
	if added != 1 || len(b.BookmarksSnapshot()) != 3 {
		t.Fatalf("expected 1 added bookmark on merge, got added=%d total=%d", added, len(b.BookmarksSnapshot()))
	}

	// Invalid CSV offset fails cleanly
	if _, err := ImportBookmarksCSV([]byte("offset,length,label\nNOT_A_NUM,4,bad\n")); err == nil {
		t.Fatal("expected error on invalid CSV offset")
	}
}
