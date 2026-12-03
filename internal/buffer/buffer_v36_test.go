package buffer

import (
	"testing"
)

func TestDirtySpansLargeFillMergeAndUndoRedo(t *testing.T) {
	const total = 2 * 1024 * 1024 // 2 MiB
	buf := CreateEmpty(total)
	defer buf.Close()

	if !buf.FillRange(1024, 1024*1024, []byte{0xAA, 0x55}) {
		t.Fatal("FillRange failed")
	}
	if len(buf.dirtySpans) != 1 {
		t.Fatalf("expected 1 merged dirtySpan for 1 MiB fill, got %d", len(buf.dirtySpans))
	}
	if buf.ModifiedCount() != 1024*1024 {
		t.Fatalf("expected ModifiedCount=%d, got %d", 1024*1024, buf.ModifiedCount())
	}
	if !buf.IsOffsetModified(1024) || !buf.IsOffsetModified(1024+1024*1024-1) {
		t.Fatal("expected filled range endpoints to be marked modified")
	}
	if buf.IsOffsetModified(1023) || buf.IsOffsetModified(1024+1024*1024) {
		t.Fatal("expected neighbors outside filled range to remain clean")
	}

	// Touch adjacent byte right at the end -> must merge into 1 span!
	buf.WriteByte(1024+1024*1024, 0xFF, "touching write")
	if len(buf.dirtySpans) != 1 || buf.ModifiedCount() != 1024*1024+1 {
		t.Fatalf("expected touching span merge (1 span, %d bytes), got %d spans, %d bytes",
			1024*1024+1, len(buf.dirtySpans), buf.ModifiedCount())
	}

	// Undo touching write -> back to exact 1 MiB
	buf.Undo()
	if buf.ModifiedCount() != 1024*1024 || buf.IsOffsetModified(1024+1024*1024) {
		t.Fatal("Undo did not restore previous dirty span")
	}
}

func TestBookmarkShiftOnInsertDeleteAndSectorSize(t *testing.T) {
	buf := New([]byte("0123456789ABCDEF"), "")
	buf.Bookmarks = []Bookmark{
		{Offset: 2, Length: 4, Label: "BM_EARLY"},  // [2..6)
		{Offset: 8, Length: 4, Label: "BM_LATE"},   // [8..12)
	}

	// 1. Insert 3 bytes at offset 4 (inside BM_EARLY, before BM_LATE)
	if !buf.InsertBytes(4, []byte("XYZ"), "ins") {
		t.Fatal("InsertBytes failed")
	}
	if buf.Bookmarks[0].Offset != 2 || buf.Bookmarks[0].Length != 7 {
		t.Fatalf("BM_EARLY should expand to [2, len 7], got %+v", buf.Bookmarks[0])
	}
	if buf.Bookmarks[1].Offset != 11 || buf.Bookmarks[1].Length != 4 {
		t.Fatalf("BM_LATE should shift to [11, len 4], got %+v", buf.Bookmarks[1])
	}

	// 2. Delete whole BM_LATE [11..15)
	if !buf.DeleteRange(11, 4, "del") {
		t.Fatal("DeleteRange failed")
	}
	if len(buf.Bookmarks) != 1 {
		t.Fatalf("expected deleted bookmark removed, got %+v", buf.Bookmarks)
	}

	// 3. Undo Delete + Undo Insert -> restores original bookmarks intact
	buf.Undo()
	if len(buf.Bookmarks) != 2 || buf.Bookmarks[1].Offset != 11 {
		t.Fatalf("Undo Delete did not restore BM_LATE: %+v", buf.Bookmarks)
	}
	buf.Undo()
	if buf.Bookmarks[0].Length != 4 || buf.Bookmarks[1].Offset != 8 {
		t.Fatalf("Undo Insert did not restore original bookmarks: %+v", buf.Bookmarks)
	}

	// 4. Redo Insert -> re-applies bookmark shift
	buf.Redo()
	if buf.Bookmarks[0].Length != 7 || buf.Bookmarks[1].Offset != 11 {
		t.Fatalf("Redo Insert did not re-shift bookmarks: %+v", buf.Bookmarks)
	}

	// 5. SectorSize helper defaults to 512 and honors 4096
	if buf.SectorSize() != 512 {
		t.Fatalf("expected default SectorSize 512, got %d", buf.SectorSize())
	}
	buf.SourceSectorSize = 4096
	if buf.SectorSize() != 4096 {
		t.Fatalf("expected SectorSize 4096, got %d", buf.SectorSize())
	}
}
