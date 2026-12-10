package diff

import (
	"bytes"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestTrackD3ResyncDiffInsertDeleteModify(t *testing.T) {
	// Build a 4 KiB patterned payload
	base := make([]byte, 4096)
	for i := range base {
		base[i] = byte((i*37 + 13) & 0xFF)
	}

	// 1. Single-byte insertion at offset 0: 1:1 diff collapses to ~0% similarity,
	// whereas Resync diff must detect 1 INSERTED byte and ~99.98% similarity!
	inserted := append([]byte{0xFF}, base...)
	resIns := CompareResync(base, inserted, DefaultResyncOptions())
	if len(resIns.Entries) != 1 {
		t.Fatalf("expected 1 resync entry on 1-byte insert at 0, got %d: %+v", len(resIns.Entries), resIns.Entries)
	}
	e0 := resIns.Entries[0]
	if e0.Kind != "INSERTED" || e0.LeftOffset != 0 || e0.LeftLength != 0 || e0.RightOffset != 0 || e0.RightLength != 1 {
		t.Fatalf("unexpected insert entry: %+v", e0)
	}
	if resIns.Stats.MatchingBytes != 4096 || resIns.Stats.SimilarityPct < 99.9 {
		t.Fatalf("expected ~99.98%% similarity after resync, got %+v", resIns.Stats)
	}

	// 2. Mid-file deletion of 12 bytes at offset 1000
	deleted := append(append([]byte(nil), base[:1000]...), base[1012:]...)
	resDel := CompareResync(base, deleted, DefaultResyncOptions())
	if len(resDel.Entries) != 1 || resDel.Entries[0].Kind != "DELETED" || resDel.Entries[0].LeftOffset != 1000 || resDel.Entries[0].LeftLength != 12 {
		t.Fatalf("unexpected delete resync result: %+v", resDel.Entries)
	}
	if resDel.Stats.MatchingBytes != 4096-12 {
		t.Fatalf("unexpected delete matched bytes: %+v", resDel.Stats)
	}

	// 3. Combined: insert 5 bytes at offset 100, modify 4 bytes at offset 800, delete 7 bytes at offset 2000
	var combo bytes.Buffer
	combo.Write(base[:100])
	combo.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42})
	combo.Write(base[100:800])
	combo.Write([]byte{0x11, 0x22, 0x33, 0x44})
	combo.Write(base[804:2000])
	combo.Write(base[2007:])
	resCombo := CompareResync(base, combo.Bytes(), DefaultResyncOptions())
	if len(resCombo.Entries) != 3 {
		t.Fatalf("expected 3 resync hunks (INSERTED/MODIFIED/DELETED), got %d: %+v", len(resCombo.Entries), resCombo.Entries)
	}
	if resCombo.Entries[0].Kind != "INSERTED" || resCombo.Entries[1].Kind != "MODIFIED" || resCombo.Entries[2].Kind != "DELETED" {
		t.Fatalf("unexpected combo kinds: %+v", resCombo.Entries)
	}
	if resCombo.Entries[1].LeftOffset != 800 || resCombo.Entries[1].RightOffset != 805 {
		t.Fatalf("expected shifted right offset 805 for modified block, got %+v", resCombo.Entries[1])
	}

	// 4. Completely unrelated random-like buffers must complete cleanly & coalesce without spamming
	other := make([]byte, 4096)
	for i := range other {
		other[i] = byte((i*97 + 211) & 0xFF)
	}
	resDiff := CompareResync(base, other, DefaultResyncOptions())
	if len(resDiff.Entries) == 0 || len(resDiff.Entries) > 4 {
		t.Fatalf("expected coalesced hunks for completely different buffers, got %d", len(resDiff.Entries))
	}

	// 5. CompareResyncReader uses ReadAt without Piece Table materialization
	ptL := buffer.NewPieceTableBuffer(base, "")
	ptR := buffer.NewPieceTableBuffer(inserted, "")
	resPT := CompareResyncReader(ptL, int64(ptL.Len()), ptR, int64(ptR.Len()), DefaultResyncOptions())
	if len(resPT.Entries) != 1 || resPT.Entries[0].Kind != "INSERTED" {
		t.Fatalf("PieceTable CompareResyncReader mismatch: %+v", resPT.Entries)
	}
	if ptL.MaterializeCount() != 0 || ptR.MaterializeCount() != 0 {
		t.Fatalf("expected 0 materializations on CompareResyncReader, got L=%d R=%d", ptL.MaterializeCount(), ptR.MaterializeCount())
	}
}
