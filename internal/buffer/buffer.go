package buffer

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxInMemoryFallbackBytes = 64 * 1024 * 1024 // Refuse full os.ReadFile fallback above 64 MiB if mmap fails
	maxBulkEditBytes         = 64 * 1024 * 1024 // Cap single FillRange/ApplyBitwise span to prevent OOM
)

// ModifiedSpan represents a contiguous range of modified bytes along with their original snapshot values.
type ModifiedSpan struct {
	Offset   int
	OrigData []byte
	NewData  []byte
}

// Bookmark represents a color-coded region annotation inside a binary payload.
type Bookmark struct {
	Offset  int
	Length  int
	Label   string
	Color   uint32 // ARGB hex (e.g., 0xFFE5A93C)
	Comment string
}

// EditKind defines the atomic mutation type.
type EditKind string

const (
	EditOverwrite       EditKind = "overwrite"
	EditOverwriteExtend EditKind = "overwrite_extend"
	EditBatchOverwrite  EditKind = "batch_overwrite"
	EditInsert          EditKind = "insert"
	EditDelete          EditKind = "delete"
)

// PatchOp describes one contiguous overwrite span in a multi-span atomic Undo batch.
type PatchOp struct {
	Offset int
	Data   []byte
}

// dirtySpan represents a half-open modified byte interval [start, end) with 0 <= start < end.
// All spans in a slice are maintained strictly sorted, non-overlapping, and non-adjacent (spans[i].end < spans[i+1].start).
type dirtySpan struct {
	start int
	end   int
}

// EditCommand stores a reversible buffer mutation for the Undo/Redo stack.
type EditCommand struct {
	Kind          EditKind
	Offset        int
	OldData       []byte
	NewData       []byte
	BatchOps      []EditCommand
	Description   string
	prevSpans     []dirtySpan
	prevBookmarks []Bookmark
}

// BinaryBuffer manages a mutable byte slice with transactional Undo/Redo history,
// span-compressed dirty tracking, and region bookmarks.
type BinaryBuffer struct {
	mu               sync.RWMutex
	data             []byte
	pt               *pieceTable
	mmap             *mmapBacking
	IsMapped         bool
	FilePath         string
	CustomTitle      string
	ReadOnly         bool
	BackupOnSave     bool
	undoStack        []EditCommand
	redoStack        []EditCommand
	savedUndoDepth   int
	dirtySpans       []dirtySpan
	unsaved          bool
	closed           bool
	Bookmarks        []Bookmark
	Revision         uint64
	SourceKind       string // "", "RAM", "DISK"
	SourcePID        uint32
	SourceAddr       uint64
	SourceSectorSize uint32 // Sector byte size when SourceKind == "DISK" (defaults to 512 if 0)
	SourceOrig       []byte // Original snapshot for RAM conflict detection
	materializeCount atomic.Int64
	saveWriteHook    func(w io.Writer) error // internal test hook for simulating save failures
}

// FromMemorySnapshot creates an editable BinaryBuffer from a live RAM or Disk sector capture.
func FromMemorySnapshot(title string, data []byte, sourceKind string, pid uint32, baseAddr uint64) *BinaryBuffer {
	b := New(data, "")
	b.CustomTitle = title
	b.SourceKind = sourceKind
	b.SourcePID = pid
	b.SourceAddr = baseAddr
	if sourceKind == "RAM" && len(data) > 0 {
		origCopy := make([]byte, len(data))
		copy(origCopy, data)
		b.SourceOrig = origCopy
	}
	return b
}

// New creates a BinaryBuffer from an initial byte slice.
func New(data []byte, filePath string) *BinaryBuffer {
	cp := make([]byte, len(data))
	copy(cp, data)
	return &BinaryBuffer{
		data:      cp,
		FilePath:  filePath,
		Bookmarks: make([]Bookmark, 0),
		Revision:  1,
	}
}

// NewPieceTableBuffer creates a Piece-Table-backed BinaryBuffer over orig without copying orig on edits.
func NewPieceTableBuffer(orig []byte, filePath string) *BinaryBuffer {
	return &BinaryBuffer{
		pt:        newPieceTable(orig),
		FilePath:  filePath,
		Bookmarks: make([]Bookmark, 0),
		Revision:  1,
	}
}

// FromFile loads a BinaryBuffer from disk.
// Files >= 8 MB use zero-copy Win32 memory-mapped I/O (mmap) backed by a Piece Table for zero-copy editing.
func FromFile(path string) (*BinaryBuffer, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	if st, err := os.Stat(absPath); err == nil && !st.IsDir() && st.Size() >= mmapThresholdBytes {
		mapped, backing, merr := openMmapReadOnly(absPath)
		if merr == nil && backing != nil {
			return &BinaryBuffer{
				pt:        newPieceTable(mapped),
				mmap:      backing,
				IsMapped:  true,
				FilePath:  absPath,
				Bookmarks: make([]Bookmark, 0),
				Revision:  1,
			}, nil
		}
		if merr != nil && st.Size() > maxInMemoryFallbackBytes {
			return nil, fmt.Errorf("대용량 파일(%d MB) 메모리 매핑 실패: %w", st.Size()/(1024*1024), merr)
		}
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	return New(raw, absPath), nil
}

// Close releases any OS memory-mapped file handles held by the buffer and marks it closed.
func (b *BinaryBuffer) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mmap != nil {
		b.mmap.Close()
		b.mmap = nil
		b.IsMapped = false
	}
	b.pt = nil
	b.data = nil
	b.undoStack = nil
	b.redoStack = nil
	b.dirtySpans = nil
	b.unsaved = false
	b.closed = true
	b.Revision++
}

// IsClosed reports whether Close() has been called on this buffer.
func (b *BinaryBuffer) IsClosed() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.closed
}

// GetFilePath returns the buffer's current backing file path safely under RLock.
func (b *BinaryBuffer) GetFilePath() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.FilePath
}

// AddBookmark appends a bookmark safely under the buffer lock.
func (b *BinaryBuffer) AddBookmark(bm Bookmark) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.Bookmarks = append(b.Bookmarks, bm)
}

// RemoveBookmark removes the bookmark at idx safely under the buffer lock.
func (b *BinaryBuffer) RemoveBookmark(idx int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || idx < 0 || idx >= len(b.Bookmarks) {
		return false
	}
	b.Bookmarks = append(b.Bookmarks[:idx], b.Bookmarks[idx+1:]...)
	return true
}

// BookmarksSnapshot returns a thread-safe copy of the buffer's bookmarks.
func (b *BinaryBuffer) BookmarksSnapshot() []Bookmark {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return cloneBookmarks(b.Bookmarks)
}

// CreateEmpty allocates a zero-filled BinaryBuffer of the requested byte size.
func CreateEmpty(size int) *BinaryBuffer {
	if size < 0 {
		size = 0
	}
	return New(make([]byte, size), "")
}

// CreateDemoFirmware builds a realistic 1024-byte multi-section firmware binary
// containing an AGY header, section directory, IEEE-754 float32 calibration table,
// ASCII & UTF-16LE diagnostic strings, x86-64 machine code stub, and an encrypted block.
func CreateDemoFirmware(savePath string) *BinaryBuffer {
	buf := make([]byte, 1024)

	// 0x0000: Magic & Firmware Header (32 bytes)
	copy(buf[0:4], []byte("AGY\x01"))
	buf[4] = 1 // Major
	buf[5] = 4 // Minor
	binary.LittleEndian.PutUint16(buf[6:8], 2026)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(time.Now().Unix()))
	binary.LittleEndian.PutUint32(buf[12:16], 0x00000100) // Entry point
	binary.LittleEndian.PutUint32(buf[16:20], 0x00000400) // Image size (1024)
	binary.LittleEndian.PutUint32(buf[20:24], 0x00000040) // Header size (64)
	binary.LittleEndian.PutUint32(buf[24:28], 0xA55A0FF0) // Guard signature
	copy(buf[28:32], []byte("REV4"))

	// 0x0020: Section Directory Table (4 entries x 16 bytes = 64 bytes)
	type secDef struct {
		name  string
		off   uint16
		size  uint16
		flags uint32
	}
	sections := []secDef{
		{".hdr", 0x0000, 0x0060, 0x01},
		{".calib", 0x0060, 0x0060, 0x02},
		{".rodata", 0x00C0, 0x0140, 0x04},
		{".crypto", 0x0200, 0x0200, 0x07},
	}
	cursor := 0x0020
	for _, s := range sections {
		copy(buf[cursor:cursor+8], []byte(s.name))
		binary.LittleEndian.PutUint16(buf[cursor+8:cursor+10], s.off)
		binary.LittleEndian.PutUint16(buf[cursor+10:cursor+12], s.size)
		binary.LittleEndian.PutUint32(buf[cursor+12:cursor+16], s.flags)
		cursor += 16
	}

	// 0x0060: Floating-Point Sensor Calibration Table (6 x (uint32 ID, float32 coeff))
	calib := []struct {
		id    uint32
		coeff float32
	}{
		{1001, 3.1415927},
		{1002, 2.7182818},
		{1003, -42.875},
		{1004, 98.6},
		{1005, 0.00048828125},
		{1006, 1024.5},
	}
	cursor = 0x0060
	for _, c := range calib {
		binary.LittleEndian.PutUint32(buf[cursor:cursor+4], c.id)
		binary.LittleEndian.PutUint32(buf[cursor+4:cursor+8], math.Float32bits(c.coeff))
		cursor += 8
	}

	// 0x00C0: Embedded Diagnostic & Telemetry Strings (ASCII)
	asciiStrings := []string{
		"AGY-HEX Embedded Controller Firmware v1.4.2-PRO\x00",
		"SYS_BUS::PCIe_Gen4_x16_Link_Up [OK]\x00",
		"ERR_OVERFLOW: DMA Ring Buffer threshold exceeded at 0x0200\x00",
		"AUTH_KEY_SLOT_0: AES-256-GCM-HARDWARE-SEALED\x00",
		"https://telemetry.agy-systems.local/v1/diagnostics\x00",
	}
	cursor = 0x00C0
	for _, str := range asciiStrings {
		raw := []byte(str)
		end := cursor + len(raw)
		if end > 0x01C0 {
			end = 0x01C0
		}
		copy(buf[cursor:end], raw[:end-cursor])
		cursor = end
	}

	// 0x01C0: UTF-16LE Serial Identifier
	serial := "SN-2026-AGY-9941-KR"
	u16Cursor := 0x01C0
	for i := 0; i < len(serial) && u16Cursor+1 < 0x0200; i++ {
		buf[u16Cursor] = serial[i]
		buf[u16Cursor+1] = 0x00
		u16Cursor += 2
	}

	// 0x0200: x86-64 Machine Code Stub
	codeStub := []byte{
		0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20,
		0x48, 0x89, 0x7D, 0xF8, 0x89, 0x75, 0xF4, 0x8B,
		0x45, 0xF4, 0x0F, 0xAF, 0x45, 0xF4, 0x89, 0x45,
		0xFC, 0x90, 0x90, 0x90, 0x90, 0x48, 0x83, 0xC4,
		0x20, 0x5D, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
	}
	copy(buf[0x0200:0x0200+len(codeStub)], codeStub)

	// 0x0280..0x03C0: High-Entropy Encrypted Block
	var seed uint32 = 0x6C078965
	for i := 0x0280; i < 0x03C0; i++ {
		seed = 1664525*seed + 1013904223
		buf[i] = byte((seed >> 16) & 0xFF)
	}

	// 0x03C0..0x0400: Flash Trailer & 0xFF Erased Region + Footer
	for i := 0x03C0; i < 0x03F8; i++ {
		buf[i] = 0xFF
	}
	copy(buf[0x03F8:0x03FC], []byte("END!"))
	binary.LittleEndian.PutUint32(buf[0x03FC:0x0400], 0xDEADBEEF)

	if savePath != "" {
		_ = os.MkdirAll(filepath.Dir(savePath), 0755)
		_ = os.WriteFile(savePath, buf, 0644)
	}

	inst := New(buf, savePath)
	inst.Bookmarks = []Bookmark{
		{0x0000, 32, "Firmware Header (AGY v1.4)", 0xFFE5A93C, "32-byte primary descriptor"},
		{0x0020, 64, "Section Directory (4 entries)", 0xFF4A90E2, "Internal segment directory"},
		{0x0060, 48, "IEEE-754 Float Calibration", 0xFF56B6C2, "6 x (uint32 ID, float32 Coeff)"},
		{0x00C0, 256, "Telemetry ASCII Strings", 0xFF98C379, "Null-terminated system messages"},
		{0x0200, 40, "x86-64 Entry Stub", 0xFFD19A66, "Prologue, imul, NOP sled, ret"},
		{0x0280, 320, "AES-GCM Sealed Payload", 0xFFE06C75, "High-entropy encrypted block"},
	}
	return inst
}

// Len returns the current buffer length in bytes.
func (b *BinaryBuffer) Len() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.lenLocked()
}

func (b *BinaryBuffer) lenLocked() int {
	if b.pt != nil {
		return b.pt.Len()
	}
	return len(b.data)
}

// GetRevision returns the current monotonic revision counter safely under RLock.
func (b *BinaryBuffer) GetRevision() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.Revision
}

// MaterializeCount reports how many times a full Piece Table materialization occurred.
func (b *BinaryBuffer) MaterializeCount() int64 {
	return b.materializeCount.Load()
}

// Bytes returns a contiguous immutable copy of the buffer contents.
// Prefer ReadAt/GetSlice on large mmap+PieceTable buffers to avoid full materialization.
func (b *BinaryBuffer) Bytes() []byte {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return nil
	}
	if b.pt != nil {
		if !b.pt.isPristine() {
			b.materializeCount.Add(1)
		}
		return b.pt.Materialize()
	}
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out
}

// ReadAt implements io.ReaderAt safely under RLock without materializing the full Piece Table.
func (b *BinaryBuffer) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := b.lenLocked()
	if off >= int64(total) {
		return 0, io.EOF
	}
	avail := total - int(off)
	toRead := len(p)
	if toRead > avail {
		toRead = avail
	}
	if b.pt != nil {
		pos := 0
		b.pt.ForEachChunk(int(off), toRead, func(chunk []byte) bool {
			copy(p[pos:pos+len(chunk)], chunk)
			pos += len(chunk)
			return true
		})
	} else {
		copy(p[:toRead], b.data[int(off):int(off)+toRead])
	}
	if toRead < len(p) {
		return toRead, io.EOF
	}
	return toRead, nil
}

// NewSectionReader returns a streaming io.SectionReader over [offset, offset+length) with zero full-file copy.
func (b *BinaryBuffer) NewSectionReader(offset, length int) *io.SectionReader {
	total := b.Len()
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	if length < 0 || length > total-offset {
		length = total - offset
	}
	return io.NewSectionReader(b, int64(offset), int64(length))
}

// SnapshotRange returns an immutable copy of [offset, offset+length) along with the buffer revision.
func (b *BinaryBuffer) SnapshotRange(offset, length int) ([]byte, uint64) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.getSliceLocked(offset, length), b.Revision
}

// SectorSize returns the configured physical/logical sector size for DISK snapshots (defaults to 512).
func (b *BinaryBuffer) SectorSize() uint32 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.SourceSectorSize > 0 {
		return b.SourceSectorSize
	}
	return 512
}

// ModifiedSpans returns contiguous modified byte spans with original and new values (used for safe RAM patching).
func (b *BinaryBuffer) ModifiedSpans() []ModifiedSpan {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return nil
	}
	total := b.lenLocked()

	// For live RAM snapshots, compare directly against SourceOrig so length mismatches,
	// Undo/Redo after CommitRAMSpans, and overwrite-back-to-original are always exact.
	if b.SourceKind == "RAM" {
		if len(b.SourceOrig) != total {
			if total == 0 && len(b.SourceOrig) == 0 {
				return nil
			}
			// Return a sentinel span with nil OrigData so VerifyAndPatchProcessMemory
			// explicitly rejects the length mismatch instead of silently patching shifted offsets.
			return []ModifiedSpan{{
				Offset:   0,
				OrigData: nil,
				NewData:  b.getSliceLocked(0, total),
			}}
		}
		cur := b.getSliceLocked(0, total)
		var spans []ModifiedSpan
		i := 0
		for i < total {
			if cur[i] == b.SourceOrig[i] {
				i++
				continue
			}
			s := i
			for i < total && cur[i] != b.SourceOrig[i] {
				i++
			}
			length := i - s
			origCopy := make([]byte, length)
			copy(origCopy, b.SourceOrig[s:i])
			newCopy := make([]byte, length)
			copy(newCopy, cur[s:i])
			spans = append(spans, ModifiedSpan{
				Offset:   s,
				OrigData: origCopy,
				NewData:  newCopy,
			})
		}
		return spans
	}

	if len(b.dirtySpans) == 0 {
		return nil
	}
	spans := make([]ModifiedSpan, 0, len(b.dirtySpans))
	for _, sp := range b.dirtySpans {
		s := sp.start
		if s < 0 {
			s = 0
		}
		e := sp.end
		if e > total {
			e = total
		}
		if e <= s {
			continue
		}
		length := e - s
		newData := b.getSliceLocked(s, length)
		var origData []byte
		if len(b.SourceOrig) >= s+length {
			origData = make([]byte, length)
			copy(origData, b.SourceOrig[s:s+length])
		}
		spans = append(spans, ModifiedSpan{
			Offset:   s,
			OrigData: origData,
			NewData:  newData,
		})
	}
	return spans
}

// CommitRAMSpans updates SourceOrig after a verified RAM write and clears dirty tracking.
func (b *BinaryBuffer) CommitRAMSpans(spans []ModifiedSpan) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	for _, sp := range spans {
		if sp.Offset >= 0 && sp.Offset <= len(b.SourceOrig) && len(sp.NewData) <= len(b.SourceOrig)-sp.Offset {
			copy(b.SourceOrig[sp.Offset:sp.Offset+len(sp.NewData)], sp.NewData)
		}
	}
	b.dirtySpans = nil
	b.savedUndoDepth = len(b.undoStack)
	b.unsaved = false
	b.Revision++
}

// IsPieceTable reports whether the buffer is using the Piece Table large-file engine.
func (b *BinaryBuffer) IsPieceTable() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.pt != nil
}

// IsDirty reports whether the buffer has unsaved edits.
func (b *BinaryBuffer) IsDirty() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.unsaved
}

// ModifiedCount returns the number of dirty byte offsets.
func (b *BinaryBuffer) ModifiedCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := b.lenLocked()
	cnt := 0
	for _, sp := range b.dirtySpans {
		s, e := sp.start, sp.end
		if s < 0 {
			s = 0
		}
		if e > total {
			e = total
		}
		if e > s {
			cnt += e - s
		}
	}
	return cnt
}

// IsOffsetModified reports whether a specific byte offset has been modified.
func (b *BinaryBuffer) IsOffsetModified(offset int) bool {
	if offset < 0 {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	spans := b.dirtySpans
	idx := sort.Search(len(spans), func(i int) bool {
		return spans[i].end > offset
	})
	return idx < len(spans) && spans[idx].start <= offset
}

// DisplayName returns the base file name, CustomTitle, or "untitled.bin".
func (b *BinaryBuffer) DisplayName() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.FilePath != "" {
		return filepath.Base(b.FilePath)
	}
	if b.CustomTitle != "" {
		return b.CustomTitle
	}
	return "untitled.bin"
}

// GetByte returns the byte at offset or 0 if out of range.
func (b *BinaryBuffer) GetByte(offset int) (byte, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.pt != nil {
		return b.pt.GetByte(offset)
	}
	if offset < 0 || offset >= len(b.data) {
		return 0, false
	}
	return b.data[offset], true
}

// GetSlice returns a safe slice copy of [offset : offset+length].
func (b *BinaryBuffer) GetSlice(offset, length int) []byte {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.getSliceLocked(offset, length)
}

func (b *BinaryBuffer) getSliceLocked(offset, length int) []byte {
	if b.pt != nil {
		return b.pt.ReadAt(offset, length)
	}
	if offset < 0 || offset >= len(b.data) || length <= 0 {
		return nil
	}
	if length > len(b.data)-offset {
		length = len(b.data) - offset
	}
	out := make([]byte, length)
	copy(out, b.data[offset:offset+length])
	return out
}

func cloneDirtySpans(src []dirtySpan) []dirtySpan {
	if len(src) == 0 {
		return nil
	}
	dst := make([]dirtySpan, len(src))
	copy(dst, src)
	return dst
}

func cloneBookmarks(src []Bookmark) []Bookmark {
	if len(src) == 0 {
		return nil
	}
	dst := make([]Bookmark, len(src))
	copy(dst, src)
	return dst
}

// addDirtyRange inserts [start, end) into spans while merging any overlapping or adjacent intervals.
func addDirtyRange(spans []dirtySpan, start, end int) []dirtySpan {
	if start < 0 {
		start = 0
	}
	if end <= start {
		return spans
	}
	lo := sort.Search(len(spans), func(i int) bool { return spans[i].end >= start })
	hi := sort.Search(len(spans), func(i int) bool { return spans[i].start > end })
	if lo < hi {
		if spans[lo].start < start {
			start = spans[lo].start
		}
		if spans[hi-1].end > end {
			end = spans[hi-1].end
		}
	}
	merged := dirtySpan{start: start, end: end}
	if lo == hi {
		spans = append(spans, dirtySpan{})
		copy(spans[lo+1:], spans[lo:])
		spans[lo] = merged
		return spans
	}
	spans[lo] = merged
	if hi > lo+1 {
		copy(spans[lo+1:], spans[hi:])
		spans = spans[:len(spans)-(hi-lo-1)]
	}
	return spans
}

func shiftDirtyOnInsert(spans []dirtySpan, offset, delta int) []dirtySpan {
	if delta <= 0 {
		return spans
	}
	var out []dirtySpan
	if len(spans) > 0 {
		out = make([]dirtySpan, 0, len(spans)+2)
		for _, sp := range spans {
			if sp.end <= offset {
				out = addDirtyRange(out, sp.start, sp.end)
			} else if sp.start >= offset {
				out = addDirtyRange(out, sp.start+delta, sp.end+delta)
			} else {
				out = addDirtyRange(out, sp.start, offset)
				out = addDirtyRange(out, offset+delta, sp.end+delta)
			}
		}
	}
	return addDirtyRange(out, offset, offset+delta)
}

func shiftDirtyOnDelete(spans []dirtySpan, offset, delLen int) []dirtySpan {
	if delLen <= 0 || len(spans) == 0 {
		return spans
	}
	end := offset + delLen
	out := make([]dirtySpan, 0, len(spans))
	for _, sp := range spans {
		if sp.start < offset {
			rEnd := sp.end
			if rEnd > offset {
				rEnd = offset
			}
			out = addDirtyRange(out, sp.start, rEnd)
		}
		if sp.end > end {
			rStart := sp.start
			if rStart < end {
				rStart = end
			}
			out = addDirtyRange(out, rStart-delLen, sp.end-delLen)
		}
	}
	return out
}

func shiftBookmarksOnInsert(bms []Bookmark, offset, delta int) {
	for i := range bms {
		if bms[i].Offset >= offset {
			bms[i].Offset += delta
		} else if bms[i].Offset+bms[i].Length > offset {
			bms[i].Length += delta
		}
	}
}

func shiftBookmarksOnDelete(bms []Bookmark, offset, delLen int) []Bookmark {
	if len(bms) == 0 || delLen <= 0 {
		return bms
	}
	end := offset + delLen
	out := make([]Bookmark, 0, len(bms))
	for _, bm := range bms {
		bmEnd := bm.Offset + bm.Length
		if bm.Offset >= end {
			bm.Offset -= delLen
			out = append(out, bm)
		} else if bmEnd <= offset {
			out = append(out, bm)
		} else {
			ovStart := bm.Offset
			if ovStart < offset {
				ovStart = offset
			}
			ovEnd := bmEnd
			if ovEnd > end {
				ovEnd = end
			}
			newLen := bm.Length - (ovEnd - ovStart)
			if newLen > 0 {
				if bm.Offset > offset {
					bm.Offset = offset
				}
				bm.Length = newLen
				out = append(out, bm)
			}
		}
	}
	return out
}

const maxUndoHistory = 500

func (b *BinaryBuffer) pushUndo(cmd EditCommand) {
	if b.savedUndoDepth > len(b.undoStack) {
		b.savedUndoDepth = -1
	}
	b.undoStack = append(b.undoStack, cmd)
	if len(b.undoStack) > maxUndoHistory {
		oldLen := len(b.undoStack)
		trim := oldLen - maxUndoHistory
		copy(b.undoStack, b.undoStack[trim:])
		for i := maxUndoHistory; i < oldLen; i++ {
			b.undoStack[i] = EditCommand{}
		}
		b.undoStack = b.undoStack[:maxUndoHistory]
		if b.savedUndoDepth >= 0 {
			b.savedUndoDepth -= trim
			if b.savedUndoDepth < 0 {
				b.savedUndoDepth = -1
			}
		}
	}
	b.redoStack = nil
}

func dirtySpansFromCommands(cmds []EditCommand, curLen int) []dirtySpan {
	var out []dirtySpan
	for _, c := range cmds {
		switch c.Kind {
		case EditOverwrite:
			end := c.Offset + len(c.OldData)
			if end > curLen {
				end = curLen
			}
			out = addDirtyRange(out, c.Offset, end)
		case EditOverwriteExtend:
			end := c.Offset + len(c.NewData)
			if end > curLen {
				end = curLen
			}
			out = addDirtyRange(out, c.Offset, end)
		case EditBatchOverwrite:
			for _, sub := range c.BatchOps {
				end := sub.Offset + len(sub.OldData)
				if end > curLen {
					end = curLen
				}
				out = addDirtyRange(out, sub.Offset, end)
			}
		case EditInsert:
			// Undoing an insert leaves the junction around c.Offset diverged from saved state.
			end := c.Offset + 1
			if end > curLen {
				end = curLen
			}
			if c.Offset < end {
				out = addDirtyRange(out, c.Offset, end)
			}
		case EditDelete:
			end := c.Offset + len(c.OldData)
			if end > curLen {
				end = curLen
			}
			out = addDirtyRange(out, c.Offset, end)
		}
	}
	return out
}

// WriteByte overwrites a single byte at offset.
func (b *BinaryBuffer) WriteByte(offset int, val byte, desc string) bool {
	return b.WriteBytes(offset, []byte{val}, desc)
}

// WriteBytes overwrites bytes starting at offset.
func (b *BinaryBuffer) WriteBytes(offset int, payload []byte, desc string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.writeBytesLocked(offset, payload, desc)
}

func (b *BinaryBuffer) writeBytesLocked(offset int, payload []byte, desc string) bool {
	if b.closed || b.ReadOnly || len(payload) == 0 || offset < 0 {
		return false
	}
	curLen := b.lenLocked()
	if offset >= curLen {
		if b.SourceKind == "RAM" {
			return false
		}
		return b.insertBytesLocked(curLen, payload, desc)
	}
	writeLen := len(payload)
	if writeLen > curLen-offset {
		writeLen = curLen - offset
	}
	end := offset + writeLen
	oldSlice := b.getSliceLocked(offset, writeLen)
	newSlice := make([]byte, writeLen)
	copy(newSlice, payload[:writeLen])

	if bytes.Equal(oldSlice, newSlice) {
		return false
	}

	cmd := EditCommand{
		Kind:        EditOverwrite,
		Offset:      offset,
		OldData:     oldSlice,
		NewData:     newSlice,
		Description: desc,
		prevSpans:   cloneDirtySpans(b.dirtySpans),
	}
	if b.pt != nil {
		b.pt.Overwrite(offset, newSlice)
	} else {
		copy(b.data[offset:end], newSlice)
	}
	b.dirtySpans = addDirtyRange(b.dirtySpans, offset, end)

	b.pushUndo(cmd)
	b.unsaved = true
	b.Revision++
	return true
}

// OverwriteExtend atomically overwrites existing bytes from offset and extends past EOF
// as a single Undo/Redo transaction. For RAM buffers, it falls back to in-bounds overwrite only.
func (b *BinaryBuffer) OverwriteExtend(offset int, payload []byte, desc string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ReadOnly || len(payload) == 0 || offset < 0 {
		return false
	}
	curLen := b.lenLocked()
	if offset >= curLen {
		if b.SourceKind == "RAM" {
			return false
		}
		return b.insertBytesLocked(curLen, payload, desc)
	}
	if offset+len(payload) <= curLen || b.SourceKind == "RAM" {
		return b.writeBytesLocked(offset, payload, desc)
	}

	overlap := curLen - offset
	oldSlice := b.getSliceLocked(offset, overlap)
	newSlice := make([]byte, len(payload))
	copy(newSlice, payload)
	ext := newSlice[overlap:]

	cmd := EditCommand{
		Kind:          EditOverwriteExtend,
		Offset:        offset,
		OldData:       oldSlice,
		NewData:       newSlice,
		Description:   desc,
		prevSpans:     cloneDirtySpans(b.dirtySpans),
		prevBookmarks: cloneBookmarks(b.Bookmarks),
	}
	if b.pt != nil {
		b.pt.Overwrite(offset, newSlice[:overlap])
		b.pt.Insert(curLen, ext)
	} else {
		copy(b.data[offset:curLen], newSlice[:overlap])
		b.data = append(b.data, ext...)
	}
	b.dirtySpans = addDirtyRange(b.dirtySpans, offset, offset+len(newSlice))
	b.pushUndo(cmd)
	b.unsaved = true
	b.Revision++
	return true
}

// WriteBatch atomically overwrites multiple spans as a single Undo/Redo transaction.
// All offsets and lengths are validated before any mutation occurs.
func (b *BinaryBuffer) WriteBatch(ops []PatchOp, desc string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ReadOnly || len(ops) == 0 {
		return false
	}
	curLen := b.lenLocked()
	// Pre-validate every span so a bad op never partially mutates the buffer.
	for _, op := range ops {
		if len(op.Data) == 0 {
			continue
		}
		if op.Offset < 0 || op.Offset+len(op.Data) > curLen || op.Offset+len(op.Data) < op.Offset {
			return false
		}
	}

	prevMod := cloneDirtySpans(b.dirtySpans)
	subCmds := make([]EditCommand, 0, len(ops))
	firstOff := -1

	for _, op := range ops {
		if len(op.Data) == 0 {
			continue
		}
		oldSlice := b.getSliceLocked(op.Offset, len(op.Data))
		newSlice := make([]byte, len(op.Data))
		copy(newSlice, op.Data)
		if bytes.Equal(oldSlice, newSlice) {
			continue
		}
		if b.pt != nil {
			b.pt.Overwrite(op.Offset, newSlice)
		} else {
			copy(b.data[op.Offset:op.Offset+len(newSlice)], newSlice)
		}
		b.dirtySpans = addDirtyRange(b.dirtySpans, op.Offset, op.Offset+len(newSlice))
		if firstOff < 0 {
			firstOff = op.Offset
		}
		subCmds = append(subCmds, EditCommand{
			Kind:    EditOverwrite,
			Offset:  op.Offset,
			OldData: oldSlice,
			NewData: newSlice,
		})
	}

	if len(subCmds) == 0 {
		return false
	}
	b.pushUndo(EditCommand{
		Kind:        EditBatchOverwrite,
		Offset:      firstOff,
		BatchOps:    subCmds,
		Description: desc,
		prevSpans:   prevMod,
	})
	b.unsaved = true
	b.Revision++
	return true
}

// InsertBytes inserts payload at offset, expanding the buffer.
func (b *BinaryBuffer) InsertBytes(offset int, payload []byte, desc string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.insertBytesLocked(offset, payload, desc)
}

func (b *BinaryBuffer) insertBytesLocked(offset int, payload []byte, desc string) bool {
	if b.closed || b.ReadOnly || b.SourceKind == "RAM" || len(payload) == 0 {
		return false
	}
	curLen := b.lenLocked()
	if offset < 0 {
		offset = 0
	}
	if offset > curLen {
		offset = curLen
	}
	newSlice := make([]byte, len(payload))
	copy(newSlice, payload)

	cmd := EditCommand{
		Kind:          EditInsert,
		Offset:        offset,
		OldData:       nil,
		NewData:       newSlice,
		Description:   desc,
		prevSpans:     cloneDirtySpans(b.dirtySpans),
		prevBookmarks: cloneBookmarks(b.Bookmarks),
	}

	delta := len(newSlice)
	if b.pt != nil {
		b.pt.Insert(offset, newSlice)
	} else {
		b.data = append(b.data[:offset], append(newSlice, b.data[offset:]...)...)
	}

	b.dirtySpans = shiftDirtyOnInsert(b.dirtySpans, offset, delta)
	shiftBookmarksOnInsert(b.Bookmarks, offset, delta)

	b.pushUndo(cmd)
	b.unsaved = true
	b.Revision++
	return true
}

// DeleteRange removes [offset : offset+length] from the buffer.
func (b *BinaryBuffer) DeleteRange(offset, length int, desc string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	curLen := b.lenLocked()
	if b.closed || b.ReadOnly || b.SourceKind == "RAM" || length <= 0 || offset < 0 || offset >= curLen {
		return false
	}
	if length > curLen-offset {
		length = curLen - offset
	}
	end := offset + length
	oldSlice := b.getSliceLocked(offset, length)
	actualLen := len(oldSlice)

	cmd := EditCommand{
		Kind:          EditDelete,
		Offset:        offset,
		OldData:       oldSlice,
		NewData:       nil,
		Description:   desc,
		prevSpans:     cloneDirtySpans(b.dirtySpans),
		prevBookmarks: cloneBookmarks(b.Bookmarks),
	}

	if b.pt != nil {
		b.pt.Delete(offset, actualLen)
	} else {
		b.data = append(b.data[:offset], b.data[end:]...)
	}

	b.dirtySpans = shiftDirtyOnDelete(b.dirtySpans, offset, actualLen)
	b.Bookmarks = shiftBookmarksOnDelete(b.Bookmarks, offset, actualLen)

	b.pushUndo(cmd)
	b.unsaved = true
	b.Revision++
	return true
}

// FillRange fills [offset : offset+length] with repeating pattern bytes.
func (b *BinaryBuffer) FillRange(offset, length int, pattern []byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	curLen := b.lenLocked()
	if b.closed || b.ReadOnly || len(pattern) == 0 || length <= 0 || offset < 0 || offset >= curLen {
		return false
	}
	actualLen := length
	if actualLen > curLen-offset {
		actualLen = curLen - offset
	}
	if actualLen > maxBulkEditBytes {
		return false
	}
	payload := make([]byte, actualLen)
	for i := 0; i < actualLen; i++ {
		payload[i] = pattern[i%len(pattern)]
	}
	return b.writeBytesLocked(offset, payload, "Fill range")
}

// ApplyBitwise performs XOR, AND, OR, NOT, SHL, SHR, ADD, SUB, or REV across [offset : offset+length].
func (b *BinaryBuffer) ApplyBitwise(offset, length int, op string, operand byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	curLen := b.lenLocked()
	if b.closed || b.ReadOnly || length <= 0 || offset < 0 || offset >= curLen {
		return false
	}
	actualLen := length
	if actualLen > curLen-offset {
		actualLen = curLen - offset
	}
	if actualLen > maxBulkEditBytes {
		return false
	}
	src := b.getSliceLocked(offset, actualLen)
	out := make([]byte, len(src))

	if op == "REV" {
		for i := range src {
			out[i] = src[len(src)-1-i]
		}
	} else {
		for i, v := range src {
			switch op {
			case "XOR":
				out[i] = v ^ operand
			case "AND":
				out[i] = v & operand
			case "OR":
				out[i] = v | operand
			case "NOT":
				out[i] = ^v
			case "SHL":
				out[i] = v << (operand & 7)
			case "SHR":
				out[i] = v >> (operand & 7)
			case "ADD":
				out[i] = v + operand
			case "SUB":
				out[i] = v - operand
			default:
				out[i] = v
			}
		}
	}
	return b.writeBytesLocked(offset, out, "Bitwise "+op)
}

// CanUndo reports whether an undo operation is available.
func (b *BinaryBuffer) CanUndo() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.undoStack) > 0
}

// CanRedo reports whether a redo operation is available.
func (b *BinaryBuffer) CanRedo() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.redoStack) > 0
}

// Undo reverts the last edit command and returns (offset, length, ok).
func (b *BinaryBuffer) Undo() (int, int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ReadOnly || len(b.undoStack) == 0 {
		return 0, 0, false
	}
	idx := len(b.undoStack) - 1
	cmd := b.undoStack[idx]
	b.undoStack[idx] = EditCommand{}
	b.undoStack = b.undoStack[:idx]
	curModified := cloneDirtySpans(b.dirtySpans)

	var off, length int
	switch cmd.Kind {
	case EditOverwrite:
		if b.pt != nil {
			b.pt.Overwrite(cmd.Offset, cmd.OldData)
		} else {
			copy(b.data[cmd.Offset:cmd.Offset+len(cmd.OldData)], cmd.OldData)
		}
		off, length = cmd.Offset, len(cmd.OldData)
	case EditOverwriteExtend:
		overlap := len(cmd.OldData)
		extLen := len(cmd.NewData) - overlap
		if extLen > 0 {
			if b.pt != nil {
				b.pt.Delete(cmd.Offset+overlap, extLen)
			} else {
				b.data = b.data[:cmd.Offset+overlap]
			}
		}
		if overlap > 0 {
			if b.pt != nil {
				b.pt.Overwrite(cmd.Offset, cmd.OldData)
			} else {
				copy(b.data[cmd.Offset:cmd.Offset+overlap], cmd.OldData)
			}
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, max(1, overlap)
	case EditBatchOverwrite:
		for i := len(cmd.BatchOps) - 1; i >= 0; i-- {
			sub := cmd.BatchOps[i]
			if b.pt != nil {
				b.pt.Overwrite(sub.Offset, sub.OldData)
			} else {
				copy(b.data[sub.Offset:sub.Offset+len(sub.OldData)], sub.OldData)
			}
		}
		off = cmd.Offset
		if len(cmd.BatchOps) > 0 {
			length = len(cmd.BatchOps[0].OldData)
		}
	case EditInsert:
		if b.pt != nil {
			b.pt.Delete(cmd.Offset, len(cmd.NewData))
		} else {
			end := cmd.Offset + len(cmd.NewData)
			b.data = append(b.data[:cmd.Offset], b.data[end:]...)
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, 1
	case EditDelete:
		if b.pt != nil {
			b.pt.Insert(cmd.Offset, cmd.OldData)
		} else {
			b.data = append(b.data[:cmd.Offset], append(cmd.OldData, b.data[cmd.Offset:]...)...)
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, len(cmd.OldData)
	}

	prevSpans := cloneDirtySpans(cmd.prevSpans)
	cmd.prevSpans = curModified
	b.redoStack = append(b.redoStack, cmd)
	if b.savedUndoDepth >= 0 && len(b.undoStack) == b.savedUndoDepth {
		b.dirtySpans = nil
	} else if b.savedUndoDepth >= 0 && len(b.undoStack) < b.savedUndoDepth {
		diff := b.savedUndoDepth - len(b.undoStack)
		if diff > len(b.redoStack) {
			diff = len(b.redoStack)
		}
		b.dirtySpans = dirtySpansFromCommands(b.redoStack[len(b.redoStack)-diff:], b.lenLocked())
	} else {
		b.dirtySpans = prevSpans
	}
	b.unsaved = len(b.undoStack) != b.savedUndoDepth
	b.Revision++
	return off, length, true
}

// Redo re-applies the last undone edit command and returns (offset, length, ok).
func (b *BinaryBuffer) Redo() (int, int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ReadOnly || len(b.redoStack) == 0 {
		return 0, 0, false
	}
	idx := len(b.redoStack) - 1
	cmd := b.redoStack[idx]
	b.redoStack[idx] = EditCommand{}
	b.redoStack = b.redoStack[:idx]
	curModified := cloneDirtySpans(b.dirtySpans)

	var off, length int
	switch cmd.Kind {
	case EditOverwrite:
		if b.pt != nil {
			b.pt.Overwrite(cmd.Offset, cmd.NewData)
		} else {
			copy(b.data[cmd.Offset:cmd.Offset+len(cmd.NewData)], cmd.NewData)
		}
		off, length = cmd.Offset, len(cmd.NewData)
	case EditOverwriteExtend:
		overlap := len(cmd.OldData)
		ext := cmd.NewData[overlap:]
		if b.pt != nil {
			if overlap > 0 {
				b.pt.Overwrite(cmd.Offset, cmd.NewData[:overlap])
			}
			if len(ext) > 0 {
				b.pt.Insert(cmd.Offset+overlap, ext)
			}
		} else {
			if overlap > 0 {
				copy(b.data[cmd.Offset:cmd.Offset+overlap], cmd.NewData[:overlap])
			}
			if len(ext) > 0 {
				b.data = append(b.data, ext...)
			}
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, len(cmd.NewData)
	case EditBatchOverwrite:
		for _, sub := range cmd.BatchOps {
			if b.pt != nil {
				b.pt.Overwrite(sub.Offset, sub.NewData)
			} else {
				copy(b.data[sub.Offset:sub.Offset+len(sub.NewData)], sub.NewData)
			}
		}
		off = cmd.Offset
		if len(cmd.BatchOps) > 0 {
			length = len(cmd.BatchOps[0].NewData)
		}
	case EditInsert:
		if b.pt != nil {
			b.pt.Insert(cmd.Offset, cmd.NewData)
		} else {
			b.data = append(b.data[:cmd.Offset], append(cmd.NewData, b.data[cmd.Offset:]...)...)
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, len(cmd.NewData)
	case EditDelete:
		if b.pt != nil {
			b.pt.Delete(cmd.Offset, len(cmd.OldData))
		} else {
			end := cmd.Offset + len(cmd.OldData)
			b.data = append(b.data[:cmd.Offset], b.data[end:]...)
		}
		curBms := cloneBookmarks(b.Bookmarks)
		b.Bookmarks = cloneBookmarks(cmd.prevBookmarks)
		cmd.prevBookmarks = curBms
		off, length = cmd.Offset, 1
	}

	prevSpans := cloneDirtySpans(cmd.prevSpans)
	cmd.prevSpans = curModified
	b.undoStack = append(b.undoStack, cmd)
	if b.savedUndoDepth >= 0 && len(b.undoStack) == b.savedUndoDepth {
		b.dirtySpans = nil
	} else if b.savedUndoDepth >= 0 && len(b.undoStack) < b.savedUndoDepth {
		diff := b.savedUndoDepth - len(b.undoStack)
		if diff > len(b.redoStack) {
			diff = len(b.redoStack)
		}
		b.dirtySpans = dirtySpansFromCommands(b.redoStack[len(b.redoStack)-diff:], b.lenLocked())
	} else {
		b.dirtySpans = prevSpans
	}
	b.unsaved = len(b.undoStack) != b.savedUndoDepth
	b.Revision++
	return off, length, true
}

func writeTempAndSync(dir, pattern string, writeFn func(w io.Writer) error) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	bw := bufio.NewWriterSize(f, 1<<20)
	if err := writeFn(bw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func createSafeBackup(srcPath, bakPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("백업 원본 열기 실패: %w", err)
	}
	defer src.Close()

	bakTmp, err := writeTempAndSync(filepath.Dir(bakPath), ".agy_bak_*.tmp", func(w io.Writer) error {
		_, cerr := io.Copy(w, src)
		return cerr
	})
	if err != nil {
		return fmt.Errorf("백업 임시 파일 기록 실패: %w", err)
	}
	if err := os.Rename(bakTmp, bakPath); err != nil {
		_ = os.Remove(bakTmp)
		return fmt.Errorf("백업 파일 교체 실패 (%s): %w", bakPath, err)
	}
	return nil
}

func isSameFilePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if stA, errA := os.Stat(a); errA == nil {
		if stB, errB := os.Stat(b); errB == nil {
			return os.SameFile(stA, stB)
		}
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// Save writes the buffer contents safely to targetPath (or existing FilePath).
// Both small buffers and Piece Table buffers write completely to a synced temporary file first,
// create a verified .bak backup if BackupOnSave is enabled, and atomically replace targetPath
// without ever pre-deleting the original file.
func (b *BinaryBuffer) Save(targetPath string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return "", errors.New("이미 닫힌 버퍼는 저장할 수 없습니다")
	}

	path := targetPath
	if path == "" {
		path = b.FilePath
	}
	if path == "" {
		return "", errors.New("저장할 파일 경로가 지정되지 않았습니다")
	}
	if absPath, err := filepath.Abs(path); err == nil {
		path = absPath
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}

	// 1. Write complete payload to a temporary file, flush, fsync, and close.
	// Original file and any existing .bak are completely untouched if this fails.
	tmpPath, err := writeTempAndSync(dir, ".agy_save_*.tmp", func(w io.Writer) error {
		if b.saveWriteHook != nil {
			return b.saveWriteHook(w)
		}
		if b.pt != nil {
			_, werr := b.pt.WriteTo(w)
			return werr
		}
		_, werr := w.Write(b.data)
		return werr
	})
	if err != nil {
		return "", fmt.Errorf("임시 파일 저장 실패: %w", err)
	}

	// 2. If BackupOnSave is enabled and target exists, create a verified .bak before replacing target.
	if b.BackupOnSave {
		if st, statErr := os.Stat(path); statErr == nil && !st.IsDir() {
			if err := createSafeBackup(path, path+".bak"); err != nil {
				_ = os.Remove(tmpPath)
				return "", err
			}
		}
	}

	// 3. If overwriting the currently mmap'd file on Windows, release the mapping handle first.
	// Because tmpPath is already fully flushed & synced on disk, the original remains intact if Rename fails.
	detachedMmap := false
	if b.IsMapped && b.mmap != nil && isSameFilePath(path, b.FilePath) {
		b.mmap.Close()
		b.mmap = nil
		b.IsMapped = false
		detachedMmap = true
	}

	// 4. Atomically replace targetPath with tmpPath (never pre-delete targetPath).
	if err := os.Rename(tmpPath, path); err != nil {
		if detachedMmap && b.pt != nil {
			needOrigLen := b.pt.maxOrigEnd()
			restored := false
			if st, serr := os.Stat(b.FilePath); serr == nil && !st.IsDir() && st.Size() >= int64(needOrigLen) {
				if st.Size() >= mmapThresholdBytes {
					if mapped, backing, merr := openMmapReadOnly(b.FilePath); merr == nil && backing != nil && len(mapped) >= needOrigLen {
						b.mmap = backing
						b.IsMapped = true
						b.pt.orig = mapped
						restored = true
					} else if backing != nil {
						backing.Close()
					}
				}
				if !restored && st.Size() <= maxInMemoryFallbackBytes {
					if raw, rerr := os.ReadFile(b.FilePath); rerr == nil && len(raw) >= needOrigLen {
						b.pt.orig = raw
						restored = true
					}
				}
			}
			// Never leave b.pt.orig pointing at an unmapped virtual address (would SIGSEGV on next read).
			if !restored {
				if stTmp, serr := os.Stat(tmpPath); serr == nil && stTmp.Size() <= maxInMemoryFallbackBytes {
					if raw, rerr := os.ReadFile(tmpPath); rerr == nil {
						b.pt = newPieceTable(raw)
						restored = true
					}
				}
			}
			if !restored {
				b.pt = newPieceTable(nil)
				b.closed = true
			}
		}
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("원본 파일 교체 실패: %w", err)
	}

	// 5. Re-establish clean Piece Table / mmap backing if applicable.
	// Close any previous mmap handle (e.g. Save As to a different path) before replacing backing.
	if b.mmap != nil {
		b.mmap.Close()
		b.mmap = nil
		b.IsMapped = false
	}
	b.FilePath = path
	b.savedUndoDepth = len(b.undoStack)
	b.unsaved = false
	b.dirtySpans = nil
	b.Revision++

	if b.pt != nil {
		rebound := false
		if st, serr := os.Stat(path); serr == nil && !st.IsDir() && st.Size() >= mmapThresholdBytes {
			if mapped, backing, merr := openMmapReadOnly(path); merr == nil && backing != nil {
				b.mmap = backing
				b.IsMapped = true
				b.pt = newPieceTable(mapped)
				rebound = true
			}
		}
		if !rebound {
			st, serr := os.Stat(path)
			if serr == nil && st.Size() > maxInMemoryFallbackBytes {
				b.pt = newPieceTable(nil)
				b.closed = true
				return path, fmt.Errorf("저장 완료 후 대용량 파일(%d MB) 재매핑 실패", st.Size()/(1024*1024))
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				b.pt = newPieceTable(nil)
				b.closed = true
				return path, fmt.Errorf("저장 후 파일 재로드 실패: %w", rerr)
			}
			b.pt = newPieceTable(raw)
		}
	}

	return path, nil
}
