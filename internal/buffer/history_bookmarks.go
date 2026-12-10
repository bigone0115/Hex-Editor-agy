package buffer

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxBookmarkFileBytes = 4 * 1024 * 1024 // 4 MiB DoS cap for bookmark JSON/CSV imports
	maxImportedBookmarks = 2048            // Maximum bookmarks allowed per buffer/import
)

// HistoryEntry describes a single command in the Undo/Redo edit timeline.
type HistoryEntry struct {
	Depth       int      // 1-based undo stack depth when applied (0 represents initial state)
	IsRedo      bool     // true if this command is currently undone on the redo stack
	Kind        EditKind // overwrite, batch_overwrite, insert, delete
	Offset      int
	OldLen      int
	NewLen      int
	Description string
}

// HistorySnapshot returns a thread-safe chronological snapshot of the Undo/Redo timeline,
// along with the current applied depth and the last saved depth (-1 if unreachable).
func (b *BinaryBuffer) HistorySnapshot() (entries []HistoryEntry, currentDepth int, savedDepth int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return nil, 0, -1
	}

	uLen := len(b.undoStack)
	rLen := len(b.redoStack)
	entries = make([]HistoryEntry, 0, uLen+rLen)

	summarize := func(cmd EditCommand, depth int, isRedo bool) HistoryEntry {
		oldLen := len(cmd.OldData)
		newLen := len(cmd.NewData)
		if cmd.Kind == EditBatchOverwrite {
			oldLen, newLen = 0, 0
			for _, sub := range cmd.BatchOps {
				oldLen += len(sub.OldData)
				newLen += len(sub.NewData)
			}
		}
		desc := strings.TrimSpace(cmd.Description)
		if desc == "" {
			desc = string(cmd.Kind)
		}
		return HistoryEntry{
			Depth:       depth,
			IsRedo:      isRedo,
			Kind:        cmd.Kind,
			Offset:      cmd.Offset,
			OldLen:      oldLen,
			NewLen:      newLen,
			Description: desc,
		}
	}

	for i, cmd := range b.undoStack {
		entries = append(entries, summarize(cmd, i+1, false))
	}
	// redoStack top (rLen-1) is the next chronological redo step (uLen+1).
	for i := rLen - 1; i >= 0; i-- {
		stepDepth := uLen + (rLen - i)
		entries = append(entries, summarize(b.redoStack[i], stepDepth, true))
	}
	return entries, uLen, b.savedUndoDepth
}

// RollbackToUndoDepth steps Undo or Redo until the undo stack depth equals targetDepth.
// Returns the last touched (offset, length), number of steps applied, and whether any step ran.
func (b *BinaryBuffer) RollbackToUndoDepth(targetDepth int) (lastOffset int, lastLen int, steps int, ok bool) {
	if targetDepth < 0 {
		targetDepth = 0
	}
	b.mu.RLock()
	if b.closed || b.ReadOnly {
		b.mu.RUnlock()
		return 0, 0, 0, false
	}
	cur := len(b.undoStack)
	maxDepth := cur + len(b.redoStack)
	b.mu.RUnlock()

	if targetDepth > maxDepth {
		targetDepth = maxDepth
	}
	if targetDepth == cur {
		return 0, 0, 0, false
	}

	for cur > targetDepth {
		off, l, stepped := b.Undo()
		if !stepped {
			break
		}
		lastOffset, lastLen = off, l
		steps++
		cur--
	}
	for cur < targetDepth {
		off, l, stepped := b.Redo()
		if !stepped {
			break
		}
		lastOffset, lastLen = off, l
		steps++
		cur++
	}
	return lastOffset, lastLen, steps, steps > 0
}

// UpdateBookmark updates label, comment, and optional color of the bookmark at idx safely.
func (b *BinaryBuffer) UpdateBookmark(idx int, updated Bookmark) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || idx < 0 || idx >= len(b.Bookmarks) {
		return false
	}
	cur := b.Bookmarks[idx]
	if updated.Offset >= 0 {
		cur.Offset = updated.Offset
	}
	if updated.Length > 0 {
		cur.Length = updated.Length
	}
	lbl := strings.TrimSpace(updated.Label)
	if lbl != "" {
		cur.Label = lbl
	}
	if updated.Color != 0 {
		cur.Color = updated.Color
	}
	cur.Comment = strings.TrimSpace(updated.Comment)
	b.Bookmarks[idx] = cur
	return true
}

// MergeBookmarks appends non-duplicate bookmarks up to maxImportedBookmarks and returns how many were added.
func (b *BinaryBuffer) MergeBookmarks(incoming []Bookmark) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || len(incoming) == 0 {
		return 0
	}
	type bmKey struct {
		off int
		len int
		lbl string
	}
	seen := make(map[bmKey]struct{}, len(b.Bookmarks))
	for _, ex := range b.Bookmarks {
		seen[bmKey{ex.Offset, ex.Length, ex.Label}] = struct{}{}
	}
	added := 0
	for _, bm := range incoming {
		if len(b.Bookmarks) >= maxImportedBookmarks {
			break
		}
		if bm.Offset < 0 {
			bm.Offset = 0
		}
		if bm.Length <= 0 {
			bm.Length = 1
		}
		bm.Label = strings.TrimSpace(bm.Label)
		if bm.Label == "" {
			bm.Label = fmt.Sprintf("Region_0x%X", bm.Offset)
		}
		bm.Comment = strings.TrimSpace(bm.Comment)
		if bm.Color == 0 {
			bm.Color = 0xFFE5A93C
		}
		k := bmKey{bm.Offset, bm.Length, bm.Label}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		b.Bookmarks = append(b.Bookmarks, bm)
		added++
	}
	return added
}

type bookmarkJSONDTO struct {
	Offset  int    `json:"offset"`
	Length  int    `json:"length"`
	Label   string `json:"label"`
	Color   string `json:"color"`
	Comment string `json:"comment,omitempty"`
}

type bookmarkJSONEnvelope struct {
	Format    string            `json:"format"`
	Bookmarks []bookmarkJSONDTO `json:"bookmarks"`
}

// ExportBookmarksJSON serializes bookmarks to formatted JSON with hex color strings and comments.
func ExportBookmarksJSON(bms []Bookmark) ([]byte, error) {
	dtos := make([]bookmarkJSONDTO, 0, len(bms))
	for _, bm := range bms {
		col := bm.Color
		if col == 0 {
			col = 0xFFE5A93C
		}
		dtos = append(dtos, bookmarkJSONDTO{
			Offset:  bm.Offset,
			Length:  bm.Length,
			Label:   bm.Label,
			Color:   fmt.Sprintf("0x%08X", col),
			Comment: bm.Comment,
		})
	}
	env := bookmarkJSONEnvelope{
		Format:    "agy-hex-bookmarks-v1",
		Bookmarks: dtos,
	}
	return json.MarshalIndent(env, "", "  ")
}

func parseBookmarkColor(raw string) uint32 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0xFFE5A93C
	}
	if strings.HasPrefix(s, "#") {
		hexPart := s[1:]
		if len(hexPart) == 6 {
			if v, err := strconv.ParseUint(hexPart, 16, 32); err == nil {
				return 0xFF000000 | uint32(v)
			}
		} else if len(hexPart) == 8 {
			if v, err := strconv.ParseUint(hexPart, 16, 32); err == nil {
				return uint32(v)
			}
		}
	}
	if v, err := strconv.ParseUint(s, 0, 32); err == nil && v != 0 {
		if v <= 0xFFFFFF {
			return 0xFF000000 | uint32(v)
		}
		return uint32(v)
	}
	return 0xFFE5A93C
}

// ImportBookmarksJSON parses bookmarks from either an envelope object or a raw JSON array.
func ImportBookmarksJSON(raw []byte) ([]Bookmark, error) {
	if len(raw) > maxBookmarkFileBytes {
		return nil, fmt.Errorf("북마크 JSON 크기 초과 (최대 %d MiB)", maxBookmarkFileBytes/(1024*1024))
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("빈 북마크 JSON 데이터입니다")
	}

	var dtos []bookmarkJSONDTO
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &dtos); err != nil {
			return nil, fmt.Errorf("북마크 JSON 배열 파싱 실패: %w", err)
		}
	} else {
		var env bookmarkJSONEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, fmt.Errorf("북마크 JSON 파싱 실패: %w", err)
		}
		dtos = env.Bookmarks
	}
	if len(dtos) > maxImportedBookmarks {
		dtos = dtos[:maxImportedBookmarks]
	}
	out := make([]Bookmark, 0, len(dtos))
	for _, d := range dtos {
		if d.Offset < 0 {
			continue
		}
		l := d.Length
		if l <= 0 {
			l = 1
		}
		out = append(out, Bookmark{
			Offset:  d.Offset,
			Length:  l,
			Label:   strings.TrimSpace(d.Label),
			Color:   parseBookmarkColor(d.Color),
			Comment: strings.TrimSpace(d.Comment),
		})
	}
	return out, nil
}

// ExportBookmarksCSV serializes bookmarks to RFC 4180 CSV (offset,length,label,color,comment).
func ExportBookmarksCSV(bms []Bookmark) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"offset", "length", "label", "color", "comment"}); err != nil {
		return nil, err
	}
	for _, bm := range bms {
		col := bm.Color
		if col == 0 {
			col = 0xFFE5A93C
		}
		rec := []string{
			fmt.Sprintf("0x%X", bm.Offset),
			strconv.Itoa(bm.Length),
			bm.Label,
			fmt.Sprintf("0x%08X", col),
			bm.Comment,
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ImportBookmarksCSV parses bookmarks from RFC 4180 CSV with columns offset,length,label,color,comment.
func ImportBookmarksCSV(raw []byte) ([]Bookmark, error) {
	if len(raw) > maxBookmarkFileBytes {
		return nil, fmt.Errorf("북마크 CSV 크기 초과 (최대 %d MiB)", maxBookmarkFileBytes/(1024*1024))
	}
	// Strip UTF-8 BOM if present
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(trimmed))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	var out []Bookmark
	rowNum := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("CSV %d행 파싱 실패: %w", rowNum+1, err)
		}
		rowNum++
		if len(rec) < 2 {
			continue
		}
		c0 := strings.TrimSpace(rec[0])
		if rowNum == 1 && strings.EqualFold(c0, "offset") {
			continue
		}
		offU, err := strconv.ParseInt(c0, 0, 64)
		if err != nil || offU < 0 {
			return nil, fmt.Errorf("CSV %d행 잘못된 오프셋: %q", rowNum, c0)
		}
		lenU, err := strconv.ParseInt(strings.TrimSpace(rec[1]), 0, 64)
		if err != nil || lenU <= 0 {
			lenU = 1
		}
		lbl := ""
		if len(rec) >= 3 {
			lbl = strings.TrimSpace(rec[2])
		}
		col := uint32(0xFFE5A93C)
		if len(rec) >= 4 {
			col = parseBookmarkColor(rec[3])
		}
		comment := ""
		if len(rec) >= 5 {
			comment = strings.TrimSpace(rec[4])
		}
		out = append(out, Bookmark{
			Offset:  int(offU),
			Length:  int(lenU),
			Label:   lbl,
			Color:   col,
			Comment: comment,
		})
		if len(out) >= maxImportedBookmarks {
			break
		}
	}
	return out, nil
}

// SaveBookmarksFile atomically writes bookmarks to path in CSV (if .csv) or JSON format.
func SaveBookmarksFile(path string, bms []Bookmark) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("저장 경로가 비어 있습니다")
	}
	var payload []byte
	var err error
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		payload, err = ExportBookmarksCSV(bms)
	} else {
		payload, err = ExportBookmarksJSON(bms)
	}
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmpPath, err := writeTempAndSync(dir, ".agy_bm_*.tmp", func(w io.Writer) error {
		_, werr := w.Write(payload)
		return werr
	})
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// LoadBookmarksFile safely loads bookmarks from a CSV or JSON file with a strict 4 MiB size cap.
func LoadBookmarksFile(path string) ([]Bookmark, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxBookmarkFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBookmarkFileBytes {
		return nil, fmt.Errorf("북마크 파일 크기 제한 초과 (최대 %d MiB)", maxBookmarkFileBytes/(1024*1024))
	}

	ext := strings.ToLower(filepath.Ext(path))
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if ext == ".csv" || (ext != ".json" && len(trimmed) > 0 && trimmed[0] != '{' && trimmed[0] != '[') {
		return ImportBookmarksCSV(raw)
	}
	return ImportBookmarksJSON(raw)
}
