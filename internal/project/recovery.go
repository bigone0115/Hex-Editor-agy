package project

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/patch"
)

const (
	recoveryVersion        = 1
	maxRecoveryFileBytes   = 16 * 1024 * 1024
	maxRecoveryPatchBytes  = 4 * 1024 * 1024
	maxRecoveryUntitledRaw = 1 * 1024 * 1024
)

// RecoverySpan stores one contiguous modified byte patch for crash recovery.
type RecoverySpan struct {
	Offset  int    `json:"offset"`
	DataHex string `json:"data_hex"`
}

// RecoveryTab captures unsaved edits and bookmarks of one open tab.
type RecoveryTab struct {
	FilePath     string            `json:"file_path,omitempty"`
	CustomTitle  string            `json:"custom_title,omitempty"`
	FullHex      string            `json:"full_hex,omitempty"`
	Spans        []RecoverySpan    `json:"spans,omitempty"`
	Bookmarks    []buffer.Bookmark `json:"bookmarks,omitempty"`
	CursorOffset int               `json:"cursor_offset"`
}

// RecoverySnapshot is written atomically on dirty edits and removed on clean exit.
type RecoverySnapshot struct {
	Version int           `json:"version"`
	SavedAt string        `json:"saved_at"`
	Tabs    []RecoveryTab `json:"tabs"`
}

// RecoveryPath returns the path to the crash-recovery autosave JSON file.
func RecoveryPath(rootDir string) string {
	return filepath.Join(rootDir, "configs", "recovery", "autosave.json")
}

// BuildRecoverySnapshot extracts dirty buffers (excluding live RAM/DISK views) into a bounded recovery snapshot.
func BuildRecoverySnapshot(bufs []*buffer.BinaryBuffer, cursors []int) *RecoverySnapshot {
	snap := &RecoverySnapshot{
		Version: recoveryVersion,
		SavedAt: time.Now().Format("2006-01-02 15:04:05"),
	}
	totalEncoded := 0
	for i, b := range bufs {
		if b == nil || b.SourceKind != "" || !b.IsDirty() {
			continue
		}
		cur := 0
		if i < len(cursors) && cursors[i] >= 0 {
			cur = cursors[i]
		}
		rt := RecoveryTab{
			FilePath:     b.FilePath,
			CustomTitle:  b.CustomTitle,
			Bookmarks:    b.BookmarksSnapshot(),
			CursorOffset: cur,
		}
		if b.FilePath == "" {
			if b.Len() > 0 && b.Len() <= maxRecoveryUntitledRaw && totalEncoded+b.Len() <= maxRecoveryPatchBytes {
				raw := b.Bytes()
				rt.FullHex = hex.EncodeToString(raw)
				totalEncoded += len(raw)
				snap.Tabs = append(snap.Tabs, rt)
			}
			continue
		}
		spans := b.ModifiedSpans()
		for _, sp := range spans {
			if len(sp.NewData) == 0 {
				continue
			}
			if totalEncoded+len(sp.NewData) > maxRecoveryPatchBytes {
				break
			}
			rt.Spans = append(rt.Spans, RecoverySpan{
				Offset:  sp.Offset,
				DataHex: hex.EncodeToString(sp.NewData),
			})
			totalEncoded += len(sp.NewData)
		}
		if len(rt.Spans) > 0 || len(rt.Bookmarks) > 0 {
			snap.Tabs = append(snap.Tabs, rt)
		}
	}
	if len(snap.Tabs) == 0 {
		return nil
	}
	return snap
}

// SaveRecovery persists snap atomically, or clears the recovery file if snap has no tabs.
func SaveRecovery(rootDir string, snap *RecoverySnapshot) error {
	if snap == nil || len(snap.Tabs) == 0 {
		ClearRecovery(rootDir)
		return nil
	}
	p := RecoveryPath(rootDir)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return patch.WriteFileAtomic(p, append(raw, '\n'))
}

// LoadRecovery reads a pending crash-recovery snapshot if one exists. Returns (nil, nil) if none exists.
func LoadRecovery(rootDir string) (*RecoverySnapshot, error) {
	p := RecoveryPath(rootDir)
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if fi.IsDir() || fi.Size() <= 0 || fi.Size() > maxRecoveryFileBytes {
		return nil, fmt.Errorf("잘못된 복구 스냅샷 크기 (%d B)", fi.Size())
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var snap RecoverySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if len(snap.Tabs) == 0 {
		return nil, nil
	}
	return &snap, nil
}

// ClearRecovery deletes the crash-recovery autosave file (called on clean shutdown or user dismissal).
func ClearRecovery(rootDir string) {
	_ = os.Remove(RecoveryPath(rootDir))
}

// RestoreTab rebuilds a BinaryBuffer with recovered unsaved edits and bookmarks applied.
func RestoreTab(rt RecoveryTab) (*buffer.BinaryBuffer, error) {
	var buf *buffer.BinaryBuffer
	if rt.FilePath != "" {
		b, err := buffer.FromFile(rt.FilePath)
		if err != nil {
			return nil, fmt.Errorf("원본 파일 열기 실패 (%s): %w", rt.FilePath, err)
		}
		buf = b
		for _, sp := range rt.Spans {
			decoded, err := hex.DecodeString(sp.DataHex)
			if err != nil || len(decoded) == 0 {
				continue
			}
			_ = buf.OverwriteExtend(sp.Offset, decoded, "크래시 복구 패치")
		}
	} else if rt.FullHex != "" {
		raw, err := hex.DecodeString(rt.FullHex)
		if err != nil {
			return nil, fmt.Errorf("복구 데이터 디코딩 실패: %w", err)
		}
		buf = buffer.New(raw, "")
		if rt.CustomTitle != "" {
			buf.CustomTitle = rt.CustomTitle
		}
	} else {
		return nil, fmt.Errorf("복구할 데이터가 없는 탭입니다")
	}
	for _, bm := range rt.Bookmarks {
		buf.AddBookmark(bm)
	}
	return buf, nil
}
