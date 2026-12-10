package project

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/patch"
)

const (
	// FormatVersion is the current .agyproj JSON schema version.
	FormatVersion = 1
	// MaxProjectFileSize bounds .agyproj reads to prevent memory exhaustion on malformed inputs.
	MaxProjectFileSize = 16 * 1024 * 1024
	// MaxProjectTabs caps how many tabs a single project file can restore.
	MaxProjectTabs = 64
	// MaxBookmarksPerTab caps bookmarks loaded per tab from an external project file.
	MaxBookmarksPerTab = 1024
)

// Annotation records a free-form analyst comment anchored to an offset range.
type Annotation struct {
	Offset  int    `json:"offset"`
	Length  int    `json:"length"`
	Author  string `json:"author,omitempty"`
	Note    string `json:"note"`
	Created string `json:"created,omitempty"`
}

// TabSession captures the state of one open binary tab inside an .agyproj file.
type TabSession struct {
	FilePath     string            `json:"file_path"`
	DisplayName  string            `json:"display_name"`
	FileSHA256   string            `json:"file_sha256,omitempty"`
	FileSize     int64             `json:"file_size"`
	CursorOffset int               `json:"cursor_offset"`
	SelStart     int               `json:"sel_start"`
	SelEnd       int               `json:"sel_end"`
	BytesPerRow  int               `json:"bytes_per_row"`
	AddressBase  string            `json:"address_base"`
	Bookmarks    []buffer.Bookmark `json:"bookmarks,omitempty"`
	Annotations  []Annotation      `json:"annotations,omitempty"`
}

// Project represents a portable AGY-HEX forensic analysis session (.agyproj).
type Project struct {
	FormatVersion      int          `json:"format_version"`
	AppVersion         string       `json:"app_version"`
	SavedAt            string       `json:"saved_at"`
	Name               string       `json:"name"`
	ActiveTab          int          `json:"active_tab"`
	SplitDiffMode      bool         `json:"split_diff_mode,omitempty"`
	SplitDiffTargetIdx int          `json:"split_diff_target_idx,omitempty"`
	DisasmArch         string       `json:"disasm_arch,omitempty"`
	CustomTemplateName string       `json:"custom_template_name,omitempty"`
	CustomTemplateRaw  string       `json:"custom_template_raw,omitempty"`
	YARARules          string       `json:"yara_rules,omitempty"`
	Tabs               []TabSession `json:"tabs"`
}

// ComputeStreamingSHA256 computes the lowercase hex SHA-256 digest of r without full-file materialization.
func ComputeStreamingSHA256(r io.ReaderAt, size int64) string {
	if r == nil || size <= 0 {
		return ""
	}
	h := sha256.New()
	sr := io.NewSectionReader(r, 0, size)
	buf := make([]byte, 64*1024)
	if _, err := io.CopyBuffer(h, sr, buf); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Save marshals proj as indented JSON and writes it atomically to path.
func Save(path string, proj *Project) error {
	if proj == nil {
		return errors.New("저장할 프로젝트 데이터가 비어 있습니다")
	}
	if path == "" {
		return errors.New("저장할 프로젝트 파일 경로가 비어 있습니다")
	}
	cp := *proj
	cp.FormatVersion = FormatVersion
	if cp.AppVersion == "" {
		cp.AppVersion = "4.2.0"
	}
	if cp.SavedAt == "" {
		cp.SavedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return fmt.Errorf("프로젝트 JSON 직렬화 실패: %w", err)
	}
	raw = append(raw, '\n')
	if err := patch.WriteFileAtomic(path, raw); err != nil {
		return fmt.Errorf("프로젝트 원자적 저장 실패: %w", err)
	}
	return nil
}

// Load reads and validates an .agyproj JSON session file from disk.
func Load(path string) (*Project, error) {
	if path == "" {
		return nil, errors.New("프로젝트 파일 경로가 비어 있습니다")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("프로젝트 파일 확인 실패: %w", err)
	}
	if fi.IsDir() {
		return nil, errors.New("디렉터리는 프로젝트 파일로 열 수 없습니다")
	}
	if fi.Size() > MaxProjectFileSize {
		return nil, fmt.Errorf("프로젝트 파일 크기(%d B)가 안전 상한(%d MiB)을 초과했습니다", fi.Size(), MaxProjectFileSize/(1024*1024))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("프로젝트 파일 읽기 실패: %w", err)
	}
	var proj Project
	if err := json.Unmarshal(raw, &proj); err != nil {
		return nil, fmt.Errorf("프로젝트 JSON 파싱 실패: %w", err)
	}
	if proj.FormatVersion <= 0 || proj.FormatVersion > FormatVersion {
		return nil, fmt.Errorf("지원하지 않는 프로젝트 스키마 버전입니다: v%d", proj.FormatVersion)
	}
	if len(proj.Tabs) > MaxProjectTabs {
		proj.Tabs = proj.Tabs[:MaxProjectTabs]
	}
	for i := range proj.Tabs {
		if len(proj.Tabs[i].Bookmarks) > MaxBookmarksPerTab {
			proj.Tabs[i].Bookmarks = proj.Tabs[i].Bookmarks[:MaxBookmarksPerTab]
		}
		if proj.Tabs[i].BytesPerRow != 8 && proj.Tabs[i].BytesPerRow != 16 && proj.Tabs[i].BytesPerRow != 24 && proj.Tabs[i].BytesPerRow != 32 {
			proj.Tabs[i].BytesPerRow = 16
		}
		switch proj.Tabs[i].AddressBase {
		case "HEX", "DEC", "OCT":
		default:
			proj.Tabs[i].AddressBase = "HEX"
		}
	}
	if proj.ActiveTab < 0 || proj.ActiveTab >= len(proj.Tabs) {
		proj.ActiveTab = 0
	}
	return &proj, nil
}
