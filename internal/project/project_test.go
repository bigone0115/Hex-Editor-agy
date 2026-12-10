package project

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestTrackB4ProjectSaveLoadAndValidation(t *testing.T) {
	dir := t.TempDir()
	projPath := filepath.Join(dir, "case01.agyproj")
	sampleData := []byte("AGY_SESSION_BINARY_PAYLOAD_123456")
	digest := ComputeStreamingSHA256(bytes.NewReader(sampleData), int64(len(sampleData)))
	if len(digest) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %q", digest)
	}

	orig := &Project{
		Name:               "Incident Case #01",
		ActiveTab:          0,
		SplitDiffMode:      true,
		SplitDiffTargetIdx: 1,
		DisasmArch:         "ARM64",
		CustomTemplateName: "pkt.json",
		CustomTemplateRaw:  `{"name":"PKT","fields":[]}`,
		YARARules:          `rule demo { strings: $a = "AGY" condition: $a }`,
		Tabs: []TabSession{
			{
				FilePath:     filepath.Join(dir, "fw.bin"),
				DisplayName:  "fw.bin",
				FileSHA256:   digest,
				FileSize:     int64(len(sampleData)),
				CursorOffset: 16,
				SelStart:     16,
				SelEnd:       23,
				BytesPerRow:  16,
				AddressBase:  "HEX",
				Bookmarks: []buffer.Bookmark{
					{Offset: 4, Length: 7, Label: "SessionTag", Color: 0xFFE5A93C, Comment: "verified"},
				},
				Annotations: []Annotation{
					{Offset: 0, Length: 4, Author: "analyst", Note: "magic header"},
				},
			},
		},
	}

	if err := Save(projPath, orig); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(projPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.FormatVersion != FormatVersion || loaded.Name != orig.Name || loaded.DisasmArch != "ARM64" {
		t.Fatalf("metadata mismatch: %+v", loaded)
	}
	if len(loaded.Tabs) != 1 || loaded.Tabs[0].FileSHA256 != digest || len(loaded.Tabs[0].Bookmarks) != 1 || len(loaded.Tabs[0].Annotations) != 1 {
		t.Fatalf("tab/bookmark/annotation round-trip mismatch: %+v", loaded.Tabs)
	}
	if loaded.CustomTemplateRaw != orig.CustomTemplateRaw || loaded.YARARules != orig.YARARules {
		t.Fatal("custom template or YARA rules did not round-trip")
	}

	// Unsupported future version must be rejected
	badPath := filepath.Join(dir, "bad.agyproj")
	if err := os.WriteFile(badPath, []byte(`{"format_version": 99, "tabs": []}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected Load to reject unsupported schema version 99")
	}
}
