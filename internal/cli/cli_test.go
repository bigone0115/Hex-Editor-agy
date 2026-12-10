package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hex_editor_agy/internal/buffer"
)

func TestCLIHeadlessJSONMarkdownYARAAndCarve(t *testing.T) {
	dir := t.TempDir()

	// Create sample binary with demo firmware + embedded PDF + IOC
	demo := buffer.CreateDemoFirmware("")
	payload := append(demo.Bytes(), []byte("\x00https://forensic.agy.io/report\x00%PDF-1.7\n1 0 obj\nendobj\n%%EOF\n")...)
	samplePath := filepath.Join(dir, "sample_forensic.bin")
	if err := os.WriteFile(samplePath, payload, 0644); err != nil {
		t.Fatal(err)
	}

	rulePath := filepath.Join(dir, "test.yar")
	ruleText := `rule Demo_AGY { strings: $m = { 41 47 59 01 } condition: @m[1] == 0 }`
	if err := os.WriteFile(rulePath, []byte(ruleText), 0644); err != nil {
		t.Fatal(err)
	}

	carveDir := filepath.Join(dir, "carved")
	var stdout bytes.Buffer
	err := Run(Config{
		Files:    []string{samplePath},
		Format:   "json",
		YARAPath: rulePath,
		CarveDir: carveDir,
	}, &stdout)
	if err != nil {
		t.Fatalf("cli.Run(json) failed: %v", err)
	}

	var rep FileReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid CLI JSON output: %v\n%s", err, stdout.String())
	}
	if rep.EngineVersion != "4.2.0" || len(rep.Hashes) != 8 || rep.IOCReport.TotalFound == 0 {
		t.Fatalf("unexpected CLI JSON telemetry: %+v", rep)
	}
	if len(rep.YARAMatches) != 1 || rep.YARAMatches[0].RuleName != "Demo_AGY" {
		t.Fatalf("expected Demo_AGY YARA match, got %+v", rep.YARAMatches)
	}
	if rep.CarvedExported < 1 {
		t.Fatalf("expected carved PDF exported to carveDir, got %d", rep.CarvedExported)
	}

	// Test Markdown output written atomically via --out
	mdOut := filepath.Join(dir, "out_report.md")
	if err := Run(Config{
		Files:    []string{samplePath},
		Format:   "md",
		OutPath:  mdOut,
		YARAPath: rulePath,
	}, nil); err != nil {
		t.Fatalf("cli.Run(md --out) failed: %v", err)
	}
	mdRaw, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatal(err)
	}
	mdStr := string(mdRaw)
	if !strings.Contains(mdStr, "AGY-HEX v4.2.0") || !strings.Contains(mdStr, "4.7 침해지표") || !strings.Contains(mdStr, "Demo_AGY") {
		t.Fatalf("Markdown report missing expected v4.0 sections:\n%s", mdStr)
	}
}

func TestCLIMarkdownEscapesYARACellsAndRendersWarnings(t *testing.T) {
	dir := t.TempDir()
	samplePath := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(samplePath, []byte("MZ\x00\x00SHORT_TRUNCATED_PE"), 0644); err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(dir, "escape.yar")
	ruleText := "rule Pipe_Rule {\n meta:\n  description = \"foo|bar`baz\"\n strings:\n  $a = \"SHORT\"\n condition:\n  $a\n}"
	if err := os.WriteFile(rulePath, []byte(ruleText), 0644); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	if err := Run(Config{
		Files:    []string{samplePath},
		Format:   "md",
		YARAPath: rulePath,
	}, &stdout); err != nil {
		t.Fatalf("cli.Run(md) failed: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, `foo\|bar'baz`) {
		t.Fatalf("expected sanitized YARA description in Markdown table, got:\n%s", out)
	}
	if !strings.Contains(out, "## 경고 및 참고 사항 (Warnings)") {
		t.Fatalf("expected Warnings section in Markdown output for truncated PE, got:\n%s", out)
	}
}
