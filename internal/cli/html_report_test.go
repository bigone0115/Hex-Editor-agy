package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIHTMLReportFormatAndXSSEscape(t *testing.T) {
	dir := t.TempDir()
	// Include angle brackets in filename/content to confirm automatic HTML escaping
	target := filepath.Join(dir, "sample_report.bin")
	payload := append([]byte("%PDF-1.7\nhttps://example.com/<script>alert(1)</script>\n"), bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 64)...)
	if err := os.WriteFile(target, payload, 0644); err != nil {
		t.Fatalf("write target failed: %v", err)
	}
	outHTML := filepath.Join(dir, "report.html")
	if err := Run(Config{
		Files:   []string{target},
		Format:  "html",
		OutPath: outHTML,
	}, nil); err != nil {
		t.Fatalf("CLI --format html failed: %v", err)
	}
	raw, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read html failed: %v", err)
	}
	htmlStr := string(raw)
	if !strings.Contains(htmlStr, "<!DOCTYPE html>") || !strings.Contains(htmlStr, "<svg") || !strings.Contains(htmlStr, "Chi-Square") {
		t.Fatalf("expected valid HTML report with SVG chart and Chi-Square stats")
	}
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Fatalf("expected script tag in IOC/content to be HTML-escaped")
	}
}
