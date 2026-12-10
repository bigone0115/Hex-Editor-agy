package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrackB7CLISARIFTemplateDiffAndBatchDir(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "nested")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	f1 := filepath.Join(dir, "pkt1.bin")
	f2 := filepath.Join(subDir, "pkt2.bin")
	// 12-byte packet: "123456789" + 2-byte wrong CRC16 + 1-byte pad + IOC string
	p1 := append([]byte("123456789\x00\x00\x00"), []byte(" https://c2.example.org/payload ")...)
	p2 := append([]byte("123456789\x31\xC3\x00"), []byte(" https://c2.example.org/updated ")...)
	_ = os.WriteFile(f1, p1, 0644)
	_ = os.WriteFile(f2, p2, 0644)

	tplPath := filepath.Join(dir, "custom.json")
	tplJSON := `{
		"name": "CLI_PKT",
		"endian": "be",
		"fields": [
			{"name": "payload", "type": "ascii", "offset": 0, "length": 9},
			{"name": "xmodem_crc", "type": "uint16", "offset": 9}
		],
		"checksums": [
			{"field": "xmodem_crc", "algorithm": "crc-custom", "start": 0, "length": 9, "poly": "0x1021", "init": 0, "xorout": 0, "refin": false, "refout": false}
		]
	}`
	_ = os.WriteFile(tplPath, []byte(tplJSON), 0644)

	yarPath := filepath.Join(dir, "rules.yar")
	_ = os.WriteFile(yarPath, []byte(`rule hit_c2 { strings: $u = "c2.example.org" condition: $u }`), 0644)

	// 1. --template + --yara + --format sarif + recursive directory batch scan
	var sarifBuf bytes.Buffer
	err := Run(Config{
		Files:        []string{dir},
		Format:       "sarif",
		TemplatePath: tplPath,
		YARAPath:     yarPath,
		Recursive:    true,
	}, &sarifBuf)
	if err != nil {
		t.Fatalf("CLI SARIF batch run failed: %v", err)
	}
	var doc sarifLog
	if err := json.Unmarshal(sarifBuf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "AGY-HEX" {
		t.Fatalf("unexpected SARIF header: %+v", doc)
	}
	hasYara, hasChecksum, hasIOC := false, false, false
	for _, res := range doc.Runs[0].Results {
		if strings.HasPrefix(res.RuleID, "AGY-YARA/") {
			hasYara = true
		}
		if strings.HasPrefix(res.RuleID, "AGY-CHECKSUM/") {
			hasChecksum = true
		}
		if strings.HasPrefix(res.RuleID, "AGY-IOC/") {
			hasIOC = true
		}
	}
	if !hasYara || !hasChecksum || !hasIOC {
		t.Fatalf("expected SARIF results for YARA(%v), Checksum(%v), IOC(%v); total=%d",
			hasYara, hasChecksum, hasIOC, len(doc.Runs[0].Results))
	}

	// 2. --template JSON output includes TemplateName, TemplateFields, and template checksum
	var jsonBuf bytes.Buffer
	if err := Run(Config{
		Files:        []string{f1},
		Format:       "json",
		TemplatePath: tplPath,
	}, &jsonBuf); err != nil {
		t.Fatalf("CLI template JSON run failed: %v", err)
	}
	var rep FileReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal FileReport failed: %v", err)
	}
	if rep.TemplateName != "CLI_PKT" || len(rep.TemplateFields) < 2 || len(rep.Checksums) == 0 {
		t.Fatalf("expected template metadata & checksums, got name=%q fields=%d csums=%d",
			rep.TemplateName, len(rep.TemplateFields), len(rep.Checksums))
	}

	// 3. --diff mode (JSON and Markdown)
	var diffJSON bytes.Buffer
	if err := Run(Config{
		Files:    []string{f1, f2},
		Format:   "json",
		DiffMode: true,
	}, &diffJSON); err != nil {
		t.Fatalf("CLI diff JSON failed: %v", err)
	}
	var dRep DiffReport
	if err := json.Unmarshal(diffJSON.Bytes(), &dRep); err != nil {
		t.Fatalf("unmarshal DiffReport failed: %v", err)
	}
	if dRep.ByteDiffCount < 2 {
		t.Fatalf("expected >= 2 byte diff hunks between pkt1 and pkt2, got %d", dRep.ByteDiffCount)
	}

	var diffMD bytes.Buffer
	if err := Run(Config{
		Files:    []string{f1, f2},
		Format:   "md",
		DiffMode: true,
	}, &diffMD); err != nil {
		t.Fatalf("CLI diff MD failed: %v", err)
	}
	if !strings.Contains(diffMD.String(), "바이너리 Diff 리포트") {
		t.Fatalf("unexpected diff markdown output: %s", diffMD.String())
	}
}
