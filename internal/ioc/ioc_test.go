package ioc

import (
	"bytes"
	"strings"
	"testing"
)

func TestScanIOCAllCategoriesAndUTF16(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(make([]byte, 32))
	buf.WriteString("https://c2.attacker-panel.xyz/gate.php\x00")
	buf.WriteString("Connect 8.8.8.8 and 192.168.1.25 and ignore 0.0.0.0 or 1.02.3.4\x00")
	buf.WriteString("operator@darkops.org\x00")
	buf.WriteString("beacon.telemetry.kr\x00")
	buf.WriteString(`HKLM\Software\Microsoft\Windows\CurrentVersion\Run` + "\x00")
	buf.WriteString(`C:\Windows\System32\svchost.exe` + "\x00")
	buf.WriteString(`C:\build\agent\Release\implant_x64.pdb` + "\x00")
	buf.WriteString("-----BEGIN RSA PRIVATE KEY-----\x00")
	buf.WriteString("AWS_KEY=AKIAIOSFODNN7EXAMPLE\x00")

	// Add UTF-16LE URL at known offset
	u16Off := buf.Len()
	u16URL := "http://wide-beacon.net/ping"
	for i := 0; i < len(u16URL); i++ {
		buf.WriteByte(u16URL[i])
		buf.WriteByte(0)
	}
	buf.Write([]byte{0, 0})

	rep := Scan(buf.Bytes(), DefaultOptions())
	for _, cat := range AllCategories {
		if rep.Counts[cat] == 0 {
			t.Errorf("expected at least 1 finding in category %s, got 0 (findings=%+v)", cat, rep.Findings)
		}
	}

	foundWide := false
	for _, f := range rep.Findings {
		if f.Category == CatURL && f.Encoding == "UTF-16LE" && f.Offset == int64(u16Off) && f.Length == len(u16URL)*2 {
			foundWide = true
		}
		if f.Category == CatIPv4 && (f.Value == "0.0.0.0" || f.Value == "1.02.3.4") {
			t.Errorf("invalid/placeholder IPv4 should have been filtered: %+v", f)
		}
	}
	if !foundWide {
		t.Fatalf("expected UTF-16LE URL at 0x%X with byte length %d, got %+v", u16Off, len(u16URL)*2, rep.Findings)
	}

	rawJSON, err := rep.ToJSON()
	if err != nil || !strings.Contains(string(rawJSON), "implant_x64.pdb") {
		t.Fatalf("ToJSON failed: %v", err)
	}
	rows := rep.ToReportRows(5)
	if len(rows) != 5 {
		t.Fatalf("expected 5 report rows, got %d", len(rows))
	}
}
