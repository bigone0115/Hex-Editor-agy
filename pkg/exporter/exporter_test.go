package exporter

import (
	"strings"
	"testing"
)

func TestExporters(t *testing.T) {
	sample := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	goCode := Export(sample, "GO", 0)
	if !strings.Contains(goCode, "0xDE, 0xAD, 0xBE, 0xEF") {
		t.Fatalf("unexpected Go export: %s", goCode)
	}
	cCode := Export(sample, "C", 0)
	if !strings.Contains(cCode, "const uint8_t") {
		t.Fatalf("unexpected C export: %s", cCode)
	}
	rsCode := Export(sample, "RUST", 0)
	if !strings.Contains(rsCode, "&[u8; 4]") {
		t.Fatalf("unexpected Rust export: %s", rsCode)
	}

	emptyC := ToCArray(nil, "empty_buf")
	if !strings.Contains(emptyC, "0x00") {
		t.Fatalf("expected valid C99 initializer for empty array, got:\n%s", emptyC)
	}

	rep := ToNotionMarkdownReport(ForensicReportInput{
		FileName: "a|b\nc.bin",
		Size:     10,
		CarvedItems: [][5]string{
			{"root", "ZIP", "0x00000100", "256 B", "95% — EOCD 확인"},
		},
		HighEntropySpans: [][3]string{
			{"0x00001000", "4096 B", "7.82 bits/byte (압축/암호화 의심)"},
		},
		PEFindings: [][5]string{
			{"CRITICAL", "T1055 (Process Injection)", "프로세스 인젝션", "VirtualAllocEx@0x100", "원격 메모리 할당"},
		},
		PEHeuristics: [][3]string{
			{"HIGH / PACKER", "0x00000200", "UPX 섹션 탐지"},
		},
	})
	if !strings.Contains(rep, "AGY-HEX v4.2.0") || !strings.Contains(rep, `a\|b c.bin`) ||
		!strings.Contains(rep, "## 4.5 임베디드 파일 카빙") || !strings.Contains(rep, "## 4.6 PE 정적 행위 분석") ||
		!strings.Contains(rep, "T1055 (Process Injection)") {
		t.Fatalf("unexpected Notion report output:\n%s", rep)
	}
}

func TestSanitizeMDCellAndCodeFenceSafety(t *testing.T) {
	// Odd backslash before '|' must become even backslash + '\|' so Markdown tables stay intact.
	got := SanitizeMDCell("foo\\|bar\x01baz`qux")
	want := `foo\\\|bar baz'qux`
	if got != want {
		t.Fatalf("SanitizeMDCell mismatch: got %q want %q", got, want)
	}

	// HexPreviewDump containing triple backticks must widen the Markdown fence.
	md := ToNotionMarkdownReport(ForensicReportInput{
		FileName:       "fence.bin",
		Size:           4,
		HexPreviewDump: "00000000  60 60 60 20  |``` |",
	})
	if !strings.Contains(md, "````text\n") {
		t.Fatalf("expected 4-backtick code fence when dump contains triple backticks:\n%s", md)
	}

	// Identifier sanitization & negative offset clamp
	goOut := ToGoByteSlice([]byte{0x01}, "123 bad-name!")
	if !strings.Contains(goOut, "var _123_bad_name_ = []byte{") {
		t.Fatalf("expected sanitized Go identifier, got:\n%s", goOut)
	}
	dump := ToHexDump([]byte{0x41}, -16, 16)
	if !strings.HasPrefix(dump, "00000000  41") {
		t.Fatalf("expected negative startOffset clamped to 00000000, got: %q", dump)
	}
}
