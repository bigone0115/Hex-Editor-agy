package exporter

import (
	"fmt"
	"strings"
	"time"
)

// ForensicReportInput aggregates binary telemetry for generating a Notion-ready Markdown report.
type ForensicReportInput struct {
	FileName       string
	FilePath       string
	Size           int
	ModifiedCount  int
	Signature      string
	Entropy        float64
	Classification string
	NullRatio      float64
	PrintableRatio float64
	Hashes           [][2]string
	Checksums        [][5]string // Path, Algorithm, Current, Expected, Status/Reason
	Bookmarks        [][3]string // Offset, Length, Label
	SampleStrings    [][3]string // Offset, Encoding, Text
	CarvedItems      [][5]string // SourcePath, Format, Offset, Length, Confidence/Reason
	HighEntropySpans [][3]string // Offset, Length, Entropy/Description
	PEFindings       [][5]string // Severity, ATT&CK ID, Category, Evidence, Description
	PEHeuristics     [][3]string // Severity/Kind, Offset, Detail
	IOCFindings      [][5]string // Category, Offset, Encoding, Value, Detail
	HexPreviewDump   string
}

// SanitizeMDCell escapes control characters, backticks, and pipes (including preceding odd
// backslash runs) so untrusted strings cannot break GFM/Notion Markdown table layouts.
func SanitizeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	var sb strings.Builder
	sb.Grow(len(s))
	backslashes := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			backslashes = 0
			sb.WriteByte(' ')
			continue
		}
		if r == '`' {
			backslashes = 0
			sb.WriteByte('\'')
			continue
		}
		if r == '|' {
			// Ensure an odd number of backslashes precedes '|' so Markdown treats '|' as literal.
			if backslashes%2 == 1 {
				sb.WriteByte('\\')
			}
			sb.WriteString(`\|`)
			backslashes = 0
			continue
		}
		if r == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func sanitizeMDCell(s string) string {
	return SanitizeMDCell(s)
}

func safeCodeFence(body string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	if maxRun < 3 {
		return "```"
	}
	return strings.Repeat("`", maxRun+1)
}

// ToNotionMarkdownReport generates a structured Markdown forensic analysis document ready for Notion.
func ToNotionMarkdownReport(in ForensicReportInput) string {
	var sb strings.Builder
	now := time.Now().Format("2006-01-02 15:04:05")

	sb.WriteString(fmt.Sprintf("# 🔬 AGY-HEX 바이너리 포렌식 분석 리포트: `%s`\n\n", sanitizeMDCell(in.FileName)))
	sb.WriteString(fmt.Sprintf("> **생성 일시**: `%s`  |  **분석 엔진**: `AGY-HEX v4.2.0 (Go Native Workstation)`\n\n", now))

	sb.WriteString("## 1. 파일 개요 및 통계 (Telemetry Summary)\n\n")
	sb.WriteString("| 항목 | 분석 결과 |\n")
	sb.WriteString("| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| **파일명** | `%s` |\n", sanitizeMDCell(in.FileName)))
	if in.FilePath != "" {
		sb.WriteString(fmt.Sprintf("| **경로** | `%s` |\n", sanitizeMDCell(in.FilePath)))
	}
	sb.WriteString(fmt.Sprintf("| **크기 (Size)** | `%d bytes` (`0x%X`) |\n", in.Size, in.Size))
	sb.WriteString(fmt.Sprintf("| **포맷 시그니처** | **%s** |\n", sanitizeMDCell(in.Signature)))
	sb.WriteString(fmt.Sprintf("| **섀넌 엔트로피** | `%.4f / 8.0000 bits/byte` (%s) |\n", in.Entropy, sanitizeMDCell(in.Classification)))
	sb.WriteString(fmt.Sprintf("| **0x00 / 가독 ASCII 비율** | Null: `%.1f%%` / Printable ASCII: `%.1f%%` |\n", in.NullRatio*100, in.PrintableRatio*100))
	sb.WriteString(fmt.Sprintf("| **세션 내 패치 바이트 수** | `%d bytes` |\n\n", in.ModifiedCount))

	if len(in.Hashes) > 0 {
		sb.WriteString("## 2. 무결성 체크섬 및 암호화 해시 (Hashes & Checksums)\n\n")
		sb.WriteString("| 알고리즘 | 다이제스트 (Digest) |\n")
		sb.WriteString("| :--- | :--- |\n")
		for _, h := range in.Hashes {
			sb.WriteString(fmt.Sprintf("| **%s** | `%s` |\n", sanitizeMDCell(h[0]), sanitizeMDCell(h[1])))
		}
		sb.WriteString("\n")
	}

	if len(in.Checksums) > 0 {
		sb.WriteString("## 2.5 구조 체크섬 검사 결과 (Structure Checksums)\n\n")
		sb.WriteString("| 구조 경로 | 알고리즘 | 현재 값 | 계산된 값 | 상태 |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, c := range in.Checksums {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | `%s` | %s |\n",
				sanitizeMDCell(c[0]), sanitizeMDCell(c[1]), sanitizeMDCell(c[2]), sanitizeMDCell(c[3]), sanitizeMDCell(c[4])))
		}
		sb.WriteString("\n")
	}

	if len(in.Bookmarks) > 0 {
		sb.WriteString("## 3. 주요 섹션 및 북마크 (Bookmarks & Structure Map)\n\n")
		sb.WriteString("| 오프셋 (Offset) | 크기 (Size) | 레이블 (Label) |\n")
		sb.WriteString("| :--- | :--- | :--- |\n")
		for _, bm := range in.Bookmarks {
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | **%s** |\n", sanitizeMDCell(bm[0]), sanitizeMDCell(bm[1]), sanitizeMDCell(bm[2])))
		}
		sb.WriteString("\n")
	}

	if len(in.SampleStrings) > 0 {
		sb.WriteString("## 4. 주요 추출 문자열 (Extracted Strings)\n\n")
		sb.WriteString("| 오프셋 | 인코딩 | 문자열 내용 |\n")
		sb.WriteString("| :--- | :--- | :--- |\n")
		limit := len(in.SampleStrings)
		if limit > 15 {
			limit = 15
		}
		for i := 0; i < limit; i++ {
			s := in.SampleStrings[i]
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` |\n", sanitizeMDCell(s[0]), sanitizeMDCell(s[1]), sanitizeMDCell(s[2])))
		}
		sb.WriteString("\n")
	}

	if len(in.CarvedItems) > 0 || len(in.HighEntropySpans) > 0 {
		sb.WriteString("## 4.5 임베디드 파일 카빙 및 고엔트로피 의심 구간 (Carving & Entropy)\n\n")
		if len(in.CarvedItems) > 0 {
			sb.WriteString("| 탐색 경로 | 포맷 | 오프셋 | 크기 | 신뢰도 및 근거 |\n")
			sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
			for _, c := range in.CarvedItems {
				sb.WriteString(fmt.Sprintf("| `%s` | **%s** | `%s` | `%s` | %s |\n",
					sanitizeMDCell(c[0]), sanitizeMDCell(c[1]), sanitizeMDCell(c[2]), sanitizeMDCell(c[3]), sanitizeMDCell(c[4])))
			}
			sb.WriteString("\n")
		}
		if len(in.HighEntropySpans) > 0 {
			sb.WriteString("| 오프셋 | 구간 크기 | 엔트로피 분석 |\n")
			sb.WriteString("| :--- | :--- | :--- |\n")
			for _, sp := range in.HighEntropySpans {
				sb.WriteString(fmt.Sprintf("| `%s` | `%s` | %s |\n",
					sanitizeMDCell(sp[0]), sanitizeMDCell(sp[1]), sanitizeMDCell(sp[2])))
			}
			sb.WriteString("\n")
		}
	}

	if len(in.PEFindings) > 0 || len(in.PEHeuristics) > 0 {
		sb.WriteString("## 4.6 PE 정적 행위 분석 및 MITRE ATT&CK 매핑 (PE Capabilities & Heuristics)\n\n")
		if len(in.PEFindings) > 0 {
			sb.WriteString("| 심각도 | MITRE ATT&CK | 범주 | 근거 API / 문자열 (오프셋) | 설명 |\n")
			sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
			for _, f := range in.PEFindings {
				sb.WriteString(fmt.Sprintf("| **%s** | `%s` | %s | `%s` | %s |\n",
					sanitizeMDCell(f[0]), sanitizeMDCell(f[1]), sanitizeMDCell(f[2]), sanitizeMDCell(f[3]), sanitizeMDCell(f[4])))
			}
			sb.WriteString("\n")
		}
		if len(in.PEHeuristics) > 0 {
			sb.WriteString("| 등급 / 유형 | 오프셋 | 상세 분석 (Rich Header · 패커 · 섹션 · 타임스탬프) |\n")
			sb.WriteString("| :--- | :--- | :--- |\n")
			for _, h := range in.PEHeuristics {
				sb.WriteString(fmt.Sprintf("| **%s** | `%s` | %s |\n",
					sanitizeMDCell(h[0]), sanitizeMDCell(h[1]), sanitizeMDCell(h[2])))
			}
			sb.WriteString("\n")
		}
	}

	if len(in.IOCFindings) > 0 {
		sb.WriteString("## 4.7 침해지표 및 포렌식 아티팩트 (IOC & Forensic Artifacts)\n\n")
		sb.WriteString("| 범주 (Category) | 오프셋 | 인코딩 | 추출된 값 (Indicator) | 상세 분류 |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, item := range in.IOCFindings {
			sb.WriteString(fmt.Sprintf("| **%s** | `%s` | `%s` | `%s` | %s |\n",
				sanitizeMDCell(item[0]), sanitizeMDCell(item[1]), sanitizeMDCell(item[2]), sanitizeMDCell(item[3]), sanitizeMDCell(item[4])))
		}
		sb.WriteString("\n")
	}

	if in.HexPreviewDump != "" {
		fence := safeCodeFence(in.HexPreviewDump)
		sb.WriteString("## 5. 선택 영역 / 헤더 Hex Dump 스냅샷\n\n")
		sb.WriteString(fence + "text\n")
		sb.WriteString(in.HexPreviewDump + "\n")
		sb.WriteString(fence + "\n")
	}

	return sb.String()
}
