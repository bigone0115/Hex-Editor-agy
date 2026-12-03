package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/carve"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/peanalysis"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/yara"
	"hex_editor_agy/pkg/exporter"
)

// Config holds command-line parameters for headless forensic analysis (--cli).
type Config struct {
	RootDir  string
	Files    []string
	Format   string // "json" (default) or "md"
	OutPath  string // optional output file path (written atomically)
	YARAPath string // optional .yar/.yara rule file path
	CarveDir string // optional output directory for carved payloads
}

// ChecksumSummary provides a clean JSON representation of one inspected checksum field.
type ChecksumSummary struct {
	Path        string `json:"path"`
	Algorithm   string `json:"algorithm"`
	FieldOffset int64  `json:"field_offset"`
	CurrentHex  string `json:"current_hex"`
	ExpectedHex string `json:"expected_hex"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
}

// CarveSummary provides a clean JSON representation of one carved embedded item.
type CarveSummary struct {
	SourcePath      string `json:"source_path"`
	Format          string `json:"format"`
	Extension       string `json:"extension"`
	Depth           int    `json:"depth"`
	Offset          int64  `json:"offset"`
	Length          int64  `json:"length"`
	LengthConfirmed bool   `json:"length_confirmed"`
	Confidence      int    `json:"confidence"`
	Reason          string `json:"reason"`
}

// EntropySpanSummary represents a high-entropy suspicious span in JSON output.
type EntropySpanSummary struct {
	Offset  int64   `json:"offset"`
	Length  int64   `json:"length"`
	Entropy float64 `json:"entropy"`
}

// FileReport holds the full headless forensic telemetry for a single target binary.
type FileReport struct {
	EngineVersion    string                 `json:"engine_version"`
	GeneratedAtUTC   string                 `json:"generated_at_utc"`
	FileName         string                 `json:"file_name"`
	FilePath         string                 `json:"file_path"`
	Size             int64                  `json:"size"`
	Signature        string                 `json:"signature"`
	Entropy          float64                `json:"entropy"`
	Classification   string                 `json:"classification"`
	NullRatio        float64                `json:"null_ratio"`
	PrintableRatio   float64                `json:"printable_ratio"`
	Hashes           map[string]string      `json:"hashes"`
	Checksums        []ChecksumSummary      `json:"checksums,omitempty"`
	IOCReport        ioc.Report             `json:"ioc"`
	CarvedItems      []CarveSummary         `json:"carved_items,omitempty"`
	CarvedExported   int                    `json:"carved_exported,omitempty"`
	HighEntropySpans []EntropySpanSummary   `json:"high_entropy_spans,omitempty"`
	PEAnalysis       *peanalysis.Report     `json:"pe_analysis,omitempty"`
	YARAMatches      []yara.RuleMatch       `json:"yara_matches,omitempty"`
	SampleStrings    []search.ExtractedString `json:"sample_strings,omitempty"`
	Warnings         []string               `json:"warnings,omitempty"`

	rawHashes [][2]string
	csumRows  [][5]string
	carveRows [][5]string
	entRows   [][3]string
	headDump  string
}

// Run executes headless streaming forensic analysis across cfg.Files without opening a GUI window.
func Run(cfg Config, stdout io.Writer) error {
	if len(cfg.Files) == 0 {
		return errors.New("--cli 모드에는 최소 1개 이상의 분석 대상 파일 경로가 필요합니다")
	}
	fmtMode := strings.ToLower(strings.TrimSpace(cfg.Format))
	if fmtMode == "" {
		fmtMode = "json"
	}
	if fmtMode != "json" && fmtMode != "md" && fmtMode != "markdown" {
		return fmt.Errorf("지원하지 않는 --format 값입니다: %q ('json' 또는 'md'만 허용)", cfg.Format)
	}

	var yaraRules []yara.Rule
	if strings.TrimSpace(cfg.YARAPath) != "" {
		rawRule, err := os.ReadFile(cfg.YARAPath)
		if err != nil {
			return fmt.Errorf("YARA 룰 파일 열기 실패 (%s): %w", cfg.YARAPath, err)
		}
		yaraRules, err = yara.ParseRules(string(rawRule))
		if err != nil {
			return fmt.Errorf("YARA 룰 파싱 실패 (%s): %w", cfg.YARAPath, err)
		}
	}

	peRulesPath := ""
	if strings.TrimSpace(cfg.RootDir) != "" {
		peRulesPath = filepath.Join(cfg.RootDir, "configs", "pe_capabilities.json")
	}
	peRules, err := peanalysis.LoadRulesOrDefault(peRulesPath)
	if err != nil {
		return err
	}

	reports := make([]FileReport, 0, len(cfg.Files))
	for idx, target := range cfg.Files {
		var carveOut string
		if strings.TrimSpace(cfg.CarveDir) != "" {
			if len(cfg.Files) == 1 {
				carveOut = cfg.CarveDir
			} else {
				carveOut = filepath.Join(cfg.CarveDir, fmt.Sprintf("%02d_%s", idx+1, filepath.Base(target)))
			}
		}
		rep, err := analyzeSingleFile(target, peRules, yaraRules, carveOut)
		if err != nil {
			return err
		}
		reports = append(reports, rep)
	}

	var outputBytes []byte
	if fmtMode == "json" {
		if len(reports) == 1 {
			outputBytes, err = json.MarshalIndent(reports[0], "", "  ")
		} else {
			outputBytes, err = json.MarshalIndent(reports, "", "  ")
		}
		if err != nil {
			return fmt.Errorf("JSON 직렬화 실패: %w", err)
		}
		outputBytes = append(outputBytes, '\n')
	} else {
		var sb strings.Builder
		for i, r := range reports {
			if i > 0 {
				sb.WriteString("\n---\n\n")
			}
			sb.WriteString(renderMarkdownReport(r))
		}
		outputBytes = []byte(sb.String())
	}

	if strings.TrimSpace(cfg.OutPath) != "" {
		if err := patch.WriteFileAtomic(cfg.OutPath, outputBytes); err != nil {
			return fmt.Errorf("결과 파일 원자적 저장 실패 (%s): %w", cfg.OutPath, err)
		}
		return nil
	}
	if stdout != nil {
		_, err := stdout.Write(outputBytes)
		return err
	}
	return nil
}

func analyzeSingleFile(path string, peRules []peanalysis.CapabilityRule, yaraRules []yara.Rule, carveOutDir string) (FileReport, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	f, err := os.Open(absPath)
	if err != nil {
		return FileReport{}, fmt.Errorf("분석 대상 파일 열기 실패 (%s): %w", absPath, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return FileReport{}, fmt.Errorf("파일 상태 조회 실패 (%s): %w", absPath, err)
	}
	if st.IsDir() {
		return FileReport{}, fmt.Errorf("디렉터리는 직접 분석할 수 없습니다 (%s)", absPath)
	}
	size := st.Size()

	headLen := int64(64 * 1024)
	if size < headLen {
		headLen = size
	}
	head := make([]byte, headLen)
	if headLen > 0 {
		n, _ := f.ReadAt(head, 0)
		head = head[:n]
	}

	sig := analyzer.DetectFileSignature(head)
	sr := io.NewSectionReader(f, 0, size)
	hashEntries, err := analyzer.ComputeHashesReader(sr)
	if err != nil {
		return FileReport{}, fmt.Errorf("해시 스트리밍 계산 실패 (%s): %w", absPath, err)
	}
	hashMap := make(map[string]string, len(hashEntries))
	rawHashes := make([][2]string, len(hashEntries))
	for i, h := range hashEntries {
		hashMap[h.Algorithm] = h.Digest
		rawHashes[i] = [2]string{h.Algorithm, h.Digest}
	}

	entLimit := size
	if entLimit > 256*1024*1024 {
		entLimit = 256 * 1024 * 1024
	}
	entRep := analyzer.AnalyzeDistributionReader(f, int(entLimit), 4096)

	csumRep := checksum.Inspect(f, size)
	csumSummaries := make([]ChecksumSummary, 0, len(csumRep.Entries))
	for _, e := range csumRep.Entries {
		csumSummaries = append(csumSummaries, ChecksumSummary{
			Path:        e.Path,
			Algorithm:   e.Algorithm,
			FieldOffset: e.FieldOffset,
			CurrentHex:  e.CurrentHex,
			ExpectedHex: e.ExpectedHex,
			Status:      string(e.Status),
			Reason:      e.Reason,
		})
	}

	sampleStrs := search.ExtractStringsReader(f, int(entLimit), 4, 30)
	iocRep := ioc.ScanReader(f, size, ioc.DefaultOptions())

	carveOpts := carve.DefaultOptions()
	carveRep := carve.Scan(f, size, carveOpts)
	flatCarved := carve.FlattenResults(carveRep.Results)
	carveSummaries := make([]CarveSummary, 0, len(flatCarved))
	for _, it := range flatCarved {
		carveSummaries = append(carveSummaries, CarveSummary{
			SourcePath:      it.SourcePath,
			Format:          it.Format,
			Extension:       it.Extension,
			Depth:           it.Depth,
			Offset:          it.Offset,
			Length:          it.Length,
			LengthConfirmed: it.LengthConfirmed,
			Confidence:      it.Confidence,
			Reason:          it.Reason,
		})
	}
	entSpans := make([]EntropySpanSummary, 0, len(carveRep.HighEntropySpans))
	for _, sp := range carveRep.HighEntropySpans {
		entSpans = append(entSpans, EntropySpanSummary{
			Offset:  sp.Offset,
			Length:  sp.Length,
			Entropy: sp.Entropy,
		})
	}

	var warnings []string
	warnings = append(warnings, csumRep.Warnings...)
	warnings = append(warnings, carveRep.Warnings...)

	exportedCnt := 0
	if carveOutDir != "" && len(flatCarved) > 0 {
		cnt, cerr := carve.ExtractAllToDir(f, size, carveRep, carveOutDir, carveOpts)
		exportedCnt = cnt
		if cerr != nil {
			warnings = append(warnings, "카빙 파일 추출 경고: "+cerr.Error())
		}
	}

	var peRep *peanalysis.Report
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		if pr, perr := peanalysis.Analyze(f, size, peRules); perr == nil {
			peRep = pr
		} else {
			warnings = append(warnings, "PE 정적 분석 생략: "+perr.Error())
		}
	}

	var yaraMatches []yara.RuleMatch
	if len(yaraRules) > 0 {
		yaraMatches = yara.ScanReader(yaraRules, f, size, 64)
	}

	dumpLen := len(head)
	if dumpLen > 64 {
		dumpLen = 64
	}

	return FileReport{
		EngineVersion:    "3.6.0",
		GeneratedAtUTC:   time.Now().UTC().Format(time.RFC3339),
		FileName:         filepath.Base(absPath),
		FilePath:         absPath,
		Size:             size,
		Signature:        sig,
		Entropy:          entRep.OverallEntropy,
		Classification:   entRep.Classification,
		NullRatio:        entRep.NullByteRatio,
		PrintableRatio:   entRep.PrintableRatio,
		Hashes:           hashMap,
		Checksums:        csumSummaries,
		IOCReport:        iocRep,
		CarvedItems:      carveSummaries,
		CarvedExported:   exportedCnt,
		HighEntropySpans: entSpans,
		PEAnalysis:       peRep,
		YARAMatches:      yaraMatches,
		SampleStrings:    sampleStrs,
		Warnings:         warnings,
		rawHashes:        rawHashes,
		csumRows:         csumRep.ToReportRows(),
		carveRows:        carveRep.ToReportRows(),
		entRows:          carveRep.ToEntropyReportRows(),
		headDump:         exporter.ToHexDump(head[:dumpLen], 0, 16),
	}, nil
}

func renderMarkdownReport(r FileReport) string {
	strs := make([][3]string, 0, 15)
	for i, s := range r.SampleStrings {
		if i >= 15 {
			break
		}
		strs = append(strs, [3]string{fmt.Sprintf("0x%06X", s.Offset), s.Encoding, s.Text})
	}
	var peFindings [][5]string
	var peHeur [][3]string
	if r.PEAnalysis != nil {
		peFindings = r.PEAnalysis.ToReportRows()
		peHeur = r.PEAnalysis.ToHeuristicReportRows()
	}

	md := exporter.ToNotionMarkdownReport(exporter.ForensicReportInput{
		FileName:         r.FileName,
		FilePath:         r.FilePath,
		Size:             int(r.Size),
		Signature:        r.Signature,
		Entropy:          r.Entropy,
		Classification:   r.Classification,
		NullRatio:        r.NullRatio,
		PrintableRatio:   r.PrintableRatio,
		Hashes:           r.rawHashes,
		Checksums:        r.csumRows,
		SampleStrings:    strs,
		CarvedItems:      r.carveRows,
		HighEntropySpans: r.entRows,
		PEFindings:       peFindings,
		PEHeuristics:     peHeur,
		IOCFindings:      r.IOCReport.ToReportRows(30),
		HexPreviewDump:   r.headDump,
	})

	if len(r.YARAMatches) > 0 {
		var sb strings.Builder
		sb.WriteString(md)
		sb.WriteString("\n## 6. YARA 룰 매칭 결과 (YARA Matches)\n\n")
		sb.WriteString("| 룰 이름 | 태그 | 히트 수 | 설명 |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, m := range r.YARAMatches {
			sb.WriteString(fmt.Sprintf("| **%s** | `%s` | %d건 | %s |\n",
				m.RuleName, strings.Join(m.Tags, ", "), len(m.Hits), m.Description))
		}
		return sb.String()
	}
	return md
}
