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
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/peanalysis"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/templates"
	"hex_editor_agy/internal/yara"
	"hex_editor_agy/pkg/exporter"
)

// Config holds command-line parameters for headless forensic analysis (--cli).
type Config struct {
	RootDir      string
	Files        []string
	Format       string // "json" (default), "md", or "sarif"
	OutPath      string // optional output file path (written atomically)
	YARAPath     string // optional .yar/.yara rule file path
	TemplatePath string // optional custom .json/.hexpat/.bt template path
	CarveDir     string // optional output directory for carved payloads
	DiffMode     bool   // compare exactly 2 files (byte + structure-aware diff)
	Recursive    bool   // walk subdirectories when directory paths are given
}

// DiffReport holds streaming byte diff + structure-aware diff output for CLI --diff mode.
type DiffReport struct {
	EngineVersion  string                `json:"engine_version"`
	GeneratedAtUTC string                `json:"generated_at_utc"`
	LeftFile       string                `json:"left_file"`
	RightFile      string                `json:"right_file"`
	LeftSize       int64                 `json:"left_size"`
	RightSize      int64                 `json:"right_size"`
	ByteDiffCount  int                   `json:"byte_diff_count"`
	ByteDiffs      []diff.Entry          `json:"byte_diffs,omitempty"`
	StructDiff     diff.StructDiffResult `json:"struct_diff"`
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
	Entropy            float64                  `json:"entropy"`
	Classification     string                   `json:"classification"`
	ChiSquare          float64                  `json:"chi_square"`
	ArithmeticMean     float64                  `json:"arithmetic_mean"`
	SerialCorrelation  float64                  `json:"serial_correlation"`
	MonteCarloPi       float64                  `json:"monte_carlo_pi"`
	MonteCarloPiErrPct float64                  `json:"monte_carlo_pi_err_pct"`
	RandomnessVerdict  string                   `json:"randomness_verdict"`
	NullRatio          float64                  `json:"null_ratio"`
	PrintableRatio     float64                  `json:"printable_ratio"`
	Hashes             map[string]string        `json:"hashes"`
	Checksums          []ChecksumSummary        `json:"checksums,omitempty"`
	IOCReport          ioc.Report               `json:"ioc"`
	CarvedItems        []CarveSummary           `json:"carved_items,omitempty"`
	CarvedExported     int                      `json:"carved_exported,omitempty"`
	HighEntropySpans   []EntropySpanSummary     `json:"high_entropy_spans,omitempty"`
	PEAnalysis         *peanalysis.Report       `json:"pe_analysis,omitempty"`
	YARAMatches        []yara.RuleMatch         `json:"yara_matches,omitempty"`
	TemplateName       string                   `json:"template_name,omitempty"`
	TemplateFields     []templates.Field        `json:"template_fields,omitempty"`
	SampleStrings      []search.ExtractedString `json:"sample_strings,omitempty"`
	Warnings           []string                 `json:"warnings,omitempty"`

	rawHashes      [][2]string
	csumRows       [][5]string
	carveRows      [][5]string
	entRows        [][3]string
	headDump       string
	blockEntropies []analyzer.BlockEntropy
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
	if fmtMode != "json" && fmtMode != "md" && fmtMode != "markdown" && fmtMode != "sarif" && fmtMode != "html" {
		return fmt.Errorf("지원하지 않는 --format 값입니다: %q ('json', 'md', 'sarif', 'html'만 허용)", cfg.Format)
	}

	if cfg.DiffMode {
		return runDiffMode(cfg, fmtMode, stdout)
	}

	targetFiles, err := expandBatchTargets(cfg.Files, cfg.Recursive)
	if err != nil {
		return err
	}
	if len(targetFiles) == 0 {
		return errors.New("분석할 대상 파일이 없습니다")
	}

	const maxTemplateFileBytes = 4 * 1024 * 1024
	var customTplRaw []byte
	tplPath := strings.TrimSpace(cfg.TemplatePath)
	if tplPath != "" {
		st, err := os.Stat(tplPath)
		if err != nil {
			return fmt.Errorf("템플릿 파일 상태 확인 실패 (%s): %w", tplPath, err)
		}
		if st.IsDir() || st.Size() > maxTemplateFileBytes {
			return fmt.Errorf("템플릿 파일(%s)은 4 MiB 이하의 일반 파일이어야 합니다", tplPath)
		}
		customTplRaw, err = os.ReadFile(tplPath)
		if err != nil {
			return fmt.Errorf("템플릿 파일 열기 실패 (%s): %w", tplPath, err)
		}
	}

	const maxYARARuleFileBytes = 16 * 1024 * 1024 // 16 MiB safety cap
	var yaraRules []yara.Rule
	yaraPath := strings.TrimSpace(cfg.YARAPath)
	if yaraPath != "" {
		st, err := os.Stat(yaraPath)
		if err != nil {
			return fmt.Errorf("YARA 룰 파일 상태 확인 실패 (%s): %w", yaraPath, err)
		}
		if st.IsDir() {
			return fmt.Errorf("YARA 룰 경로는 디렉터리가 아닌 파일이어야 합니다 (%s)", yaraPath)
		}
		if st.Size() > maxYARARuleFileBytes {
			return fmt.Errorf("YARA 룰 파일이 최대 허용 크기(16 MiB)를 초과했습니다 (%d bytes)", st.Size())
		}
		rawRule, err := os.ReadFile(yaraPath)
		if err != nil {
			return fmt.Errorf("YARA 룰 파일 열기 실패 (%s): %w", yaraPath, err)
		}
		yaraRules, err = yara.ParseRules(string(rawRule))
		if err != nil {
			return fmt.Errorf("YARA 룰 파싱 실패 (%s): %w", yaraPath, err)
		}
	}

	peRulesPath := ""
	if strings.TrimSpace(cfg.RootDir) != "" {
		peRulesPath = filepath.Join(strings.TrimSpace(cfg.RootDir), "configs", "pe_capabilities.json")
	}
	peRules, err := peanalysis.LoadRulesOrDefault(peRulesPath)
	if err != nil {
		return err
	}

	carveBaseDir := strings.TrimSpace(cfg.CarveDir)
	reports := make([]FileReport, 0, len(targetFiles))
	for idx, target := range targetFiles {
		var carveOut string
		if carveBaseDir != "" {
			if len(targetFiles) == 1 {
				carveOut = carveBaseDir
			} else {
				carveOut = filepath.Join(carveBaseDir, fmt.Sprintf("%02d_%s", idx+1, filepath.Base(target)))
			}
		}
		rep, err := analyzeSingleFile(target, peRules, yaraRules, customTplRaw, carveOut)
		if err != nil {
			return err
		}
		reports = append(reports, rep)
	}

	var outputBytes []byte
	switch fmtMode {
	case "json":
		if len(reports) == 1 {
			outputBytes, err = json.MarshalIndent(reports[0], "", "  ")
		} else {
			outputBytes, err = json.MarshalIndent(reports, "", "  ")
		}
		if err != nil {
			return fmt.Errorf("JSON 직렬화 실패: %w", err)
		}
		outputBytes = append(outputBytes, '\n')
	case "sarif":
		outputBytes, err = renderSARIFReports(reports)
		if err != nil {
			return err
		}
	case "html":
		outputBytes, err = RenderHTMLReports(reports)
		if err != nil {
			return err
		}
	default:
		var sb strings.Builder
		for i, r := range reports {
			if i > 0 {
				sb.WriteString("\n---\n\n")
			}
			sb.WriteString(renderMarkdownReport(r))
		}
		outputBytes = []byte(sb.String())
	}

	outPath := strings.TrimSpace(cfg.OutPath)
	if outPath != "" {
		if err := patch.WriteFileAtomic(outPath, outputBytes); err != nil {
			return fmt.Errorf("결과 파일 원자적 저장 실패 (%s): %w", outPath, err)
		}
		return nil
	}
	if stdout != nil {
		_, err := stdout.Write(outputBytes)
		return err
	}
	return nil
}

func expandBatchTargets(inputs []string, recursive bool) ([]string, error) {
	const maxBatchFiles = 500
	var out []string
	for _, p := range inputs {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("대상 경로 확인 실패 (%s): %w", p, err)
		}
		if !fi.IsDir() {
			out = append(out, p)
			if len(out) >= maxBatchFiles {
				break
			}
			continue
		}
		if !recursive {
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, fmt.Errorf("디렉터리 열기 실패 (%s): %w", p, err)
			}
			for _, ent := range entries {
				if ent.IsDir() || (ent.Type()&os.ModeSymlink) != 0 {
					continue
				}
				out = append(out, filepath.Join(p, ent.Name()))
				if len(out) >= maxBatchFiles {
					break
				}
			}
		} else {
			err := filepath.WalkDir(p, func(path string, d os.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				if (d.Type() & os.ModeSymlink) != 0 {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				out = append(out, path)
				if len(out) >= maxBatchFiles {
					return filepath.SkipAll
				}
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("디렉터리 재귀 탐색 실패 (%s): %w", p, err)
			}
		}
	}
	return out, nil
}

func runDiffMode(cfg Config, fmtMode string, stdout io.Writer) error {
	if len(cfg.Files) != 2 {
		return fmt.Errorf("--diff 모드는 정확히 2개의 파일 경로가 필요합니다 (입력: %d개)", len(cfg.Files))
	}
	f1, err := os.Open(cfg.Files[0])
	if err != nil {
		return fmt.Errorf("좌측 파일 열기 실패: %w", err)
	}
	defer f1.Close()
	st1, err := f1.Stat()
	if err != nil || st1.IsDir() {
		return fmt.Errorf("좌측 대상은 일반 파일이어야 합니다: %s", cfg.Files[0])
	}

	f2, err := os.Open(cfg.Files[1])
	if err != nil {
		return fmt.Errorf("우측 파일 열기 실패: %w", err)
	}
	defer f2.Close()
	st2, err := f2.Stat()
	if err != nil || st2.IsDir() {
		return fmt.Errorf("우측 대상은 일반 파일이어야 합니다: %s", cfg.Files[1])
	}

	byteDiffs := diff.CompareReader(f1, st1.Size(), f2, st2.Size(), 500)
	structDiff := diff.CompareStructures(f1, st1.Size(), f2, st2.Size())

	rep := DiffReport{
		EngineVersion:  "4.2.0",
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		LeftFile:       cfg.Files[0],
		RightFile:      cfg.Files[1],
		LeftSize:       st1.Size(),
		RightSize:      st2.Size(),
		ByteDiffCount:  len(byteDiffs),
		ByteDiffs:      byteDiffs,
		StructDiff:     structDiff,
	}

	var outputBytes []byte
	switch fmtMode {
	case "md", "markdown":
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# AGY-HEX v4.2.0 바이너리 Diff 리포트\n\n"))
		sb.WriteString(fmt.Sprintf("- **좌측 파일**: `%s` (%d bytes)\n", rep.LeftFile, rep.LeftSize))
		sb.WriteString(fmt.Sprintf("- **우측 파일**: `%s` (%d bytes)\n", rep.RightFile, rep.RightSize))
		sb.WriteString(fmt.Sprintf("- **바이트 차이 구간**: %d건\n", rep.ByteDiffCount))
		sb.WriteString(fmt.Sprintf("- **구조 인식 Diff 포맷**: %s (변경 항목 %d건)\n\n", structDiff.Format, len(structDiff.Entries)))
		if len(structDiff.Entries) > 0 {
			sb.WriteString("## 구조 변경 내역\n\n| 경로 | 변경 유형 | 요약 |\n| :--- | :---: | :--- |\n")
			for _, it := range structDiff.Entries {
				sb.WriteString(fmt.Sprintf("| `%s` | %s | %s |\n", it.Path, it.Kind, it.Detail))
			}
			sb.WriteString("\n")
		}
		if len(byteDiffs) > 0 {
			sb.WriteString("## 바이트 차이 구간\n\n| 오프셋 | 길이 | 좌측 Hex | 우측 Hex |\n| :--- | :---: | :--- | :--- |\n")
			for _, d := range byteDiffs {
				sb.WriteString(fmt.Sprintf("| `0x%08X` | %d B | `%s` | `%s` |\n", d.Offset, d.Length, d.LeftHex, d.RightHex))
			}
		}
		outputBytes = []byte(sb.String())
	default:
		raw, merr := json.MarshalIndent(rep, "", "  ")
		if merr != nil {
			return fmt.Errorf("Diff JSON 직렬화 실패: %w", merr)
		}
		outputBytes = append(raw, '\n')
	}

	if outPath := strings.TrimSpace(cfg.OutPath); outPath != "" {
		return patch.WriteFileAtomic(outPath, outputBytes)
	}
	if stdout != nil {
		_, err := stdout.Write(outputBytes)
		return err
	}
	return nil
}

func analyzeSingleFile(path string, peRules []peanalysis.CapabilityRule, yaraRules []yara.Rule, customTplRaw []byte, carveOutDir string) (FileReport, error) {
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
		n, rerr := f.ReadAt(head, 0)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return FileReport{}, fmt.Errorf("파일 헤더 읽기 실패 (%s): %w", absPath, rerr)
		}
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
	if size > entLimit {
		warnings = append(warnings, fmt.Sprintf("파일 크기(%d B)가 256 MiB를 초과하여 엔트로피 및 샘플 문자열은 선두 256 MiB 구간만 분석했습니다.", size))
	}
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

	var tplName string
	var tplFields []templates.Field
	if len(customTplRaw) > 0 {
		tHeadLen := int64(256 * 1024)
		if size < tHeadLen {
			tHeadLen = size
		}
		tHead := head
		if tHeadLen > int64(len(head)) {
			tHead = make([]byte, tHeadLen)
			n, _ := f.ReadAt(tHead, 0)
			tHead = tHead[:n]
		}
		tn, tf, tSpecs, terr := templates.ParseTemplateAutoWithChecksums(customTplRaw, tHead, size)
		if terr != nil {
			warnings = append(warnings, "커스텀 템플릿 평가 실패: "+terr.Error())
		} else {
			tplName = tn
			tplFields = tf
			if len(tSpecs) > 0 {
				tEntries := checksum.EvaluateTemplateSpecs(f, size, tSpecs)
				csumRep.Entries = append(csumRep.Entries, tEntries...)
				for _, e := range tEntries {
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
			}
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
		EngineVersion:      "4.2.0",
		GeneratedAtUTC:   time.Now().UTC().Format(time.RFC3339),
		FileName:         filepath.Base(absPath),
		FilePath:         absPath,
		Size:             size,
		Signature:          sig,
		Entropy:            entRep.OverallEntropy,
		Classification:     entRep.Classification,
		ChiSquare:          entRep.ChiSquare,
		ArithmeticMean:     entRep.ArithmeticMean,
		SerialCorrelation:  entRep.SerialCorrelation,
		MonteCarloPi:       entRep.MonteCarloPi,
		MonteCarloPiErrPct: entRep.MonteCarloPiErrPct,
		RandomnessVerdict:  entRep.RandomnessVerdict,
		NullRatio:          entRep.NullByteRatio,
		PrintableRatio:     entRep.PrintableRatio,
		Hashes:             hashMap,
		Checksums:          csumSummaries,
		IOCReport:          iocRep,
		CarvedItems:        carveSummaries,
		CarvedExported:     exportedCnt,
		HighEntropySpans:   entSpans,
		PEAnalysis:         peRep,
		YARAMatches:        yaraMatches,
		TemplateName:       tplName,
		TemplateFields:     tplFields,
		SampleStrings:      sampleStrs,
		Warnings:           warnings,
		rawHashes:          rawHashes,
		csumRows:           csumRep.ToReportRows(),
		carveRows:          carveRep.ToReportRows(),
		entRows:            carveRep.ToEntropyReportRows(),
		headDump:           exporter.ToHexDump(head[:dumpLen], 0, 16),
		blockEntropies:     entRep.BlockEntropies,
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

	var sb strings.Builder
	sb.WriteString(md)
	if len(r.YARAMatches) > 0 {
		sb.WriteString("\n## 6. YARA 룰 매칭 결과 (YARA Matches)\n\n")
		sb.WriteString("| 룰 이름 | 태그 | 히트 수 | 설명 |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, m := range r.YARAMatches {
			sb.WriteString(fmt.Sprintf("| **%s** | `%s` | %d건 | %s |\n",
				exporter.SanitizeMDCell(m.RuleName),
				exporter.SanitizeMDCell(strings.Join(m.Tags, ", ")),
				len(m.Hits),
				exporter.SanitizeMDCell(m.Description)))
		}
	}
	if len(r.Warnings) > 0 {
		sb.WriteString("\n## 경고 및 참고 사항 (Warnings)\n\n")
		for _, w := range r.Warnings {
			sb.WriteString("- " + exporter.SanitizeMDCell(w) + "\n")
		}
	}
	return sb.String()
}
