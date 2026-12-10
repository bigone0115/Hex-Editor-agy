package cli

import (
	"bytes"
	"fmt"
	"html/template"
	"time"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/ioc"
	"hex_editor_agy/internal/templates"
	"hex_editor_agy/internal/yara"
)

type htmlSVGBar struct {
	X      int
	Y      int
	W      int
	H      int
	Color  string
	Title  string
}

type htmlReportModel struct {
	EngineVersion string
	GeneratedAt   string
	Reports       []htmlFileSection
}

type htmlFileSection struct {
	FileName          string
	FilePath          string
	Size              int64
	Signature         string
	Entropy           string
	Classification    string
	ChiSquare         string
	Mean              string
	SerialCorr        string
	MonteCarloPi      string
	RandomnessVerdict string
	NullPct           string
	PrintablePct      string
	Hashes            [][2]string
	SVGBars           []htmlSVGBar
	Fields            []templates.Field
	IOCs              []ioc.Finding
	YARAMatches       []yara.RuleMatch
	Warnings          []string
}

var htmlReportTmpl = template.Must(template.New("agy_html_report").Parse(`<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AGY-HEX {{.EngineVersion}} 포렌식 분석 리포트</title>
<style>
  :root{--bg:#121418;--panel:#1a1d22;--card:#21252c;--border:#2d333d;--amber:#e5a93c;--teal:#56b6c2;--green:#98c379;--red:#e06c75;--fg:#e2e8f0;--muted:#8b949e}
  *{box-sizing:border-box}
  body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.55 "Segoe UI","Malgun Gothic",sans-serif}
  .wrap{max-width:1120px;margin:0 auto}
  header{display:flex;justify-content:space-between;align-items:baseline;border-bottom:2px solid var(--amber);padding-bottom:12px;margin-bottom:22px}
  h1{margin:0;font-size:20px;color:var(--amber);letter-spacing:.3px}
  .meta{color:var(--muted);font-size:12px;font-family:Consolas,monospace}
  section.file{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:18px;margin-bottom:24px}
  h2{margin:0 0 8px 0;font-size:17px;color:var(--fg)}
  h3{margin:18px 0 8px 0;font-size:13.5px;color:var(--teal);text-transform:uppercase;letter-spacing:.4px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;margin:12px 0}
  .stat{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px 12px}
  .stat .k{font-size:11px;color:var(--muted)}
  .stat .v{font-size:14px;font-weight:700;font-family:Consolas,monospace;color:var(--amber);margin-top:2px}
  .stat .v.ok{color:var(--green)}
  .stat .v.teal{color:var(--teal)}
  table{width:100%;border-collapse:collapse;font-size:12.5px;background:var(--card);border-radius:8px;overflow:hidden}
  th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
  th{background:#252a33;color:var(--muted);font-weight:600}
  td.mono{font-family:Consolas,monospace;word-break:break-all}
  .svg-box{background:#14171c;border:1px solid var(--border);border-radius:8px;padding:10px;overflow-x:auto}
  .badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-family:Consolas,monospace;background:#2a2f3a;color:var(--teal)}
  .warn{color:var(--red);font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AGY-HEX {{.EngineVersion}} — 바이너리 포렌식 분석 리포트</h1>
    <div class="meta">Generated: {{.GeneratedAt}}</div>
  </header>
  {{range .Reports}}
  <section class="file">
    <h2>{{.FileName}} <span class="badge">{{.Signature}}</span></h2>
    <div class="meta">{{.FilePath}} ({{.Size}} bytes)</div>

    <div class="grid">
      <div class="stat"><div class="k">Shannon Entropy</div><div class="v">{{.Entropy}} / 8.0</div></div>
      <div class="stat"><div class="k">Chi-Square (χ²)</div><div class="v teal">{{.ChiSquare}}</div></div>
      <div class="stat"><div class="k">산술 평균 (목표 127.5)</div><div class="v teal">{{.Mean}}</div></div>
      <div class="stat"><div class="k">직렬 상관계수</div><div class="v teal">{{.SerialCorr}}</div></div>
      <div class="stat"><div class="k">Monte Carlo Pi</div><div class="v teal">{{.MonteCarloPi}}</div></div>
      <div class="stat"><div class="k">0x00 / ASCII 비율</div><div class="v ok">{{.NullPct}} / {{.PrintablePct}}</div></div>
    </div>
    <div class="meta">분류: {{.Classification}} &nbsp;|&nbsp; 무작위성 판정: <strong>{{.RandomnessVerdict}}</strong></div>

    {{if .SVGBars}}
    <h3>블록 엔트로피 프로파일 (SVG)</h3>
    <div class="svg-box">
      <svg width="760" height="104" viewBox="0 0 760 104" xmlns="http://www.w3.org/2000/svg">
        <line x1="0" y1="12" x2="760" y2="12" stroke="#2d333d" stroke-dasharray="4 4"/>
        <line x1="0" y1="54" x2="760" y2="54" stroke="#2d333d" stroke-dasharray="4 4"/>
        <line x1="0" y1="96" x2="760" y2="96" stroke="#3a4250"/>
        {{range .SVGBars}}
        <rect x="{{.X}}" y="{{.Y}}" width="{{.W}}" height="{{.H}}" fill="{{.Color}}"><title>{{.Title}}</title></rect>
        {{end}}
      </svg>
    </div>
    {{end}}

    {{if .Hashes}}
    <h3>해시 및 체크섬 무결성</h3>
    <table>
      <thead><tr><th style="width:200px">알고리즘</th><th>다이제스트</th></tr></thead>
      <tbody>
        {{range .Hashes}}<tr><td>{{index . 0}}</td><td class="mono">{{index . 1}}</td></tr>{{end}}
      </tbody>
    </table>
    {{end}}

    {{if .Fields}}
    <h3>구조체 템플릿 파싱 결과 ({{len .Fields}}건)</h3>
    <table>
      <thead><tr><th>필드</th><th>타입</th><th>오프셋</th><th>크기</th><th>값</th></tr></thead>
      <tbody>
        {{range .Fields}}<tr><td class="mono">{{.Name}}</td><td class="mono">{{.TypeName}}</td><td class="mono">0x{{printf "%06X" .Offset}}</td><td class="mono">{{.Size}} B</td><td class="mono">{{.ValueStr}}</td></tr>{{end}}
      </tbody>
    </table>
    {{end}}

    {{if .YARAMatches}}
    <h3>YARA 룰 탐지 결과 ({{len .YARAMatches}}건)</h3>
    <table>
      <thead><tr><th>룰 이름</th><th>매치 수</th><th>설명</th></tr></thead>
      <tbody>
        {{range .YARAMatches}}<tr><td class="mono">{{.RuleName}}</td><td>{{len .Hits}}</td><td>{{.Description}}</td></tr>{{end}}
      </tbody>
    </table>
    {{end}}

    {{if .IOCs}}
    <h3>추출된 침해 지표 IOC ({{len .IOCs}}건)</h3>
    <table>
      <thead><tr><th>카테고리</th><th>오프셋</th><th>값</th></tr></thead>
      <tbody>
        {{range .IOCs}}<tr><td><span class="badge">{{.Category}}</span></td><td class="mono">0x{{printf "%06X" .Offset}}</td><td class="mono">{{.Value}}</td></tr>{{end}}
      </tbody>
    </table>
    {{end}}

    {{if .Warnings}}
    <h3>경고</h3>
    {{range .Warnings}}<div class="warn">• {{.}}</div>{{end}}
    {{end}}
  </section>
  {{end}}
</div>
</body>
</html>
`))

func buildEntropySVGBars(blocks []analyzer.BlockEntropy) []htmlSVGBar {
	if len(blocks) == 0 {
		return nil
	}
	const svgW = 760
	const baseY = 96
	const maxH = 84
	n := len(blocks)
	if n > 128 {
		n = 128
	}
	bars := make([]htmlSVGBar, 0, n)
	barW := svgW / n
	if barW < 3 {
		barW = 3
	}
	for i := 0; i < n; i++ {
		b := blocks[i*len(blocks)/n]
		h := int((b.Entropy / 8.0) * float64(maxH))
		if h < 2 {
			h = 2
		}
		if h > maxH {
			h = maxH
		}
		col := "#56b6c2"
		if b.Entropy >= 7.2 {
			col = "#e06c75"
		} else if b.Entropy >= 5.5 {
			col = "#e5a93c"
		} else if b.Entropy < 2.0 {
			col = "#4b5363"
		}
		bars = append(bars, htmlSVGBar{
			X:     i * barW,
			Y:     baseY - h,
			W:     max(1, barW-1),
			H:     h,
			Color: col,
			Title: fmt.Sprintf("Offset 0x%X: %.2f bits", b.Offset, b.Entropy),
		})
	}
	return bars
}

// RenderHTMLReports renders one or more CLI FileReports as a self-contained single-file HTML report.
func RenderHTMLReports(reports []FileReport) ([]byte, error) {
	model := htmlReportModel{
		EngineVersion: "v4.2.0",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	for _, r := range reports {
		hashes := r.rawHashes
		if len(hashes) == 0 && len(r.Hashes) > 0 {
			for k, v := range r.Hashes {
				hashes = append(hashes, [2]string{k, v})
			}
		}
		fields := r.TemplateFields
		if len(fields) > 100 {
			fields = fields[:100]
		}
		iocs := r.IOCReport.Findings
		if len(iocs) > 100 {
			iocs = iocs[:100]
		}
		mcStr := "—"
		if r.MonteCarloPi > 0 {
			mcStr = fmt.Sprintf("%.4f (%.2f%%)", r.MonteCarloPi, r.MonteCarloPiErrPct)
		}
		model.Reports = append(model.Reports, htmlFileSection{
			FileName:          r.FileName,
			FilePath:          r.FilePath,
			Size:              r.Size,
			Signature:         r.Signature,
			Entropy:           fmt.Sprintf("%.4f", r.Entropy),
			Classification:    r.Classification,
			ChiSquare:         fmt.Sprintf("%.1f", r.ChiSquare),
			Mean:              fmt.Sprintf("%.2f", r.ArithmeticMean),
			SerialCorr:        fmt.Sprintf("%+.4f", r.SerialCorrelation),
			MonteCarloPi:      mcStr,
			RandomnessVerdict: r.RandomnessVerdict,
			NullPct:           fmt.Sprintf("%.1f%%", r.NullRatio*100),
			PrintablePct:      fmt.Sprintf("%.1f%%", r.PrintableRatio*100),
			Hashes:            hashes,
			SVGBars:           buildEntropySVGBars(r.blockEntropies),
			Fields:            fields,
			IOCs:              iocs,
			YARAMatches:       r.YARAMatches,
			Warnings:          r.Warnings,
		})
	}
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, model); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildHTMLReportFromUI creates a self-contained HTML forensic report directly from active GUI panel telemetry.
func BuildHTMLReportFromUI(
	fileName, filePath string,
	size int64,
	signature string,
	hashes []analyzer.HashEntry,
	ent analyzer.EntropyReport,
	fields []templates.Field,
	iocRep ioc.Report,
	yaraMatches []yara.RuleMatch,
) ([]byte, error) {
	rawH := make([][2]string, 0, len(hashes))
	for _, h := range hashes {
		rawH = append(rawH, [2]string{h.Algorithm, h.Digest})
	}
	rep := FileReport{
		EngineVersion:      "4.2.0",
		GeneratedAtUTC:     time.Now().UTC().Format(time.RFC3339),
		FileName:           fileName,
		FilePath:           filePath,
		Size:               size,
		Signature:          signature,
		Entropy:            ent.OverallEntropy,
		Classification:     ent.Classification,
		ChiSquare:          ent.ChiSquare,
		ArithmeticMean:     ent.ArithmeticMean,
		SerialCorrelation:  ent.SerialCorrelation,
		MonteCarloPi:       ent.MonteCarloPi,
		MonteCarloPiErrPct: ent.MonteCarloPiErrPct,
		RandomnessVerdict:  ent.RandomnessVerdict,
		NullRatio:          ent.NullByteRatio,
		PrintableRatio:     ent.PrintableRatio,
		IOCReport:          iocRep,
		YARAMatches:        yaraMatches,
		TemplateFields:     fields,
		rawHashes:          rawH,
		blockEntropies:     ent.BlockEntropies,
	}
	return RenderHTMLReports([]FileReport{rep})
}
