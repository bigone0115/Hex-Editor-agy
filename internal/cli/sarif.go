package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// SARIF 2.1.0 schema structures (OASIS standard, GitHub Code Scanning compatible).
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name,omitempty"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"` // "error", "warning", "note"
	Message   sarifMessageText `json:"message"`
	Locations []sarifLocation  `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	ByteOffset int64 `json:"byteOffset"`
	ByteLength int64 `json:"byteLength,omitempty"`
}

func sarifURI(path string) string {
	return filepath.ToSlash(path)
}

func renderSARIFReports(reports []FileReport) ([]byte, error) {
	ruleSeen := make(map[string]bool)
	var rules []sarifRule
	addRule := func(id, desc string) {
		if ruleSeen[id] {
			return
		}
		ruleSeen[id] = true
		rules = append(rules, sarifRule{
			ID:               id,
			ShortDescription: sarifMessageText{Text: desc},
		})
	}

	var results []sarifResult
	addResult := func(ruleID, ruleDesc, level, msg, filePath string, byteOff, byteLen int64) {
		addRule(ruleID, ruleDesc)
		loc := sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: sarifURI(filePath)},
			},
		}
		if byteOff >= 0 {
			reg := &sarifRegion{ByteOffset: byteOff}
			if byteLen > 0 {
				reg.ByteLength = byteLen
			}
			loc.PhysicalLocation.Region = reg
		}
		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     level,
			Message:   sarifMessageText{Text: msg},
			Locations: []sarifLocation{loc},
		})
	}

	for _, r := range reports {
		// 1. YARA Rule Matches
		for _, ym := range r.YARAMatches {
			rid := "AGY-YARA/" + ym.RuleName
			desc := ym.Description
			if desc == "" {
				desc = "YARA rule match: " + ym.RuleName
			}
			if len(ym.Hits) == 0 {
				addResult(rid, desc, "warning", fmt.Sprintf("YARA rule '%s' matched (%s)", ym.RuleName, desc), r.FilePath, 0, 0)
				continue
			}
			for _, hit := range ym.Hits {
				msg := fmt.Sprintf("YARA rule '%s' matched %s at 0x%X (%d B): %s", ym.RuleName, hit.StringID, hit.Offset, hit.Length, hit.Preview)
				addResult(rid, desc, "warning", msg, r.FilePath, int64(hit.Offset), int64(hit.Length))
			}
		}

		// 2. PE ATT&CK Behavior Findings & Heuristics
		if r.PEAnalysis != nil {
			for _, f := range r.PEAnalysis.Findings {
				rid := "AGY-PE/" + f.AttackID
				lvl := "note"
				switch strings.ToUpper(f.Severity) {
				case "CRITICAL", "HIGH":
					lvl = "error"
				case "MEDIUM":
					lvl = "warning"
				}
				var off, ln int64
				if len(f.Evidences) > 0 {
					off = f.Evidences[0].Offset
					ln = int64(f.Evidences[0].Length)
				}
				msg := fmt.Sprintf("[%s] %s (%s): %s", f.Severity, f.AttackID, f.Category, f.Description)
				addResult(rid, fmt.Sprintf("PE static capability %s (%s)", f.AttackID, f.AttackName), lvl, msg, r.FilePath, off, ln)
			}
			for _, h := range r.PEAnalysis.Heuristics {
				rid := "AGY-PE-HEUR/" + strings.ReplaceAll(strings.ToUpper(h.Kind), " ", "_")
				lvl := "warning"
				if strings.EqualFold(h.Severity, "LOW") || strings.EqualFold(h.Severity, "INFO") {
					lvl = "note"
				}
				addResult(rid, "PE static heuristic: "+h.Title, lvl, h.Detail, r.FilePath, h.Offset, int64(h.Length))
			}
		}

		// 3. Checksum Mismatches / Errors
		for _, cs := range r.Checksums {
			if cs.Status == "MISMATCH" || cs.Status == "ERROR" {
				rid := "AGY-CHECKSUM/" + cs.Status
				msg := fmt.Sprintf("%s (%s): current=%s expected=%s (%s)", cs.Path, cs.Algorithm, cs.CurrentHex, cs.ExpectedHex, cs.Reason)
				addResult(rid, "Binary checksum verification failure", "warning", msg, r.FilePath, cs.FieldOffset, 4)
			}
		}

		// 4. High-signal IOC Findings (URL, Crypto, IPv4, PDB, Registry)
		for _, f := range r.IOCReport.Findings {
			rid := "AGY-IOC/" + f.Category
			lvl := "note"
			if f.Category == "CRYPTO" || f.Category == "URL" {
				lvl = "warning"
			}
			msg := fmt.Sprintf("IOC [%s/%s]: %s (%s)", f.Category, f.Encoding, f.Value, f.Detail)
			addResult(rid, "Extracted forensic IOC: "+f.Category, lvl, msg, r.FilePath, f.Offset, int64(f.Length))
		}

		// 5. High-Entropy Suspicious Spans
		for _, sp := range r.HighEntropySpans {
			msg := fmt.Sprintf("High-entropy region (%.2f bits/byte, %d B) at 0x%X", sp.Entropy, sp.Length, sp.Offset)
			addResult("AGY-HIGH-ENTROPY", "High-entropy packed or encrypted binary region", "note", msg, r.FilePath, sp.Offset, sp.Length)
		}
	}

	if results == nil {
		results = []sarifResult{}
	}
	logDoc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "AGY-HEX",
						Version: "4.2.0",
						Rules:   rules,
					},
				},
				Results: results,
			},
		},
	}
	raw, err := json.MarshalIndent(logDoc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("SARIF JSON 직렬화 실패: %w", err)
	}
	return append(raw, '\n'), nil
}
