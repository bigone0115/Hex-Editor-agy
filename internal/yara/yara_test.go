package yara

import (
	"testing"
)

func TestParseAndScanYARARules(t *testing.T) {
	src := `
// Sample comment
rule Test_Combined : tag1 tag2 {
    meta:
        description = "Hex + nocase + regex + offset condition"
    strings:
        $hdr = { 4D 5A ?? [1-3] 50 45 }
        $txt = "secret_key" nocase
        $url = /https?:\/\/[a-z0-9.-]+/i
    condition:
        @hdr[1] == 0 and ($txt or $url) and filesize < 1MB
}

rule Test_Quantifier {
    strings:
        $a = "ALPHA"
        $b = "BETA"
        $c = "GAMMA"
    condition:
        2 of ($a, $b, $c)
}

rule Test_Wide {
    strings:
        $w = "SN-2026" wide
    condition:
        $w
}
`
	rules, err := ParseRules(src)
	if err != nil {
		t.Fatalf("ParseRules failed: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(rules))
	}

	payload := []byte{0x4D, 0x5A, 0x90, 0x01, 0x02, 0x50, 0x45}
	payload = append(payload, []byte("...SeCrEt_KeY...ALPHA...GAMMA...")...)
	payload = append(payload, 'S', 0, 'N', 0, '-', 0, '2', 0, '0', 0, '2', 0, '6', 0)

	matches := Scan(rules, payload, 16)
	if len(matches) != 3 {
		t.Fatalf("expected 3 matched rules, got %d: %+v", len(matches), matches)
	}
	if matches[0].RuleName != "Test_Combined" || len(matches[0].Hits) < 2 {
		t.Fatalf("unexpected match[0]: %+v", matches[0])
	}
	if matches[1].RuleName != "Test_Quantifier" {
		t.Fatalf("unexpected match[1]: %+v", matches[1])
	}
	if matches[2].RuleName != "Test_Wide" {
		t.Fatalf("unexpected match[2]: %+v", matches[2])
	}
}

func TestDefaultSampleRulesParse(t *testing.T) {
	rules, err := ParseRules(DefaultSampleRules())
	if err != nil {
		t.Fatalf("DefaultSampleRules parse failed: %v", err)
	}
	if len(rules) < 3 {
		t.Fatalf("expected >= 3 default rules, got %d", len(rules))
	}
}

func TestYARAEdgeCasesSafety(t *testing.T) {
	// 1. Escaped trailing backslash in string + regex containing // must parse cleanly
	src := `
rule Escaped_And_Regex {
    strings:
        $path = "C:\\"
        $re   = /http:\/\/host\/\/path/i
    condition:
        $path and $re
}
`
	rules, err := ParseRules(src)
	if err != nil {
		t.Fatalf("ParseRules failed on escaped backslash/regex: %v", err)
	}
	matches := Scan(rules, []byte(`C:\ and http://host//path`), 8)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}

	// 2. Stray '!' or '=' in condition must NOT infinite-loop tokenizeCondition
	badCondRules, err := ParseRules(`
rule BadCond {
    strings:
        $a = "A"
    condition:
        !$a
}`)
	if err != nil {
		t.Fatalf("ParseRules failed: %v", err)
	}
	if m := Scan(badCondRules, []byte("A"), 8); len(m) != 0 {
		t.Fatalf("expected invalid condition to fail evaluation without hanging, got %+v", m)
	}

	// 3. Multi-jump hex backtracking must complete rapidly within budget
	jumpRules, err := ParseRules(`
rule JumpDoS {
    strings:
        $j = { 41 [0-200] [0-200] [0-200] 42 }
    condition:
        $j
}`)
	if err != nil {
		t.Fatalf("ParseRules jump rule failed: %v", err)
	}
	buf := make([]byte, 512)
	for i := range buf {
		buf[i] = 0x41
	}
	_ = Scan(jumpRules, buf, 4)

	// 4. Non-ASCII nocase string must not panic out of bounds
	nonASCII, err := ParseRules("rule NonASCII {\nstrings:\n\t$s = \"\xC4\xB0AB\" nocase\ncondition:\n\t$s\n}")
	if err != nil {
		t.Fatalf("ParseRules non-ASCII failed: %v", err)
	}
	if m := Scan(nonASCII, []byte("\xC4\xB0ab"), 4); len(m) != 1 {
		t.Fatalf("expected non-ASCII nocase match, got %d", len(m))
	}
}
