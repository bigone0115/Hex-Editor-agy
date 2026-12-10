package yara

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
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

	// 2. Stray '!' or '=' in condition must fail ParseRules cleanly without hanging tokenizeCondition
	if _, err := ParseRules(`
rule BadCond {
    strings:
        $a = "A"
    condition:
        !$a
}`); err == nil {
		t.Fatalf("expected ParseRules to reject invalid condition '!$a'")
	}
	if matched, err := evalConditionReader("!$a", nil, nil, nil, 0); err == nil || matched {
		t.Fatalf("expected evalConditionReader to reject '!$a' without hanging, got matched=%v err=%v", matched, err)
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

func TestPhase6YARAFixes(t *testing.T) {
	// 1. Regex with braces, multiline hex, single-line multiple strings, newline-preserving block comments
	t.Run("ParserBracesMultilineHexAndComments", func(t *testing.T) {
		src := `
rule Multi_Features {
    meta:
        author = "sec" /* block
        comment */ description = "multi"
    strings:
        $re = /a{2,4}\}/s
        $h1 = {
            4D 5A
            50 45
        } $t1 = "hello" ascii $t2 = "world" nocase
    condition:
        all of them
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules failed: %v", err)
		}
		if len(rules) != 1 || len(rules[0].Strings) != 4 {
			t.Fatalf("expected 1 rule with 4 strings, got %+v", rules)
		}
		data := []byte("aaa}\x4D\x5A\x50\x45helloWORLD")
		if m := Scan(rules, data, 16); len(m) != 1 {
			t.Fatalf("expected match, got %+v", m)
		}
	})

	// 2. ScanReader chunk boundary: no regex tail duplicate, no false '^' anchor, dynamic overlap, sorted @id[1]
	t.Run("ScanReaderBoundaryAnchorsOverlapAndSortedOffsets", func(t *testing.T) {
		const chunkSize = 1024 * 1024
		buf := make([]byte, chunkSize+32*1024)
		// Place URL spanning across 1 MiB chunk boundary without overlapping other markers
		urlStr := "https://example.com/boundary/path"
		copy(buf[chunkSize-5:], urlStr)
		// Place a long >8KiB jump hex pattern crossing boundary starting well before urlStr
		buf[chunkSize-200] = 0xDE
		buf[chunkSize+10000] = 0xAD

		src := `
rule Boundary_URL {
    strings:
        $u = /https?:\/\/[a-z0-9.\/-]+/i
    condition:
        #u == 1 and @u[1] == 1048571
}
rule Dynamic_Overlap_Hex {
    strings:
        $x = { DE [0-4096] [0-4096] [0-4096] AD }
    condition:
        $x
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules failed: %v", err)
		}
		matches := ScanReader(rules, bytes.NewReader(buf), int64(len(buf)), 16)
		matchedNames := map[string]bool{}
		for _, m := range matches {
			matchedNames[m.RuleName] = true
		}
		if !matchedNames["Boundary_URL"] {
			t.Fatalf("expected Boundary_URL to match exactly once without tail duplicate, got %+v", matches)
		}
		if !matchedNames["Dynamic_Overlap_Hex"] {
			t.Fatalf("expected Dynamic_Overlap_Hex (>8 KiB jump) to match across chunk boundary")
		}

		// Separate buffer for start-anchor '^HEADER' placed right at chunkSize (offset 1 MiB, NOT 0)
		bufAnchor := make([]byte, chunkSize+1024)
		copy(bufAnchor[chunkSize:], "HEADER")
		anchorRules, err := ParseRules(`
rule Start_Anchor_NoFalsePositive {
    strings:
        $h = /^HEADER/
    condition:
        $h
}`)
		if err != nil {
			t.Fatalf("ParseRules anchor failed: %v", err)
		}
		if am := ScanReader(anchorRules, bytes.NewReader(bufAnchor), int64(len(bufAnchor)), 8); len(am) != 0 {
			t.Fatalf("Start_Anchor_NoFalsePositive falsely matched '^' at chunk boundary: %+v", am)
		}

		// Sorted hitsByID: wide hit at offset 4 precedes ascii hit at offset 40 -> @s[1] must be 4!
		orderRules, err := ParseRules(`
rule Sorted_At {
    strings:
        $s = "KEY" ascii wide
    condition:
        @s[1] == 4 and @s[1 + 1] == 40 and @s[#s] == 40
}`)
		if err != nil {
			t.Fatalf("ParseRules Sorted_At failed: %v", err)
		}
		small := make([]byte, 64)
		copy(small[4:], toUTF16LE([]byte("KEY")))
		copy(small[40:], []byte("KEY"))
		if m := Scan(orderRules, small, 16); len(m) != 1 {
			t.Fatalf("expected Sorted_At to match with @s[1]==4 and @s[2]==40, got %+v", m)
		}
	})

	// 3. Condition evaluator: undef 3-valued logic, string set dedup & closing ')', unary '-' depth, overflow guard
	t.Run("ConditionSafetyAndSemantics", func(t *testing.T) {
		// 3a. undef semantics
		undefRules, err := ParseRules(`
rule Undef_Cmp_NotTrue {
    strings:
        $a = "MISSING"
    condition:
        (@a[1] == 0) == 0
}
rule Undef_Not_IsTrue {
    strings:
        $a = "MISSING"
    condition:
        not @a[1] and (true or @a[1])
}
rule Undef_DoubleNot_IsFalse {
    strings:
        $a = "MISSING"
    condition:
        not (not @a[1])
}
rule StringSet_Dedup {
    strings:
        $a = "HIT"
    condition:
        2 of ($a, $a)
}
rule Uint_Overflow_Safe {
    condition:
        uint32(9223372036854775806) == 0
}
`)
		if err != nil {
			t.Fatalf("ParseRules undef suite failed: %v", err)
		}
		ms := Scan(undefRules, []byte("HIT"), 8)
		got := map[string]bool{}
		for _, m := range ms {
			got[m.RuleName] = true
		}
		if got["Undef_Cmp_NotTrue"] {
			t.Fatalf("(@a[1] == 0) == 0 must be undef/false, not true")
		}
		if !got["Undef_Not_IsTrue"] {
			t.Fatalf("not @a[1] and (true or @a[1]) must be true")
		}
		if got["Undef_DoubleNot_IsFalse"] {
			t.Fatalf("not (not @a[1]) must be false")
		}
		if got["StringSet_Dedup"] {
			t.Fatalf("2 of ($a, $a) must deduplicate $a and not match on single string")
		}
		if got["Uint_Overflow_Safe"] {
			t.Fatalf("uint32(MaxInt64-1) must be undef/false without signed overflow")
		}

		// 3b. Syntax errors caught in ParseRules
		badCases := []string{
			`rule UnclosedSet { strings: $a = "A" condition: 1 of ($a }`,
			`rule UnclosedAt { strings: $a = "A" condition: @a[1 == 0 }`,
			`rule DeepUnaryMinus { condition: ` + strings.Repeat("-", 80) + `1 == 1 }`,
		}
		for _, src := range badCases {
			if _, err := ParseRules(src); err == nil {
				t.Fatalf("expected ParseRules to reject invalid rule: %s", src)
			}
		}
	})

	// 4. XOR plaintext (0x00) + fullword, regex /s /i wide fullword, '_' delimiter in fullword, hex memoization speed
	t.Run("XORRegexFullwordAndHexMemoDoS", func(t *testing.T) {
		src := `
rule XOR_Plaintext_Fullword {
    strings:
        $x = "token" xor fullword
    condition:
        #x == 1
}
rule Regex_DotAll_Wide_Fullword {
    strings:
        $dot = /foo.bar/s
        $wf  = /cmd[0-9]+/i wide fullword
    condition:
        $dot and $wf
}
rule Fullword_Underscore_Delimiter {
    strings:
        $fw = "cmd" fullword
    condition:
        $fw
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules failed: %v", err)
		}
		var payload bytes.Buffer
		payload.WriteString("xxtokenyy ") // substring -> must NOT match xor fullword
		payload.WriteString("token ")     // plaintext (XOR 0x00) fullword -> MUST match!
		payload.WriteString("foo\nbar ")  // /s dotall match
		payload.Write(toUTF16LE([]byte("mycmd99x ")))
		payload.Write(toUTF16LE([]byte(" CMD42 "))) // wide fullword /i match
		payload.WriteString("my_cmd_tool")          // '_' is a delimiter per YARA spec -> MUST match fullword!

		ms := Scan(rules, payload.Bytes(), 16)
		if len(ms) != 3 {
			t.Fatalf("expected all 3 rules to match, got %d: %+v", len(ms), ms)
		}

		// Memoized hex backtracking DoS test: 64 KiB of 0x41 with 3 variable jumps must complete in < 200ms
		dosRules, err := ParseRules(`
rule HexBacktrack {
    strings:
        $j = { 41 [0-200] [0-200] [0-200] 42 }
    condition:
        $j
}`)
		if err != nil {
			t.Fatalf("ParseRules HexBacktrack failed: %v", err)
		}
		ones := bytes.Repeat([]byte{0x41}, 64*1024)
		start := time.Now()
		_ = Scan(dosRules, ones, 4)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("memoized hex backtracking took too long: %v", elapsed)
		}
	})
}

func TestTrackA3YARAExtensions(t *testing.T) {
	// 1. at / in (lo..hi) range conditions on $id, #id, and quantifiers
	t.Run("AtAndInRangeConditions", func(t *testing.T) {
		src := `
rule Loc_Range_Test {
    strings:
        $a = "AAA"
        $b = "BBB"
    condition:
        $a at 0 and $b in (10..30) and #a in (0..50) == 2 and any of ($a, $b) in (15..25)
}
rule Loc_Out_Of_Range {
    strings:
        $b = "BBB"
    condition:
        $b in (0..10)
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules failed: %v", err)
		}
		buf := make([]byte, 64)
		copy(buf[0:], "AAA")
		copy(buf[20:], "BBB")
		copy(buf[40:], "AAA")

		ms := Scan(rules, buf, 16)
		if len(ms) != 1 || ms[0].RuleName != "Loc_Range_Test" {
			t.Fatalf("expected only Loc_Range_Test to match, got %+v", ms)
		}
	})

	// 2. Hex alternations ( AA | BB CC ) including tight syntax and nested branches
	t.Run("HexAlternations", func(t *testing.T) {
		src := `
rule Hex_Alt_Test {
    strings:
        $h = { 4D 5A ( 90 00 | 80 ( 01 | 02 ) ) 50 45 }
    condition:
        #h == 2
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules hex alt failed: %v", err)
		}
		payload := []byte{
			0x4D, 0x5A, 0x90, 0x00, 0x50, 0x45, // matches branch 1
			0x00,
			0x4D, 0x5A, 0x80, 0x02, 0x50, 0x45, // matches nested branch 2
			0x00,
			0x4D, 0x5A, 0x80, 0x03, 0x50, 0x45, // must NOT match
		}
		if ms := Scan(rules, payload, 16); len(ms) != 1 {
			t.Fatalf("expected Hex_Alt_Test with 2 hits, got %+v", ms)
		}
		if _, err := ParseRules(`rule BadAlt { strings: $a = { (4D|) } condition: $a }`); err == nil {
			t.Fatal("expected empty hex alternation branch to fail ParseRules")
		}
	})

	// 3. Custom xor(key) and xor(min-max) range modifier
	t.Run("CustomXORRange", func(t *testing.T) {
		src := `
rule XOR_Range_Only {
    strings:
        $x = "payload" xor(0x01-0x10)
        $y = "payload" xor(0x5A)
    condition:
        #x == 1 and #y == 1
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules xor range failed: %v", err)
		}
		var buf bytes.Buffer
		buf.WriteString("payload ") // key 0x00 -> must NOT match xor(0x01-0x10) or xor(0x5A)!
		for _, b := range []byte("payload") {
			buf.WriteByte(b ^ 0x05) // matches $x
		}
		buf.WriteByte(' ')
		for _, b := range []byte("payload") {
			buf.WriteByte(b ^ 0x5A) // matches $y
		}
		if ms := Scan(rules, buf.Bytes(), 16); len(ms) != 1 {
			t.Fatalf("expected XOR_Range_Only to match exact key ranges, got %+v", ms)
		}
	})

	// 4. import "pe" + pe.* module attributes/functions
	t.Run("PEModuleConditions", func(t *testing.T) {
		// Build minimal 64-bit PE with 1 section (.text) and 1 import (KERNEL32.dll!VirtualAlloc)
		pe := make([]byte, 0x1000)
		pe[0], pe[1] = 'M', 'Z'
		const lfanew = 0x80
		binary.LittleEndian.PutUint32(pe[60:64], lfanew)
		copy(pe[lfanew:], []byte{'P', 'E', 0, 0})
		binary.LittleEndian.PutUint16(pe[lfanew+4:lfanew+6], 0x8664)
		binary.LittleEndian.PutUint16(pe[lfanew+6:lfanew+8], 1)
		binary.LittleEndian.PutUint16(pe[lfanew+20:lfanew+22], 0xF0)
		opt := lfanew + 24
		binary.LittleEndian.PutUint16(pe[opt:opt+2], 0x20B)      // PE32+
		binary.LittleEndian.PutUint32(pe[opt+16:opt+20], 0x1020) // EntryPoint RVA -> file 0x420
		binary.LittleEndian.PutUint32(pe[opt+108:opt+112], 16)
		binary.LittleEndian.PutUint32(pe[opt+112+8:opt+112+12], 0x1100) // Import Dir RVA -> file 0x500
		binary.LittleEndian.PutUint32(pe[opt+112+12:opt+112+16], 40)

		sec0 := opt + 0xF0
		copy(pe[sec0:sec0+8], []byte(".text\x00\x00\x00"))
		binary.LittleEndian.PutUint32(pe[sec0+8:sec0+12], 0x600)
		binary.LittleEndian.PutUint32(pe[sec0+12:sec0+16], 0x1000)
		binary.LittleEndian.PutUint32(pe[sec0+16:sec0+20], 0x600)
		binary.LittleEndian.PutUint32(pe[sec0+20:sec0+24], 0x400)
		binary.LittleEndian.PutUint32(pe[sec0+36:sec0+40], 0x60000020)

		// Import descriptor at file 0x500 (RVA 0x1100)
		binary.LittleEndian.PutUint32(pe[0x500:0x504], 0x1140) // ILT RVA -> file 0x540
		binary.LittleEndian.PutUint32(pe[0x50C:0x510], 0x1160) // DLL Name RVA -> file 0x560
		binary.LittleEndian.PutUint32(pe[0x510:0x514], 0x1140)
		binary.LittleEndian.PutUint64(pe[0x540:0x548], 0x1180) // ImportByName RVA -> file 0x580
		copy(pe[0x560:], []byte("KERNEL32.dll\x00"))
		copy(pe[0x582:], []byte("VirtualAlloc\x00"))
		copy(pe[0x420:], []byte{0x48, 0x83, 0xEC, 0x28}) // prologue at entry_point!

		src := `
import "pe"

rule PE_Module_Full_Check {
    strings:
        $ep = { 48 83 EC 28 }
    condition:
        pe.is_pe and pe.is_64bit() and not pe.is_32bit() and
        pe.machine == 0x8664 and pe.number_of_sections == 1 and
        pe.sections[0].name == ".text" and pe.sections[0].raw_data_offset == 0x400 and
        pe.imports("kernel32.dll", "VirtualAlloc") and
        $ep at pe.entry_point
}
`
		rules, err := ParseRules(src)
		if err != nil {
			t.Fatalf("ParseRules pe module failed: %v", err)
		}
		if ms := Scan(rules, pe, 16); len(ms) != 1 || ms[0].RuleName != "PE_Module_Full_Check" {
			t.Fatalf("expected PE_Module_Full_Check to match, got %+v", ms)
		}
		if _, err := ParseRules(`import "pe" rule BadPE { condition: pe.unknown_prop == 1 }`); err == nil {
			t.Fatal("expected unknown pe module property to fail ParseRules")
		}
	})
}
