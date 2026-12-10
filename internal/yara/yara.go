package yara

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"hex_editor_agy/internal/templates"
)

// StringKind classifies a YARA string pattern.
type StringKind int

const (
	KindText StringKind = iota
	KindHex
	KindRegex
)

// HexToken represents a single element in a YARA hex pattern ({ 4D 5A ?? [2-4] (90|CC) 50 45 }).
type HexToken struct {
	IsJump  bool
	JumpMin int
	JumpMax int
	Value   byte
	Mask    byte // 0xFF = exact, 0x00 = ??, 0xF0 = X?, 0x0F = ?X
	IsAlt   bool
	Alts    [][]HexToken
}

// StringDef defines a single $identifier pattern inside a YARA rule.
type StringDef struct {
	ID       string // e.g., "$mz"
	Kind     StringKind
	RawText  string
	Pattern  []byte
	HexSeq   []HexToken
	Regex    *regexp.Regexp
	NoCase   bool
	Wide     bool
	ASCII    bool
	FullWord bool
	XOR      bool
	XORMin   byte
	XORMax   byte
}

// Rule represents a parsed YARA rule.
type Rule struct {
	Name      string
	Tags      []string
	Meta      map[string]string
	Strings   []StringDef
	Condition string
}

// StringHit records a single matched occurrence of a YARA string inside a binary buffer.
type StringHit struct {
	StringID string
	Offset   int
	Length   int
	Preview  string
}

// RuleMatch records a matched YARA rule and all its string hits.
type RuleMatch struct {
	RuleName    string
	Description string
	Tags        []string
	Hits        []StringHit
}

// DefaultSampleRules returns built-in YARA rules useful for quick binary triage and testing.
func DefaultSampleRules() string {
	return `rule AGY_Firmware_Header : firmware {
    meta:
        description = "AGY-HEX 내장 데모 펌웨어 헤더 및 시그니처 탐지"
    strings:
        $magic = { 41 47 59 01 }
        $rev   = "REV4" ascii
        $aes   = "AES-256" nocase
    condition:
        $magic and any of ($rev, $aes)
}

rule PE_Executable_Header : executable windows {
    meta:
        description = "Windows PE (MZ + PE00) 실행 파일 탐지"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        @mz[1] == 0 and $pe
}

rule ELF_Executable_Header : executable linux {
    meta:
        description = "Linux ELF 바이너리 헤더 탐지"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        @elf[1] == 0
}

rule Embedded_URL_Or_Telemetry : network {
    meta:
        description = "바이너리 내부 HTTP/HTTPS URL 문자열 탐지"
    strings:
        $url = /https?:\/\/[a-zA-Z0-9._\/-]+/i
    condition:
        any of them
}
`
}

// ParseRules parses one or more YARA rules from source text.
func ParseRules(src string) ([]Rule, error) {
	cleaned := stripComments(src)
	var rules []Rule

	pos := 0
	n := len(cleaned)
	for pos < n {
		pos = skipWS(cleaned, pos)
		if pos >= n {
			break
		}
		// Allow top-level YARA module imports such as: import "pe"
		if strings.HasPrefix(cleaned[pos:], "import") && (pos+6 < n && isIdentBreak(cleaned[pos+6])) {
			pos = skipWS(cleaned, pos+6)
			if pos >= n || cleaned[pos] != '"' {
				return nil, fmt.Errorf("YARA import 문법 오류: 모듈 문자열이 필요합니다 (위치 %d)", pos)
			}
			endQ := findClosingQuote(cleaned, pos)
			if endQ < 0 {
				return nil, fmt.Errorf("YARA import 문자열 따옴표가 닫히지 않았습니다 (위치 %d)", pos)
			}
			pos = endQ + 1
			continue
		}
		if !strings.HasPrefix(cleaned[pos:], "rule") || (pos+4 < n && !isIdentBreak(cleaned[pos+4])) {
			return nil, fmt.Errorf("YARA 문법 오류: 'rule' 키워드가 필요합니다 (위치 %d)", pos)
		}
		pos += 4
		pos = skipWS(cleaned, pos)

		nameStart := pos
		for pos < n && isIdentChar(cleaned[pos]) {
			pos++
		}
		if pos == nameStart {
			return nil, fmt.Errorf("YARA 룰 이름이 비어 있습니다 (위치 %d)", pos)
		}
		ruleName := cleaned[nameStart:pos]

		var tags []string
		pos = skipWS(cleaned, pos)
		if pos < n && cleaned[pos] == ':' {
			pos++
			for pos < n {
				pos = skipWS(cleaned, pos)
				if pos >= n || cleaned[pos] == '{' {
					break
				}
				tStart := pos
				for pos < n && isIdentChar(cleaned[pos]) {
					pos++
				}
				if pos > tStart {
					tags = append(tags, cleaned[tStart:pos])
				} else {
					break
				}
			}
		}

		pos = skipWS(cleaned, pos)
		if pos >= n || cleaned[pos] != '{' {
			return nil, fmt.Errorf("룰 '%s': '{' 블록 시작이 누락되었습니다", ruleName)
		}
		bodyStart := pos + 1
		bodyEnd, err := findMatchingBrace(cleaned, pos)
		if err != nil {
			return nil, fmt.Errorf("룰 '%s': %w", ruleName, err)
		}
		body := cleaned[bodyStart:bodyEnd]
		pos = bodyEnd + 1

		r, err := parseRuleBody(ruleName, tags, body)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}

	if len(rules) == 0 {
		return nil, errors.New("파싱된 YARA 룰이 없습니다")
	}
	return rules, nil
}

type ruleSectionSpan struct {
	name      string
	headStart int
	bodyStart int
}

func findRuleSections(body string) []ruleSectionSpan {
	var out []ruleSectionSpan
	n := len(body)
	i := 0
	for i < n {
		c := body[i]
		if c == '"' {
			end := findClosingQuote(body, i)
			if end < 0 {
				break
			}
			i = end + 1
			continue
		}
		if c == '{' {
			end, err := findMatchingBrace(body, i)
			if err != nil {
				break
			}
			i = end + 1
			continue
		}
		if c == '/' && prevNonSpaceByte(body, i) == '=' {
			end := findClosingRegex(body, i)
			if end < 0 {
				break
			}
			i = end + 1
			continue
		}
		if isIdentChar(c) {
			start := i
			for i < n && isIdentChar(body[i]) {
				i++
			}
			word := body[start:i]
			if word == "meta" || word == "strings" || word == "condition" {
				// Ensure not preceded by '$', '@', '#', or '='
				prev := prevNonSpaceByte(body, start)
				if prev != '$' && prev != '@' && prev != '#' && prev != '=' {
					k := skipWS(body, i)
					if k < n && body[k] == ':' {
						out = append(out, ruleSectionSpan{
							name:      word,
							headStart: start,
							bodyStart: k + 1,
						})
						i = k + 1
						continue
					}
				}
			}
			continue
		}
		i++
	}
	return out
}

func parseRuleBody(name string, tags []string, body string) (Rule, error) {
	r := Rule{
		Name: name,
		Tags: tags,
		Meta: make(map[string]string),
	}

	// Split sections: meta:, strings:, condition: (supports both multi-line and single-line rules)
	locs := findRuleSections(body)
	if len(locs) == 0 {
		return r, fmt.Errorf("룰 '%s': condition 섹션이 누락되었습니다", name)
	}

	for i, loc := range locs {
		secName := loc.name
		contentStart := loc.bodyStart
		contentEnd := len(body)
		if i+1 < len(locs) {
			contentEnd = locs[i+1].headStart
		}
		secBody := strings.TrimSpace(body[contentStart:contentEnd])

		switch secName {
		case "meta":
			parseMetaSection(secBody, r.Meta)
		case "strings":
			defs, err := parseStringsSection(secBody)
			if err != nil {
				return r, fmt.Errorf("룰 '%s' strings 오류: %w", name, err)
			}
			r.Strings = defs
		case "condition":
			r.Condition = strings.TrimSpace(secBody)
		}
	}

	if r.Condition == "" {
		return r, fmt.Errorf("룰 '%s': condition 식이 비어 있습니다", name)
	}
	// Pre-validate condition syntax during ParseRules so typos fail loudly instead of silently returning 0 matches.
	if _, err := evalConditionReader(r.Condition, r.Strings, nil, nil, 0); err != nil {
		return r, fmt.Errorf("룰 '%s' condition 문법 오류: %w", name, err)
	}
	return r, nil
}

func parseMetaSection(sec string, meta map[string]string) {
	for _, line := range strings.Split(sec, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		v = strings.Trim(v, `"`)
		meta[k] = v
	}
}

func parseStringsSection(sec string) ([]StringDef, error) {
	var defs []StringDef
	pos := 0
	n := len(sec)

	for pos < n {
		pos = skipWS(sec, pos)
		if pos >= n {
			break
		}
		if sec[pos] != '$' {
			return nil, fmt.Errorf("문자열 식별자 '$'가 필요합니다 (위치 %d)", pos)
		}
		idStart := pos
		pos++
		for pos < n && isIdentChar(sec[pos]) {
			pos++
		}
		id := sec[idStart:pos]
		if len(id) < 2 {
			return nil, fmt.Errorf("문자열 식별자가 비어 있습니다 (위치 %d)", idStart)
		}

		pos = skipWS(sec, pos)
		if pos >= n || sec[pos] != '=' {
			return nil, fmt.Errorf("문자열 '%s' 뒤에 '='가 필요합니다", id)
		}
		pos++
		pos = skipWS(sec, pos)
		if pos >= n {
			return nil, fmt.Errorf("문자열 '%s' 값이 비어 있습니다", id)
		}

		def := StringDef{ID: id}
		switch sec[pos] {
		case '"':
			endIdx := findClosingQuote(sec, pos)
			if endIdx < 0 {
				return nil, fmt.Errorf("문자열 '%s' 따옴표가 닫히지 않았습니다", id)
			}
			literal := sec[pos+1 : endIdx]
			decoded, err := unescapeYARAString(literal)
			if err != nil {
				return nil, fmt.Errorf("문자열 '%s' 이스케이프 오류: %w", id, err)
			}
			def.Kind = KindText
			def.RawText = literal
			def.Pattern = decoded
			pos = endIdx + 1

			explicitASCII := false
			for {
				nextPos := skipWS(sec, pos)
				if nextPos >= n || sec[nextPos] == '$' {
					pos = nextPos
					break
				}
				wStart := nextPos
				wEnd := wStart
				for wEnd < n && isIdentChar(sec[wEnd]) {
					wEnd++
				}
				if wEnd == wStart {
					return nil, fmt.Errorf("문자열 '%s' 뒤에 알 수 없는 토큰 %q", id, sec[wStart:wStart+1])
				}
				mod := strings.ToLower(sec[wStart:wEnd])
				switch mod {
				case "nocase":
					def.NoCase = true
				case "wide":
					def.Wide = true
				case "ascii":
					def.ASCII = true
					explicitASCII = true
				case "fullword":
					def.FullWord = true
				case "xor":
					def.XOR = true
					def.XORMin = 0x00
					def.XORMax = 0xFF
					pos = wEnd
					// Optional custom XOR key or range: xor(0x5A) or xor(0x01-0xFF)
					if pOpen := skipWS(sec, pos); pOpen < n && sec[pOpen] == '(' {
						pClose := strings.IndexByte(sec[pOpen:], ')')
						if pClose < 0 {
							return nil, fmt.Errorf("문자열 '%s' xor(...) 닫는 괄호 ')'가 누락되었습니다", id)
						}
						lo, hi, xerr := parseXORRange(sec[pOpen+1 : pOpen+pClose])
						if xerr != nil {
							return nil, fmt.Errorf("문자열 '%s' xor 범위 오류: %w", id, xerr)
						}
						def.XORMin = lo
						def.XORMax = hi
						pos = pOpen + pClose + 1
					}
					continue
				case "private":
					// recognized modifier (no-op for matching)
				default:
					return nil, fmt.Errorf("문자열 '%s'에 지원하지 않는 수식어: %q", id, sec[wStart:wEnd])
				}
				pos = wEnd
			}
			if !def.Wide && !explicitASCII && !def.XOR {
				def.ASCII = true
			}

		case '{':
			endRel := strings.IndexByte(sec[pos:], '}')
			if endRel < 0 {
				return nil, fmt.Errorf("Hex 패턴 '%s' '}'가 닫히지 않았습니다", id)
			}
			endIdx := pos + endRel
			tokens, err := parseHexPattern(sec[pos+1 : endIdx])
			if err != nil {
				return nil, fmt.Errorf("Hex 패턴 '%s' 오류: %w", id, err)
			}
			def.Kind = KindHex
			def.RawText = sec[pos : endIdx+1]
			def.HexSeq = tokens
			pos = endIdx + 1

			// Allow optional trailing modifier like "private"
			for {
				nextPos := skipWS(sec, pos)
				if nextPos >= n || sec[nextPos] == '$' {
					pos = nextPos
					break
				}
				wStart := nextPos
				wEnd := wStart
				for wEnd < n && isIdentChar(sec[wEnd]) {
					wEnd++
				}
				if wEnd == wStart {
					return nil, fmt.Errorf("Hex 패턴 '%s' 뒤에 알 수 없는 토큰 %q", id, sec[wStart:wStart+1])
				}
				if strings.ToLower(sec[wStart:wEnd]) != "private" {
					return nil, fmt.Errorf("Hex 패턴 '%s'에 지원하지 않는 수식어: %q", id, sec[wStart:wEnd])
				}
				pos = wEnd
			}

		case '/':
			endIdx := findClosingRegex(sec, pos)
			if endIdx < 0 {
				return nil, fmt.Errorf("정규식 '%s' '/'가 닫히지 않았습니다", id)
			}
			expr := sec[pos+1 : endIdx]
			def.RawText = sec[pos : endIdx+1]
			pos = endIdx + 1

			dotAll := false
			// Parse inline regex flags directly attached to closing '/' (e.g., /expr/is)
			for pos < n && isIdentChar(sec[pos]) {
				switch sec[pos] {
				case 'i':
					def.NoCase = true
				case 's':
					dotAll = true
				default:
					return nil, fmt.Errorf("정규식 '%s'에 지원하지 않는 플래그: %q", id, string(sec[pos]))
				}
				pos++
			}

			explicitASCII := false
			for {
				nextPos := skipWS(sec, pos)
				if nextPos >= n || sec[nextPos] == '$' {
					pos = nextPos
					break
				}
				wStart := nextPos
				wEnd := wStart
				for wEnd < n && isIdentChar(sec[wEnd]) {
					wEnd++
				}
				if wEnd == wStart {
					return nil, fmt.Errorf("정규식 '%s' 뒤에 알 수 없는 토큰 %q", id, sec[wStart:wStart+1])
				}
				mod := strings.ToLower(sec[wStart:wEnd])
				switch mod {
				case "nocase":
					def.NoCase = true
				case "wide":
					def.Wide = true
				case "ascii":
					def.ASCII = true
					explicitASCII = true
				case "fullword":
					def.FullWord = true
				case "private":
					// recognized modifier
				default:
					return nil, fmt.Errorf("정규식 '%s'에 지원하지 않는 수식어: %q", id, sec[wStart:wEnd])
				}
				pos = wEnd
			}
			if !def.Wide && !explicitASCII {
				def.ASCII = true
			}

			flags := ""
			if def.NoCase && dotAll {
				flags = "(?is)"
			} else if def.NoCase {
				flags = "(?i)"
			} else if dotAll {
				flags = "(?s)"
			}
			re, err := regexp.Compile(flags + expr)
			if err != nil {
				return nil, fmt.Errorf("정규식 '%s' 컴파일 실패: %w", id, err)
			}
			def.Kind = KindRegex
			def.Regex = re

		default:
			return nil, fmt.Errorf("지원하지 않는 문자열 형식: %q", sec[pos:min(pos+24, n)])
		}

		defs = append(defs, def)
	}
	return defs, nil
}

func parseXORRange(inner string) (byte, byte, error) {
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return 0, 0, errors.New("빈 xor 범위")
	}
	if dash := strings.IndexByte(inner, '-'); dash >= 0 {
		lo, err1 := strconv.ParseInt(strings.TrimSpace(inner[:dash]), 0, 64)
		hi, err2 := strconv.ParseInt(strings.TrimSpace(inner[dash+1:]), 0, 64)
		if err1 != nil || err2 != nil || lo < 0 || hi > 255 || lo > hi {
			return 0, 0, fmt.Errorf("유효하지 않은 xor 범위 %q (0x00-0xFF)", inner)
		}
		return byte(lo), byte(hi), nil
	}
	v, err := strconv.ParseInt(inner, 0, 64)
	if err != nil || v < 0 || v > 255 {
		return 0, 0, fmt.Errorf("유효하지 않은 xor 키 %q (0x00..0xFF)", inner)
	}
	return byte(v), byte(v), nil
}

func tokenizeHexPattern(inner string) ([]string, error) {
	var toks []string
	i := 0
	n := len(inner)
	for i < n {
		if unicode.IsSpace(rune(inner[i])) {
			i++
			continue
		}
		switch inner[i] {
		case '(', ')', '|':
			toks = append(toks, string(inner[i]))
			i++
		case '[':
			end := strings.IndexByte(inner[i:], ']')
			if end < 0 {
				return nil, errors.New("Hex 점프 ']'가 닫히지 않았습니다")
			}
			toks = append(toks, inner[i:i+end+1])
			i += end + 1
		default:
			start := i
			for i < n && !unicode.IsSpace(rune(inner[i])) && inner[i] != '(' && inner[i] != ')' && inner[i] != '|' && inner[i] != '[' {
				i++
			}
			toks = append(toks, inner[start:i])
		}
	}
	return toks, nil
}

func parseHexPattern(inner string) ([]HexToken, error) {
	rawToks, err := tokenizeHexPattern(inner)
	if err != nil {
		return nil, err
	}
	if len(rawToks) == 0 {
		return nil, errors.New("빈 Hex 패턴")
	}
	pos := 0
	seq, err := parseHexSeq(rawToks, &pos, 0, false)
	if err != nil {
		return nil, err
	}
	if pos < len(rawToks) {
		return nil, fmt.Errorf("예기치 않은 Hex 토큰: %q", rawToks[pos])
	}
	if len(seq) == 0 {
		return nil, errors.New("빈 Hex 패턴")
	}
	return seq, nil
}

func parseHexSeq(rawToks []string, pos *int, depth int, inGroup bool) ([]HexToken, error) {
	if depth > 8 {
		return nil, errors.New("Hex 선택지 중첩 한도(8단계)를 초과했습니다")
	}
	var tokens []HexToken
	for *pos < len(rawToks) {
		f := rawToks[*pos]
		if inGroup && (f == ")" || f == "|") {
			break
		}
		if f == ")" || f == "|" {
			return nil, fmt.Errorf("괄호 외부의 잘못된 Hex 토큰: %q", f)
		}
		if f == "(" {
			*pos++
			var alts [][]HexToken
			for {
				branch, err := parseHexSeq(rawToks, pos, depth+1, true)
				if err != nil {
					return nil, err
				}
				if len(branch) == 0 {
					return nil, errors.New("Hex 선택지 '(...)' 내부에 빈 분기가 있습니다")
				}
				alts = append(alts, branch)
				if *pos >= len(rawToks) {
					return nil, errors.New("Hex 선택지 닫는 괄호 ')'가 누락되었습니다")
				}
				if rawToks[*pos] == "|" {
					*pos++
					continue
				}
				if rawToks[*pos] == ")" {
					*pos++
					break
				}
			}
			if len(alts) == 1 {
				tokens = append(tokens, alts[0]...)
			} else {
				tokens = append(tokens, HexToken{IsAlt: true, Alts: alts})
			}
			continue
		}
		*pos++
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			rng := f[1 : len(f)-1]
			if dash := strings.IndexByte(rng, '-'); dash >= 0 {
				lo, err1 := strconv.Atoi(strings.TrimSpace(rng[:dash]))
				hi, err2 := strconv.Atoi(strings.TrimSpace(rng[dash+1:]))
				if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > 4096 {
					return nil, fmt.Errorf("유효하지 않은 점프 범위: %s", f)
				}
				tokens = append(tokens, HexToken{IsJump: true, JumpMin: lo, JumpMax: hi})
			} else {
				v, err := strconv.Atoi(strings.TrimSpace(rng))
				if err != nil || v < 0 || v > 4096 {
					return nil, fmt.Errorf("유효하지 않은 점프 길이: %s", f)
				}
				tokens = append(tokens, HexToken{IsJump: true, JumpMin: v, JumpMax: v})
			}
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("유효하지 않은 Hex 토큰: %q", f)
		}
		var val, mask byte
		if f[0] != '?' {
			hi, ok := hexNibble(f[0])
			if !ok {
				return nil, fmt.Errorf("유효하지 않은 Hex 문자: %q", f)
			}
			val |= hi << 4
			mask |= 0xF0
		}
		if f[1] != '?' {
			lo, ok := hexNibble(f[1])
			if !ok {
				return nil, fmt.Errorf("유효하지 않은 Hex 문자: %q", f)
			}
			val |= lo
			mask |= 0x0F
		}
		tokens = append(tokens, HexToken{Value: val, Mask: mask})
	}
	return tokens, nil
}

func hexSeqMaxLen(seq []HexToken) int {
	total := 0
	for _, t := range seq {
		if t.IsJump {
			total += t.JumpMax
		} else if t.IsAlt {
			best := 0
			for _, alt := range t.Alts {
				if l := hexSeqMaxLen(alt); l > best {
					best = l
				}
			}
			total += best
		} else {
			total++
		}
	}
	return total
}

// Scan evaluates all parsed YARA rules against data and returns matching rules with hit offsets.
func Scan(rules []Rule, data []byte, maxHitsPerString int) []RuleMatch {
	return ScanReader(rules, bytes.NewReader(data), int64(len(data)), maxHitsPerString)
}

func calcRequiredOverlap(rules []Rule) int {
	const (
		minOverlap = 8192
		maxOverlap = 256 * 1024
	)
	overlap := minOverlap
	for _, rule := range rules {
		for _, sd := range rule.Strings {
			need := 0
			switch sd.Kind {
			case KindText:
				need = len(sd.Pattern)
				if sd.Wide {
					need *= 2
				}
			case KindHex:
				need = hexSeqMaxLen(sd.HexSeq)
			}
			if need > overlap {
				overlap = need
			}
		}
	}
	if overlap > maxOverlap {
		overlap = maxOverlap
	}
	return overlap
}

// ScanReader evaluates all parsed YARA rules over r (of total length size) in 1 MiB sliding windows
// with dynamic overlap so multi-megabyte mmap/PieceTable files are scanned without full-file allocation.
func ScanReader(rules []Rule, r io.ReaderAt, size int64, maxHitsPerString int) []RuleMatch {
	if len(rules) == 0 || r == nil || size < 0 {
		return nil
	}
	if maxHitsPerString <= 0 {
		maxHitsPerString = 64
	}
	const (
		chunkSize    = 1024 * 1024
		maxScanLimit = 256 * 1024 * 1024
	)
	overlap := calcRequiredOverlap(rules)
	scanSize := size
	if scanSize > maxScanLimit {
		scanSize = maxScanLimit
	}

	hitsPerRule := make([]map[string][]StringHit, len(rules))
	seenPerRule := make([]map[string]map[int]bool, len(rules))
	regexCoveredEnd := make([]map[string]int64, len(rules))
	hasStrings := false
	for ri, rule := range rules {
		hitsPerRule[ri] = make(map[string][]StringHit, len(rule.Strings))
		seenPerRule[ri] = make(map[string]map[int]bool, len(rule.Strings))
		regexCoveredEnd[ri] = make(map[string]int64, len(rule.Strings))
		for _, sd := range rule.Strings {
			seenPerRule[ri][sd.ID] = make(map[int]bool)
			hasStrings = true
		}
	}

	if hasStrings && scanSize > 0 {
		allocLen := int64(chunkSize + overlap)
		if scanSize < allocLen {
			allocLen = scanSize
		}
		buf := make([]byte, allocLen)
		var prevTail [2]byte

		for base := int64(0); base < scanSize; base += chunkSize {
			toRead := int64(chunkSize + overlap)
			if base+toRead > scanSize {
				toRead = scanSize - base
			}
			n, _ := r.ReadAt(buf[:toRead], base)
			if n <= 0 {
				break
			}
			var tail []byte
			if base >= 2 {
				if tn, _ := r.ReadAt(prevTail[:], base-2); tn == 2 {
					tail = prevTail[:]
				}
			} else if base == 1 {
				if tn, _ := r.ReadAt(prevTail[:1], 0); tn == 1 {
					tail = prevTail[:1]
				}
			}
			window := buf[:n]
			isLastChunk := base+int64(n) >= scanSize
			for ri, rule := range rules {
				for _, sd := range rule.Strings {
					remQuota := maxHitsPerString - len(hitsPerRule[ri][sd.ID])
					if remQuota <= 0 {
						continue
					}
					minStart := 0
					if sd.Kind == KindRegex {
						if cov := regexCoveredEnd[ri][sd.ID]; cov > base {
							delta := cov - base
							if delta >= int64(n) {
								continue
							}
							minStart = int(delta)
						}
					}
					subHits := matchStringDefWindow(sd, window, tail, base, minStart, isLastChunk, remQuota)
					for _, h := range subHits {
						if !isLastChunk && h.Offset >= chunkSize {
							continue
						}
						gOff := int(base) + h.Offset
						if seenPerRule[ri][sd.ID][gOff] {
							continue
						}
						seenPerRule[ri][sd.ID][gOff] = true
						h.Offset = gOff
						hitsPerRule[ri][sd.ID] = append(hitsPerRule[ri][sd.ID], h)
						if sd.Kind == KindRegex {
							if gEnd := int64(gOff) + int64(h.Length); gEnd > regexCoveredEnd[ri][sd.ID] {
								regexCoveredEnd[ri][sd.ID] = gEnd
							}
						}
						if len(hitsPerRule[ri][sd.ID]) >= maxHitsPerString {
							break
						}
					}
				}
			}
		}
	}

	peCache := &peModuleCache{reader: r, size: size}
	var results []RuleMatch
	for ri, rule := range rules {
		hitsByID := hitsPerRule[ri]
		var allHits []StringHit
		for _, sd := range rule.Strings {
			// Ensure per-string hits are strictly sorted by offset so @id[1], @id[2], ... are exact
			// even when multiple modifiers (e.g., ascii + wide) produced hits in separate passes.
			sh := hitsByID[sd.ID]
			if len(sh) > 1 {
				sort.Slice(sh, func(a, b int) bool {
					return sh[a].Offset < sh[b].Offset
				})
				hitsByID[sd.ID] = sh
			}
			allHits = append(allHits, sh...)
		}
		sort.Slice(allHits, func(a, b int) bool {
			return allHits[a].Offset < allHits[b].Offset
		})
		matched, err := evalConditionReaderWithPE(rule.Condition, rule.Strings, hitsByID, r, size, peCache)
		if err == nil && matched {
			results = append(results, RuleMatch{
				RuleName:    rule.Name,
				Description: rule.Meta["description"],
				Tags:        rule.Tags,
				Hits:        allHits,
			})
		}
	}
	return results
}

func matchStringDefWindow(s StringDef, data []byte, prevTail []byte, base int64, regexMinStart int, isLastChunk bool, maxHits int) []StringHit {
	var hits []StringHit
	switch s.Kind {
	case KindText:
		if s.XOR {
			xMin, xMax := s.XORMin, s.XORMax
			if xMin == 0 && xMax == 0 && !s.NoCase {
				// Preserve backward compatibility for manually constructed StringDef{XOR: true}
				xMax = 0xFF
			}
			if s.ASCII || !s.Wide {
				hits = append(hits, findXORBytesEx(s.ID, data, prevTail, s.Pattern, s.FullWord, false, xMin, xMax, maxHits)...)
			}
			if s.Wide {
				widePat := toUTF16LE(s.Pattern)
				hits = append(hits, findXORBytesEx(s.ID, data, prevTail, widePat, s.FullWord, true, xMin, xMax, maxHits)...)
			}
			if s.NoCase {
				if s.ASCII || !s.Wide {
					hits = append(hits, findTextBytesEx(s.ID, data, prevTail, s.Pattern, true, s.FullWord, false, maxHits)...)
				}
				if s.Wide {
					widePat := toUTF16LE(s.Pattern)
					hits = append(hits, findTextBytesEx(s.ID, data, prevTail, widePat, true, s.FullWord, true, maxHits)...)
				}
			}
		} else {
			if s.ASCII {
				hits = append(hits, findTextBytesEx(s.ID, data, prevTail, s.Pattern, s.NoCase, s.FullWord, false, maxHits)...)
			}
			if s.Wide {
				widePat := toUTF16LE(s.Pattern)
				hits = append(hits, findTextBytesEx(s.ID, data, prevTail, widePat, s.NoCase, s.FullWord, true, maxHits)...)
			}
		}
		if len(hits) > 1 {
			sort.Slice(hits, func(a, b int) bool {
				return hits[a].Offset < hits[b].Offset
			})
			dedup := hits[:0]
			for _, h := range hits {
				if len(dedup) > 0 && dedup[len(dedup)-1].Offset == h.Offset {
					continue
				}
				dedup = append(dedup, h)
				if len(dedup) >= maxHits {
					break
				}
			}
			hits = dedup
		}
	case KindHex:
		hits = findHexSequence(s.ID, data, s.HexSeq, maxHits)
	case KindRegex:
		if s.Regex != nil {
			if s.ASCII || !s.Wide {
				hits = append(hits, findRegexASCII(s, data, prevTail, base, regexMinStart, isLastChunk, maxHits)...)
			}
			if s.Wide {
				hits = append(hits, findRegexWide(s, data, prevTail, base, regexMinStart, isLastChunk, maxHits)...)
			}
			if len(hits) > 1 {
				sort.Slice(hits, func(a, b int) bool {
					return hits[a].Offset < hits[b].Offset
				})
				dedup := hits[:0]
				for _, h := range hits {
					if len(dedup) > 0 && dedup[len(dedup)-1].Offset == h.Offset {
						continue
					}
					dedup = append(dedup, h)
					if len(dedup) >= maxHits {
						break
					}
				}
				hits = dedup
			}
		}
	}
	return hits
}

func regexHasEndAnchor(raw string) bool {
	// raw is "/expr/"
	expr := raw
	if len(expr) >= 2 && expr[0] == '/' && expr[len(expr)-1] == '/' {
		expr = expr[1 : len(expr)-1]
	}
	for i := 0; i < len(expr); i++ {
		if expr[i] == '\\' && i+1 < len(expr) {
			if expr[i+1] == 'z' || expr[i+1] == 'Z' {
				return true
			}
			i++
			continue
		}
		if expr[i] == '$' {
			return true
		}
	}
	return false
}

func verifyRegexStartAnchor(re *regexp.Regexp, prevByte byte, matchBytes []byte) bool {
	// Verify that a match at chunk boundary offset 0 is still valid when preceded by the real prevByte
	// (eliminates false '^' / '\A' / '\b' matches at chunk starts while preserving '(?m)^' after '\n').
	probe := make([]byte, 1+len(matchBytes))
	probe[0] = prevByte
	copy(probe[1:], matchBytes)
	loc := re.FindIndex(probe)
	if loc == nil {
		return false
	}
	if loc[0] >= 1 {
		return true
	}
	// loc[0] == 0 means the regex matched starting at prevByte; test with a 2-byte prefix so '^' cannot fire at index 1.
	probe2 := make([]byte, 2+len(matchBytes))
	probe2[0] = 0x01
	if prevByte == 0x01 {
		probe2[0] = 0x02
	}
	probe2[1] = prevByte
	copy(probe2[2:], matchBytes)
	loc2 := re.FindIndex(probe2)
	return loc2 != nil && loc2[0] >= 1
}

func findRegexASCII(s StringDef, data, prevTail []byte, base int64, minStart int, isLastChunk bool, maxHits int) []StringHit {
	if minStart < 0 {
		minStart = 0
	}
	if minStart >= len(data) || maxHits <= 0 {
		return nil
	}
	sub := data[minStart:]
	hasEndAnchor := !isLastChunk && regexHasEndAnchor(s.RawText)
	var hits []StringHit
	pos := 0
	for pos < len(sub) && len(hits) < maxHits {
		loc := s.Regex.FindIndex(sub[pos:])
		if loc == nil {
			break
		}
		mStart := pos + loc[0]
		mEnd := pos + loc[1]
		absOff := minStart + mStart
		mLen := mEnd - mStart

		valid := true
		// Reject false start-of-text / word-boundary anchors at non-zero global offset
		if mStart == 0 && (base+int64(minStart)) > 0 {
			var prevByte byte
			if minStart > 0 {
				prevByte = data[minStart-1]
			} else if len(prevTail) > 0 {
				prevByte = prevTail[len(prevTail)-1]
			}
			if !verifyRegexStartAnchor(s.Regex, prevByte, sub[mStart:mEnd]) {
				valid = false
			}
		}
		// Reject false end-of-text anchor matches at artificial non-last chunk boundary
		if valid && hasEndAnchor && mEnd == len(sub) {
			valid = false
		}
		if valid && s.FullWord && !isFullWordAtEx(data, prevTail, absOff, mLen) {
			valid = false
		}
		if valid {
			hits = append(hits, StringHit{
				StringID: s.ID,
				Offset:   absOff,
				Length:   mLen,
				Preview:  formatPreview(data[absOff : absOff+mLen]),
			})
		}
		if mEnd > pos {
			pos = mEnd
		} else {
			pos++
		}
	}
	return hits
}

func findRegexWide(s StringDef, data, prevTail []byte, base int64, minStart int, isLastChunk bool, maxHits int) []StringHit {
	if minStart < 0 {
		minStart = 0
	}
	if len(data)-minStart < 2 || maxHits <= 0 {
		return nil
	}
	hasEndAnchor := !isLastChunk && regexHasEndAnchor(s.RawText)
	var hits []StringHit
	var narrow []byte

	// Scan both even and odd 2-byte UTF-16LE alignments for ASCII runs (c, 0x00).
	for align := 0; align < 2 && len(hits) < maxHits; align++ {
		i := minStart
		if (i & 1) != align {
			i++
		}
		for i+1 < len(data) && len(hits) < maxHits {
			if data[i] == 0x00 || data[i+1] != 0x00 {
				i += 2
				continue
			}
			runStart := i
			narrow = narrow[:0]
			for i+1 < len(data) && data[i] != 0x00 && data[i+1] == 0x00 {
				narrow = append(narrow, data[i])
				i += 2
			}
			if len(narrow) == 0 {
				continue
			}
			pos := 0
			for pos < len(narrow) && len(hits) < maxHits {
				loc := s.Regex.FindIndex(narrow[pos:])
				if loc == nil {
					break
				}
				mStart := pos + loc[0]
				mEnd := pos + loc[1]
				off := runStart + mStart*2
				mLen := (mEnd - mStart) * 2

				valid := true
				if mStart == 0 && (base+int64(off)) > 0 {
					var prevByte byte
					if off >= 2 && data[off-1] == 0x00 {
						prevByte = data[off-2]
					} else if off == 1 && len(prevTail) >= 1 && data[0] == 0x00 {
						prevByte = prevTail[len(prevTail)-1]
					} else if off == 0 && len(prevTail) >= 2 && prevTail[len(prevTail)-1] == 0x00 {
						prevByte = prevTail[len(prevTail)-2]
					}
					if !verifyRegexStartAnchor(s.Regex, prevByte, narrow[mStart:mEnd]) {
						valid = false
					}
				}
				if valid && hasEndAnchor && off+mLen == len(data) {
					valid = false
				}
				if valid && s.FullWord && !isFullWordWideAt(data, prevTail, off, mLen) {
					valid = false
				}
				if valid {
					hits = append(hits, StringHit{
						StringID: s.ID,
						Offset:   off,
						Length:   mLen,
						Preview:  formatPreview(narrow[mStart:mEnd]),
					})
				}
				if mEnd > pos {
					pos = mEnd
				} else {
					pos++
				}
			}
		}
	}
	return hits
}

func findXORBytesEx(id string, data, prevTail, pat []byte, fullWord, isWide bool, minKey, maxKey byte, maxHits int) []StringHit {
	if len(pat) < 2 || len(data) < len(pat) || maxHits <= 0 || minKey > maxKey {
		return nil
	}
	checkFW := func(off int) bool {
		if !fullWord {
			return true
		}
		if isWide {
			return isFullWordWideAt(data, prevTail, off, len(pat))
		}
		return isFullWordAtEx(data, prevTail, off, len(pat))
	}
	var hits []StringHit
	diff01 := pat[0] ^ pat[1]
	limit := len(data) - len(pat)
	for i := 0; i <= limit && len(hits) < maxHits; i++ {
		if (data[i] ^ data[i+1]) != diff01 {
			continue
		}
		key := data[i] ^ pat[0]
		if key < minKey || key > maxKey {
			continue
		}
		matched := true
		for j := 2; j < len(pat); j++ {
			if (data[i+j] ^ pat[j]) != key {
				matched = false
				break
			}
		}
		if matched && checkFW(i) {
			preview := formatPreview(data[i : i+len(pat)])
			if key != 0 {
				preview = fmt.Sprintf("[XOR 0x%02X] %s", key, formatPreview(pat))
			}
			hits = append(hits, StringHit{
				StringID: id,
				Offset:   i,
				Length:   len(pat),
				Preview:  preview,
			})
		}
	}
	return hits
}

func findTextBytesEx(id string, data, prevTail, pat []byte, noCase, fullWord, isWide bool, maxHits int) []StringHit {
	if len(pat) == 0 || len(data) < len(pat) || maxHits <= 0 {
		return nil
	}
	checkFW := func(off int) bool {
		if !fullWord {
			return true
		}
		if isWide {
			return isFullWordWideAt(data, prevTail, off, len(pat))
		}
		return isFullWordAtEx(data, prevTail, off, len(pat))
	}

	var hits []StringHit
	if !noCase {
		pos := 0
		for pos <= len(data)-len(pat) && len(hits) < maxHits {
			idx := bytes.Index(data[pos:], pat)
			if idx < 0 {
				break
			}
			off := pos + idx
			if checkFW(off) {
				hits = append(hits, StringHit{
					StringID: id,
					Offset:   off,
					Length:   len(pat),
					Preview:  formatPreview(data[off : off+len(pat)]),
				})
			}
			pos = off + 1
		}
		return hits
	}

	lowerPat := make([]byte, len(pat))
	for i, b := range pat {
		if b >= 'A' && b <= 'Z' {
			lowerPat[i] = b + 32
		} else {
			lowerPat[i] = b
		}
	}
	firstLo := lowerPat[0]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - 32
	}
	for i := 0; i <= len(data)-len(pat) && len(hits) < maxHits; i++ {
		if data[i] != firstLo && data[i] != firstHi {
			continue
		}
		ok := true
		for j := 1; j < len(lowerPat); j++ {
			b := data[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if b != lowerPat[j] {
				ok = false
				break
			}
		}
		if ok && checkFW(i) {
			hits = append(hits, StringHit{
				StringID: id,
				Offset:   i,
				Length:   len(pat),
				Preview:  formatPreview(data[i : i+len(pat)]),
			})
		}
	}
	return hits
}

func isFullWordAtEx(data, prevTail []byte, off, length int) bool {
	if off > 0 {
		if isWordByte(data[off-1]) {
			return false
		}
	} else if len(prevTail) > 0 {
		if isWordByte(prevTail[len(prevTail)-1]) {
			return false
		}
	}
	if off+length < len(data) && isWordByte(data[off+length]) {
		return false
	}
	return true
}

func isFullWordWideAt(data, prevTail []byte, off, length int) bool {
	// Check preceding 2-byte UTF-16LE character
	if off >= 2 {
		if data[off-1] == 0 && isWordByte(data[off-2]) {
			return false
		}
	} else if off == 1 && len(prevTail) >= 1 {
		if data[0] == 0 && isWordByte(prevTail[len(prevTail)-1]) {
			return false
		}
	} else if off == 0 && len(prevTail) >= 2 {
		if prevTail[len(prevTail)-1] == 0 && isWordByte(prevTail[len(prevTail)-2]) {
			return false
		}
	}
	// Check following 2-byte UTF-16LE character
	if off+length+1 < len(data) {
		if data[off+length+1] == 0 && isWordByte(data[off+length]) {
			return false
		}
	}
	return true
}

func isWordByte(b byte) bool {
	// Per official YARA fullword specification, delimiters are non-alphanumeric bytes ('_' is a delimiter).
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

type hexMemo struct {
	slotOfTok  []int
	numSlots   int
	failedBits []uint64
	failedMap  map[uint64]struct{}
	useBits    bool
}

func newHexMemo(dataLen int, seq []HexToken) *hexMemo {
	slotOfTok := make([]int, len(seq)+1)
	for i := range slotOfTok {
		slotOfTok[i] = -1
	}
	numSlots := 0
	for i, t := range seq {
		if ((t.IsJump && t.JumpMin != t.JumpMax) || (t.IsAlt && len(t.Alts) > 1)) && i+1 < len(seq) {
			slotOfTok[i+1] = numSlots
			numSlots++
		}
	}
	if numSlots == 0 {
		return nil
	}
	m := &hexMemo{
		slotOfTok: slotOfTok,
		numSlots:  numSlots,
	}
	// Use a flat bitset when <= 512 KiB (4M bits); fall back to bounded map for pathological patterns.
	if dataLen > 0 && numSlots <= (4*1024*1024)/dataLen {
		totalBits := (dataLen + 1) * numSlots
		m.failedBits = make([]uint64, (totalBits+63)/64)
		m.useBits = true
	} else {
		m.failedMap = make(map[uint64]struct{}, 1024)
	}
	return m
}

func (m *hexMemo) isFailed(pos, tokIdx int) bool {
	if m == nil || tokIdx < 0 || tokIdx >= len(m.slotOfTok) {
		return false
	}
	slot := m.slotOfTok[tokIdx]
	if slot < 0 {
		return false
	}
	if m.useBits {
		bit := pos*m.numSlots + slot
		return (m.failedBits[bit>>6] & (uint64(1) << (bit & 63))) != 0
	}
	key := (uint64(pos) << 20) | uint64(slot)
	_, ok := m.failedMap[key]
	return ok
}

func (m *hexMemo) markFailed(pos, tokIdx int) {
	if m == nil || tokIdx < 0 || tokIdx >= len(m.slotOfTok) {
		return
	}
	slot := m.slotOfTok[tokIdx]
	if slot < 0 {
		return
	}
	if m.useBits {
		bit := pos*m.numSlots + slot
		m.failedBits[bit>>6] |= uint64(1) << (bit & 63)
		return
	}
	if len(m.failedMap) < 131072 {
		key := (uint64(pos) << 20) | uint64(slot)
		m.failedMap[key] = struct{}{}
	}
}

func findHexSequence(id string, data []byte, seq []HexToken, maxHits int) []StringHit {
	if len(seq) == 0 || len(data) == 0 || maxHits <= 0 {
		return nil
	}
	memo := newHexMemo(len(data), seq)
	windowBudget := len(data) * 8
	if windowBudget < 262144 {
		windowBudget = 262144
	}
	if windowBudget > 4*1024*1024 {
		windowBudget = 4 * 1024 * 1024
	}

	var hits []StringHit
	for i := 0; i < len(data) && len(hits) < maxHits && windowBudget > 0; i++ {
		if !seq[0].IsJump && !seq[0].IsAlt && (data[i]&seq[0].Mask) != (seq[0].Value&seq[0].Mask) {
			continue
		}
		if endPos, ok := matchHexAt(data, i, seq, 0, memo, &windowBudget); ok {
			hits = append(hits, StringHit{
				StringID: id,
				Offset:   i,
				Length:   endPos - i,
				Preview:  formatPreview(data[i:endPos]),
			})
		}
	}
	return hits
}

func matchHexBranchThen(data []byte, pos int, branch []HexToken, bIdx int, contSeq []HexToken, contIdx int, memo *hexMemo, budget *int) (int, bool) {
	if bIdx == len(branch) {
		return matchHexAt(data, pos, contSeq, contIdx, memo, budget)
	}
	if *budget <= 0 {
		return 0, false
	}
	*budget--
	t := branch[bIdx]
	if t.IsJump {
		for skip := t.JumpMin; skip <= t.JumpMax; skip++ {
			if pos+skip > len(data) || *budget <= 0 {
				break
			}
			if endPos, ok := matchHexBranchThen(data, pos+skip, branch, bIdx+1, contSeq, contIdx, memo, budget); ok {
				return endPos, true
			}
		}
		return 0, false
	}
	if t.IsAlt {
		for _, sub := range t.Alts {
			if *budget <= 0 {
				break
			}
			// Match nested alternation branch, then remainder of branch, then contSeq
			if bIdx+1 == len(branch) {
				if endPos, ok := matchHexBranchThen(data, pos, sub, 0, contSeq, contIdx, memo, budget); ok {
					return endPos, true
				}
			} else {
				tail := make([]HexToken, 0, len(branch)-(bIdx+1)+len(contSeq)-contIdx)
				tail = append(tail, branch[bIdx+1:]...)
				tail = append(tail, contSeq[contIdx:]...)
				if endPos, ok := matchHexBranchThen(data, pos, sub, 0, tail, 0, nil, budget); ok {
					return endPos, true
				}
			}
		}
		return 0, false
	}
	if pos >= len(data) || (data[pos]&t.Mask) != (t.Value&t.Mask) {
		return 0, false
	}
	return matchHexBranchThen(data, pos+1, branch, bIdx+1, contSeq, contIdx, memo, budget)
}

func matchHexAt(data []byte, pos int, seq []HexToken, tokIdx int, memo *hexMemo, budget *int) (int, bool) {
	if tokIdx == len(seq) {
		return pos, true
	}
	if memo.isFailed(pos, tokIdx) {
		return 0, false
	}
	if *budget <= 0 {
		return 0, false
	}
	*budget--
	t := seq[tokIdx]
	if t.IsJump {
		for skip := t.JumpMin; skip <= t.JumpMax; skip++ {
			if pos+skip > len(data) || *budget <= 0 {
				break
			}
			if endPos, ok := matchHexAt(data, pos+skip, seq, tokIdx+1, memo, budget); ok {
				return endPos, true
			}
		}
		if *budget > 0 {
			memo.markFailed(pos, tokIdx)
		}
		return 0, false
	}
	if t.IsAlt {
		for _, alt := range t.Alts {
			if *budget <= 0 {
				break
			}
			if endPos, ok := matchHexBranchThen(data, pos, alt, 0, seq, tokIdx+1, memo, budget); ok {
				return endPos, true
			}
		}
		if *budget > 0 {
			memo.markFailed(pos, tokIdx)
		}
		return 0, false
	}
	if pos >= len(data) {
		memo.markFailed(pos, tokIdx)
		return 0, false
	}
	if (data[pos] & t.Mask) != (t.Value & t.Mask) {
		memo.markFailed(pos, tokIdx)
		return 0, false
	}
	endPos, ok := matchHexAt(data, pos+1, seq, tokIdx+1, memo, budget)
	if !ok && *budget > 0 {
		memo.markFailed(pos, tokIdx)
	}
	return endPos, ok
}

// --- Condition Evaluator ---

type condVal struct {
	val    int64
	strVal string
	isStr  bool
	undef  bool
}

type peModuleCache struct {
	reader io.ReaderAt
	size   int64
	loaded bool
	table  *templates.PEImportTable
}

func (c *peModuleCache) get() *templates.PEImportTable {
	if c == nil || c.reader == nil || c.size < 64 {
		return nil
	}
	if !c.loaded {
		c.loaded = true
		if tbl, err := templates.ParsePEImports(c.reader, c.size); err == nil {
			c.table = tbl
		}
	}
	return c.table
}

type condEval struct {
	tokens   []string
	pos      int
	depth    int
	defs     []StringDef
	hitsByID map[string][]StringHit
	reader   io.ReaderAt
	fileSize int64
	peCache  *peModuleCache
}

func evalConditionReader(expr string, defs []StringDef, hitsByID map[string][]StringHit, r io.ReaderAt, fileSize int64) (bool, error) {
	return evalConditionReaderWithPE(expr, defs, hitsByID, r, fileSize, &peModuleCache{reader: r, size: fileSize})
}

func evalConditionReaderWithPE(expr string, defs []StringDef, hitsByID map[string][]StringHit, r io.ReaderAt, fileSize int64, peCache *peModuleCache) (bool, error) {
	toks, err := tokenizeCondition(expr)
	if err != nil {
		return false, err
	}
	if len(toks) == 0 {
		return false, errors.New("빈 조건식")
	}
	ev := &condEval{
		tokens:   toks,
		defs:     defs,
		hitsByID: hitsByID,
		reader:   r,
		fileSize: fileSize,
		peCache:  peCache,
	}
	val, err := ev.parseOr()
	if err != nil {
		return false, err
	}
	if ev.pos < len(ev.tokens) {
		return false, fmt.Errorf("조건식에 해석되지 않은 토큰이 남아 있습니다: %q", ev.tokens[ev.pos])
	}
	if val.isStr {
		return !val.undef && val.strVal != "", nil
	}
	return !val.undef && val.val != 0, nil
}

func tokenizeCondition(s string) ([]string, error) {
	var toks []string
	i := 0
	n := len(s)
	for i < n {
		if unicode.IsSpace(rune(s[i])) {
			i++
			continue
		}
		if s[i] == '"' {
			end := findClosingQuote(s, i)
			if end < 0 {
				return nil, errors.New("조건식 문자열 따옴표가 닫히지 않았습니다")
			}
			toks = append(toks, s[i:end+1])
			i = end + 1
			continue
		}
		if i+1 < n {
			two := s[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" || two == ".." {
				toks = append(toks, two)
				i += 2
				continue
			}
		}
		switch s[i] {
		case '(', ')', ',', '<', '>', '[', ']', '=', '!', '+', '-':
			toks = append(toks, string(s[i]))
			i++
		default:
			start := i
			for i < n && !unicode.IsSpace(rune(s[i])) && !strings.ContainsRune("(),<>[]=!+-\"", rune(s[i])) {
				if s[i] == '.' && i+1 < n && s[i+1] == '.' {
					break
				}
				i++
			}
			toks = append(toks, s[start:i])
		}
	}
	return toks, nil
}

func (e *condEval) peek() string {
	if e.pos >= len(e.tokens) {
		return ""
	}
	return e.tokens[e.pos]
}

func (e *condEval) next() string {
	if e.pos >= len(e.tokens) {
		return ""
	}
	t := e.tokens[e.pos]
	e.pos++
	return t
}

func (e *condEval) parseOr() (condVal, error) {
	left, err := e.parseAnd()
	if err != nil {
		return condVal{}, err
	}
	for strings.EqualFold(e.peek(), "or") {
		e.next()
		right, err := e.parseAnd()
		if err != nil {
			return condVal{}, err
		}
		lTrue := !left.undef && left.val != 0
		rTrue := !right.undef && right.val != 0
		if lTrue || rTrue {
			left = condVal{val: 1}
		} else if left.undef || right.undef {
			left = condVal{undef: true}
		} else {
			left = condVal{val: 0}
		}
	}
	return left, nil
}

func (e *condEval) parseAnd() (condVal, error) {
	left, err := e.parseNot()
	if err != nil {
		return condVal{}, err
	}
	for strings.EqualFold(e.peek(), "and") {
		e.next()
		right, err := e.parseNot()
		if err != nil {
			return condVal{}, err
		}
		lFalse := !left.undef && left.val == 0
		rFalse := !right.undef && right.val == 0
		if lFalse || rFalse {
			left = condVal{val: 0}
		} else if left.undef || right.undef {
			left = condVal{undef: true}
		} else {
			left = condVal{val: 1}
		}
	}
	return left, nil
}

func (e *condEval) parseNot() (condVal, error) {
	if strings.EqualFold(e.peek(), "not") {
		if e.depth >= 64 {
			return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
		}
		e.next()
		e.depth++
		v, err := e.parseNot()
		e.depth--
		if err != nil {
			return condVal{}, err
		}
		// Per YARA semantics, undefined is falsy in boolean negation (not undefined == true).
		if v.undef || v.val == 0 {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	}
	return e.parseComparison()
}

func (e *condEval) parseComparison() (condVal, error) {
	left, err := e.parseAddSub()
	if err != nil {
		return condVal{}, err
	}
	op := e.peek()
	if op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">=" {
		e.next()
		right, err := e.parseAddSub()
		if err != nil {
			return condVal{}, err
		}
		if left.undef || right.undef {
			return condVal{undef: true}, nil
		}
		if left.isStr || right.isStr {
			if left.isStr != right.isStr {
				if op == "!=" {
					return condVal{val: 1}, nil
				}
				return condVal{val: 0}, nil
			}
			switch op {
			case "==":
				if left.strVal == right.strVal {
					return condVal{val: 1}, nil
				}
				return condVal{val: 0}, nil
			case "!=":
				if left.strVal != right.strVal {
					return condVal{val: 1}, nil
				}
				return condVal{val: 0}, nil
			default:
				return condVal{}, fmt.Errorf("문자열에는 %q 비교 연산자를 사용할 수 없습니다", op)
			}
		}
		var res bool
		switch op {
		case "==":
			res = left.val == right.val
		case "!=":
			res = left.val != right.val
		case "<":
			res = left.val < right.val
		case "<=":
			res = left.val <= right.val
		case ">":
			res = left.val > right.val
		case ">=":
			res = left.val >= right.val
		}
		if res {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	}
	return left, nil
}

func (e *condEval) parseAddSub() (condVal, error) {
	left, err := e.parsePrimary()
	if err != nil {
		return condVal{}, err
	}
	for e.peek() == "+" || e.peek() == "-" {
		op := e.next()
		right, err := e.parsePrimary()
		if err != nil {
			return condVal{}, err
		}
		if left.undef || right.undef {
			left = condVal{undef: true}
			continue
		}
		if op == "+" {
			left = condVal{val: left.val + right.val}
		} else {
			left = condVal{val: left.val - right.val}
		}
	}
	return left, nil
}

func (e *condEval) readBinaryInt(fn string, off int64) condVal {
	if e.reader == nil || off < 0 || off >= e.fileSize {
		return condVal{undef: true}
	}
	rem := e.fileSize - off
	var buf [4]byte
	switch fn {
	case "uint8", "int8":
		if rem < 1 {
			return condVal{undef: true}
		}
		if n, _ := e.reader.ReadAt(buf[:1], off); n != 1 {
			return condVal{undef: true}
		}
		if fn == "int8" {
			return condVal{val: int64(int8(buf[0]))}
		}
		return condVal{val: int64(buf[0])}
	case "uint16", "int16", "uint16be", "int16be":
		if rem < 2 {
			return condVal{undef: true}
		}
		if n, _ := e.reader.ReadAt(buf[:2], off); n != 2 {
			return condVal{undef: true}
		}
		var u uint16
		if strings.HasSuffix(fn, "be") {
			u = binary.BigEndian.Uint16(buf[:2])
		} else {
			u = binary.LittleEndian.Uint16(buf[:2])
		}
		if strings.HasPrefix(fn, "int") {
			return condVal{val: int64(int16(u))}
		}
		return condVal{val: int64(u)}
	case "uint32", "int32", "uint32be", "int32be":
		if rem < 4 {
			return condVal{undef: true}
		}
		if n, _ := e.reader.ReadAt(buf[:4], off); n != 4 {
			return condVal{undef: true}
		}
		var u uint32
		if strings.HasSuffix(fn, "be") {
			u = binary.BigEndian.Uint32(buf[:4])
		} else {
			u = binary.LittleEndian.Uint32(buf[:4])
		}
		if strings.HasPrefix(fn, "int") {
			return condVal{val: int64(int32(u))}
		}
		return condVal{val: int64(u)}
	}
	return condVal{undef: true}
}

func (e *condEval) parsePrimary() (condVal, error) {
	tok := e.peek()
	if tok == "" {
		return condVal{}, errors.New("조건식이 예기치 않게 종료되었습니다")
	}
	if tok == "-" {
		if e.depth >= 64 {
			return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
		}
		e.next()
		e.depth++
		v, err := e.parsePrimary()
		e.depth--
		if err != nil {
			return condVal{}, err
		}
		if v.undef {
			return v, nil
		}
		return condVal{val: -v.val}, nil
	}
	if tok == "(" {
		if e.depth >= 64 {
			return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
		}
		e.next()
		e.depth++
		v, err := e.parseOr()
		e.depth--
		if err != nil {
			return condVal{}, err
		}
		if e.peek() != ")" {
			return condVal{}, errors.New("조건식의 닫는 괄호 ')'가 누락되었습니다")
		}
		e.next()
		return v, nil
	}

	low := strings.ToLower(tok)
	// Built-in YARA offset integer functions: uint8/16/32, uint16be/32be, int8/16/32, int16be/32be
	switch low {
	case "uint8", "int8", "uint16", "int16", "uint32", "int32", "uint16be", "int16be", "uint32be", "int32be":
		if e.pos+1 < len(e.tokens) && e.tokens[e.pos+1] == "(" {
			if e.depth >= 64 {
				return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
			}
			e.next() // fn
			e.next() // '('
			e.depth++
			arg, err := e.parseAddSub()
			e.depth--
			if err != nil {
				return condVal{}, err
			}
			if e.peek() != ")" {
				return condVal{}, fmt.Errorf("%s(...) 닫는 괄호 ')'가 누락되었습니다", low)
			}
			e.next()
			if arg.undef {
				return condVal{undef: true}, nil
			}
			return e.readBinaryInt(low, arg.val), nil
		}
	}

	// Quantified expressions: "all of them", "any of ($a, $b)", "2 of them in (0..1024)", "any of them at 0"
	if e.pos+1 < len(e.tokens) && strings.EqualFold(e.tokens[e.pos+1], "of") {
		quant := e.next()
		e.next() // consume "of"
		targetIDs, err := e.parseStringSet()
		if err != nil {
			return condVal{}, err
		}
		hasAt, atVal, hasIn, inLo, inHi, rErr := e.parseOptionalLocationClause()
		if rErr != nil {
			return condVal{}, rErr
		}
		if (hasAt && atVal.undef) || (hasIn && (inLo.undef || inHi.undef)) {
			return condVal{undef: true}, nil
		}
		matchedCnt := 0
		for _, id := range targetIDs {
			hits := e.hitsByID[id]
			if hasAt {
				if hasHitAt(hits, atVal.val) {
					matchedCnt++
				}
			} else if hasIn {
				if countHitsInRange(hits, inLo.val, inHi.val) > 0 {
					matchedCnt++
				}
			} else if len(hits) > 0 {
				matchedCnt++
			}
		}
		switch strings.ToLower(quant) {
		case "all":
			if len(targetIDs) > 0 && matchedCnt == len(targetIDs) {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		case "any":
			if matchedCnt > 0 {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		case "none":
			if matchedCnt == 0 {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		default:
			need, err := strconv.Atoi(quant)
			if err != nil {
				return condVal{}, fmt.Errorf("잘못된 수량자: %q", quant)
			}
			if matchedCnt >= need {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		}
	}

	e.next()
	if strings.HasPrefix(tok, "\"") && strings.HasSuffix(tok, "\"") && len(tok) >= 2 {
		dec, err := unescapeYARAString(tok[1 : len(tok)-1])
		if err != nil {
			return condVal{}, err
		}
		return condVal{isStr: true, strVal: string(dec)}, nil
	}
	if strings.HasPrefix(low, "pe.") {
		return e.evalPEModuleExpr(low)
	}

	switch low {
	case "true":
		return condVal{val: 1}, nil
	case "false":
		return condVal{val: 0}, nil
	case "filesize":
		return condVal{val: e.fileSize}, nil
	}

	if strings.HasPrefix(tok, "$") {
		hits := e.hitsByID[tok]
		hasAt, atVal, hasIn, inLo, inHi, rErr := e.parseOptionalLocationClause()
		if rErr != nil {
			return condVal{}, rErr
		}
		if hasAt {
			if atVal.undef {
				return condVal{undef: true}, nil
			}
			if hasHitAt(hits, atVal.val) {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		}
		if hasIn {
			if inLo.undef || inHi.undef {
				return condVal{undef: true}, nil
			}
			if countHitsInRange(hits, inLo.val, inHi.val) > 0 {
				return condVal{val: 1}, nil
			}
			return condVal{val: 0}, nil
		}
		if len(hits) > 0 {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	}
	if strings.HasPrefix(tok, "#") {
		id := "$" + tok[1:]
		hits := e.hitsByID[id]
		if strings.EqualFold(e.peek(), "in") {
			lo, hi, rErr := e.parseInRangeClause()
			if rErr != nil {
				return condVal{}, rErr
			}
			if lo.undef || hi.undef {
				return condVal{undef: true}, nil
			}
			return condVal{val: int64(countHitsInRange(hits, lo.val, hi.val))}, nil
		}
		return condVal{val: int64(len(hits))}, nil
	}
	if strings.HasPrefix(tok, "@") {
		id := "$" + tok[1:]
		idx := int64(1)
		idxUndef := false
		if e.peek() == "[" {
			if e.depth >= 64 {
				return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
			}
			e.next() // '['
			e.depth++
			idxVal, err := e.parseAddSub()
			e.depth--
			if err != nil {
				return condVal{}, err
			}
			if e.peek() != "]" {
				return condVal{}, fmt.Errorf("%s[...] 닫는 대괄호 ']'가 누락되었습니다", tok)
			}
			e.next() // ']'
			if idxVal.undef || idxVal.val < 1 {
				idxUndef = true
			} else {
				idx = idxVal.val
			}
		}
		if idxUndef {
			return condVal{undef: true}, nil
		}
		hits := e.hitsByID[id]
		if idx >= 1 && idx <= int64(len(hits)) {
			return condVal{val: int64(hits[idx-1].Offset)}, nil
		}
		return condVal{undef: true}, nil
	}

	lit, err := parseIntLiteral(tok)
	if err != nil {
		return condVal{}, err
	}
	return condVal{val: lit}, nil
}

func (e *condEval) parseStringSet() ([]string, error) {
	if strings.EqualFold(e.peek(), "them") {
		e.next()
		ids := make([]string, len(e.defs))
		for i, d := range e.defs {
			ids[i] = d.ID
		}
		return ids, nil
	}
	if e.peek() != "(" {
		return nil, fmt.Errorf("'of' 뒤에 'them' 또는 '(...)' 목록이 필요합니다")
	}
	e.next() // '('
	var ids []string
	seen := make(map[string]bool)
	addID := func(id string) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for e.peek() != "" && e.peek() != ")" {
		item := e.next()
		if item == "," {
			continue
		}
		if !strings.HasPrefix(item, "$") {
			return nil, fmt.Errorf("'of (...)' 목록에 잘못된 문자열 항목: %q", item)
		}
		if strings.HasSuffix(item, "*") {
			prefix := strings.TrimSuffix(item, "*")
			for _, d := range e.defs {
				if strings.HasPrefix(d.ID, prefix) {
					addID(d.ID)
				}
			}
		} else {
			addID(item)
		}
	}
	if e.peek() != ")" {
		return nil, errors.New("'of (...)' 닫는 괄호 ')'가 누락되었습니다")
	}
	e.next()
	return ids, nil
}

func hasHitAt(hits []StringHit, off int64) bool {
	for _, h := range hits {
		if int64(h.Offset) == off {
			return true
		}
	}
	return false
}

func countHitsInRange(hits []StringHit, lo, hi int64) int {
	if lo > hi {
		return 0
	}
	cnt := 0
	for _, h := range hits {
		o := int64(h.Offset)
		if o >= lo && o <= hi {
			cnt++
		}
	}
	return cnt
}

func (e *condEval) parseInRangeClause() (condVal, condVal, error) {
	if e.depth >= 64 {
		return condVal{}, condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
	}
	e.next() // consume "in"
	if e.peek() != "(" {
		return condVal{}, condVal{}, errors.New("'in' 뒤에 '(시작..끝)' 범위가 필요합니다")
	}
	e.next() // '('
	e.depth++
	lo, err := e.parseAddSub()
	if err != nil {
		e.depth--
		return condVal{}, condVal{}, err
	}
	if e.peek() != ".." {
		e.depth--
		return condVal{}, condVal{}, errors.New("'in (...)' 범위 구분자 '..'가 누락되었습니다")
	}
	e.next() // '..'
	hi, err := e.parseAddSub()
	e.depth--
	if err != nil {
		return condVal{}, condVal{}, err
	}
	if e.peek() != ")" {
		return condVal{}, condVal{}, errors.New("'in (...)' 닫는 괄호 ')'가 누락되었습니다")
	}
	e.next() // ')'
	return lo, hi, nil
}

func (e *condEval) parseOptionalLocationClause() (hasAt bool, atVal condVal, hasIn bool, inLo condVal, inHi condVal, err error) {
	if strings.EqualFold(e.peek(), "at") {
		if e.depth >= 64 {
			return false, condVal{}, false, condVal{}, condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
		}
		e.next() // consume "at"
		e.depth++
		v, aerr := e.parseAddSub()
		e.depth--
		if aerr != nil {
			return false, condVal{}, false, condVal{}, condVal{}, aerr
		}
		return true, v, false, condVal{}, condVal{}, nil
	}
	if strings.EqualFold(e.peek(), "in") {
		lo, hi, ierr := e.parseInRangeClause()
		if ierr != nil {
			return false, condVal{}, false, condVal{}, condVal{}, ierr
		}
		return false, condVal{}, true, lo, hi, nil
	}
	return false, condVal{}, false, condVal{}, condVal{}, nil
}

func (e *condEval) parseStringArgs(fnName string, minArgs, maxArgs int) ([]string, error) {
	if e.peek() != "(" {
		return nil, fmt.Errorf("%s(...) 여는 괄호 '('가 필요합니다", fnName)
	}
	e.next() // '('
	var args []string
	for e.peek() != "" && e.peek() != ")" {
		tok := e.next()
		if !strings.HasPrefix(tok, "\"") || !strings.HasSuffix(tok, "\"") || len(tok) < 2 {
			return nil, fmt.Errorf("%s(...) 인자는 문자열 리터럴이어야 합니다: %q", fnName, tok)
		}
		dec, err := unescapeYARAString(tok[1 : len(tok)-1])
		if err != nil {
			return nil, err
		}
		args = append(args, string(dec))
		if e.peek() == "," {
			e.next()
			continue
		}
		break
	}
	if e.peek() != ")" {
		return nil, fmt.Errorf("%s(...) 닫는 괄호 ')'가 누락되었습니다", fnName)
	}
	e.next() // ')'
	if len(args) < minArgs || len(args) > maxArgs {
		return nil, fmt.Errorf("%s(...) 인자 개수가 올바르지 않습니다 (허용: %d~%d, 입력: %d)", fnName, minArgs, maxArgs, len(args))
	}
	return args, nil
}

func (e *condEval) evalPEModuleExpr(low string) (condVal, error) {
	tbl := e.peCache.get()
	switch low {
	case "pe.is_pe":
		if tbl != nil {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	case "pe.machine":
		if tbl == nil {
			return condVal{undef: true}, nil
		}
		return condVal{val: int64(tbl.Machine)}, nil
	case "pe.number_of_sections":
		if tbl == nil {
			return condVal{undef: true}, nil
		}
		return condVal{val: int64(len(tbl.Sections))}, nil
	case "pe.timestamp":
		if tbl == nil {
			return condVal{undef: true}, nil
		}
		return condVal{val: int64(tbl.TimeDateStamp)}, nil
	case "pe.entry_point":
		if tbl == nil {
			return condVal{undef: true}, nil
		}
		if off, ok := tbl.RVAToFileOffset(uint64(tbl.EntryPointRVA), e.fileSize); ok {
			return condVal{val: off}, nil
		}
		return condVal{undef: true}, nil
	case "pe.entry_point_rva":
		if tbl == nil {
			return condVal{undef: true}, nil
		}
		return condVal{val: int64(tbl.EntryPointRVA)}, nil
	case "pe.is_64bit", "pe.is_32bit":
		if e.peek() != "(" {
			return condVal{}, fmt.Errorf("%s() 호출 괄호가 필요합니다", low)
		}
		e.next()
		if e.peek() != ")" {
			return condVal{}, fmt.Errorf("%s() 닫는 괄호 ')'가 누락되었습니다", low)
		}
		e.next()
		if tbl == nil {
			return condVal{val: 0}, nil
		}
		if (low == "pe.is_64bit" && tbl.Is64) || (low == "pe.is_32bit" && !tbl.Is64) {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	case "pe.imports":
		args, err := e.parseStringArgs("pe.imports", 1, 2)
		if err != nil {
			return condVal{}, err
		}
		if tbl == nil {
			return condVal{val: 0}, nil
		}
		wantDLL := args[0]
		wantFunc := ""
		if len(args) == 2 {
			wantFunc = args[1]
		}
		for _, dll := range tbl.DLLs {
			if !strings.EqualFold(dll.Name, wantDLL) {
				continue
			}
			if wantFunc == "" {
				return condVal{val: 1}, nil
			}
			for _, fn := range dll.Functions {
				if !fn.IsOrdinal && strings.EqualFold(fn.Name, wantFunc) {
					return condVal{val: 1}, nil
				}
			}
		}
		return condVal{val: 0}, nil
	case "pe.exports":
		args, err := e.parseStringArgs("pe.exports", 1, 1)
		if err != nil {
			return condVal{}, err
		}
		if tbl == nil {
			return condVal{val: 0}, nil
		}
		for _, ex := range tbl.Exports {
			if strings.EqualFold(ex.Name, args[0]) {
				return condVal{val: 1}, nil
			}
		}
		return condVal{val: 0}, nil
	case "pe.sections":
		if e.peek() != "[" {
			return condVal{}, errors.New("pe.sections 뒤에 '[인덱스]'가 필요합니다")
		}
		if e.depth >= 64 {
			return condVal{}, errors.New("조건식 중첩 한도(64단계)를 초과했습니다")
		}
		e.next() // '['
		e.depth++
		idxVal, err := e.parseAddSub()
		e.depth--
		if err != nil {
			return condVal{}, err
		}
		if e.peek() != "]" {
			return condVal{}, errors.New("pe.sections[...] 닫는 대괄호 ']'가 누락되었습니다")
		}
		e.next() // ']'
		prop := strings.ToLower(e.next())
		switch prop {
		case ".name", ".raw_data_size", ".raw_data_offset", ".virtual_size", ".virtual_address", ".characteristics":
		default:
			return condVal{}, fmt.Errorf("지원하지 않는 pe.sections 속성: %q", prop)
		}
		if tbl == nil || idxVal.undef || idxVal.val < 0 || idxVal.val >= int64(len(tbl.Sections)) {
			return condVal{undef: true}, nil
		}
		sec := tbl.Sections[idxVal.val]
		switch prop {
		case ".name":
			return condVal{isStr: true, strVal: sec.Name}, nil
		case ".raw_data_size":
			return condVal{val: int64(sec.RawSize)}, nil
		case ".raw_data_offset":
			return condVal{val: int64(sec.RawOffset)}, nil
		case ".virtual_size":
			return condVal{val: int64(sec.VirtualSize)}, nil
		case ".virtual_address":
			return condVal{val: int64(sec.VirtualAddress)}, nil
		case ".characteristics":
			return condVal{val: int64(sec.Characteristics)}, nil
		}
	}
	return condVal{}, fmt.Errorf("지원하지 않는 pe 모듈 속성/함수: %q", low)
}

// --- Helpers ---

func parseIntLiteral(s string) (int64, error) {
	mult := int64(1)
	up := strings.ToUpper(s)
	if strings.HasSuffix(up, "KB") {
		mult = 1024
		s = s[:len(s)-2]
	} else if strings.HasSuffix(up, "MB") {
		mult = 1024 * 1024
		s = s[:len(s)-2]
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("알 수 없는 조건식 토큰: %q", s)
	}
	if mult > 1 && (v > math.MaxInt64/mult || v < math.MinInt64/mult) {
		return 0, fmt.Errorf("조건식 정수 리터럴 오버플로: %q", s)
	}
	return v * mult, nil
}

func isEscapedAt(s string, idx int) bool {
	bs := 0
	for k := idx - 1; k >= 0 && s[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

func prevNonSpaceByte(s string, idx int) byte {
	for k := idx - 1; k >= 0; k-- {
		if s[k] != ' ' && s[k] != '\t' {
			return s[k]
		}
	}
	return 0
}

func stripComments(s string) string {
	var out strings.Builder
	inQuote := false
	var lastNonWS byte
	i := 0
	for i < len(s) {
		if s[i] == '"' && !isEscapedAt(s, i) {
			inQuote = !inQuote
			out.WriteByte(s[i])
			lastNonWS = '"'
			i++
			continue
		}
		if !inQuote && i+1 < len(s) && s[i] == '/' && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if !inQuote && i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			i += 2
			wroteNL := false
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				if s[i] == '\n' {
					out.WriteByte('\n')
					wroteNL = true
				}
				i++
			}
			if !wroteNL {
				out.WriteByte(' ')
			}
			if i+1 < len(s) {
				i += 2
			} else {
				i = len(s)
			}
			continue
		}
		// Preserve YARA regex literals ($id = /.../i) verbatim so internal // or /* isn't stripped.
		if !inQuote && s[i] == '/' && lastNonWS == '=' {
			out.WriteByte(s[i])
			lastNonWS = '/'
			i++
			for i < len(s) && s[i] != '\n' {
				out.WriteByte(s[i])
				if s[i] == '/' && !isEscapedAt(s, i) {
					lastNonWS = '/'
					i++
					break
				}
				i++
			}
			continue
		}
		out.WriteByte(s[i])
		if s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
			lastNonWS = s[i]
		}
		i++
	}
	return out.String()
}

func skipWS(s string, pos int) int {
	for pos < len(s) && unicode.IsSpace(rune(s[pos])) {
		pos++
	}
	return pos
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isIdentBreak(b byte) bool {
	return !isIdentChar(b)
}

func findMatchingBrace(s string, openIdx int) (int, error) {
	depth := 0
	inQuote := false
	for i := openIdx; i < len(s); i++ {
		if s[i] == '"' && !isEscapedAt(s, i) {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if s[i] == '/' && prevNonSpaceByte(s, i) == '=' {
			end := findClosingRegex(s, i)
			if end < 0 {
				return -1, errors.New("정규식 리터럴의 닫는 '/'가 누락되었습니다")
			}
			i = end
			continue
		}
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return -1, errors.New("닫는 중괄호 '}'가 누락되었습니다")
}

func findClosingQuote(s string, openIdx int) int {
	for i := openIdx + 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func findClosingRegex(s string, openIdx int) int {
	for i := openIdx + 1; i < len(s); i++ {
		if s[i] == '\n' {
			return -1
		}
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func unescapeYARAString(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		case '"':
			out = append(out, '"')
		case 'x':
			if i+2 >= len(s) {
				return nil, errors.New("불완전한 \\x 이스케이프")
			}
			b, err := hex.DecodeString(s[i+1 : i+3])
			if err != nil {
				return nil, err
			}
			out = append(out, b[0])
			i += 2
		default:
			out = append(out, s[i])
		}
	}
	return out, nil
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func toUTF16LE(b []byte) []byte {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = c
		out[i*2+1] = 0
	}
	return out
}

func formatPreview(b []byte) string {
	if len(b) > 24 {
		b = b[:24]
	}
	printable := 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			printable++
		}
	}
	if len(b) > 0 && printable*4 >= len(b)*3 {
		var sb strings.Builder
		for _, c := range b {
			if c >= 0x20 && c <= 0x7E {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		return sb.String()
	}
	return strings.ToUpper(hex.EncodeToString(b))
}
