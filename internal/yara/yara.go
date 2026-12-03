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
)

// StringKind classifies a YARA string pattern.
type StringKind int

const (
	KindText StringKind = iota
	KindHex
	KindRegex
)

// HexToken represents a single element in a YARA hex pattern ({ 4D 5A ?? [2-4] 50 45 }).
type HexToken struct {
	IsJump   bool
	JumpMin  int
	JumpMax  int
	Value    byte
	Mask     byte // 0xFF = exact, 0x00 = ??, 0xF0 = X?, 0x0F = ?X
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
	for _, rawLine := range strings.Split(sec, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "$") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 1 {
			return nil, fmt.Errorf("잘못된 문자열 정의: %q", line)
		}
		id := strings.TrimSpace(line[:eq])
		rhs := strings.TrimSpace(line[eq+1:])
		if rhs == "" {
			return nil, fmt.Errorf("문자열 '%s' 값이 비어 있습니다", id)
		}

		def := StringDef{ID: id}
		switch rhs[0] {
		case '"':
			endIdx := findClosingQuote(rhs, 0)
			if endIdx < 0 {
				return nil, fmt.Errorf("문자열 '%s' 따옴표가 닫히지 않았습니다", id)
			}
			literal := rhs[1:endIdx]
			decoded, err := unescapeYARAString(literal)
			if err != nil {
				return nil, fmt.Errorf("문자열 '%s' 이스케이프 오류: %w", id, err)
			}
			def.Kind = KindText
			def.RawText = literal
			def.Pattern = decoded
			mods := strings.Fields(rhs[endIdx+1:])
			explicitASCII := false
			for _, m := range mods {
				switch strings.ToLower(m) {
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
				}
			}
			if !def.Wide && !explicitASCII && !def.XOR {
				def.ASCII = true
			}
		case '{':
			endIdx := strings.IndexByte(rhs, '}')
			if endIdx < 0 {
				return nil, fmt.Errorf("Hex 패턴 '%s' '}'가 닫히지 않았습니다", id)
			}
			tokens, err := parseHexPattern(rhs[1:endIdx])
			if err != nil {
				return nil, fmt.Errorf("Hex 패턴 '%s' 오류: %w", id, err)
			}
			def.Kind = KindHex
			def.RawText = rhs[:endIdx+1]
			def.HexSeq = tokens
		case '/':
			endIdx := findClosingRegex(rhs, 0)
			if endIdx < 0 {
				return nil, fmt.Errorf("정규식 '%s' '/'가 닫히지 않았습니다", id)
			}
			expr := rhs[1:endIdx]
			rest := strings.TrimSpace(rhs[endIdx+1:])
			flags := ""
			if strings.HasPrefix(rest, "i") || strings.Contains(rest, "nocase") {
				flags = "(?i)"
			}
			re, err := regexp.Compile(flags + expr)
			if err != nil {
				return nil, fmt.Errorf("정규식 '%s' 컴파일 실패: %w", id, err)
			}
			def.Kind = KindRegex
			def.RawText = rhs[:endIdx+1]
			def.Regex = re
		default:
			return nil, fmt.Errorf("지원하지 않는 문자열 형식: %q", line)
		}

		defs = append(defs, def)
	}
	return defs, nil
}

func parseHexPattern(inner string) ([]HexToken, error) {
	fields := strings.Fields(inner)
	if len(fields) == 0 {
		return nil, errors.New("빈 Hex 패턴")
	}
	tokens := make([]HexToken, 0, len(fields))
	for _, f := range fields {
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

// Scan evaluates all parsed YARA rules against data and returns matching rules with hit offsets.
func Scan(rules []Rule, data []byte, maxHitsPerString int) []RuleMatch {
	return ScanReader(rules, bytes.NewReader(data), int64(len(data)), maxHitsPerString)
}

// ScanReader evaluates all parsed YARA rules over r (of total length size) in 1 MiB sliding windows
// with 8 KiB overlap so multi-megabyte mmap/PieceTable files are scanned without full-file allocation.
func ScanReader(rules []Rule, r io.ReaderAt, size int64, maxHitsPerString int) []RuleMatch {
	if len(rules) == 0 || r == nil || size < 0 {
		return nil
	}
	if maxHitsPerString <= 0 {
		maxHitsPerString = 64
	}
	const (
		chunkSize    = 1024 * 1024
		overlap      = 8192
		maxScanLimit = 256 * 1024 * 1024
	)
	scanSize := size
	if scanSize > maxScanLimit {
		scanSize = maxScanLimit
	}

	hitsPerRule := make([]map[string][]StringHit, len(rules))
	seenPerRule := make([]map[string]map[int]bool, len(rules))
	hasStrings := false
	for ri, rule := range rules {
		hitsPerRule[ri] = make(map[string][]StringHit, len(rule.Strings))
		seenPerRule[ri] = make(map[string]map[int]bool, len(rule.Strings))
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
			for ri, rule := range rules {
				for _, sd := range rule.Strings {
					remQuota := maxHitsPerString - len(hitsPerRule[ri][sd.ID])
					if remQuota <= 0 {
						continue
					}
					subHits := matchStringDefWindow(sd, window, tail, remQuota)
					isLastChunk := base+int64(n) >= scanSize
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
						if len(hitsPerRule[ri][sd.ID]) >= maxHitsPerString {
							break
						}
					}
				}
			}
		}
	}

	var results []RuleMatch
	for ri, rule := range rules {
		hitsByID := hitsPerRule[ri]
		var allHits []StringHit
		for _, sd := range rule.Strings {
			allHits = append(allHits, hitsByID[sd.ID]...)
		}
		sort.Slice(allHits, func(a, b int) bool {
			return allHits[a].Offset < allHits[b].Offset
		})
		matched, err := evalConditionReader(rule.Condition, rule.Strings, hitsByID, r, size)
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

func matchStringDefWindow(s StringDef, data []byte, prevTail []byte, maxHits int) []StringHit {
	var hits []StringHit
	switch s.Kind {
	case KindText:
		if s.ASCII {
			hits = append(hits, findTextBytesEx(s.ID, data, prevTail, s.Pattern, s.NoCase, s.FullWord, false, maxHits)...)
		}
		if s.Wide && len(hits) < maxHits {
			widePat := toUTF16LE(s.Pattern)
			hits = append(hits, findTextBytesEx(s.ID, data, prevTail, widePat, s.NoCase, s.FullWord, true, maxHits-len(hits))...)
		}
		if s.XOR && len(hits) < maxHits {
			if s.ASCII || !s.Wide {
				hits = append(hits, findXORBytes(s.ID, data, s.Pattern, maxHits-len(hits))...)
			}
			if s.Wide && len(hits) < maxHits {
				widePat := toUTF16LE(s.Pattern)
				hits = append(hits, findXORBytes(s.ID, data, widePat, maxHits-len(hits))...)
			}
		}
	case KindHex:
		hits = findHexSequence(s.ID, data, s.HexSeq, maxHits)
	case KindRegex:
		if s.Regex != nil {
			locs := s.Regex.FindAllIndex(data, maxHits)
			for _, loc := range locs {
				hits = append(hits, StringHit{
					StringID: s.ID,
					Offset:   loc[0],
					Length:   loc[1] - loc[0],
					Preview:  formatPreview(data[loc[0]:loc[1]]),
				})
			}
		}
	}
	return hits
}

func findXORBytes(id string, data, pat []byte, maxHits int) []StringHit {
	if len(pat) < 2 || len(data) < len(pat) || maxHits <= 0 {
		return nil
	}
	var hits []StringHit
	diff01 := pat[0] ^ pat[1]
	limit := len(data) - len(pat)
	for i := 0; i <= limit && len(hits) < maxHits; i++ {
		if (data[i] ^ data[i+1]) != diff01 {
			continue
		}
		key := data[i] ^ pat[0]
		if key == 0 {
			continue
		}
		matched := true
		for j := 2; j < len(pat); j++ {
			if (data[i+j] ^ pat[j]) != key {
				matched = false
				break
			}
		}
		if matched {
			hits = append(hits, StringHit{
				StringID: id,
				Offset:   i,
				Length:   len(pat),
				Preview:  fmt.Sprintf("[XOR 0x%02X] %s", key, formatPreview(pat)),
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
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func findHexSequence(id string, data []byte, seq []HexToken, maxHits int) []StringHit {
	if len(seq) == 0 || len(data) == 0 {
		return nil
	}
	var hits []StringHit
	for i := 0; i < len(data) && len(hits) < maxHits; i++ {
		if !seq[0].IsJump && (data[i]&seq[0].Mask) != (seq[0].Value&seq[0].Mask) {
			continue
		}
		budget := 65536
		if endPos, ok := matchHexAt(data, i, seq, 0, &budget); ok {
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

func matchHexAt(data []byte, pos int, seq []HexToken, tokIdx int, budget *int) (int, bool) {
	if tokIdx == len(seq) {
		return pos, true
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
			if endPos, ok := matchHexAt(data, pos+skip, seq, tokIdx+1, budget); ok {
				return endPos, true
			}
		}
		return 0, false
	}
	if pos >= len(data) {
		return 0, false
	}
	if (data[pos] & t.Mask) != (t.Value & t.Mask) {
		return 0, false
	}
	return matchHexAt(data, pos+1, seq, tokIdx+1, budget)
}

// --- Condition Evaluator ---

type condVal struct {
	val   int64
	undef bool
}

type condEval struct {
	tokens   []string
	pos      int
	depth    int
	defs     []StringDef
	hitsByID map[string][]StringHit
	reader   io.ReaderAt
	fileSize int64
}

func evalConditionReader(expr string, defs []StringDef, hitsByID map[string][]StringHit, r io.ReaderAt, fileSize int64) (bool, error) {
	toks := tokenizeCondition(expr)
	if len(toks) == 0 {
		return false, errors.New("빈 조건식")
	}
	ev := &condEval{
		tokens:   toks,
		defs:     defs,
		hitsByID: hitsByID,
		reader:   r,
		fileSize: fileSize,
	}
	val, err := ev.parseOr()
	if err != nil {
		return false, err
	}
	if ev.pos < len(ev.tokens) {
		return false, fmt.Errorf("조건식에 해석되지 않은 토큰이 남아 있습니다: %q", ev.tokens[ev.pos])
	}
	return !val.undef && val.val != 0, nil
}

func tokenizeCondition(s string) []string {
	var toks []string
	i := 0
	n := len(s)
	for i < n {
		if unicode.IsSpace(rune(s[i])) {
			i++
			continue
		}
		if i+1 < n {
			two := s[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" {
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
			for i < n && !unicode.IsSpace(rune(s[i])) && !strings.ContainsRune("(),<>[]=!+-", rune(s[i])) {
				i++
			}
			toks = append(toks, s[start:i])
		}
	}
	return toks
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
		lTrue := !left.undef && left.val != 0
		rTrue := !right.undef && right.val != 0
		if lTrue && rTrue {
			left = condVal{val: 1}
		} else {
			left = condVal{val: 0}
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
		if v.undef {
			return condVal{val: 0}, nil
		}
		if v.val == 0 {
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
			return condVal{val: 0}, nil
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
	var buf [4]byte
	switch fn {
	case "uint8", "int8":
		if off+1 > e.fileSize {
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
		if off+2 > e.fileSize {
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
		if off+4 > e.fileSize {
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
		e.next()
		v, err := e.parsePrimary()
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

	// Quantified expressions: "all of them", "any of ($a, $b)", "2 of them", "none of them"
	if e.pos+1 < len(e.tokens) && strings.EqualFold(e.tokens[e.pos+1], "of") {
		quant := e.next()
		e.next() // consume "of"
		targetIDs, err := e.parseStringSet()
		if err != nil {
			return condVal{}, err
		}
		matchedCnt := 0
		for _, id := range targetIDs {
			if len(e.hitsByID[id]) > 0 {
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
	switch low {
	case "true":
		return condVal{val: 1}, nil
	case "false":
		return condVal{val: 0}, nil
	case "filesize":
		return condVal{val: e.fileSize}, nil
	}

	if strings.HasPrefix(tok, "$") {
		if len(e.hitsByID[tok]) > 0 {
			return condVal{val: 1}, nil
		}
		return condVal{val: 0}, nil
	}
	if strings.HasPrefix(tok, "#") {
		id := "$" + tok[1:]
		return condVal{val: int64(len(e.hitsByID[id]))}, nil
	}
	if strings.HasPrefix(tok, "@") {
		id := "$" + tok[1:]
		idx := 1
		if e.peek() == "[" {
			e.next()
			numStr := e.next()
			if e.peek() == "]" {
				e.next()
			}
			if n, err := strconv.Atoi(numStr); err == nil && n >= 1 {
				idx = n
			}
		}
		hits := e.hitsByID[id]
		if idx <= len(hits) {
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
	for e.peek() != "" && e.peek() != ")" {
		item := e.next()
		if item == "," {
			continue
		}
		if strings.HasSuffix(item, "*") {
			prefix := strings.TrimSuffix(item, "*")
			for _, d := range e.defs {
				if strings.HasPrefix(d.ID, prefix) {
					ids = append(ids, d.ID)
				}
			}
		} else {
			ids = append(ids, item)
		}
	}
	if e.peek() == ")" {
		e.next()
	}
	return ids, nil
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
	i := 0
	for i < len(s) {
		if s[i] == '"' && !isEscapedAt(s, i) {
			inQuote = !inQuote
			out.WriteByte(s[i])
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
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		// Preserve YARA regex literals ($id = /.../i) verbatim so internal // or /* isn't stripped.
		if !inQuote && s[i] == '/' && prevNonSpaceByte(s, i) == '=' {
			out.WriteByte(s[i])
			i++
			for i < len(s) && s[i] != '\n' {
				out.WriteByte(s[i])
				if s[i] == '/' && !isEscapedAt(s, i) {
					i++
					break
				}
				i++
			}
			continue
		}
		out.WriteByte(s[i])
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
