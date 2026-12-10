package search

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Match represents a single pattern match inside a binary payload.
type Match struct {
	Offset       int
	Length       int
	PreviewHex   string
	PreviewASCII string
}

// ExtractedString represents a readable ASCII or UTF-16LE string located in a binary.
type ExtractedString struct {
	Offset   int
	Length   int
	Encoding string
	Text     string
}

// PatternToken holds an optional byte value (IsWildcard == true when token is "??").
type PatternToken struct {
	Value      byte
	IsWildcard bool
}

// ParseHexPattern parses a hex query string supporting "??" or "?" wildcards.
func ParseHexPattern(patternStr string) ([]PatternToken, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(patternStr), ",", " ")
	rawParts := strings.Fields(cleaned)
	if len(rawParts) == 0 {
		return nil, errors.New("검색할 Hex 패턴을 입력하세요")
	}

	parts := make([]string, 0, len(rawParts))
	for _, tok := range rawParts {
		orig := tok
		if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") {
			tok = tok[2:]
			if tok == "" {
				return nil, fmt.Errorf("잘못된 바이트 토큰 '%s' (2자리 16진수 또는 '??' 사용)", orig)
			}
		}
		parts = append(parts, tok)
	}

	if len(parts) == 1 && len(parts[0]) > 2 {
		raw := parts[0]
		if len(raw)%2 != 0 {
			return nil, errors.New("연속된 Hex 문자열은 짝수 길이여야 합니다")
		}
		parts = make([]string, 0, len(raw)/2)
		for i := 0; i < len(raw); i += 2 {
			parts = append(parts, raw[i:i+2])
		}
	}

	tokens := make([]PatternToken, 0, len(parts))
	for _, tok := range parts {
		if tok == "?" || tok == "??" || tok == "**" {
			tokens = append(tokens, PatternToken{IsWildcard: true})
		} else {
			if len(tok) != 2 {
				return nil, fmt.Errorf("잘못된 바이트 토큰 '%s' (2자리 16진수 또는 '??' 사용)", tok)
			}
			v, err := strconv.ParseUint(tok, 16, 8)
			if err != nil {
				return nil, fmt.Errorf("잘못된 16진수 토큰 '%s': %w", tok, err)
			}
			tokens = append(tokens, PatternToken{Value: byte(v)})
		}
	}
	if len(tokens) == 0 {
		return nil, errors.New("검색할 Hex 패턴을 입력하세요")
	}
	return tokens, nil
}

// SearchHexPattern scans data for a wildcard-capable hex pattern.
func SearchHexPattern(data []byte, patternStr string, maxResults int) ([]Match, error) {
	tokens, err := ParseHexPattern(patternStr)
	if err != nil {
		return nil, err
	}
	return searchHexTokens(data, tokens, maxResults), nil
}

func searchHexTokens(data []byte, tokens []PatternToken, maxResults int) []Match {
	patLen := len(tokens)
	total := len(data)
	if patLen == 0 || patLen > total {
		return nil
	}
	if maxResults <= 0 {
		maxResults = 500
	}

	hasWildcard := false
	for _, t := range tokens {
		if t.IsWildcard {
			hasWildcard = true
			break
		}
	}

	matches := make([]Match, 0, 16)
	if !hasWildcard {
		needle := make([]byte, patLen)
		for i, t := range tokens {
			needle[i] = t.Value
		}
		pos := 0
		for pos <= total-patLen && len(matches) < maxResults {
			idx := bytes.Index(data[pos:], needle)
			if idx < 0 {
				break
			}
			actual := pos + idx
			matches = append(matches, buildMatch(data, actual, patLen))
			pos = actual + 1
		}
		return matches
	}

	first := tokens[0]
	limit := total - patLen + 1
	for idx := 0; idx < limit && len(matches) < maxResults; idx++ {
		if !first.IsWildcard && data[idx] != first.Value {
			continue
		}
		ok := true
		for j := 1; j < patLen; j++ {
			if !tokens[j].IsWildcard && data[idx+j] != tokens[j].Value {
				ok = false
				break
			}
		}
		if ok {
			matches = append(matches, buildMatch(data, idx, patLen))
		}
	}
	return matches
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// SearchText scans data for an ASCII/UTF-8 substring (case-insensitive optional).
// Case-insensitive search uses length-preserving ASCII folding so binary byte offsets
// are always exact and never shift or panic on arbitrary non-UTF-8 binary sequences.
func SearchText(data []byte, query string, caseSensitive bool, maxResults int) []Match {
	if query == "" || len(query) > len(data) {
		return nil
	}
	if maxResults <= 0 {
		maxResults = 500
	}
	needle := []byte(query)
	patLen := len(needle)
	matches := make([]Match, 0, 16)

	if caseSensitive {
		pos := 0
		for pos <= len(data)-patLen && len(matches) < maxResults {
			idx := bytes.Index(data[pos:], needle)
			if idx < 0 {
				break
			}
			actual := pos + idx
			matches = append(matches, buildMatch(data, actual, patLen))
			pos = actual + 1
		}
		return matches
	}

	lowerNeedle := make([]byte, patLen)
	for i, b := range needle {
		lowerNeedle[i] = asciiLowerByte(b)
	}
	firstLo := lowerNeedle[0]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - ('a' - 'A')
	}

	limit := len(data) - patLen + 1
	for i := 0; i < limit && len(matches) < maxResults; i++ {
		if data[i] != firstLo && data[i] != firstHi {
			continue
		}
		ok := true
		for j := 1; j < patLen; j++ {
			if asciiLowerByte(data[i+j]) != lowerNeedle[j] {
				ok = false
				break
			}
		}
		if ok {
			matches = append(matches, buildMatch(data, i, patLen))
		}
	}
	return matches
}

// SearchRegex scans an in-memory byte slice for a regular expression pattern.
func SearchRegex(data []byte, pattern string, caseSensitive bool, maxResults int) ([]Match, error) {
	return SearchRegexReader(bytes.NewReader(data), len(data), pattern, caseSensitive, maxResults)
}

// SearchRegexReader streams r (of total length total) in 1 MiB sliding windows with 8 KiB overlap
// to find regular expression matches without materializing large buffers in memory.
func SearchRegexReader(r io.ReaderAt, total int, pattern string, caseSensitive bool, maxResults int) ([]Match, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, errors.New("검색할 정규식 패턴을 입력하세요")
	}
	expr := pattern
	if !caseSensitive {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("정규식 컴파일 오류: %w", err)
	}
	if r == nil || total <= 0 {
		return nil, nil
	}
	if maxResults <= 0 {
		maxResults = 500
	}

	const (
		chunkSize = 1024 * 1024
		overlap   = 8192
	)
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	var matches []Match
	coveredEnd := 0

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		toRead := chunkSize + overlap
		if base+toRead > total {
			toRead = total - base
		}
		n, rerr := r.ReadAt(buf[:toRead], int64(base))
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return matches, fmt.Errorf("정규식 스트리밍 읽기 실패 (0x%X): %w", base, rerr)
		}
		if n <= 0 {
			break
		}
		isLast := base+n >= total
		window := buf[:n]

		startPos := 0
		if coveredEnd > base {
			startPos = coveredEnd - base
			if startPos >= n {
				continue
			}
		}

		for pos := startPos; pos < n && len(matches) < maxResults; {
			loc := re.FindIndex(window[pos:])
			if loc == nil {
				break
			}
			mStart := pos + loc[0]
			mEnd := pos + loc[1]
			if mEnd == mStart {
				// Guard against zero-length matches causing infinite loops
				pos = mEnd + 1
				continue
			}
			if !isLast && mStart >= chunkSize {
				break
			}
			m := buildMatch(window, mStart, mEnd-mStart)
			m.Offset = base + mStart
			matches = append(matches, m)
			if base+mEnd > coveredEnd {
				coveredEnd = base + mEnd
			}
			pos = mEnd
		}
	}
	return matches, nil
}

func buildMatch(data []byte, offset, length int) Match {
	end := offset + length
	if end > offset+16 {
		end = offset + 16
	}
	if end > len(data) {
		end = len(data)
	}
	chunk := data[offset:end]
	hexParts := make([]string, len(chunk))
	var asc strings.Builder
	for i, b := range chunk {
		hexParts[i] = fmt.Sprintf("%02X", b)
		if b >= 32 && b <= 126 {
			asc.WriteByte(b)
		} else {
			asc.WriteByte('.')
		}
	}
	hexPreview := strings.Join(hexParts, " ")
	if length > 16 {
		hexPreview += " …"
	}
	return Match{
		Offset:       offset,
		Length:       length,
		PreviewHex:   hexPreview,
		PreviewASCII: asc.String(),
	}
}

func isPrintableStringByte(b byte) bool {
	return (b >= 32 && b <= 126) || b == 9
}

// ExtractStrings extracts printable ASCII, UTF-16LE, and UTF-16BE sequences of at least minLength characters.
func ExtractStrings(data []byte, minLength int, maxCount int) []ExtractedString {
	if minLength < 3 {
		minLength = 3
	}
	if maxCount <= 0 {
		maxCount = 1500
	}
	total := len(data)
	if total > 64*1024*1024 {
		total = 64 * 1024 * 1024
		data = data[:total]
	}
	return extractStringsWindow(data, 0, total, minLength, maxCount, nil)
}

func extractStringsWindow(data []byte, baseOffset int, acceptBefore int, minLength int, maxCount int, prevTail []byte) []ExtractedString {
	total := len(data)
	if total == 0 || maxCount <= 0 {
		return nil
	}

	byteBefore := func(localIdx int) (byte, bool) {
		if localIdx > 0 {
			return data[localIdx-1], true
		}
		rel := len(prevTail) + localIdx - 1
		if rel >= 0 && rel < len(prevTail) {
			return prevTail[rel], true
		}
		return 0, false
	}

	// Collect ASCII, UTF-16LE, and UTF-16BE independently (each capped at maxCount)
	// so dense ASCII regions never starve UTF-16 strings at earlier or interleaved offsets.
	asciiRes := make([]ExtractedString, 0, 32)
	start := -1
	for i, b := range data {
		if isPrintableStringByte(b) {
			if start == -1 {
				start = i
			}
		} else {
			if start != -1 && start < acceptBefore && (i-start) >= minLength {
				if pb, ok := byteBefore(start); !ok || !isPrintableStringByte(pb) {
					asciiRes = append(asciiRes, ExtractedString{
						Offset:   baseOffset + start,
						Length:   i - start,
						Encoding: "ASCII",
						Text:     string(data[start:i]),
					})
					if len(asciiRes) >= maxCount {
						start = -1
						break
					}
				}
			}
			start = -1
		}
	}
	if start != -1 && start < acceptBefore && (total-start) >= minLength && len(asciiRes) < maxCount {
		if pb, ok := byteBefore(start); !ok || !isPrintableStringByte(pb) {
			asciiRes = append(asciiRes, ExtractedString{
				Offset:   baseOffset + start,
				Length:   total - start,
				Encoding: "ASCII",
				Text:     string(data[start:total]),
			})
		}
	}

	// 2. UTF-16LE strings
	utf16LERes := make([]ExtractedString, 0, 16)
	i := 0
	for i < total-1 && len(utf16LERes) < maxCount {
		if data[i] >= 32 && data[i] <= 126 && data[i+1] == 0 {
			uStart := i
			var sb strings.Builder
			for i < total-1 && data[i] >= 32 && data[i] <= 126 && data[i+1] == 0 {
				sb.WriteByte(data[i])
				i += 2
			}
			if uStart < acceptBefore && sb.Len() >= minLength {
				// Skip if continuing a UTF-16LE string from previous chunk
				p2, ok2 := byteBefore(uStart - 1)
				p1, ok1 := byteBefore(uStart)
				if ok1 && ok2 && p2 >= 32 && p2 <= 126 && p1 == 0 {
					continue
				}
				// Skip ghost match inside a UTF-16BE string ([0x00, char, 0x00, char])
				if ok1 && p1 == 0 && i < total && data[i] >= 32 && data[i] <= 126 {
					continue
				}
				utf16LERes = append(utf16LERes, ExtractedString{
					Offset:   baseOffset + uStart,
					Length:   sb.Len() * 2,
					Encoding: "UTF-16LE",
					Text:     sb.String(),
				})
			}
		} else {
			i++
		}
	}

	// 3. UTF-16BE strings
	utf16BERes := make([]ExtractedString, 0, 16)
	i = 0
	for i < total-1 && len(utf16BERes) < maxCount {
		if data[i] == 0 && data[i+1] >= 32 && data[i+1] <= 126 {
			uStart := i
			var sb strings.Builder
			for i < total-1 && data[i] == 0 && data[i+1] >= 32 && data[i+1] <= 126 {
				sb.WriteByte(data[i+1])
				i += 2
			}
			if uStart < acceptBefore && sb.Len() >= minLength {
				// Skip ghost match inside a UTF-16LE string ([char, 0x00, char, 0x00])
				if p1, ok1 := byteBefore(uStart); ok1 && p1 >= 32 && p1 <= 126 {
					continue
				}
				// Skip if continuing a UTF-16BE string from previous chunk
				p2, ok2 := byteBefore(uStart - 1)
				p1, ok1 := byteBefore(uStart)
				if ok1 && ok2 && p2 == 0 && p1 >= 32 && p1 <= 126 {
					continue
				}
				utf16BERes = append(utf16BERes, ExtractedString{
					Offset:   baseOffset + uStart,
					Length:   sb.Len() * 2,
					Encoding: "UTF-16BE",
					Text:     sb.String(),
				})
			}
		} else {
			i++
		}
	}

	results := make([]ExtractedString, 0, len(asciiRes)+len(utf16LERes)+len(utf16BERes))
	results = append(results, asciiRes...)
	results = append(results, utf16LERes...)
	results = append(results, utf16BERes...)

	results = sortAndDedupStrings(results)
	if len(results) > maxCount {
		results = results[:maxCount]
	}
	return results
}

func sortAndDedupStrings(results []ExtractedString) []ExtractedString {
	if len(results) <= 1 {
		return results
	}
	sort.Slice(results, func(a, b int) bool {
		if results[a].Offset != results[b].Offset {
			return results[a].Offset < results[b].Offset
		}
		return results[a].Encoding < results[b].Encoding
	})

	// Remove exact duplicates and odd-offset UTF-16LE/BE ±1 byte-shifted shadow duplicates
	// when surrounded by 0x00 padding (including across streaming chunk boundaries).
	filtered := make([]ExtractedString, 0, len(results))
	for idx, cur := range results {
		if idx > 0 {
			prev := results[idx-1]
			if prev.Offset == cur.Offset && prev.Encoding == cur.Encoding && prev.Length == cur.Length {
				continue
			}
		}
		if (cur.Encoding == "UTF-16LE" || cur.Encoding == "UTF-16BE") && cur.Offset%2 != 0 {
			shadow := false
			for j := idx - 1; j >= 0 && cur.Offset-results[j].Offset <= 1; j-- {
				other := results[j]
				if other.Offset == cur.Offset-1 && other.Length == cur.Length && other.Text == cur.Text && other.Encoding != cur.Encoding {
					shadow = true
					break
				}
			}
			if !shadow {
				for j := idx + 1; j < len(results) && results[j].Offset-cur.Offset <= 1; j++ {
					other := results[j]
					if other.Offset == cur.Offset+1 && other.Length == cur.Length && other.Text == cur.Text && other.Encoding != cur.Encoding {
						shadow = true
						break
					}
				}
			}
			if shadow {
				continue
			}
		}
		filtered = append(filtered, cur)
	}
	return filtered
}

func extendTruncatedString(r io.ReaderAt, limit int, s ExtractedString) ExtractedString {
	const maxExtendedBytes = 64 * 1024
	if s.Length >= maxExtendedBytes {
		return s
	}
	cur := s.Offset + s.Length
	if cur >= limit {
		return s
	}
	var sb strings.Builder
	sb.WriteString(s.Text)
	var chunk [4096]byte
	for cur < limit && s.Length < maxExtendedBytes {
		remLimit := limit - cur
		remCap := maxExtendedBytes - s.Length
		want := len(chunk)
		if remLimit < want {
			want = remLimit
		}
		if remCap < want {
			want = remCap
		}
		if s.Encoding != "ASCII" {
			want &^= 1
		}
		if want <= 0 {
			break
		}
		n, rerr := r.ReadAt(chunk[:want], int64(cur))
		if n <= 0 {
			break
		}
		done := false
		switch s.Encoding {
		case "ASCII":
			for j := 0; j < n; j++ {
				if !isPrintableStringByte(chunk[j]) {
					done = true
					break
				}
				sb.WriteByte(chunk[j])
				s.Length++
				cur++
			}
		case "UTF-16LE":
			pairs := n &^ 1
			for j := 0; j < pairs; j += 2 {
				if !(chunk[j] >= 32 && chunk[j] <= 126 && chunk[j+1] == 0) {
					done = true
					break
				}
				sb.WriteByte(chunk[j])
				s.Length += 2
				cur += 2
			}
			if pairs == 0 {
				done = true
			}
		case "UTF-16BE":
			pairs := n &^ 1
			for j := 0; j < pairs; j += 2 {
				if !(chunk[j] == 0 && chunk[j+1] >= 32 && chunk[j+1] <= 126) {
					done = true
					break
				}
				sb.WriteByte(chunk[j+1])
				s.Length += 2
				cur += 2
			}
			if pairs == 0 {
				done = true
			}
		default:
			done = true
		}
		if done || (rerr != nil && !errors.Is(rerr, io.EOF)) || n < want {
			break
		}
	}
	s.Text = sb.String()
	return s
}

// SearchHexPatternReader scans r in 256 KB sliding windows without copying the entire file into RAM.
func SearchHexPatternReader(r io.ReaderAt, total int, patternStr string, maxResults int) ([]Match, error) {
	tokens, err := ParseHexPattern(patternStr)
	if err != nil {
		return nil, err
	}
	patLen := len(tokens)
	if r == nil || patLen == 0 || patLen > total {
		return nil, nil
	}
	if maxResults <= 0 {
		maxResults = 500
	}

	const chunkSize = 256 * 1024
	overlap := patLen - 1
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	matches := make([]Match, 0, 16)

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > total {
			readLen = total - base
		}
		n, rerr := r.ReadAt(buf[:readLen], int64(base))
		if n < patLen {
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return matches, rerr
			}
			break
		}
		sub := searchHexTokens(buf[:n], tokens, maxResults-len(matches))
		for _, m := range sub {
			if m.Offset < chunkSize {
				m.Offset += base
				matches = append(matches, m)
				if len(matches) >= maxResults {
					break
				}
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return matches, rerr
		}
	}
	return matches, nil
}

// SearchTextReader scans r in 256 KB sliding windows without copying the entire file into RAM.
func SearchTextReader(r io.ReaderAt, total int, query string, caseSensitive bool, maxResults int) []Match {
	patLen := len(query)
	if r == nil || patLen == 0 || patLen > total {
		return nil
	}
	if maxResults <= 0 {
		maxResults = 500
	}

	const chunkSize = 256 * 1024
	overlap := patLen - 1
	allocLen := chunkSize + overlap
	if total < allocLen {
		allocLen = total
	}
	buf := make([]byte, allocLen)
	matches := make([]Match, 0, 16)

	for base := 0; base < total && len(matches) < maxResults; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > total {
			readLen = total - base
		}
		n, _ := r.ReadAt(buf[:readLen], int64(base))
		if n < patLen {
			break
		}
		sub := SearchText(buf[:n], query, caseSensitive, maxResults-len(matches))
		for _, m := range sub {
			if m.Offset < chunkSize {
				m.Offset += base
				matches = append(matches, m)
				if len(matches) >= maxResults {
					break
				}
			}
		}
	}
	return matches
}

// ExtractStringsReader streams through r in 256 KB overlapping windows via ReadAt (up to 256 MiB)
// to extract ASCII, UTF-16LE, and UTF-16BE strings across the full binary without materializing the file.
func ExtractStringsReader(r io.ReaderAt, total int, minLength int, maxCount int) []ExtractedString {
	if r == nil || total <= 0 {
		return nil
	}
	if minLength < 3 {
		minLength = 3
	}
	if maxCount <= 0 {
		maxCount = 1500
	}
	limit := total
	const maxScanBytes = 256 * 1024 * 1024
	if limit > maxScanBytes {
		limit = maxScanBytes
	}

	const (
		chunkSize = 256 * 1024
		overlap   = 4096
	)
	allocLen := chunkSize + overlap
	if limit < allocLen {
		allocLen = limit
	}
	buf := make([]byte, allocLen)
	var prevTail [2]byte
	results := make([]ExtractedString, 0, 128)

	for base := 0; base < limit && len(results) < maxCount; base += chunkSize {
		readLen := chunkSize + overlap
		if base+readLen > limit {
			readLen = limit - base
		}
		n, rerr := r.ReadAt(buf[:readLen], int64(base))
		if n <= 0 {
			break
		}
		var tailSlice []byte
		if base >= 2 {
			if tn, _ := r.ReadAt(prevTail[:], int64(base-2)); tn == 2 {
				tailSlice = prevTail[:]
			}
		} else if base == 1 {
			if tn, _ := r.ReadAt(prevTail[:1], 0); tn == 1 {
				tailSlice = prevTail[:1]
			}
		}
		acceptBefore := chunkSize
		reachedEnd := false
		if base+n >= limit || n < acceptBefore {
			acceptBefore = n
			reachedEnd = true
		}
		// Allow +1 slack during chunk scan so boundary shadow dedup doesn't underfill maxCount.
		want := maxCount - len(results) + 1
		sub := extractStringsWindow(buf[:n], base, acceptBefore, minLength, want, tailSlice)
		if !reachedEnd {
			winEnd := base + n
			for k := range sub {
				if sub[k].Offset+sub[k].Length >= winEnd {
					sub[k] = extendTruncatedString(r, limit, sub[k])
				}
			}
		}
		results = append(results, sub...)
		if reachedEnd || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			break
		}
	}
	results = sortAndDedupStrings(results)
	if len(results) > maxCount {
		results = results[:maxCount]
	}
	return results
}
