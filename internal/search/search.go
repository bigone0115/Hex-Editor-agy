package search

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	cleaned := strings.TrimSpace(patternStr)
	cleaned = strings.ReplaceAll(cleaned, ",", " ")
	cleaned = strings.ReplaceAll(cleaned, "0x", "")
	cleaned = strings.ReplaceAll(cleaned, "0X", "")
	if cleaned == "" {
		return nil, errors.New("검색할 Hex 패턴을 입력하세요")
	}

	parts := strings.Fields(cleaned)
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
	results := make([]ExtractedString, 0, 64)
	total := len(data)
	if total == 0 || maxCount <= 0 {
		return results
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

	// 1. ASCII strings
	start := -1
	for i, b := range data {
		if isPrintableStringByte(b) {
			if start == -1 {
				start = i
			}
		} else {
			if start != -1 && start < acceptBefore && (i-start) >= minLength {
				if pb, ok := byteBefore(start); !ok || !isPrintableStringByte(pb) {
					results = append(results, ExtractedString{
						Offset:   baseOffset + start,
						Length:   i - start,
						Encoding: "ASCII",
						Text:     string(data[start:i]),
					})
					if len(results) >= maxCount {
						return results
					}
				}
			}
			start = -1
		}
	}
	if start != -1 && start < acceptBefore && (total-start) >= minLength && len(results) < maxCount {
		if pb, ok := byteBefore(start); !ok || !isPrintableStringByte(pb) {
			results = append(results, ExtractedString{
				Offset:   baseOffset + start,
				Length:   total - start,
				Encoding: "ASCII",
				Text:     string(data[start:total]),
			})
		}
	}

	// 2. UTF-16LE strings
	i := 0
	for i < total-1 && len(results) < maxCount {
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
				results = append(results, ExtractedString{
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
	i = 0
	for i < total-1 && len(results) < maxCount {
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
				results = append(results, ExtractedString{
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

	sort.Slice(results, func(a, b int) bool {
		if results[a].Offset != results[b].Offset {
			return results[a].Offset < results[b].Offset
		}
		return results[a].Encoding < results[b].Encoding
	})

	// Remove odd-offset UTF-16LE/BE ±1 byte-shifted shadow duplicates when surrounded by 0x00 padding
	if len(results) > 1 {
		filtered := make([]ExtractedString, 0, len(results))
		for idx, cur := range results {
			if (cur.Encoding == "UTF-16LE" || cur.Encoding == "UTF-16BE") && cur.Offset%2 != 0 {
				shadow := false
				if idx > 0 {
					prev := results[idx-1]
					if prev.Offset == cur.Offset-1 && prev.Length == cur.Length && prev.Text == cur.Text && prev.Encoding != cur.Encoding {
						shadow = true
					}
				}
				if !shadow && idx+1 < len(results) {
					next := results[idx+1]
					if next.Offset == cur.Offset+1 && next.Length == cur.Length && next.Text == cur.Text && next.Encoding != cur.Encoding {
						shadow = true
					}
				}
				if shadow {
					continue
				}
			}
			filtered = append(filtered, cur)
		}
		results = filtered
	}
	return results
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
		n, _ := r.ReadAt(buf[:readLen], int64(base))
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
		sub := extractStringsWindow(buf[:n], base, acceptBefore, minLength, maxCount-len(results), tailSlice)
		results = append(results, sub...)
		if reachedEnd {
			break
		}
	}
	return results
}
