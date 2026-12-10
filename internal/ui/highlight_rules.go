package ui

import (
	"encoding/hex"
	"fmt"
	"image/color"
	"strconv"
	"strings"
)

// ByteHighlightRule defines a user-configurable byte/range/pattern colorization rule for HexCanvas.
type ByteHighlightRule struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // "byte", "range", "pattern"
	Value      byte   `json:"value,omitempty"`
	Min        byte   `json:"min,omitempty"`
	Max        byte   `json:"max,omitempty"`
	PatternHex string `json:"pattern_hex,omitempty"`
	ColorHex   string `json:"color_hex"`
	Enabled    bool   `json:"enabled"`
}

// DefaultHighlightRules returns three practical reverse-engineering presets (disabled by default until toggled on).
func DefaultHighlightRules() []ByteHighlightRule {
	return []ByteHighlightRule{
		{Name: "NOP (0x90)", Kind: "byte", Value: 0x90, ColorHex: "#98C379", Enabled: false},
		{Name: "INT3 브레이크포인트 (0xCC)", Kind: "byte", Value: 0xCC, ColorHex: "#E06C75", Enabled: false},
		{Name: "0xFF 패딩", Kind: "byte", Value: 0xFF, ColorHex: "#C678DD", Enabled: false},
	}
}

// Describe returns a concise human-readable rule specification string.
func (r ByteHighlightRule) Describe() string {
	switch r.Kind {
	case "range":
		return fmt.Sprintf("0x%02X..0x%02X", r.Min, r.Max)
	case "pattern":
		return strings.ToUpper(strings.TrimSpace(r.PatternHex))
	default:
		return fmt.Sprintf("0x%02X", r.Value)
	}
}

// ParseHighlightRuleSpec parses user input such as "0x90", "CC", "0x20-0x7E", "20..7E", or "4D 5A 90"
// into a ByteHighlightRule (without Name/ColorHex filled yet).
func ParseHighlightRuleSpec(raw string) (ByteHighlightRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ByteHighlightRule{}, fmt.Errorf("규칙 값을 입력하세요 (예: 0x90, 0x20-0x7E, 4D 5A)")
	}
	// Check range separator (".." or "-")
	for _, sep := range []string{"..", "-"} {
		if idx := strings.Index(s, sep); idx > 0 {
			lo, err1 := parseByteLiteral(s[:idx])
			hi, err2 := parseByteLiteral(s[idx+len(sep):])
			if err1 != nil || err2 != nil {
				return ByteHighlightRule{}, fmt.Errorf("잘못된 바이트 범위 '%s' (예: 0x20-0x7E)", s)
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			return ByteHighlightRule{Kind: "range", Min: lo, Max: hi, Enabled: true}, nil
		}
	}
	// Check multi-byte hex pattern (whitespace-separated or >2 hex digits without 0x)
	fields := strings.Fields(s)
	if len(fields) > 1 {
		var hexParts strings.Builder
		var rawBytes []byte
		for _, tok := range fields {
			b, err := parseByteLiteral(tok)
			if err != nil {
				return ByteHighlightRule{}, fmt.Errorf("잘못된 패턴 바이트 '%s'", tok)
			}
			rawBytes = append(rawBytes, b)
			if hexParts.Len() > 0 {
				hexParts.WriteByte(' ')
			}
			fmt.Fprintf(&hexParts, "%02X", b)
		}
		if len(rawBytes) > 16 {
			return ByteHighlightRule{}, fmt.Errorf("패턴 길이는 최대 16바이트입니다")
		}
		return ByteHighlightRule{Kind: "pattern", PatternHex: hexParts.String(), Enabled: true}, nil
	}
	// Single byte literal ("0x90", "90")
	if b, err := parseByteLiteral(s); err == nil {
		return ByteHighlightRule{Kind: "byte", Value: b, Enabled: true}, nil
	}
	// Compact hex pattern without spaces ("4D5A")
	clean := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(clean) >= 4 && len(clean)%2 == 0 && len(clean) <= 32 {
		dec, err := hex.DecodeString(clean)
		if err == nil && len(dec) >= 2 {
			var parts []string
			for _, b := range dec {
				parts = append(parts, fmt.Sprintf("%02X", b))
			}
			return ByteHighlightRule{Kind: "pattern", PatternHex: strings.Join(parts, " "), Enabled: true}, nil
		}
	}
	return ByteHighlightRule{}, fmt.Errorf("해석할 수 없는 규칙 '%s' (예: 0x90, 0x20-0x7E, 4D 5A)", s)
}

func parseByteLiteral(tok string) (byte, error) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return 0, fmt.Errorf("빈 바이트")
	}
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		v, err := strconv.ParseUint(t[2:], 16, 8)
		return byte(v), err
	}
	// Treat 1-2 hex digits as hex byte (e.g. "90", "CC", "FF")
	if len(t) <= 2 {
		if v, err := strconv.ParseUint(t, 16, 8); err == nil {
			return byte(v), nil
		}
	}
	v, err := strconv.ParseUint(t, 0, 8)
	return byte(v), err
}

type compiledPatternRule struct {
	pat []byte
	col color.NRGBA
}

// CompiledHighlightRules provides O(1) per-byte lookup plus compact multi-byte pattern matching during canvas paint.
type CompiledHighlightRules struct {
	hasAny   bool
	byteMask [256]bool
	byteCol  [256]color.NRGBA
	patterns []compiledPatternRule
}

// CompileHighlightRules compiles active rules into a fast lookup table for 60fps canvas rendering.
func CompileHighlightRules(rules []ByteHighlightRule) *CompiledHighlightRules {
	c := &CompiledHighlightRules{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		col, _, ok := parseHexColor(r.ColorHex, InstrumentColors.SignalAmber)
		if !ok {
			col = InstrumentColors.SignalAmber
		}
		switch r.Kind {
		case "byte":
			c.byteMask[r.Value] = true
			c.byteCol[r.Value] = col
			c.hasAny = true
		case "range":
			lo, hi := int(r.Min), int(r.Max)
			if lo > hi {
				lo, hi = hi, lo
			}
			for v := lo; v <= hi; v++ {
				c.byteMask[v] = true
				c.byteCol[v] = col
			}
			c.hasAny = true
		case "pattern":
			clean := strings.ReplaceAll(strings.TrimSpace(r.PatternHex), " ", "")
			if dec, err := hex.DecodeString(clean); err == nil && len(dec) > 0 {
				c.patterns = append(c.patterns, compiledPatternRule{pat: dec, col: col})
				c.hasAny = true
			}
		}
	}
	if !c.hasAny {
		return nil
	}
	return c
}

// MatchColor returns the highlight color for rowBytes[col] if any enabled rule matches.
func (c *CompiledHighlightRules) MatchColor(rowBytes []byte, col int) (color.NRGBA, bool) {
	if c == nil || !c.hasAny || col < 0 || col >= len(rowBytes) {
		return color.NRGBA{}, false
	}
	// Pattern rules take precedence over single-byte/range rules
	for _, pr := range c.patterns {
		pLen := len(pr.pat)
		startMin := col - pLen + 1
		if startMin < 0 {
			startMin = 0
		}
		for s := startMin; s <= col && s+pLen <= len(rowBytes); s++ {
			matched := true
			for k := 0; k < pLen; k++ {
				if rowBytes[s+k] != pr.pat[k] {
					matched = false
					break
				}
			}
			if matched {
				return pr.col, true
			}
		}
	}
	b := rowBytes[col]
	if c.byteMask[b] {
		return c.byteCol[b], true
	}
	return color.NRGBA{}, false
}
