package demangle

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	maxSymbolLen   = 4096
	maxParseDepth  = 32
	maxPathParts   = 64
	maxParamCount  = 64
)

// Demangle converts a mangled C++ (Itanium ABI / MSVC) or Rust (Legacy / v0) symbol
// into a readable signature. If name is not mangled or malformed, it returns name unchanged.
func Demangle(name string) string {
	s := strings.TrimSpace(name)
	if len(s) == 0 || len(s) > maxSymbolLen {
		return name
	}

	// Preserve DLL!Symbol prefix for PE imports while demangling the symbol portion.
	if bang := strings.IndexByte(s, '!'); bang > 0 && bang+1 < len(s) {
		prefix := s[:bang+1]
		sym := s[bang+1:]
		if d := Demangle(sym); d != sym {
			return prefix + d
		}
		return name
	}

	// Strip optional macOS double underscore for Itanium/Rust symbols
	if strings.HasPrefix(s, "__Z") {
		if out, ok := demangleItanium(s[1:]); ok {
			return out
		}
	}
	if strings.HasPrefix(s, "_Z") {
		if out, ok := demangleItanium(s); ok {
			return out
		}
	}
	if strings.HasPrefix(s, "__R") {
		if out, ok := demangleRustV0(s[1:]); ok {
			return out
		}
	}
	if strings.HasPrefix(s, "_R") {
		if out, ok := demangleRustV0(s); ok {
			return out
		}
	}
	if strings.HasPrefix(s, "?") {
		if out, ok := demangleMSVC(s); ok {
			return out
		}
	}
	return name
}

// --- Itanium C++ ABI & Rust Legacy Demangler (_Z...) ---

type itaniumParser struct {
	s     string
	pos   int
	depth int
	subs  []string
}

func demangleItanium(sym string) (string, bool) {
	p := &itaniumParser{s: sym, pos: 2}
	if p.pos >= len(p.s) {
		return "", false
	}

	// Special prefixes: _ZTV (vtable), _ZTI (typeinfo), _ZTS (typeinfo name)
	prefix := ""
	if p.pos+2 <= len(p.s) && p.s[p.pos] == 'T' {
		switch p.s[p.pos+1] {
		case 'V':
			prefix = "vtable for "
			p.pos += 2
		case 'I':
			prefix = "typeinfo for "
			p.pos += 2
		case 'S':
			prefix = "typeinfo name for "
			p.pos += 2
		}
	}

	var qualName string
	var ok bool
	isConstMethod := false
	isRustLegacy := false

	if p.peek() == 'N' {
		qualName, isConstMethod, isRustLegacy, ok = p.parseNestedName(false)
	} else {
		qualName, ok = p.parseUnqualifiedName("")
	}
	if !ok || qualName == "" {
		return "", false
	}
	if prefix != "" {
		return prefix + qualName, true
	}
	if isRustLegacy {
		return qualName, true
	}

	// Parse function parameter types if remaining bytes exist
	if p.pos < len(p.s) {
		params, pok := p.parseParamList()
		if pok {
			sig := qualName + "(" + strings.Join(params, ", ") + ")"
			if isConstMethod {
				sig += " const"
			}
			return sig, true
		}
	}
	if isConstMethod {
		return qualName + " const", true
	}
	return qualName, true
}

func (p *itaniumParser) peek() byte {
	if p.pos >= len(p.s) {
		return 0
	}
	return p.s[p.pos]
}

func (p *itaniumParser) parseNumber() (int, bool) {
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
		p.pos++
		if p.pos-start > 6 {
			return 0, false
		}
	}
	if p.pos == start {
		return 0, false
	}
	v, err := strconv.Atoi(p.s[start:p.pos])
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func (p *itaniumParser) parseSourceName() (string, bool) {
	n, ok := p.parseNumber()
	if !ok || n == 0 || p.pos+n > len(p.s) {
		return "", false
	}
	out := p.s[p.pos : p.pos+n]
	p.pos += n
	return out, true
}

func (p *itaniumParser) parseNestedName(isType bool) (string, bool, bool, bool) {
	if p.peek() != 'N' {
		return "", false, false, false
	}
	p.pos++ // consume 'N'
	isConst := false
	for p.pos < len(p.s) {
		c := p.peek()
		if c == 'K' {
			isConst = true
			p.pos++
		} else if c == 'V' || c == 'r' || c == 'R' || c == 'O' {
			p.pos++
		} else {
			break
		}
	}

	var parts []string
	lastClass := ""
	for p.pos < len(p.s) && p.peek() != 'E' && len(parts) < maxPathParts {
		if p.peek() == 'S' {
			sub, sok := p.parseSubstitution()
			if !sok {
				return "", false, false, false
			}
			parts = append(parts, sub)
			lastClass = sub
			continue
		}
		if p.peek() == 'I' {
			// Template args attached to previous part
			targs, tok := p.parseTemplateArgs()
			if !tok {
				return "", false, false, false
			}
			if len(parts) > 0 {
				parts[len(parts)-1] += "<" + strings.Join(targs, ", ") + ">"
				if isType || p.peek() != 'E' {
					p.subs = append(p.subs, strings.Join(parts, "::"))
				}
			}
			continue
		}
		seg, sok := p.parseUnqualifiedName(lastClass)
		if !sok {
			return "", false, false, false
		}
		parts = append(parts, seg)
		lastClass = seg
		// Per Itanium C++ ABI 5.1.8, the terminal unqualified function name in a nested encoding
		// is not added to the substitution table; enclosing prefixes and nested types are.
		if isType || p.peek() != 'E' {
			p.subs = append(p.subs, strings.Join(parts, "::"))
		}
	}
	if p.peek() != 'E' || len(parts) == 0 {
		return "", false, false, false
	}
	p.pos++ // consume 'E'

	// Detect Rust legacy hash segment at end (17 chars: 'h' + 16 hex digits)
	isRust := false
	if len(parts) >= 2 && isRustLegacyHash(parts[len(parts)-1]) {
		isRust = true
		parts = parts[:len(parts)-1]
	}
	for i := range parts {
		if strings.Contains(parts[i], "$") || strings.Contains(parts[i], "..") {
			parts[i] = decodeRustLegacySegment(parts[i])
			isRust = true
		}
	}
	return strings.Join(parts, "::"), isConst, isRust, true
}

func isRustLegacyHash(seg string) bool {
	if len(seg) != 17 || seg[0] != 'h' {
		return false
	}
	for i := 1; i < 17; i++ {
		c := seg[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

var rustLegacyReplacer = strings.NewReplacer(
	"$LT$", "<",
	"$GT$", ">",
	"$RF$", "&",
	"$BP$", "*",
	"$C$", ",",
	"$SP$", "@",
	"$u20$", " ",
	"$u22$", "\"",
	"$u27$", "'",
	"$u2b$", "+",
	"$u3b$", ";",
	"$u5b$", "[",
	"$u5d$", "]",
	"$u7b$", "{",
	"$u7d$", "}",
	"$u7e$", "~",
	"..", "::",
)

func decodeRustLegacySegment(seg string) string {
	return rustLegacyReplacer.Replace(seg)
}

var itaniumOperators = map[string]string{
	"nw": "operator new", "na": "operator new[]", "dl": "operator delete", "da": "operator delete[]",
	"pl": "operator+", "mi": "operator-", "ml": "operator*", "dv": "operator/", "rm": "operator%",
	"eq": "operator==", "ne": "operator!=", "lt": "operator<", "gt": "operator>", "le": "operator<=", "ge": "operator>=",
	"aS": "operator=", "pL": "operator+=", "mI": "operator-=",
	"ix": "operator[]", "cl": "operator()", "pt": "operator->", "ls": "operator<<", "rs": "operator>>",
}

func (p *itaniumParser) parseUnqualifiedName(className string) (string, bool) {
	if p.pos >= len(p.s) {
		return "", false
	}
	c := p.peek()
	if c >= '0' && c <= '9' {
		return p.parseSourceName()
	}
	if p.pos+2 <= len(p.s) {
		pair := p.s[p.pos : p.pos+2]
		if pair == "C1" || pair == "C2" || pair == "C3" {
			p.pos += 2
			if className != "" {
				return className, true
			}
			return "constructor", true
		}
		if pair == "D0" || pair == "D1" || pair == "D2" {
			p.pos += 2
			if className != "" {
				return "~" + className, true
			}
			return "~destructor", true
		}
		if op, ok := itaniumOperators[pair]; ok {
			p.pos += 2
			return op, true
		}
	}
	return "", false
}

func (p *itaniumParser) parseSubstitution() (string, bool) {
	if p.pos+1 >= len(p.s) || p.s[p.pos] != 'S' {
		return "", false
	}
	switch p.s[p.pos+1] {
	case 't':
		p.pos += 2
		return "std", true
	case 'a':
		p.pos += 2
		return "std::allocator", true
	case 'b':
		p.pos += 2
		return "std::basic_string", true
	case 's':
		p.pos += 2
		return "std::string", true
	case 'i':
		p.pos += 2
		return "std::istream", true
	case 'o':
		p.pos += 2
		return "std::ostream", true
	case 'd':
		p.pos += 2
		return "std::iostream", true
	case '_':
		p.pos += 2
		if len(p.subs) > 0 {
			return p.subs[0], true
		}
		return "T0", true
	default:
		// S<seq>_
		p.pos++
		start := p.pos
		for p.pos < len(p.s) && p.s[p.pos] != '_' {
			p.pos++
		}
		if p.pos >= len(p.s) {
			return "", false
		}
		seqStr := p.s[start:p.pos]
		p.pos++ // consume '_'
		idx, err := strconv.ParseInt(seqStr, 36, 32)
		if err == nil && int(idx)+1 < len(p.subs) {
			return p.subs[int(idx)+1], true
		}
		return "T" + seqStr, true
	}
}

func (p *itaniumParser) parseTemplateArgs() ([]string, bool) {
	if p.peek() != 'I' || p.depth >= maxParseDepth {
		return nil, false
	}
	p.pos++ // consume 'I'
	p.depth++
	defer func() { p.depth-- }()
	var args []string
	for p.pos < len(p.s) && p.peek() != 'E' && len(args) < maxParamCount {
		t, ok := p.parseType()
		if !ok {
			return nil, false
		}
		args = append(args, t)
	}
	if p.peek() != 'E' {
		return nil, false
	}
	p.pos++
	return args, true
}

func (p *itaniumParser) parseParamList() ([]string, bool) {
	var params []string
	for p.pos < len(p.s) && len(params) < maxParamCount {
		if p.peek() == 'v' && len(params) == 0 && p.pos+1 == len(p.s) {
			p.pos++
			return nil, true
		}
		t, ok := p.parseType()
		if !ok {
			return nil, false
		}
		params = append(params, t)
	}
	return params, true
}

var itaniumBuiltins = map[byte]string{
	'v': "void", 'w': "wchar_t", 'b': "bool", 'c': "char", 'a': "signed char", 'h': "unsigned char",
	's': "short", 't': "unsigned short", 'i': "int", 'j': "unsigned int",
	'l': "long", 'm': "unsigned long", 'x': "long long", 'y': "unsigned long long",
	'f': "float", 'd': "double", 'e': "long double", 'z': "...",
}

func (p *itaniumParser) parseType() (string, bool) {
	if p.pos >= len(p.s) || p.depth >= maxParseDepth {
		return "", false
	}
	p.depth++
	defer func() { p.depth-- }()

	c := p.peek()
	if bt, ok := itaniumBuiltins[c]; ok {
		p.pos++
		return bt, true
	}
	switch c {
	case 'P':
		p.pos++
		inner, ok := p.parseType()
		if !ok {
			return "", false
		}
		res := inner + "*"
		p.subs = append(p.subs, res)
		return res, true
	case 'R':
		p.pos++
		inner, ok := p.parseType()
		if !ok {
			return "", false
		}
		res := inner + "&"
		p.subs = append(p.subs, res)
		return res, true
	case 'O':
		p.pos++
		inner, ok := p.parseType()
		if !ok {
			return "", false
		}
		res := inner + "&&"
		p.subs = append(p.subs, res)
		return res, true
	case 'K':
		p.pos++
		inner, ok := p.parseType()
		if !ok {
			return "", false
		}
		res := "const " + inner
		p.subs = append(p.subs, res)
		return res, true
	case 'V':
		p.pos++
		inner, ok := p.parseType()
		if !ok {
			return "", false
		}
		res := "volatile " + inner
		p.subs = append(p.subs, res)
		return res, true
	case 'T':
		// Template parameter reference: T_, T0_, T1_...
		p.pos++
		if p.peek() == '_' {
			p.pos++
			return "T0", true
		}
		start := p.pos
		for p.pos < len(p.s) && p.s[p.pos] != '_' {
			p.pos++
		}
		if p.pos < len(p.s) && p.s[p.pos] == '_' {
			seq := p.s[start:p.pos]
			p.pos++
			if idx, err := strconv.ParseInt(seq, 36, 32); err == nil {
				return fmt.Sprintf("T%d", idx+1), true
			}
			return "T" + seq, true
		}
		return "", false
	case 'S':
		sub, ok := p.parseSubstitution()
		if !ok {
			return "", false
		}
		// Handle std::<name>[<template-args>] (e.g. St6vectorIiSaIiEE) or SaI...E
		if sub == "std" && p.pos < len(p.s) && p.peek() >= '0' && p.peek() <= '9' {
			if seg, sok := p.parseSourceName(); sok {
				sub = "std::" + seg
				p.subs = append(p.subs, sub)
			}
		}
		if p.peek() == 'I' {
			if targs, tok := p.parseTemplateArgs(); tok {
				sub += "<" + strings.Join(targs, ", ") + ">"
				p.subs = append(p.subs, sub)
			}
		}
		return sub, true
	case 'N':
		name, _, _, ok := p.parseNestedName(true)
		return name, ok
	default:
		if c >= '0' && c <= '9' {
			name, ok := p.parseSourceName()
			if !ok {
				return "", false
			}
			p.subs = append(p.subs, name)
			if p.peek() == 'I' {
				if targs, tok := p.parseTemplateArgs(); tok {
					name += "<" + strings.Join(targs, ", ") + ">"
					p.subs = append(p.subs, name)
				}
			}
			return name, true
		}
	}
	return "", false
}

// --- Rust v0 Demangler (_R...) ---

func demangleRustV0(sym string) (string, bool) {
	if !strings.HasPrefix(sym, "_R") || len(sym) < 4 {
		return "", false
	}
	pos := 2
	var parts []string
	var parsePath func(depth int) bool
	parseIdent := func() (string, bool) {
		// Optional disambiguator: s<base62>_
		if pos < len(sym) && sym[pos] == 's' {
			pos++
			for pos < len(sym) && sym[pos] != '_' {
				pos++
			}
			if pos < len(sym) && sym[pos] == '_' {
				pos++
			}
		}
		if pos < len(sym) && sym[pos] == 'u' {
			pos++ // punycode marker
		}
		start := pos
		for pos < len(sym) && sym[pos] >= '0' && sym[pos] <= '9' {
			pos++
		}
		if pos == start {
			return "", false
		}
		n, err := strconv.Atoi(sym[start:pos])
		if err != nil || n <= 0 || n > 512 {
			return "", false
		}
		if pos < len(sym) && sym[pos] == '_' {
			pos++
		}
		if pos+n > len(sym) {
			return "", false
		}
		ident := sym[pos : pos+n]
		pos += n
		return ident, true
	}

	parsePath = func(depth int) bool {
		if depth >= maxParseDepth || pos >= len(sym) {
			return false
		}
		tag := sym[pos]
		pos++
		switch tag {
		case 'C': // Crate root
			id, ok := parseIdent()
			if !ok {
				return false
			}
			parts = append(parts, id)
			return true
		case 'N': // Nested: N <ns> <path> <ident>
			if pos >= len(sym) {
				return false
			}
			pos++ // skip namespace char (v/t/c/C/...)
			if !parsePath(depth + 1) {
				return false
			}
			id, ok := parseIdent()
			if !ok {
				return false
			}
			parts = append(parts, id)
			return true
		case 'M', 'X': // Inherent / Trait impl: skip disambiguator + path
			if !parsePath(depth + 1) {
				return false
			}
			return true
		default:
			return false
		}
	}

	if !parsePath(0) || len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "::"), true
}

// --- MSVC C++ Demangler (?...) ---

func demangleMSVC(sym string) (string, bool) {
	if !strings.HasPrefix(sym, "?") || len(sym) < 4 {
		return "", false
	}
	rest := sym[1:]
	special := ""
	switch {
	case strings.HasPrefix(rest, "?0"):
		special = "ctor"
		rest = rest[2:]
	case strings.HasPrefix(rest, "?1"):
		special = "dtor"
		rest = rest[2:]
	case strings.HasPrefix(rest, "?2"):
		special = "operator new"
		rest = rest[2:]
	case strings.HasPrefix(rest, "?3"):
		special = "operator delete"
		rest = rest[2:]
	case strings.HasPrefix(rest, "?4"):
		special = "operator="
		rest = rest[2:]
	case strings.HasPrefix(rest, "?_7"):
		special = "`vftable'"
		rest = rest[3:]
	}

	endName := strings.Index(rest, "@@")
	if endName <= 0 {
		return "", false
	}
	namePart := rest[:endName]
	sigPart := rest[endName+2:]

	rawSegs := strings.Split(namePart, "@")
	var segs []string
	for _, seg := range rawSegs {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	if len(segs) == 0 {
		return "", false
	}

	// MSVC lists innermost name first, then enclosing class/namespaces: reverse to Namespace::Class::Func
	for i, j := 0, len(segs)-1; i < j; i, j = i+1, j-1 {
		segs[i], segs[j] = segs[j], segs[i]
	}

	className := segs[len(segs)-1]
	switch special {
	case "ctor":
		segs = append(segs, className)
	case "dtor":
		segs = append(segs, "~"+className)
	case "":
	default:
		segs = append(segs, special)
	}
	qualName := strings.Join(segs, "::")
	if special == "`vftable'" {
		return qualName, true
	}

	// Decode basic access, virtual/static qualifier, return type, and parameter types
	access := ""
	isMethod := false
	isStatic := false
	isFreeFunc := false
	sigPos := 0
	if len(sigPart) > 0 {
		switch sigPart[0] {
		case 'Q', 'R', 'S', 'U', 'V':
			access = "public: "
			isMethod = true
		case 'I', 'J', 'K', 'M', 'N':
			access = "protected: "
			isMethod = true
		case 'A', 'B', 'C', 'E', 'F':
			access = "private: "
			isMethod = true
		case 'Y':
			isFreeFunc = true
		}
		if sigPart[0] == 'U' || sigPart[0] == 'V' || sigPart[0] == 'M' || sigPart[0] == 'N' || sigPart[0] == 'E' || sigPart[0] == 'F' {
			access += "virtual "
		} else if sigPart[0] == 'S' || sigPart[0] == 'K' || sigPart[0] == 'C' {
			access += "static "
			isStatic = true
		}
		sigPos = 1
	}

	if isMethod || isFreeFunc {
		// Skip x64 'E' pointer qualifier & 'this' CV qualifier (A/B/C/D) on non-static methods
		if isMethod && !isStatic {
			if sigPos < len(sigPart) && sigPart[sigPos] == 'E' {
				sigPos++
			}
			if sigPos < len(sigPart) && (sigPart[sigPos] == 'A' || sigPart[sigPos] == 'B' || sigPart[sigPos] == 'C' || sigPart[sigPos] == 'D') {
				sigPos++
			}
		}
		// Calling convention byte (A=__cdecl, E=__thiscall, G=__stdcall, I=__fastcall)
		if sigPos < len(sigPart) && (sigPart[sigPos] == 'A' || sigPart[sigPos] == 'E' || sigPart[sigPos] == 'G' || sigPart[sigPos] == 'I') {
			sigPos++
		}
		retType := ""
		if special == "ctor" || special == "dtor" {
			if sigPos < len(sigPart) && sigPart[sigPos] == '@' {
				sigPos++
			}
		} else {
			rt, nextPos, ok := parseMSVCType(sigPart, sigPos, 0)
			if ok {
				retType = rt + " "
				sigPos = nextPos
			}
		}
		params, ok := parseMSVCParams(sigPart, sigPos)
		if ok {
			return fmt.Sprintf("%s%s%s(%s)", access, retType, qualName, strings.Join(params, ", ")), true
		}
	}
	return fmt.Sprintf("%s%s(...)", access, qualName), true
}

func parseMSVCParams(s string, pos int) ([]string, bool) {
	if pos >= len(s) {
		return nil, false
	}
	if s[pos] == 'X' {
		return nil, true // (void)
	}
	var params []string
	for pos < len(s) && len(params) < maxParamCount {
		if s[pos] == '@' || s[pos] == 'Z' {
			return params, true
		}
		t, nextPos, ok := parseMSVCType(s, pos, 0)
		if !ok || nextPos <= pos {
			return nil, false
		}
		params = append(params, t)
		pos = nextPos
	}
	return params, len(params) > 0
}

func parseMSVCType(s string, pos int, depth int) (string, int, bool) {
	if pos >= len(s) || depth >= maxParseDepth {
		return "", pos, false
	}
	switch s[pos] {
	case 'X':
		return "void", pos + 1, true
	case 'C':
		return "signed char", pos + 1, true
	case 'D':
		return "char", pos + 1, true
	case 'E':
		return "unsigned char", pos + 1, true
	case 'F':
		return "short", pos + 1, true
	case 'G':
		return "unsigned short", pos + 1, true
	case 'H':
		return "int", pos + 1, true
	case 'I':
		return "unsigned int", pos + 1, true
	case 'J':
		return "long", pos + 1, true
	case 'K':
		return "unsigned long", pos + 1, true
	case 'M':
		return "float", pos + 1, true
	case 'N':
		return "double", pos + 1, true
	case '_':
		if pos+1 >= len(s) {
			return "", pos, false
		}
		switch s[pos+1] {
		case 'N':
			return "bool", pos + 2, true
		case 'J':
			return "__int64", pos + 2, true
		case 'K':
			return "unsigned __int64", pos + 2, true
		case 'W':
			return "wchar_t", pos + 2, true
		}
	case 'P', 'Q', 'A', 'B':
		suffix := "*"
		if s[pos] == 'A' || s[pos] == 'B' {
			suffix = "&"
		}
		cur := pos + 1
		if cur < len(s) && s[cur] == 'E' {
			cur++ // x64 __ptr64 qualifier
		}
		isConst := false
		if cur < len(s) {
			if s[cur] == 'B' || s[cur] == 'D' {
				isConst = true
				cur++
			} else if s[cur] == 'A' || s[cur] == 'C' {
				cur++
			}
		}
		inner, nextPos, ok := parseMSVCType(s, cur, depth+1)
		if !ok {
			return "", pos, false
		}
		if isConst {
			return "const " + inner + suffix, nextPos, true
		}
		return inner + suffix, nextPos, true
	case 'V', 'U', 'T': // class / struct / union name terminated by @@
		end := strings.Index(s[pos+1:], "@@")
		if end <= 0 {
			return "", pos, false
		}
		rawSegs := strings.Split(s[pos+1:pos+1+end], "@")
		var parts []string
		for i := len(rawSegs) - 1; i >= 0; i-- {
			if rawSegs[i] != "" {
				parts = append(parts, rawSegs[i])
			}
		}
		if len(parts) == 0 {
			return "", pos, false
		}
		return strings.Join(parts, "::"), pos + 1 + end + 2, true
	}
	return "", pos, false
}
