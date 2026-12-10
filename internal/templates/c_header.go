package templates

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reCBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reCLineComment  = regexp.MustCompile(`//[^\n]*`)
	reCDefine       = regexp.MustCompile(`(?m)^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([0-9xXa-fA-F]+)\s*$`)
	reCTypedefBlock = regexp.MustCompile(`(?s)typedef\s+(struct|union)(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\s*\{([^{}]*)\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;`)
	reCNamedStruct  = regexp.MustCompile(`(?s)\b(struct|union)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^{}]*)\}\s*;`)
)

// IsCHeaderSource heuristically identifies C struct header definitions (.h) that should be
// automatically transpiled into .hexpat syntax before evaluation.
func IsCHeaderSource(src string) bool {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") {
		return false
	}
	// If the script already uses .hexpat placement syntax ("@ 0x..." or "@ $") or native ImHex
	// shorthand types without typedef struct, let the native .hexpat engine handle it directly.
	if strings.Contains(trimmed, "@ 0x") || strings.Contains(trimmed, "@ $") || strings.Contains(trimmed, "using ") {
		return false
	}
	if strings.Contains(trimmed, "typedef struct") || strings.Contains(trimmed, "typedef union") {
		return true
	}
	if strings.Contains(trimmed, "#pragma pack") || strings.Contains(trimmed, "#include <stdint.h>") || strings.Contains(trimmed, "#include <cstdint>") {
		return true
	}
	cTypeHints := []string{"uint8_t", "uint16_t", "uint32_t", "uint64_t", "int16_t", "int32_t", "int64_t", "unsigned ", "DWORD ", "WORD ", "BYTE ", "ULONG ", "USHORT "}
	if strings.Contains(trimmed, "struct ") {
		for _, hint := range cTypeHints {
			if strings.Contains(trimmed, hint) {
				return true
			}
		}
	}
	return false
}

func mapCTypeToHexpat(rawType string) (string, bool) {
	cleaned := strings.TrimSpace(rawType)
	for _, qual := range []string{"const ", "volatile ", "struct ", "union "} {
		cleaned = strings.ReplaceAll(cleaned, qual, "")
	}
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	switch cleaned {
	case "uint8_t", "unsigned char", "BYTE", "UCHAR", "u_char", "__u8", "uint8":
		return "u8", true
	case "int8_t", "signed char", "CHAR", "__s8", "int8":
		return "s8", true
	case "char":
		return "char", true
	case "uint16_t", "unsigned short", "unsigned short int", "WORD", "USHORT", "u_short", "__u16", "uint16", "wchar_t":
		return "u16", true
	case "int16_t", "short", "short int", "signed short", "SHORT", "__s16", "int16":
		return "s16", true
	case "uint32_t", "unsigned int", "unsigned long", "unsigned long int", "DWORD", "UINT", "ULONG", "u_int", "__u32", "uint32":
		return "u32", true
	case "int32_t", "int", "signed int", "long", "long int", "signed long", "INT", "LONG", "__s32", "int32":
		return "s32", true
	case "uint64_t", "unsigned long long", "unsigned long long int", "QWORD", "ULONGLONG", "UINT64", "size_t", "__u64", "uint64":
		return "u64", true
	case "int64_t", "long long", "long long int", "signed long long", "LONGLONG", "INT64", "ssize_t", "ptrdiff_t", "__s64", "int64":
		return "s64", true
	case "float":
		return "float", true
	case "double":
		return "double", true
	case "bool", "_Bool":
		return "u8", true
	default:
		// Allow referencing previously defined struct/typedef names
		if isValidCIdent(cleaned) {
			return cleaned, true
		}
		return "", false
	}
}

func isValidCIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
				return false
			}
		} else {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
	}
	return true
}

// ConvertCHeaderToHexpat transpiles a C struct/union header (.h) into an AGY-HEX .hexpat script
// and returns (rootStructName, hexpatSource, error).
func ConvertCHeaderToHexpat(src string) (string, string, error) {
	noComments := reCBlockComment.ReplaceAllString(src, " ")
	noComments = reCLineComment.ReplaceAllString(noComments, "")

	defines := make(map[string]string)
	for _, m := range reCDefine.FindAllStringSubmatch(noComments, -1) {
		defines[m[1]] = m[2]
	}

	// Collect typedef struct/union and named struct/union blocks in source order.
	type cBlock struct {
		pos   int
		kind  string
		name  string
		body  string
		alias string
	}
	var blocks []cBlock
	usedRanges := make([][2]int, 0, 8)
	for _, idx := range reCTypedefBlock.FindAllStringSubmatchIndex(noComments, -1) {
		kind := noComments[idx[2]:idx[3]]
		tagName := ""
		if idx[4] >= 0 {
			tagName = noComments[idx[4]:idx[5]]
		}
		body := noComments[idx[6]:idx[7]]
		alias := noComments[idx[8]:idx[9]]
		blocks = append(blocks, cBlock{pos: idx[0], kind: kind, name: alias, alias: tagName, body: body})
		usedRanges = append(usedRanges, [2]int{idx[0], idx[1]})
	}
	for _, idx := range reCNamedStruct.FindAllStringSubmatchIndex(noComments, -1) {
		overlaps := false
		for _, r := range usedRanges {
			if idx[0] >= r[0] && idx[0] < r[1] {
				overlaps = true
				break
			}
		}
		if overlaps {
			continue
		}
		kind := noComments[idx[2]:idx[3]]
		name := noComments[idx[4]:idx[5]]
		body := noComments[idx[6]:idx[7]]
		blocks = append(blocks, cBlock{pos: idx[0], kind: kind, name: name, body: body})
	}
	if len(blocks) == 0 {
		return "", "", fmt.Errorf("C 헤더에서 파싱 가능한 struct/union 정의를 찾지 못했습니다")
	}

	// Sort blocks by appearance order
	for i := 0; i < len(blocks); i++ {
		for j := i + 1; j < len(blocks); j++ {
			if blocks[j].pos < blocks[i].pos {
				blocks[i], blocks[j] = blocks[j], blocks[i]
			}
		}
	}

	var out strings.Builder
	out.WriteString("// Auto-converted from C header (.h)\n")
	out.WriteString("#pragma endian little\n\n")

	rootName := ""
	totalFields := 0
	for _, blk := range blocks {
		out.WriteString(fmt.Sprintf("%s %s {\n", blk.kind, blk.name))
		stmts := strings.Split(blk.body, ";")
		for _, stmt := range stmts {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || strings.HasPrefix(stmt, "#") {
				continue
			}
			// Handle comma-separated declarators e.g. "uint16_t a, b[4];"
			commaParts := strings.Split(stmt, ",")
			firstPart := strings.TrimSpace(commaParts[0])
			tokens := strings.Fields(firstPart)
			if len(tokens) < 2 {
				continue
			}
			declName := tokens[len(tokens)-1]
			baseTypeRaw := strings.Join(tokens[:len(tokens)-1], " ")
			// Move pointer '*' from name to ignore unsupported pointers cleanly (treat as u64 pointer)
			isPtr := false
			if strings.HasPrefix(declName, "*") || strings.HasSuffix(baseTypeRaw, "*") {
				isPtr = true
				declName = strings.TrimLeft(declName, "*")
				baseTypeRaw = strings.TrimRight(baseTypeRaw, "* ")
			}
			hxType, ok := mapCTypeToHexpat(baseTypeRaw)
			if isPtr {
				hxType, ok = "u64", true
			}
			if !ok {
				continue
			}

			emitField := func(decl string) {
				decl = strings.TrimSpace(strings.TrimLeft(decl, "*"))
				if decl == "" {
					return
				}
				// Strip C bitfield width suffix ": N" -> store as container type if simple or skip complex bitfield
				if colon := strings.IndexByte(decl, ':'); colon >= 0 {
					decl = strings.TrimSpace(decl[:colon])
				}
				arrSuffix := ""
				if lb := strings.IndexByte(decl, '['); lb >= 0 {
					rb := strings.IndexByte(decl[lb:], ']')
					if rb > 0 {
						dim := strings.TrimSpace(decl[lb+1 : lb+rb])
						if rep, found := defines[dim]; found {
							dim = rep
						}
						arrSuffix = "[" + dim + "]"
						decl = strings.TrimSpace(decl[:lb])
					}
				}
				if !isValidCIdent(decl) {
					return
				}
				out.WriteString(fmt.Sprintf("    %s %s%s;\n", hxType, decl, arrSuffix))
				totalFields++
			}
			emitField(declName)
			for _, extra := range commaParts[1:] {
				emitField(extra)
			}
		}
		out.WriteString("};\n\n")
		if blk.alias != "" && blk.alias != blk.name {
			out.WriteString(fmt.Sprintf("using %s = %s;\n\n", blk.alias, blk.name))
		}
		rootName = blk.name
	}

	if totalFields == 0 || rootName == "" {
		return "", "", fmt.Errorf("C 구조체에서 변환 가능한 필드를 찾지 못했습니다")
	}
	out.WriteString(fmt.Sprintf("%s %s_root @ 0x00;\n", rootName, strings.ToLower(rootName)))
	return rootName, out.String(), nil
}
