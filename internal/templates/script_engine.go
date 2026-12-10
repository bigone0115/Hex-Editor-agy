package templates

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"hex_editor_agy/internal/checksum"
)

// ParseTemplateAuto detects JSON, C header (.h), or dynamic script (.hexpat/.bt) format and evaluates it against data.
func ParseTemplateAuto(raw []byte, data []byte) (string, []Field, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil, fmt.Errorf("빈 템플릿 파일입니다")
	}
	if trimmed[0] == '{' {
		return ParseCustomJSONTemplate(trimmed, data)
	}
	src := string(raw)
	if IsCHeaderSource(src) {
		if rootName, hx, err := ConvertCHeaderToHexpat(src); err == nil {
			title, fields, perr := ParseScriptTemplate(hx, data)
			if perr == nil {
				if title == "" || title == "SCRIPT_TEMPLATE" {
					title = "C_HEADER:" + rootName
				}
				return title, fields, nil
			}
		}
	}
	return ParseScriptTemplate(src, data)
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokIdent
	tokNum
	tokStr
	tokSym
)

type scriptToken struct {
	kind tokKind
	val  string
	line int
}

func tokenizeScript(src string) ([]scriptToken, error) {
	// Strip UTF-8 BOM if present
	src = strings.TrimPrefix(src, "\xEF\xBB\xBF")
	var out []scriptToken
	i := 0
	n := len(src)
	line := 1
	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		// Line comment // or # (with explicit #pragma endian big|little support)
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '#' {
			start := i
			for i < n && src[i] != '\n' {
				i++
			}
			dir := strings.TrimSpace(src[start+1 : i])
			if strings.HasPrefix(dir, "pragma") {
				flds := strings.Fields(dir)
				if len(flds) >= 3 && flds[0] == "pragma" && flds[1] == "endian" {
					out = append(out,
						scriptToken{kind: tokIdent, val: "endian", line: line},
						scriptToken{kind: tokIdent, val: flds[2], line: line},
						scriptToken{kind: tokSym, val: ";", line: line},
					)
				}
			}
			continue
		}
		// Block comment /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			startLine := line
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("line %d: 닫히지 않은 블록 주석(/*)", startLine)
			}
			continue
		}
		// String literal
		if c == '"' {
			startLine := line
			i++
			var sb strings.Builder
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					i++
					switch src[i] {
					case '"':
						sb.WriteByte('"')
					case '\\':
						sb.WriteByte('\\')
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte('\\')
						sb.WriteByte(src[i])
					}
					i++
					continue
				}
				if src[i] == '\n' {
					line++
				}
				sb.WriteByte(src[i])
				i++
			}
			if i >= n {
				return nil, fmt.Errorf("line %d: 닫히지 않은 문자열 리터럴", startLine)
			}
			out = append(out, scriptToken{kind: tokStr, val: sb.String(), line: startLine})
			i++
			continue
		}
		// Number literal (decimal or 0xHex)
		if c >= '0' && c <= '9' {
			start := i
			if c == '0' && i+1 < n && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < n && isHexDigit(src[i]) {
					i++
				}
			} else {
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
				}
			}
			out = append(out, scriptToken{kind: tokNum, val: src[start:i], line: line})
			continue
		}
		// Identifier (UTF-8 aware)
		r, rSize := utf8.DecodeRuneInString(src[i:])
		if unicode.IsLetter(r) || r == '_' {
			start := i
			i += rSize
			for i < n {
				nr, nsz := utf8.DecodeRuneInString(src[i:])
				if unicode.IsLetter(nr) || unicode.IsDigit(nr) || nr == '_' {
					i += nsz
				} else {
					break
				}
			}
			out = append(out, scriptToken{kind: tokIdent, val: src[start:i], line: line})
			continue
		}
		// 2-char operators
		if i+1 < n {
			two := src[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" || two == "&&" || two == "||" || two == "<<" || two == ">>" {
				out = append(out, scriptToken{kind: tokSym, val: two, line: line})
				i += 2
				continue
			}
		}
		if rSize > 1 {
			out = append(out, scriptToken{kind: tokSym, val: src[i : i+rSize], line: line})
			i += rSize
			continue
		}
		out = append(out, scriptToken{kind: tokSym, val: string(c), line: line})
		i++
	}
	out = append(out, scriptToken{kind: tokEOF, line: line})
	return out, nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

type scriptVal struct {
	isStr bool
	num   int64
	str   string
}

type scriptFieldMeta struct {
	offset    int64
	size      int
	bigEndian bool
}

const (
	maxScriptChecksums  = 256
	maxScriptCallDepth  = 16
	maxScriptStructArr  = 512
	maxScriptEnumItems  = 512
	maxScriptBitMembers = 64
)

type scriptStructDef struct {
	name      string
	bodyStart int
	isUnion   bool
}

type scriptEnumDef struct {
	name     string
	baseType string
	byVal    map[int64]string
}

type scriptBitfieldMember struct {
	name string
	bits int
}

type scriptBitfieldDef struct {
	name     string
	baseType string
	size     int
	members  []scriptBitfieldMember
}

type scriptVM struct {
	toks       []scriptToken
	idx        int
	data       []byte
	totalSize  int64
	pos        int
	bo         binary.ByteOrder
	name       string
	vars       map[string]scriptVal
	fieldMeta  map[string]scriptFieldMeta
	structs    map[string]scriptStructDef
	enums      map[string]scriptEnumDef
	bitfields  map[string]scriptBitfieldDef
	aliases    map[string]string
	fields     []Field
	checksums  []checksum.ChecksumSpec
	depth      int
	callDepth  int
	exprDepth  int
	steps      int
	maxStep    int
	dryRun     bool
	strictVars bool
}

// ParseScriptTemplate executes a dynamic binary template script supporting
// variables, arithmetic expressions, seek/skip, if/else, for, while, and repeat loops.
func ParseScriptTemplate(scriptText string, data []byte) (string, []Field, error) {
	name, fields, _, err := ParseScriptTemplateWithChecksums(scriptText, data, int64(len(data)))
	return name, fields, err
}

// ParseScriptTemplateWithChecksums executes a dynamic binary template script and returns
// both parsed structure fields and any explicit checksum(...) declarations.
func ParseScriptTemplateWithChecksums(scriptText string, data []byte, totalFileSize int64) (string, []Field, []checksum.ChecksumSpec, error) {
	if totalFileSize < int64(len(data)) {
		totalFileSize = int64(len(data))
	}
	toks, err := tokenizeScript(scriptText)
	if err != nil {
		return "", nil, nil, err
	}
	vm := &scriptVM{
		toks:      toks,
		data:      data,
		totalSize: totalFileSize,
		bo:        binary.LittleEndian,
		name:      "CUSTOM_SCRIPT_TEMPLATE",
		vars:      make(map[string]scriptVal),
		fieldMeta: make(map[string]scriptFieldMeta),
		structs:   make(map[string]scriptStructDef),
		enums:     make(map[string]scriptEnumDef),
		bitfields: make(map[string]scriptBitfieldDef),
		aliases:   make(map[string]string),
		fields:    make([]Field, 0, 64),
		depth:     1,
		maxStep:   8192,
	}

	// Placeholder root node (updated at end with resolved name)
	vm.fields = append(vm.fields, Field{
		Name:     vm.name,
		TypeName: "ScriptTemplate",
		Offset:   0,
		Size:     minInt(len(data), 64),
		Color:    0xFFE5A93C,
		Depth:    0,
	})

	if err := vm.execBlock(false); err != nil {
		return "", nil, nil, err
	}
	vm.fields[0].Name = vm.name
	vm.fields[0].ValueStr = fmt.Sprintf("%d parsed nodes", len(vm.fields)-1)
	for i := range vm.checksums {
		vm.checksums[i].TemplateName = vm.name
	}
	return vm.name, vm.fields, vm.checksums, nil
}

func (vm *scriptVM) peek() scriptToken {
	if vm.idx >= len(vm.toks) {
		return scriptToken{kind: tokEOF}
	}
	return vm.toks[vm.idx]
}

func (vm *scriptVM) next() scriptToken {
	t := vm.peek()
	if vm.idx < len(vm.toks) {
		vm.idx++
	}
	return t
}

func (vm *scriptVM) expectSym(s string) error {
	t := vm.next()
	if t.kind != tokSym || t.val != s {
		return fmt.Errorf("line %d: '%s' 기호가 필요하지만 '%s'가 발견되었습니다", t.line, s, t.val)
	}
	return nil
}

func (vm *scriptVM) skipBlock() error {
	if err := vm.expectSym("{"); err != nil {
		return err
	}
	brace := 1
	for brace > 0 {
		t := vm.next()
		if t.kind == tokEOF {
			return fmt.Errorf("닫히지 않은 '{' 블록이 있습니다")
		}
		if t.kind == tokSym && t.val == "{" {
			brace++
		} else if t.kind == tokSym && t.val == "}" {
			brace--
		}
	}
	return nil
}

func (vm *scriptVM) execBlock(stopAtBrace bool) error {
	for {
		vm.steps++
		if vm.steps > vm.maxStep {
			return fmt.Errorf("스크립트 실행 한도(%d 스텝)를 초과했습니다 (무한 루프 방지)", vm.maxStep)
		}
		t := vm.peek()
		if t.kind == tokEOF {
			if stopAtBrace {
				return fmt.Errorf("닫히지 않은 '{' 블록이 있습니다")
			}
			return nil
		}
		if stopAtBrace && t.kind == tokSym && t.val == "}" {
			vm.next()
			return nil
		}
		if t.kind == tokSym && t.val == ";" {
			vm.next()
			continue
		}
		if err := vm.execStmt(); err != nil {
			return err
		}
	}
}

func isPrimType(s string) bool {
	switch s {
	case "u8", "uint8", "i8", "int8", "s8",
		"u16", "uint16", "i16", "int16", "s16",
		"u32", "uint32", "i32", "int32", "s32",
		"u64", "uint64", "i64", "int64", "s64",
		"f32", "float32", "float", "f64", "float64", "double",
		"char", "ascii", "bytes":
		return true
	}
	return false
}

func (vm *scriptVM) resolveAlias(typ string) string {
	cur := typ
	for depth := 0; depth < 8; depth++ {
		next, ok := vm.aliases[cur]
		if !ok || next == cur {
			break
		}
		cur = next
	}
	return cur
}

func (vm *scriptVM) parseOptionalAtOffset() (bool, int, error) {
	if vm.peek().kind != tokSym || vm.peek().val != "@" {
		return false, 0, nil
	}
	vm.next() // consume '@'
	v, err := vm.evalExpr()
	if err != nil {
		return false, 0, err
	}
	off := v.num
	if off < 0 {
		off = 0
	}
	if off > int64(len(vm.data)) {
		off = int64(len(vm.data))
	}
	return true, int(off), nil
}

func (vm *scriptVM) parseOptionalBracketLen() (int64, bool, error) {
	if vm.peek().kind != tokSym || vm.peek().val != "[" {
		return -1, false, nil
	}
	vm.next()
	v, err := vm.evalExpr()
	if err != nil {
		return -1, false, err
	}
	if err := vm.expectSym("]"); err != nil {
		return -1, false, err
	}
	n := v.num
	if n < 0 {
		n = 0
	}
	return n, true, nil
}

func (vm *scriptVM) execStmt() error {
	t := vm.peek()
	if t.kind != tokIdent {
		return fmt.Errorf("line %d: 예상치 못한 토큰 '%s'", t.line, t.val)
	}

	switch t.val {
	case "name":
		vm.next()
		strTok := vm.next()
		if strTok.kind != tokStr {
			return fmt.Errorf("line %d: name 뒤에는 문자열이 와야 합니다", strTok.line)
		}
		vm.name = strTok.val
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		return nil

	case "endian":
		vm.next()
		dir := strings.ToLower(vm.next().val)
		if dir == "big" || dir == "be" {
			vm.bo = binary.BigEndian
		} else {
			vm.bo = binary.LittleEndian
		}
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		return nil

	case "import":
		vm.next()
		for vm.peek().kind != tokEOF {
			tk := vm.next()
			if tk.kind == tokSym && tk.val == ";" {
				break
			}
		}
		return nil

	case "using":
		// using Alias = TargetType;
		vm.next()
		aliasTok := vm.next()
		if aliasTok.kind != tokIdent {
			return fmt.Errorf("line %d: using 별칭 이름이 필요합니다", aliasTok.line)
		}
		if err := vm.expectSym("="); err != nil {
			return err
		}
		targetTok := vm.next()
		if targetTok.kind != tokIdent {
			return fmt.Errorf("line %d: using 대상 타입 이름이 필요합니다", targetTok.line)
		}
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		vm.aliases[aliasTok.val] = targetTok.val
		return nil

	case "typedef":
		// typedef TargetType Alias;
		vm.next()
		targetTok := vm.next()
		if targetTok.kind != tokIdent {
			return fmt.Errorf("line %d: typedef 대상 타입 이름이 필요합니다", targetTok.line)
		}
		aliasTok := vm.next()
		if aliasTok.kind != tokIdent {
			return fmt.Errorf("line %d: typedef 별칭 이름이 필요합니다", aliasTok.line)
		}
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		vm.aliases[aliasTok.val] = targetTok.val
		return nil

	case "le", "be":
		// Per-declaration endian override: e.g. be u32 width; or le MyStruct hdr @ 0x80;
		qual := vm.next().val
		prevBO := vm.bo
		if qual == "be" {
			vm.bo = binary.BigEndian
		} else {
			vm.bo = binary.LittleEndian
		}
		err := vm.execStmt()
		vm.bo = prevBO
		return err

	case "checksum":
		return vm.execChecksumDecl()

	case "struct":
		return vm.execStructDef(false)

	case "union":
		return vm.execStructDef(true)

	case "enum":
		return vm.execEnumDef()

	case "bitfield":
		return vm.execBitfieldDef()

	case "seek", "skip":
		kw := vm.next().val
		if err := vm.expectSym("("); err != nil {
			return err
		}
		v, err := vm.evalExpr()
		if err != nil {
			return err
		}
		if err := vm.expectSym(")"); err != nil {
			return err
		}
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		var nextPos int64
		if kw == "seek" {
			nextPos = v.num
		} else if sum, ok := checkedAdd64(int64(vm.pos), v.num); ok {
			nextPos = sum
		} else if v.num > 0 {
			nextPos = int64(len(vm.data))
		} else {
			nextPos = 0
		}
		if nextPos < 0 {
			nextPos = 0
		}
		if nextPos > int64(len(vm.data)) {
			nextPos = int64(len(vm.data))
		}
		vm.pos = int(nextPos)
		return nil

	case "let":
		vm.next()
		varName := vm.next()
		if varName.kind != tokIdent {
			return fmt.Errorf("line %d: 변수 이름이 필요합니다", varName.line)
		}
		if err := vm.expectSym("="); err != nil {
			return err
		}
		v, err := vm.evalExpr()
		if err != nil {
			return err
		}
		vm.vars[varName.val] = v
		if vm.peek().kind == tokSym && vm.peek().val == ";" {
			vm.next()
		}
		return nil

	case "if":
		return vm.execIf()

	case "while":
		vm.next()
		condStart := vm.idx
		const maxLoopIter = 2048
		for iter := 0; iter <= maxLoopIter; iter++ {
			vm.idx = condStart
			if err := vm.expectSym("("); err != nil {
				return err
			}
			cond, err := vm.evalExpr()
			if err != nil {
				return err
			}
			if err := vm.expectSym(")"); err != nil {
				return err
			}
			if cond.num == 0 {
				return vm.skipBlock()
			}
			if iter == maxLoopIter {
				return fmt.Errorf("while 반복문이 최대 허용 횟수(%d회)를 초과했습니다", maxLoopIter)
			}
			if err := vm.expectSym("{"); err != nil {
				return err
			}
			if err := vm.execBlock(true); err != nil {
				return err
			}
		}
		return nil

	case "repeat":
		vm.next()
		if err := vm.expectSym("("); err != nil {
			return err
		}
		cntVal, err := vm.evalExpr()
		if err != nil {
			return err
		}
		if err := vm.expectSym(")"); err != nil {
			return err
		}
		count := int(cntVal.num)
		if count > 2048 {
			count = 2048
		}
		bodyStart := vm.idx
		if count <= 0 {
			return vm.skipBlock()
		}
		prevI, hadPrevI := vm.vars["_i"]
		defer func() {
			if hadPrevI {
				vm.vars["_i"] = prevI
			} else {
				delete(vm.vars, "_i")
			}
		}()
		for iter := 0; iter < count; iter++ {
			vm.vars["_i"] = scriptVal{num: int64(iter)}
			vm.idx = bodyStart
			if err := vm.expectSym("{"); err != nil {
				return err
			}
			if err := vm.execBlock(true); err != nil {
				return err
			}
		}
		return nil

	case "for":
		vm.next()
		if err := vm.expectSym("("); err != nil {
			return err
		}
		// Init statement (e.g. let i = 0;)
		if !(vm.peek().kind == tokSym && vm.peek().val == ";") {
			if err := vm.execStmt(); err != nil {
				return err
			}
		} else {
			vm.next()
		}
		condStart := vm.idx
		// Scan past cond ; step ) respecting nested parens
		paren := 0
		for vm.peek().kind != tokEOF {
			tk := vm.peek()
			if tk.kind == tokSym && tk.val == "(" {
				paren++
			} else if tk.kind == tokSym && tk.val == ")" {
				if paren == 0 {
					return fmt.Errorf("line %d: for 조건식 뒤에 ';'가 누락되었습니다", tk.line)
				}
				paren--
			} else if paren == 0 && tk.kind == tokSym && tk.val == ";" {
				break
			}
			vm.next()
		}
		if err := vm.expectSym(";"); err != nil {
			return err
		}
		stepStart := vm.idx
		paren = 1
		for paren > 0 {
			tk := vm.next()
			if tk.kind == tokEOF {
				return fmt.Errorf("for 헤더의 ')'가 누락되었습니다")
			}
			if tk.kind == tokSym && tk.val == "(" {
				paren++
			} else if tk.kind == tokSym && tk.val == ")" {
				paren--
			}
		}
		bodyStart := vm.idx

		const maxForIter = 2048
		for iter := 0; iter <= maxForIter; iter++ {
			vm.idx = condStart
			condOk := true
			if !(vm.peek().kind == tokSym && vm.peek().val == ";") {
				cv, err := vm.evalExpr()
				if err != nil {
					return err
				}
				if !(vm.peek().kind == tokSym && vm.peek().val == ";") {
					return fmt.Errorf("line %d: for 조건식 뒤에 ';'가 필요합니다 (발견: '%s')", vm.peek().line, vm.peek().val)
				}
				condOk = cv.num != 0
			}
			if !condOk {
				vm.idx = bodyStart
				return vm.skipBlock()
			}
			if iter == maxForIter {
				return fmt.Errorf("for 반복문이 최대 허용 횟수(%d회)를 초과했습니다", maxForIter)
			}
			vm.idx = bodyStart
			if err := vm.expectSym("{"); err != nil {
				return err
			}
			if err := vm.execBlock(true); err != nil {
				return err
			}
			// Run step statement
			vm.idx = stepStart
			if !(vm.peek().kind == tokSym && vm.peek().val == ")") {
				if err := vm.execStmt(); err != nil {
					return err
				}
			}
		}
		return nil
	}

	// Primitive or user-defined type declaration (resolving using/typedef aliases)
	resolvedTyp := vm.resolveAlias(t.val)
	if isPrimType(resolvedTyp) {
		return vm.execFieldDecl(resolvedTyp)
	}
	if _, ok := vm.structs[resolvedTyp]; ok {
		return vm.execStructInst(resolvedTyp)
	}
	if _, ok := vm.enums[resolvedTyp]; ok {
		return vm.execEnumInst(resolvedTyp)
	}
	if _, ok := vm.bitfields[resolvedTyp]; ok {
		return vm.execBitfieldInst(resolvedTyp)
	}

	// Variable assignment: x = expr;
	varTok := vm.next()
	if err := vm.expectSym("="); err != nil {
		return err
	}
	v, err := vm.evalExpr()
	if err != nil {
		return err
	}
	vm.vars[varTok.val] = v
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	return nil
}

func (vm *scriptVM) execIf() error {
	vm.next() // consume "if"
	if err := vm.expectSym("("); err != nil {
		return err
	}
	cond, err := vm.evalExpr()
	if err != nil {
		return err
	}
	if err := vm.expectSym(")"); err != nil {
		return err
	}
	if cond.num != 0 {
		if err := vm.expectSym("{"); err != nil {
			return err
		}
		if err := vm.execBlock(true); err != nil {
			return err
		}
		if vm.peek().kind == tokIdent && vm.peek().val == "else" {
			vm.next()
			return vm.skipElseTail()
		}
		return nil
	}
	if err := vm.skipBlock(); err != nil {
		return err
	}
	if vm.peek().kind == tokIdent && vm.peek().val == "else" {
		vm.next()
		if vm.peek().kind == tokIdent && vm.peek().val == "if" {
			return vm.execIf()
		}
		if err := vm.expectSym("{"); err != nil {
			return err
		}
		return vm.execBlock(true)
	}
	return nil
}

func (vm *scriptVM) skipElseTail() error {
	for {
		if vm.peek().kind == tokIdent && vm.peek().val == "if" {
			vm.next()
			if err := vm.expectSym("("); err != nil {
				return err
			}
			paren := 1
			for paren > 0 {
				tk := vm.next()
				if tk.kind == tokEOF {
					return fmt.Errorf("else if 조건의 ')'가 누락되었습니다")
				}
				if tk.kind == tokSym && tk.val == "(" {
					paren++
				} else if tk.kind == tokSym && tk.val == ")" {
					paren--
				}
			}
			if err := vm.skipBlock(); err != nil {
				return err
			}
			if vm.peek().kind == tokIdent && vm.peek().val == "else" {
				vm.next()
				continue
			}
			return nil
		}
		return vm.skipBlock()
	}
}

func primElemSize(typ string) int {
	switch typ {
	case "u8", "uint8", "i8", "int8", "s8":
		return 1
	case "u16", "uint16", "i16", "int16", "s16":
		return 2
	case "u32", "uint32", "i32", "int32", "s32", "f32", "float32", "float":
		return 4
	case "u64", "uint64", "i64", "int64", "s64", "f64", "float64", "double":
		return 8
	}
	return 0
}

func (vm *scriptVM) formatSingleNumeric(typ string, slice []byte) (string, scriptVal, uint32) {
	switch typ {
	case "u8", "uint8":
		v := slice[0]
		return fmt.Sprintf("%d (0x%02X)", v, v), scriptVal{num: int64(v)}, 0xFF4A90E2
	case "i8", "int8", "s8":
		v := int8(slice[0])
		return fmt.Sprintf("%d", v), scriptVal{num: int64(v)}, 0xFF4A90E2
	case "u16", "uint16":
		v := vm.bo.Uint16(slice[:2])
		return fmt.Sprintf("%d (0x%04X)", v, v), scriptVal{num: int64(v)}, 0xFF56B6C2
	case "i16", "int16", "s16":
		v := int16(vm.bo.Uint16(slice[:2]))
		return fmt.Sprintf("%d", v), scriptVal{num: int64(v)}, 0xFF56B6C2
	case "u32", "uint32":
		v := vm.bo.Uint32(slice[:4])
		return fmt.Sprintf("%d (0x%08X)", v, v), scriptVal{num: int64(v)}, 0xFFE5A93C
	case "i32", "int32", "s32":
		v := int32(vm.bo.Uint32(slice[:4]))
		return fmt.Sprintf("%d", v), scriptVal{num: int64(v)}, 0xFFE5A93C
	case "u64", "uint64":
		v := vm.bo.Uint64(slice[:8])
		return fmt.Sprintf("0x%016X", v), scriptVal{num: int64(v)}, 0xFFD19A66
	case "i64", "int64", "s64":
		v := int64(vm.bo.Uint64(slice[:8]))
		return fmt.Sprintf("%d", v), scriptVal{num: v}, 0xFFD19A66
	case "f32", "float32", "float":
		v := math.Float32frombits(vm.bo.Uint32(slice[:4]))
		return fmt.Sprintf("%.5g", v), scriptVal{num: int64(v)}, 0xFF98C379
	case "f64", "float64", "double":
		v := math.Float64frombits(vm.bo.Uint64(slice[:8]))
		return fmt.Sprintf("%.8g", v), scriptVal{num: int64(v)}, 0xFF98C379
	}
	return "", scriptVal{}, 0xFF56B6C2
}

func (vm *scriptVM) execFieldDecl(resolvedTyp string) error {
	vm.next() // consume type token (or alias)
	typ := resolvedTyp
	arrLen64, hasPreArr, err := vm.parseOptionalBracketLen()
	if err != nil {
		return err
	}
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: 필드 이름이 필요합니다", nameTok.line)
	}
	if !hasPreArr {
		if postLen, hasPostArr, err := vm.parseOptionalBracketLen(); err != nil {
			return err
		} else if hasPostArr {
			arrLen64 = postLen
		}
	}
	hasAt, atOff, err := vm.parseOptionalAtOffset()
	if err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	if hasAt {
		vm.pos = atOff
	}

	off := vm.pos
	if off >= len(vm.data) {
		delete(vm.vars, nameTok.val)
		delete(vm.fieldMeta, nameTok.val)
		return nil
	}

	var sz int
	var valStr string
	var boundVal scriptVal
	var col uint32 = 0xFF56B6C2
	typeLabel := typ

	if elemSz := primElemSize(typ); elemSz > 0 {
		if arrLen64 >= 0 {
			// Numeric array: e.g. u32[4] values;
			availBytes := len(vm.data) - off
			maxElems := int64(availBytes / elemSz)
			reqElems := arrLen64
			truncated := false
			if reqElems > maxElems {
				reqElems = maxElems
				truncated = true
			}
			count := int(reqElems)
			sz = count * elemSz
			previewN := minInt(count, 6)
			parts := make([]string, previewN)
			for k := 0; k < previewN; k++ {
				s, _, c := vm.formatSingleNumeric(typ, vm.data[off+k*elemSz:off+(k+1)*elemSz])
				parts[k] = s
				if k == 0 {
					col = c
				}
			}
			valStr = "[" + strings.Join(parts, ", ")
			if count > previewN {
				valStr += fmt.Sprintf(", ... (%d items)", count)
			}
			valStr += "]"
			boundVal = scriptVal{num: int64(count)}
			typeLabel = fmt.Sprintf("%s[%d]", typ, count)
			if truncated {
				vm.pos = len(vm.data)
			} else {
				vm.pos += sz
			}
		} else {
			sz = elemSz
			if off+sz > len(vm.data) {
				// Truncated at EOF: advance vm.pos to EOF and clear stale bindings so while(!eof()) terminates cleanly.
				vm.pos = len(vm.data)
				delete(vm.vars, nameTok.val)
				delete(vm.fieldMeta, nameTok.val)
				return nil
			}
			valStr, boundVal, col = vm.formatSingleNumeric(typ, vm.data[off:off+sz])
			if vm.bo == binary.BigEndian && sz > 1 && !strings.HasSuffix(strings.ToLower(typeLabel), "_be") {
				typeLabel += "_be"
			}
			vm.pos += sz
		}
	} else {
		switch typ {
		case "char", "ascii":
			reqLen := arrLen64
			if reqLen < 0 {
				reqLen = 1
			}
			avail := int64(len(vm.data) - off)
			if reqLen > avail {
				sz = int(avail)
			} else {
				sz = int(reqLen)
			}
			rawStr := strings.TrimRight(string(vm.data[off:off+sz]), "\x00")
			valStr = fmt.Sprintf("%q", rawStr)
			boundVal = scriptVal{isStr: true, str: rawStr}
			col = 0xFF98C379
			if arrLen64 >= 0 {
				typeLabel = fmt.Sprintf("%s[%d]", typ, sz)
			}
			vm.pos += sz
		case "bytes":
			reqLen := arrLen64
			if reqLen < 0 {
				reqLen = 1
			}
			avail := int64(len(vm.data) - off)
			if reqLen > avail {
				sz = int(avail)
			} else {
				sz = int(reqLen)
			}
			previewLen := minInt(sz, 8)
			parts := make([]string, previewLen)
			for k := 0; k < previewLen; k++ {
				parts[k] = fmt.Sprintf("%02X", vm.data[off+k])
			}
			valStr = strings.Join(parts, " ")
			if sz > previewLen {
				valStr += " ..."
			}
			boundVal = scriptVal{num: int64(sz)}
			col = 0xFFC678DD
			if arrLen64 >= 0 {
				typeLabel = fmt.Sprintf("%s[%d]", typ, sz)
			}
			vm.pos += sz
		}
	}

	vm.vars[nameTok.val] = boundVal
	vm.fieldMeta[nameTok.val] = scriptFieldMeta{
		offset:    int64(off),
		size:      sz,
		bigEndian: vm.bo == binary.BigEndian,
	}
	if len(vm.fields) < 512 {
		vm.fields = append(vm.fields, Field{
			Name:     nameTok.val,
			TypeName: typeLabel,
			Offset:   off,
			Size:     sz,
			ValueStr: valStr,
			Color:    col,
			Depth:    vm.depth,
		})
	}
	return nil
}

// Recursive-descent expression evaluator: || -> && -> == != -> < <= > >= -> + - -> * / % -> unary -> primary
func (vm *scriptVM) evalExpr() (scriptVal, error) {
	if vm.exprDepth >= 64 {
		return scriptVal{}, fmt.Errorf("표현식 중첩 한도(64단계)를 초과했습니다")
	}
	vm.exprDepth++
	defer func() { vm.exprDepth-- }()
	return vm.evalOr()
}

func (vm *scriptVM) evalOr() (scriptVal, error) {
	left, err := vm.evalAnd()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && vm.peek().val == "||" {
		vm.next()
		if left.num != 0 {
			prevDry := vm.dryRun
			vm.dryRun = true
			_, err := vm.evalAnd()
			vm.dryRun = prevDry
			if err != nil {
				return scriptVal{}, err
			}
			left = scriptVal{num: 1}
			continue
		}
		right, err := vm.evalAnd()
		if err != nil {
			return scriptVal{}, err
		}
		if right.num != 0 {
			left = scriptVal{num: 1}
		} else {
			left = scriptVal{num: 0}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalAnd() (scriptVal, error) {
	left, err := vm.evalEq()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && vm.peek().val == "&&" {
		vm.next()
		if left.num == 0 {
			prevDry := vm.dryRun
			vm.dryRun = true
			_, err := vm.evalEq()
			vm.dryRun = prevDry
			if err != nil {
				return scriptVal{}, err
			}
			left = scriptVal{num: 0}
			continue
		}
		right, err := vm.evalEq()
		if err != nil {
			return scriptVal{}, err
		}
		if right.num != 0 {
			left = scriptVal{num: 1}
		} else {
			left = scriptVal{num: 0}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalEq() (scriptVal, error) {
	left, err := vm.evalRel()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "==" || vm.peek().val == "!=") {
		op := vm.next().val
		right, err := vm.evalRel()
		if err != nil {
			return scriptVal{}, err
		}
		var eq bool
		if left.isStr != right.isStr {
			eq = false
		} else if left.isStr {
			eq = left.str == right.str
		} else {
			eq = left.num == right.num
		}
		if op == "!=" {
			eq = !eq
		}
		if eq {
			left = scriptVal{num: 1}
		} else {
			left = scriptVal{num: 0}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalRel() (scriptVal, error) {
	left, err := vm.evalBitOr()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "<" || vm.peek().val == "<=" || vm.peek().val == ">" || vm.peek().val == ">=") {
		op := vm.next().val
		right, err := vm.evalBitOr()
		if err != nil {
			return scriptVal{}, err
		}
		var res bool
		switch op {
		case "<":
			res = left.num < right.num
		case "<=":
			res = left.num <= right.num
		case ">":
			res = left.num > right.num
		case ">=":
			res = left.num >= right.num
		}
		if res {
			left = scriptVal{num: 1}
		} else {
			left = scriptVal{num: 0}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalBitOr() (scriptVal, error) {
	left, err := vm.evalBitXor()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && vm.peek().val == "|" {
		vm.next()
		right, err := vm.evalBitXor()
		if err != nil {
			return scriptVal{}, err
		}
		left = scriptVal{num: left.num | right.num}
	}
	return left, nil
}

func (vm *scriptVM) evalBitXor() (scriptVal, error) {
	left, err := vm.evalBitAnd()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && vm.peek().val == "^" {
		vm.next()
		right, err := vm.evalBitAnd()
		if err != nil {
			return scriptVal{}, err
		}
		left = scriptVal{num: left.num ^ right.num}
	}
	return left, nil
}

func (vm *scriptVM) evalBitAnd() (scriptVal, error) {
	left, err := vm.evalShift()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && vm.peek().val == "&" {
		vm.next()
		right, err := vm.evalShift()
		if err != nil {
			return scriptVal{}, err
		}
		left = scriptVal{num: left.num & right.num}
	}
	return left, nil
}

func (vm *scriptVM) evalShift() (scriptVal, error) {
	left, err := vm.evalAdd()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "<<" || vm.peek().val == ">>") {
		op := vm.next().val
		right, err := vm.evalAdd()
		if err != nil {
			return scriptVal{}, err
		}
		sh := right.num
		if sh < 0 {
			sh = 0
		} else if sh > 63 {
			sh = 63
		}
		if op == "<<" {
			left = scriptVal{num: left.num << uint(sh)}
		} else {
			left = scriptVal{num: int64(uint64(left.num) >> uint(sh))}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalAdd() (scriptVal, error) {
	left, err := vm.evalMul()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "+" || vm.peek().val == "-") {
		op := vm.next().val
		right, err := vm.evalMul()
		if err != nil {
			return scriptVal{}, err
		}
		if vm.dryRun {
			left = scriptVal{num: 0}
			continue
		}
		if op == "+" {
			res, ok := checkedAdd64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 덧셈 오버플로 (%d + %d)", left.num, right.num)
			}
			left = scriptVal{num: res}
		} else {
			res, ok := checkedSub64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 뺄셈 오버플로 (%d - %d)", left.num, right.num)
			}
			left = scriptVal{num: res}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalMul() (scriptVal, error) {
	left, err := vm.evalUnary()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "*" || vm.peek().val == "/" || vm.peek().val == "%") {
		op := vm.next().val
		right, err := vm.evalUnary()
		if err != nil {
			return scriptVal{}, err
		}
		if vm.dryRun {
			left = scriptVal{num: 0}
			continue
		}
		switch op {
		case "*":
			res, ok := checkedMul64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 곱셈 오버플로 (%d * %d)", left.num, right.num)
			}
			left = scriptVal{num: res}
		case "/":
			if right.num == 0 {
				return scriptVal{}, fmt.Errorf("0으로 나눌 수 없습니다")
			}
			if left.num == math.MinInt64 && right.num == -1 {
				return scriptVal{}, fmt.Errorf("정수 나눗셈 오버플로 (%d / -1)", left.num)
			}
			left = scriptVal{num: left.num / right.num}
		case "%":
			if right.num == 0 {
				return scriptVal{}, fmt.Errorf("0으로 나머지 연산을 할 수 없습니다")
			}
			if left.num == math.MinInt64 && right.num == -1 {
				left = scriptVal{num: 0}
			} else {
				left = scriptVal{num: left.num % right.num}
			}
		}
	}
	return left, nil
}

func (vm *scriptVM) evalUnary() (scriptVal, error) {
	if vm.peek().kind == tokSym && vm.peek().val == "-" {
		vm.next()
		if vm.exprDepth >= 64 {
			return scriptVal{}, fmt.Errorf("표현식 중첩 한도(64단계)를 초과했습니다")
		}
		vm.exprDepth++
		v, err := vm.evalUnary()
		vm.exprDepth--
		if err != nil {
			return scriptVal{}, err
		}
		if vm.dryRun {
			return scriptVal{num: 0}, nil
		}
		if v.num == math.MinInt64 {
			return scriptVal{}, fmt.Errorf("정수 부호 반전 오버플로")
		}
		return scriptVal{num: -v.num}, nil
	}
	if vm.peek().kind == tokSym && vm.peek().val == "!" {
		vm.next()
		if vm.exprDepth >= 64 {
			return scriptVal{}, fmt.Errorf("표현식 중첩 한도(64단계)를 초과했습니다")
		}
		vm.exprDepth++
		v, err := vm.evalUnary()
		vm.exprDepth--
		if err != nil {
			return scriptVal{}, err
		}
		if v.num == 0 {
			return scriptVal{num: 1}, nil
		}
		return scriptVal{num: 0}, nil
	}
	return vm.evalPrimary()
}

func (vm *scriptVM) evalPrimary() (scriptVal, error) {
	t := vm.next()
	switch t.kind {
	case tokNum:
		var v int64
		var err error
		if strings.HasPrefix(t.val, "0x") || strings.HasPrefix(t.val, "0X") {
			v, err = strconv.ParseInt(t.val[2:], 16, 64)
		} else {
			v, err = strconv.ParseInt(t.val, 10, 64)
		}
		if err != nil {
			return scriptVal{}, fmt.Errorf("line %d: 잘못된 숫자 '%s'", t.line, t.val)
		}
		return scriptVal{num: v}, nil
	case tokStr:
		return scriptVal{isStr: true, str: t.val}, nil
	case tokSym:
		if t.val == "$" {
			return scriptVal{num: int64(vm.pos)}, nil
		}
		if t.val == "(" {
			v, err := vm.evalExpr()
			if err != nil {
				return scriptVal{}, err
			}
			if err := vm.expectSym(")"); err != nil {
				return scriptVal{}, err
			}
			return v, nil
		}
	case tokIdent:
		// Built-in sizeof($) / sizeof(ident)
		if t.val == "sizeof" && vm.peek().kind == tokSym && vm.peek().val == "(" {
			vm.next()
			argTok := vm.next()
			if err := vm.expectSym(")"); err != nil {
				return scriptVal{}, err
			}
			if argTok.kind == tokSym && argTok.val == "$" {
				if vm.totalSize > 0 {
					return scriptVal{num: vm.totalSize}, nil
				}
				return scriptVal{num: int64(len(vm.data))}, nil
			}
			if argTok.kind == tokIdent {
				if fm, ok := vm.fieldMeta[argTok.val]; ok {
					return scriptVal{num: int64(fm.size)}, nil
				}
				if sz := primElemSize(vm.resolveAlias(argTok.val)); sz > 0 {
					return scriptVal{num: int64(sz)}, nil
				}
			}
			return scriptVal{num: 0}, nil
		}
		// Built-in function call
		if vm.peek().kind == tokSym && vm.peek().val == "(" {
			vm.next()
			var arg scriptVal
			hasArg := false
			if !(vm.peek().kind == tokSym && vm.peek().val == ")") {
				var err error
				arg, err = vm.evalExpr()
				if err != nil {
					return scriptVal{}, err
				}
				hasArg = true
			}
			if err := vm.expectSym(")"); err != nil {
				return scriptVal{}, err
			}
			if vm.dryRun {
				return scriptVal{num: 0}, nil
			}
			switch t.val {
			case "pos":
				return scriptVal{num: int64(vm.pos)}, nil
			case "size":
				if vm.totalSize > 0 {
					return scriptVal{num: vm.totalSize}, nil
				}
				return scriptVal{num: int64(len(vm.data))}, nil
			case "eof":
				if vm.pos >= len(vm.data) {
					return scriptVal{num: 1}, nil
				}
				return scriptVal{num: 0}, nil
			case "u8_at":
				if hasArg && arg.num >= 0 && arg.num < int64(len(vm.data)) {
					return scriptVal{num: int64(vm.data[int(arg.num)])}, nil
				}
				return scriptVal{num: 0}, nil
			case "u16_at":
				if hasArg && arg.num >= 0 && arg.num <= int64(len(vm.data))-2 {
					off := int(arg.num)
					return scriptVal{num: int64(vm.bo.Uint16(vm.data[off : off+2]))}, nil
				}
				return scriptVal{num: 0}, nil
			case "u32_at":
				if hasArg && arg.num >= 0 && arg.num <= int64(len(vm.data))-4 {
					off := int(arg.num)
					return scriptVal{num: int64(vm.bo.Uint32(vm.data[off : off+4]))}, nil
				}
				return scriptVal{num: 0}, nil
			default:
				return scriptVal{}, fmt.Errorf("line %d: 정의되지 않은 함수 '%s'", t.line, t.val)
			}
		}
		if v, ok := vm.vars[t.val]; ok {
			return v, nil
		}
		if vm.strictVars && !vm.dryRun {
			return scriptVal{}, fmt.Errorf("line %d: 정의되지 않은 변수 '%s'", t.line, t.val)
		}
		return scriptVal{num: 0}, nil
	}
	return scriptVal{}, fmt.Errorf("line %d: 식 파싱 오류 ('%s')", t.line, t.val)
}

// execChecksumDecl parses an explicit checksum declaration statement in .hexpat scripts:
//
//	checksum(field_name, "CRC-32", start=0, length=payload_len+8, exclude_self=true, endian="le", label="...", readonly=false);
//
// Non-fatal validation errors are recorded on ChecksumSpec.DeclError so the rest of the template still parses.
func (vm *scriptVM) execChecksumDecl() error {
	kwTok := vm.next() // consume "checksum"
	if err := vm.expectSym("("); err != nil {
		return err
	}

	fieldTok := vm.next()
	if fieldTok.kind != tokIdent {
		return fmt.Errorf("line %d: checksum 첫 번째 인자는 필드 식별자여야 합니다", fieldTok.line)
	}
	if err := vm.expectSym(","); err != nil {
		return err
	}
	algTok := vm.next()
	if algTok.kind != tokStr {
		return fmt.Errorf("line %d: checksum 두 번째 인자는 알고리즘 문자열(예: \"CRC-32\")이어야 합니다", algTok.line)
	}

	spec := checksum.ChecksumSpec{
		TemplateName:  vm.name,
		Path:          fmt.Sprintf("%s.%s", vm.name, fieldTok.val),
		AlgorithmName: algTok.val,
		BigEndian:     vm.bo == binary.BigEndian,
		SourceLine:    kwTok.line,
	}

	var hasStart, hasLen, hasEnd, hasWidth bool
	var startVal, lenVal, endVal int64
	var widthOverride int
	var hasCustomCRC bool
	var customCRC checksum.CustomCRCParams
	var declErr string
	setDeclErr := func(msg string) {
		if declErr == "" {
			declErr = msg
		}
	}

	if fm, ok := vm.fieldMeta[fieldTok.val]; ok {
		spec.FieldOffset = fm.offset
		spec.FieldLength = fm.size
		spec.BigEndian = fm.bigEndian
	} else {
		setDeclErr(fmt.Sprintf("line %d: 체크섬 필드 %q가 아직 선언되지 않았습니다", kwTok.line, fieldTok.val))
	}

	for vm.peek().kind == tokSym && vm.peek().val == "," {
		vm.next() // consume ','
		if vm.peek().kind == tokSym && vm.peek().val == ")" {
			break
		}
		kTok := vm.next()
		if kTok.kind != tokIdent {
			return fmt.Errorf("line %d: checksum 옵션 이름이 필요합니다", kTok.line)
		}
		if err := vm.expectSym("="); err != nil {
			return err
		}
		switch strings.ToLower(kTok.val) {
		case "start":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: start 표현식 오류: %v", kTok.line, err))
			} else {
				startVal = v.num
				hasStart = true
			}
		case "length":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: length 표현식 오류: %v", kTok.line, err))
			} else {
				lenVal = v.num
				hasLen = true
			}
		case "end":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: end 표현식 오류: %v", kTok.line, err))
			} else {
				endVal = v.num
				hasEnd = true
			}
		case "exclude_self":
			bt := vm.next()
			if bt.kind == tokIdent && strings.EqualFold(bt.val, "true") {
				spec.ExcludeSelf = true
				spec.ExcludeSelfExplicit = true
			} else if bt.kind == tokIdent && strings.EqualFold(bt.val, "false") {
				spec.ExcludeSelf = false
				spec.ExcludeSelfExplicit = true
			} else if bt.kind == tokNum && (bt.val == "0" || bt.val == "1") {
				spec.ExcludeSelf = bt.val == "1"
				spec.ExcludeSelfExplicit = true
			} else {
				setDeclErr(fmt.Sprintf("line %d: exclude_self는 true 또는 false여야 합니다", bt.line))
			}
		case "readonly":
			bt := vm.next()
			if bt.kind == tokIdent && strings.EqualFold(bt.val, "true") {
				spec.ReadOnly = true
			} else if bt.kind == tokIdent && strings.EqualFold(bt.val, "false") {
				spec.ReadOnly = false
			} else if bt.kind == tokNum && (bt.val == "0" || bt.val == "1") {
				spec.ReadOnly = bt.val == "1"
			} else {
				setDeclErr(fmt.Sprintf("line %d: readonly는 true 또는 false여야 합니다", bt.line))
			}
		case "endian":
			et := vm.next()
			if et.kind != tokStr && et.kind != tokIdent {
				setDeclErr(fmt.Sprintf("line %d: endian은 문자열(\"le\"/\"be\")이어야 합니다", et.line))
				break
			}
			ed := strings.ToLower(strings.TrimSpace(et.val))
			if ed == "be" || ed == "big" {
				spec.BigEndian = true
			} else if ed == "le" || ed == "little" {
				spec.BigEndian = false
			} else {
				setDeclErr(fmt.Sprintf("line %d: 알 수 없는 endian 값 %q", et.line, et.val))
			}
		case "label":
			lt := vm.next()
			if lt.kind != tokStr {
				setDeclErr(fmt.Sprintf("line %d: label은 문자열이어야 합니다", lt.line))
			} else {
				spec.Label = lt.val
			}
		case "width":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: width 표현식 오류: %v", kTok.line, err))
			} else {
				hasWidth = true
				widthOverride = int(v.num)
				if v.num <= 0 || v.num > 64 {
					setDeclErr(fmt.Sprintf("line %d: width(%d)는 1~64 범위여야 합니다", kTok.line, v.num))
				}
			}
		case "crc_width":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: crc_width 오류: %v", kTok.line, err))
			} else {
				hasCustomCRC = true
				customCRC.Width = int(v.num)
			}
		case "poly":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: poly 오류: %v", kTok.line, err))
			} else {
				hasCustomCRC = true
				customCRC.Poly = uint64(v.num)
			}
		case "init":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: init 오류: %v", kTok.line, err))
			} else {
				hasCustomCRC = true
				customCRC.Init = uint64(v.num)
			}
		case "xorout":
			v, err := vm.evalExpr()
			if err != nil {
				setDeclErr(fmt.Sprintf("line %d: xorout 오류: %v", kTok.line, err))
			} else {
				hasCustomCRC = true
				customCRC.XorOut = uint64(v.num)
			}
		case "refin":
			bt := vm.next()
			hasCustomCRC = true
			if bt.kind == tokIdent && strings.EqualFold(bt.val, "true") || (bt.kind == tokNum && bt.val == "1") {
				customCRC.RefIn = true
			} else if bt.kind == tokIdent && strings.EqualFold(bt.val, "false") || (bt.kind == tokNum && bt.val == "0") {
				customCRC.RefIn = false
			} else {
				setDeclErr(fmt.Sprintf("line %d: refin은 true 또는 false여야 합니다", bt.line))
			}
		case "refout":
			bt := vm.next()
			hasCustomCRC = true
			if bt.kind == tokIdent && strings.EqualFold(bt.val, "true") || (bt.kind == tokNum && bt.val == "1") {
				customCRC.RefOut = true
			} else if bt.kind == tokIdent && strings.EqualFold(bt.val, "false") || (bt.kind == tokNum && bt.val == "0") {
				customCRC.RefOut = false
			} else {
				setDeclErr(fmt.Sprintf("line %d: refout은 true 또는 false여야 합니다", bt.line))
			}
		default:
			_, _ = vm.evalExpr()
			setDeclErr(fmt.Sprintf("line %d: 알 수 없는 checksum 옵션 %q", kTok.line, kTok.val))
		}
	}

	if err := vm.expectSym(")"); err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}

	if hasWidth && widthOverride > 0 {
		spec.FieldLength = widthOverride
	}
	if hasCustomCRC {
		if customCRC.Width == 0 && spec.FieldLength > 0 {
			customCRC.Width = spec.FieldLength * 8
		}
		cp := customCRC
		spec.CustomCRC = &cp
	}

	if declErr == "" {
		if !hasStart {
			declErr = fmt.Sprintf("line %d: start 옵션이 누락되었습니다", kwTok.line)
		} else if hasLen && hasEnd {
			declErr = fmt.Sprintf("line %d: length와 end를 동시에 지정할 수 없습니다", kwTok.line)
		} else if !hasLen && !hasEnd {
			declErr = fmt.Sprintf("line %d: length 또는 end 옵션이 필요합니다", kwTok.line)
		} else if hasEnd {
			diff, ok := checkedSub64(endVal, startVal)
			if !ok {
				declErr = fmt.Sprintf("line %d: end - start 정수 오버플로", kwTok.line)
			} else {
				lenVal = diff
			}
		}
	}

	spec.RangeOffset = startVal
	spec.RangeLength = lenVal
	spec.DeclError = declErr
	if len(vm.checksums) >= maxScriptChecksums {
		return fmt.Errorf("line %d: 체크섬 선언이 최대 허용 개수(%d건)를 초과했습니다", kwTok.line, maxScriptChecksums)
	}
	vm.checksums = append(vm.checksums, spec)
	return nil
}

// execStructDef parses: struct TypeName { ... }; or union TypeName { ... };
func (vm *scriptVM) execStructDef(isUnion bool) error {
	kw := vm.next().val // consume "struct" or "union"
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: %s 이름이 필요합니다", nameTok.line, kw)
	}
	bodyStart := vm.idx
	if err := vm.skipBlock(); err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	vm.structs[nameTok.val] = scriptStructDef{
		name:      nameTok.val,
		bodyStart: bodyStart,
		isUnion:   isUnion,
	}
	return nil
}

// execUnionBody executes each member statement starting from basePos and advances vm.pos to the widest member end.
func (vm *scriptVM) execUnionBody(basePos int) error {
	maxEnd := basePos
	for {
		vm.steps++
		if vm.steps > vm.maxStep {
			return fmt.Errorf("스크립트 실행 한도(%d 스텝)를 초과했습니다 (무한 루프 방지)", vm.maxStep)
		}
		t := vm.peek()
		if t.kind == tokEOF {
			return fmt.Errorf("닫히지 않은 '{' 블록이 있습니다")
		}
		if t.kind == tokSym && t.val == "}" {
			vm.next()
			vm.pos = maxEnd
			return nil
		}
		if t.kind == tokSym && t.val == ";" {
			vm.next()
			continue
		}
		vm.pos = basePos
		if err := vm.execStmt(); err != nil {
			return err
		}
		if vm.pos > maxEnd {
			maxEnd = vm.pos
		}
	}
}

// execStructInst instantiates: TypeName varName [@ expr]; or TypeName[count] arrName [@ expr]; or TypeName arrName[count] [@ expr];
func (vm *scriptVM) execStructInst(resolvedTyp string) error {
	typTok := vm.next()
	def := vm.structs[resolvedTyp]

	arrCount := int64(-1)
	if n, ok, err := vm.parseOptionalBracketLen(); err != nil {
		return err
	} else if ok {
		if n > maxScriptStructArr {
			n = maxScriptStructArr
		}
		arrCount = n
	}

	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: struct/union 인스턴스 이름이 필요합니다", nameTok.line)
	}
	if arrCount < 0 {
		if n, ok, err := vm.parseOptionalBracketLen(); err != nil {
			return err
		} else if ok {
			if n > maxScriptStructArr {
				n = maxScriptStructArr
			}
			arrCount = n
		}
	}
	hasAt, atOff, err := vm.parseOptionalAtOffset()
	if err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	if hasAt {
		vm.pos = atOff
	}

	if vm.callDepth >= maxScriptCallDepth {
		return fmt.Errorf("line %d: struct/union 중첩 한도(%d단계)를 초과했습니다 (순환 참조 방지)", typTok.line, maxScriptCallDepth)
	}

	typePrefix := "struct "
	if def.isUnion {
		typePrefix = "union "
	}

	runOne := func(instName string) error {
		if vm.pos >= len(vm.data) {
			return nil
		}
		startPos := vm.pos
		hdrIdx := len(vm.fields)
		vm.fields = append(vm.fields, Field{
			Name:     instName,
			TypeName: typePrefix + def.name,
			Offset:   startPos,
			Size:     0,
			ValueStr: "",
			Color:    0xFFE5A93C,
			Depth:    vm.depth,
		})

		savedIdx := vm.idx
		vm.idx = def.bodyStart
		vm.depth++
		vm.callDepth++
		var execErr error
		if err := vm.expectSym("{"); err != nil {
			execErr = err
		} else if def.isUnion {
			execErr = vm.execUnionBody(startPos)
		} else {
			execErr = vm.execBlock(true)
		}
		vm.depth--
		vm.callDepth--
		vm.idx = savedIdx
		if execErr != nil {
			return execErr
		}
		span := vm.pos - startPos
		if span < 0 {
			span = 0
		}
		vm.fields[hdrIdx].Size = span
		vm.fields[hdrIdx].ValueStr = fmt.Sprintf("%d B", span)
		vm.fieldMeta[instName] = scriptFieldMeta{offset: int64(startPos), size: span, bigEndian: vm.bo == binary.BigEndian}
		return nil
	}

	if arrCount < 0 {
		return runOne(nameTok.val)
	}
	for i := int64(0); i < arrCount && vm.pos < len(vm.data); i++ {
		if err := runOne(fmt.Sprintf("%s[%d]", nameTok.val, i)); err != nil {
			return err
		}
	}
	return nil
}

// execEnumDef parses: enum Name [: baseType] { ITEM = val, ... };
func (vm *scriptVM) execEnumDef() error {
	vm.next() // consume "enum"
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: enum 이름이 필요합니다", nameTok.line)
	}
	baseType := "u32"
	if vm.peek().kind == tokSym && vm.peek().val == ":" {
		vm.next()
		bt := vm.next()
		if bt.kind != tokIdent || primElemSize(bt.val) <= 0 || strings.HasPrefix(bt.val, "f") {
			return fmt.Errorf("line %d: enum 기반 타입은 정수형(u8..u64, i8..i64)이어야 합니다 ('%s')", bt.line, bt.val)
		}
		baseType = bt.val
	}
	if err := vm.expectSym("{"); err != nil {
		return err
	}
	byVal := make(map[int64]string)
	nextVal := int64(0)
	for count := 0; ; count++ {
		if count > maxScriptEnumItems {
			return fmt.Errorf("line %d: enum 항목 수가 상한(%d)을 초과했습니다", nameTok.line, maxScriptEnumItems)
		}
		if vm.peek().kind == tokSym && vm.peek().val == "}" {
			vm.next()
			break
		}
		if vm.peek().kind == tokEOF {
			return fmt.Errorf("line %d: 닫히지 않은 enum 블록입니다", nameTok.line)
		}
		itemTok := vm.next()
		if itemTok.kind != tokIdent {
			return fmt.Errorf("line %d: enum 상수 식별자가 필요합니다 ('%s')", itemTok.line, itemTok.val)
		}
		val := nextVal
		if vm.peek().kind == tokSym && vm.peek().val == "=" {
			vm.next()
			v, err := vm.evalExpr()
			if err != nil {
				return err
			}
			val = v.num
		}
		byVal[val] = itemTok.val
		vm.vars[itemTok.val] = scriptVal{num: val}
		nextVal = val + 1
		if vm.peek().kind == tokSym && (vm.peek().val == "," || vm.peek().val == ";") {
			vm.next()
		}
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	vm.enums[nameTok.val] = scriptEnumDef{
		name:     nameTok.val,
		baseType: baseType,
		byVal:    byVal,
	}
	return nil
}

// execEnumInst instantiates: EnumName fieldName [@ expr];
func (vm *scriptVM) execEnumInst(resolvedTyp string) error {
	vm.next()
	def := vm.enums[resolvedTyp]
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: enum 필드 이름이 필요합니다", nameTok.line)
	}
	hasAt, atOff, err := vm.parseOptionalAtOffset()
	if err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	if hasAt {
		vm.pos = atOff
	}
	sz := primElemSize(def.baseType)
	off := vm.pos
	if off+sz > len(vm.data) {
		vm.pos = len(vm.data)
		return nil
	}
	_, boundVal, _ := vm.formatSingleNumeric(def.baseType, vm.data[off:off+sz])
	vm.pos += sz

	valLabel := fmt.Sprintf("UNKNOWN (%d / 0x%X)", boundVal.num, uint64(boundVal.num))
	if sym, ok := def.byVal[boundVal.num]; ok {
		valLabel = fmt.Sprintf("%s (%d / 0x%X)", sym, boundVal.num, uint64(boundVal.num))
	}
	typeLabel := def.baseType
	if vm.bo == binary.BigEndian && sz > 1 {
		typeLabel += "_be"
	}
	vm.fields = append(vm.fields, Field{
		Name:     nameTok.val,
		TypeName: typeLabel,
		Offset:   off,
		Size:     sz,
		ValueStr: valLabel,
		Color:    0xFF98C379,
		Depth:    vm.depth,
	})
	vm.vars[nameTok.val] = boundVal
	vm.fieldMeta[nameTok.val] = scriptFieldMeta{offset: int64(off), size: sz, bigEndian: vm.bo == binary.BigEndian}
	return nil
}

// execBitfieldDef parses: bitfield Name [: u8|u16|u32|u64] { member : bits; ... };
func (vm *scriptVM) execBitfieldDef() error {
	vm.next() // consume "bitfield"
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: bitfield 이름이 필요합니다", nameTok.line)
	}
	baseType := ""
	if vm.peek().kind == tokSym && vm.peek().val == ":" {
		vm.next()
		bt := vm.next()
		if bt.kind != tokIdent || primElemSize(bt.val) <= 0 || strings.HasPrefix(bt.val, "f") {
			return fmt.Errorf("line %d: bitfield 기반 타입은 정수형(u8/u16/u32/u64)이어야 합니다 ('%s')", bt.line, bt.val)
		}
		baseType = bt.val
	}
	if err := vm.expectSym("{"); err != nil {
		return err
	}
	var members []scriptBitfieldMember
	totalBits := 0
	for {
		if vm.peek().kind == tokSym && vm.peek().val == "}" {
			vm.next()
			break
		}
		if vm.peek().kind == tokEOF {
			return fmt.Errorf("line %d: 닫히지 않은 bitfield 블록입니다", nameTok.line)
		}
		mTok := vm.next()
		if mTok.kind != tokIdent {
			return fmt.Errorf("line %d: bitfield 멤버 이름이 필요합니다 ('%s')", mTok.line, mTok.val)
		}
		if err := vm.expectSym(":"); err != nil {
			return err
		}
		bVal, err := vm.evalExpr()
		if err != nil {
			return err
		}
		if bVal.num <= 0 || bVal.num > 64 {
			return fmt.Errorf("line %d: 비트 폭(%d)은 1~64 범위여야 합니다", mTok.line, bVal.num)
		}
		if len(members) >= maxScriptBitMembers {
			return fmt.Errorf("line %d: bitfield 멤버 수가 상한(%d)을 초과했습니다", mTok.line, maxScriptBitMembers)
		}
		members = append(members, scriptBitfieldMember{name: mTok.val, bits: int(bVal.num)})
		totalBits += int(bVal.num)
		if vm.peek().kind == tokSym && (vm.peek().val == ";" || vm.peek().val == ",") {
			vm.next()
		}
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	if totalBits == 0 || totalBits > 64 {
		return fmt.Errorf("line %d: bitfield 총 비트 폭(%d)은 1~64 범위여야 합니다", nameTok.line, totalBits)
	}
	var containerSz int
	if baseType == "" {
		switch {
		case totalBits <= 8:
			baseType, containerSz = "u8", 1
		case totalBits <= 16:
			baseType, containerSz = "u16", 2
		case totalBits <= 32:
			baseType, containerSz = "u32", 4
		default:
			baseType, containerSz = "u64", 8
		}
	} else {
		containerSz = primElemSize(baseType)
		if totalBits > containerSz*8 {
			return fmt.Errorf("line %d: bitfield 총 비트(%d)가 기반 타입 %s(%d비트)를 초과합니다", nameTok.line, totalBits, baseType, containerSz*8)
		}
	}
	vm.bitfields[nameTok.val] = scriptBitfieldDef{
		name:     nameTok.val,
		baseType: baseType,
		size:     containerSz,
		members:  members,
	}
	return nil
}

// execBitfieldInst instantiates: BitfieldName fieldName [@ expr];
func (vm *scriptVM) execBitfieldInst(resolvedTyp string) error {
	vm.next()
	def := vm.bitfields[resolvedTyp]
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: bitfield 인스턴스 이름이 필요합니다", nameTok.line)
	}
	hasAt, atOff, err := vm.parseOptionalAtOffset()
	if err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}
	if hasAt {
		vm.pos = atOff
	}
	off := vm.pos
	sz := def.size
	if off+sz > len(vm.data) {
		vm.pos = len(vm.data)
		return nil
	}
	var rawVal uint64
	switch sz {
	case 1:
		rawVal = uint64(vm.data[off])
	case 2:
		rawVal = uint64(vm.bo.Uint16(vm.data[off : off+2]))
	case 4:
		rawVal = uint64(vm.bo.Uint32(vm.data[off : off+4]))
	case 8:
		rawVal = vm.bo.Uint64(vm.data[off : off+8])
	}
	vm.pos += sz

	typeLabel := def.baseType
	if vm.bo == binary.BigEndian && sz > 1 {
		typeLabel += "_be"
	}
	vm.fields = append(vm.fields, Field{
		Name:     nameTok.val,
		TypeName: typeLabel,
		Offset:   off,
		Size:     sz,
		ValueStr: fmt.Sprintf("0x%0*X (bitfield %s)", sz*2, rawVal, def.name),
		Color:    0xFF4A90E2,
		Depth:    vm.depth,
	})
	vm.vars[nameTok.val] = scriptVal{num: int64(rawVal)}
	vm.fieldMeta[nameTok.val] = scriptFieldMeta{offset: int64(off), size: sz, bigEndian: vm.bo == binary.BigEndian}

	bitPos := 0
	for _, m := range def.members {
		var mask uint64
		if m.bits == 64 {
			mask = ^uint64(0)
		} else {
			mask = (uint64(1) << uint(m.bits)) - 1
		}
		v := (rawVal >> uint(bitPos)) & mask
		vm.fields = append(vm.fields, Field{
			Name:     fmt.Sprintf("%s [%d..%d]", m.name, bitPos, bitPos+m.bits-1),
			TypeName: fmt.Sprintf("bits:%d", m.bits),
			Offset:   off,
			Size:     sz,
			ValueStr: fmt.Sprintf("%d (0b%0*b)", v, m.bits, v),
			Color:    0xFF56B6C2,
			Depth:    vm.depth + 1,
		})
		vm.vars[m.name] = scriptVal{num: int64(v)}
		bitPos += m.bits
	}
	return nil
}
