package templates

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"hex_editor_agy/internal/checksum"
)

// ParseTemplateAuto detects JSON vs dynamic script (.hexpat/.bt) format and evaluates it against data.
func ParseTemplateAuto(raw []byte, data []byte) (string, []Field, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil, fmt.Errorf("빈 템플릿 파일입니다")
	}
	if trimmed[0] == '{' {
		return ParseCustomJSONTemplate(trimmed, data)
	}
	return ParseScriptTemplate(string(raw), data)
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
		// Line comment // or #
		if (c == '/' && i+1 < n && src[i+1] == '/') || c == '#' {
			for i < n && src[i] != '\n' {
				i++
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
		if unicode.IsDigit(rune(c)) {
			start := i
			if c == '0' && i+1 < n && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < n && isHexDigit(src[i]) {
					i++
				}
			} else {
				for i < n && unicode.IsDigit(rune(src[i])) {
					i++
				}
			}
			out = append(out, scriptToken{kind: tokNum, val: src[start:i], line: line})
			continue
		}
		// Identifier
		if unicode.IsLetter(rune(c)) || c == '_' {
			start := i
			for i < n && (unicode.IsLetter(rune(src[i])) || unicode.IsDigit(rune(src[i])) || src[i] == '_') {
				i++
			}
			out = append(out, scriptToken{kind: tokIdent, val: src[start:i], line: line})
			continue
		}
		// 2-char operators
		if i+1 < n {
			two := src[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" || two == "&&" || two == "||" {
				out = append(out, scriptToken{kind: tokSym, val: two, line: line})
				i += 2
				continue
			}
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

type scriptVM struct {
	toks      []scriptToken
	idx       int
	data      []byte
	totalSize int64
	pos       int
	bo        binary.ByteOrder
	name      string
	vars      map[string]scriptVal
	fieldMeta map[string]scriptFieldMeta
	fields    []Field
	checksums []checksum.ChecksumSpec
	depth     int
	exprDepth int
	steps     int
	maxStep   int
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
	case "u8", "uint8", "i8", "int8",
		"u16", "uint16", "i16", "int16",
		"u32", "uint32", "i32", "int32",
		"u64", "uint64", "i64", "int64",
		"f32", "float32", "f64", "float64",
		"char", "ascii", "bytes":
		return true
	}
	return false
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

	case "checksum":
		return vm.execChecksumDecl()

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
		vm.next()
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
				if err := vm.skipBlock(); err != nil {
					return err
				}
			}
		} else {
			if err := vm.skipBlock(); err != nil {
				return err
			}
			if vm.peek().kind == tokIdent && vm.peek().val == "else" {
				vm.next()
				if err := vm.expectSym("{"); err != nil {
					return err
				}
				if err := vm.execBlock(true); err != nil {
					return err
				}
			}
		}
		return nil

	case "while":
		vm.next()
		condStart := vm.idx
		const maxLoopIter = 2048
		for iter := 0; iter < maxLoopIter; iter++ {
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
			if err := vm.expectSym("{"); err != nil {
				return err
			}
			if err := vm.execBlock(true); err != nil {
				return err
			}
		}
		return fmt.Errorf("while 반복문이 최대 허용 횟수(%d회)를 초과했습니다", maxLoopIter)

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
		// Scan past cond ; step )
		for vm.peek().kind != tokEOF && !(vm.peek().kind == tokSym && vm.peek().val == ";") {
			vm.next()
		}
		if err := vm.expectSym(";"); err != nil {
			return err
		}
		stepStart := vm.idx
		paren := 1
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
		for iter := 0; iter < maxForIter; iter++ {
			vm.idx = condStart
			condOk := true
			if !(vm.peek().kind == tokSym && vm.peek().val == ";") {
				cv, err := vm.evalExpr()
				if err != nil {
					return err
				}
				condOk = cv.num != 0
			}
			if !condOk {
				vm.idx = bodyStart
				return vm.skipBlock()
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
		return fmt.Errorf("for 반복문이 최대 허용 횟수(%d회)를 초과했습니다", maxForIter)
	}

	// Primitive binary field declaration: e.g. u32 magic; char[4] tag; bytes[len] payload;
	if isPrimType(t.val) {
		return vm.execFieldDecl()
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

func (vm *scriptVM) execFieldDecl() error {
	typ := vm.next().val
	arrLen64 := int64(-1)
	if vm.peek().kind == tokSym && vm.peek().val == "[" {
		vm.next()
		v, err := vm.evalExpr()
		if err != nil {
			return err
		}
		if err := vm.expectSym("]"); err != nil {
			return err
		}
		arrLen64 = v.num
		if arrLen64 < 0 {
			arrLen64 = 0
		}
	}
	nameTok := vm.next()
	if nameTok.kind != tokIdent {
		return fmt.Errorf("line %d: 필드 이름이 필요합니다", nameTok.line)
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}

	off := vm.pos
	if off >= len(vm.data) {
		return nil
	}

	var sz int
	var valStr string
	var boundVal scriptVal
	var col uint32 = 0xFF56B6C2

	switch typ {
	case "u8", "uint8":
		sz = 1
		v := vm.data[off]
		valStr = fmt.Sprintf("%d (0x%02X)", v, v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF4A90E2
	case "i8", "int8":
		sz = 1
		v := int8(vm.data[off])
		valStr = fmt.Sprintf("%d", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF4A90E2
	case "u16", "uint16":
		sz = 2
		if off+sz > len(vm.data) {
			return nil
		}
		v := vm.bo.Uint16(vm.data[off : off+2])
		valStr = fmt.Sprintf("%d (0x%04X)", v, v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF56B6C2
	case "i16", "int16":
		sz = 2
		if off+sz > len(vm.data) {
			return nil
		}
		v := int16(vm.bo.Uint16(vm.data[off : off+2]))
		valStr = fmt.Sprintf("%d", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF56B6C2
	case "u32", "uint32":
		sz = 4
		if off+sz > len(vm.data) {
			return nil
		}
		v := vm.bo.Uint32(vm.data[off : off+4])
		valStr = fmt.Sprintf("%d (0x%08X)", v, v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFFE5A93C
	case "i32", "int32":
		sz = 4
		if off+sz > len(vm.data) {
			return nil
		}
		v := int32(vm.bo.Uint32(vm.data[off : off+4]))
		valStr = fmt.Sprintf("%d", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFFE5A93C
	case "u64", "uint64":
		sz = 8
		if off+sz > len(vm.data) {
			return nil
		}
		v := vm.bo.Uint64(vm.data[off : off+8])
		valStr = fmt.Sprintf("0x%016X", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFFD19A66
	case "i64", "int64":
		sz = 8
		if off+sz > len(vm.data) {
			return nil
		}
		v := int64(vm.bo.Uint64(vm.data[off : off+8]))
		valStr = fmt.Sprintf("%d", v)
		boundVal = scriptVal{num: v}
		col = 0xFFD19A66
	case "f32", "float32":
		sz = 4
		if off+sz > len(vm.data) {
			return nil
		}
		v := math.Float32frombits(vm.bo.Uint32(vm.data[off : off+4]))
		valStr = fmt.Sprintf("%.5g", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF98C379
	case "f64", "float64":
		sz = 8
		if off+sz > len(vm.data) {
			return nil
		}
		v := math.Float64frombits(vm.bo.Uint64(vm.data[off : off+8]))
		valStr = fmt.Sprintf("%.8g", v)
		boundVal = scriptVal{num: int64(v)}
		col = 0xFF98C379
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
	}

	vm.pos += sz
	vm.vars[nameTok.val] = boundVal
	vm.fieldMeta[nameTok.val] = scriptFieldMeta{
		offset:    int64(off),
		size:      sz,
		bigEndian: vm.bo == binary.BigEndian,
	}
	if len(vm.fields) < 512 {
		typeLabel := typ
		if arrLen64 >= 0 {
			typeLabel = fmt.Sprintf("%s[%d]", typ, sz)
		}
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
		right, err := vm.evalAnd()
		if err != nil {
			return scriptVal{}, err
		}
		if left.num != 0 || right.num != 0 {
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
		right, err := vm.evalEq()
		if err != nil {
			return scriptVal{}, err
		}
		if left.num != 0 && right.num != 0 {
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
		if left.isStr || right.isStr {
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
	left, err := vm.evalAdd()
	if err != nil {
		return scriptVal{}, err
	}
	for vm.peek().kind == tokSym && (vm.peek().val == "<" || vm.peek().val == "<=" || vm.peek().val == ">" || vm.peek().val == ">=") {
		op := vm.next().val
		right, err := vm.evalAdd()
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
		if op == "+" {
			res, ok := checkedAdd64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 덧셈 오버플로 (%d + %d)", left.num, right.num)
			}
			left.num = res
		} else {
			res, ok := checkedSub64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 뺄셈 오버플로 (%d - %d)", left.num, right.num)
			}
			left.num = res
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
		switch op {
		case "*":
			res, ok := checkedMul64(left.num, right.num)
			if !ok {
				return scriptVal{}, fmt.Errorf("정수 곱셈 오버플로 (%d * %d)", left.num, right.num)
			}
			left.num = res
		case "/":
			if right.num == 0 {
				return scriptVal{}, fmt.Errorf("0으로 나눌 수 없습니다")
			}
			if left.num == math.MinInt64 && right.num == -1 {
				return scriptVal{}, fmt.Errorf("정수 나눗셈 오버플로 (%d / -1)", left.num)
			}
			left.num /= right.num
		case "%":
			if right.num == 0 {
				return scriptVal{}, fmt.Errorf("0으로 나머지 연산을 할 수 없습니다")
			}
			if left.num == math.MinInt64 && right.num == -1 {
				left.num = 0
			} else {
				left.num %= right.num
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
		if v.num == math.MinInt64 {
			return scriptVal{}, fmt.Errorf("정수 부호 반전 오버플로")
		}
		v.num = -v.num
		return v, nil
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
		v, err := strconv.ParseInt(t.val, 0, 64)
		if err != nil {
			return scriptVal{}, fmt.Errorf("line %d: 잘못된 숫자 '%s'", t.line, t.val)
		}
		return scriptVal{num: v}, nil
	case tokStr:
		return scriptVal{isStr: true, str: t.val}, nil
	case tokSym:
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
			}
		}
		if v, ok := vm.vars[t.val]; ok {
			return v, nil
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

	var hasStart, hasLen, hasEnd bool
	var startVal, lenVal, endVal int64
	var widthOverride int
	var declErr string

	if fm, ok := vm.fieldMeta[fieldTok.val]; ok {
		spec.FieldOffset = fm.offset
		spec.FieldLength = fm.size
		spec.BigEndian = fm.bigEndian
	} else {
		declErr = fmt.Sprintf("line %d: 체크섬 필드 %q가 아직 선언되지 않았습니다", kwTok.line, fieldTok.val)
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
				declErr = fmt.Sprintf("line %d: start 표현식 오류: %v", kTok.line, err)
			} else {
				startVal = v.num
				hasStart = true
			}
		case "length":
			v, err := vm.evalExpr()
			if err != nil {
				declErr = fmt.Sprintf("line %d: length 표현식 오류: %v", kTok.line, err)
			} else {
				lenVal = v.num
				hasLen = true
			}
		case "end":
			v, err := vm.evalExpr()
			if err != nil {
				declErr = fmt.Sprintf("line %d: end 표현식 오류: %v", kTok.line, err)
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
			} else if bt.kind == tokNum {
				spec.ExcludeSelf = bt.val != "0"
				spec.ExcludeSelfExplicit = true
			} else {
				declErr = fmt.Sprintf("line %d: exclude_self는 true 또는 false여야 합니다", bt.line)
			}
		case "readonly":
			bt := vm.next()
			if bt.kind == tokIdent && strings.EqualFold(bt.val, "true") {
				spec.ReadOnly = true
			} else if bt.kind == tokIdent && strings.EqualFold(bt.val, "false") {
				spec.ReadOnly = false
			} else {
				declErr = fmt.Sprintf("line %d: readonly는 true 또는 false여야 합니다", bt.line)
			}
		case "endian":
			et := vm.next()
			ed := strings.ToLower(strings.TrimSpace(et.val))
			if ed == "be" || ed == "big" {
				spec.BigEndian = true
			} else if ed == "le" || ed == "little" {
				spec.BigEndian = false
			} else {
				declErr = fmt.Sprintf("line %d: 알 수 없는 endian 값 %q", et.line, et.val)
			}
		case "label":
			lt := vm.next()
			if lt.kind != tokStr {
				declErr = fmt.Sprintf("line %d: label은 문자열이어야 합니다", lt.line)
			} else {
				spec.Label = lt.val
			}
		case "width":
			v, err := vm.evalExpr()
			if err != nil {
				declErr = fmt.Sprintf("line %d: width 표현식 오류: %v", kTok.line, err)
			} else {
				widthOverride = int(v.num)
			}
		default:
			_, _ = vm.evalExpr()
			declErr = fmt.Sprintf("line %d: 알 수 없는 checksum 옵션 %q", kTok.line, kTok.val)
		}
	}

	if err := vm.expectSym(")"); err != nil {
		return err
	}
	if vm.peek().kind == tokSym && vm.peek().val == ";" {
		vm.next()
	}

	if widthOverride > 0 {
		spec.FieldLength = widthOverride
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
	vm.checksums = append(vm.checksums, spec)
	return nil
}
