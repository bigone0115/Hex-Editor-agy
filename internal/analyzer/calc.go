package analyzer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// CalcResult holds multi-radix formatting of an evaluated binary/bitwise expression.
type CalcResult struct {
	Value  uint64
	Signed int64
	Hex    string
	Dec    string
	Bin    string
	Swap32 uint32
}

// FormatCalcResult builds human-readable HEX, DEC, BIN, and 32-bit endian-swapped strings for val.
func FormatCalcResult(val uint64) CalcResult {
	s := int64(val)
	dec := strconv.FormatUint(val, 10)
	if s < 0 {
		dec = fmt.Sprintf("%s (%d)", dec, s)
	}
	var binStr string
	switch {
	case val <= 0xFF:
		binStr = fmt.Sprintf("0b%08b", val)
	case val <= 0xFFFF:
		binStr = fmt.Sprintf("0b%016b", val)
	case val <= 0xFFFFFFFF:
		binStr = fmt.Sprintf("0b%032b", val)
	default:
		binStr = fmt.Sprintf("0b%b", val)
	}
	return CalcResult{
		Value:  val,
		Signed: s,
		Hex:    fmt.Sprintf("0x%X", val),
		Dec:    dec,
		Bin:    binStr,
		Swap32: bits.ReverseBytes32(uint32(val)),
	}
}

// BuildCalcContextVars builds standard hex-editor expression variables from cursor state and buffer bytes.
func BuildCalcContextVars(cursorOffset, selLen, bufLen int, sliceAtCursor []byte) map[string]uint64 {
	vars := map[string]uint64{
		"cur":  uint64(max(0, cursorOffset)),
		"off":  uint64(max(0, cursorOffset)),
		"sel":  uint64(max(0, selLen)),
		"len":  uint64(max(0, selLen)),
		"size": uint64(max(0, bufLen)),
	}
	if len(sliceAtCursor) >= 1 {
		vars["u8"] = uint64(sliceAtCursor[0])
	}
	if len(sliceAtCursor) >= 2 {
		vars["u16"] = uint64(binary.LittleEndian.Uint16(sliceAtCursor[:2]))
		vars["u16be"] = uint64(binary.BigEndian.Uint16(sliceAtCursor[:2]))
	}
	if len(sliceAtCursor) >= 4 {
		vars["u32"] = uint64(binary.LittleEndian.Uint32(sliceAtCursor[:4]))
		vars["u32be"] = uint64(binary.BigEndian.Uint32(sliceAtCursor[:4]))
	}
	if len(sliceAtCursor) >= 8 {
		vars["u64"] = binary.LittleEndian.Uint64(sliceAtCursor[:8])
		vars["u64be"] = binary.BigEndian.Uint64(sliceAtCursor[:8])
	}
	return vars
}

type calcParser struct {
	src   string
	pos   int
	depth int
	vars  map[string]uint64
}

const maxCalcDepth = 64

// EvalExpression parses and evaluates a C/Go-style integer/bitwise expression with optional variables.
// Supported operators: | ^ & << >> + - * / % unary(+ - ~) parentheses ()
// Supported literals: 0xHEX, 0bBIN, 0oOCT, decimal (underscores ignored).
func EvalExpression(expr string, vars map[string]uint64) (CalcResult, error) {
	s := strings.TrimSpace(expr)
	if s == "" {
		return CalcResult{}, errors.New("수식을 입력하세요 (예: cur + 0x20, (u32 >> 8) & 0xFF)")
	}
	if len(s) > 1024 {
		return CalcResult{}, errors.New("수식 길이가 상한(1024자)을 초과했습니다")
	}
	lowerVars := make(map[string]uint64, len(vars))
	for k, v := range vars {
		lowerVars[strings.ToLower(k)] = v
	}
	p := &calcParser{src: s, vars: lowerVars}
	val, err := p.parseBitOr()
	if err != nil {
		return CalcResult{}, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return CalcResult{}, fmt.Errorf("예상치 못한 문자 '%s' (위치 %d)", p.src[p.pos:], p.pos)
	}
	return FormatCalcResult(val), nil
}

func (p *calcParser) skipWS() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			p.pos++
			continue
		}
		break
	}
}

func (p *calcParser) matchStr(tok string) bool {
	p.skipWS()
	if strings.HasPrefix(p.src[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *calcParser) parseBitOr() (uint64, error) {
	v, err := p.parseBitXor()
	if err != nil {
		return 0, err
	}
	for p.matchStr("|") {
		rhs, err := p.parseBitXor()
		if err != nil {
			return 0, err
		}
		v |= rhs
	}
	return v, nil
}

func (p *calcParser) parseBitXor() (uint64, error) {
	v, err := p.parseBitAnd()
	if err != nil {
		return 0, err
	}
	for p.matchStr("^") {
		rhs, err := p.parseBitAnd()
		if err != nil {
			return 0, err
		}
		v ^= rhs
	}
	return v, nil
}

func (p *calcParser) parseBitAnd() (uint64, error) {
	v, err := p.parseShift()
	if err != nil {
		return 0, err
	}
	for p.matchStr("&") {
		rhs, err := p.parseShift()
		if err != nil {
			return 0, err
		}
		v &= rhs
	}
	return v, nil
}

func (p *calcParser) parseShift() (uint64, error) {
	v, err := p.parseAddSub()
	if err != nil {
		return 0, err
	}
	for {
		if p.matchStr("<<") {
			rhs, err := p.parseAddSub()
			if err != nil {
				return 0, err
			}
			if rhs >= 64 {
				v = 0
			} else {
				v <<= rhs
			}
		} else if p.matchStr(">>") {
			rhs, err := p.parseAddSub()
			if err != nil {
				return 0, err
			}
			if rhs >= 64 {
				v = 0
			} else {
				v >>= rhs
			}
		} else {
			break
		}
	}
	return v, nil
}

func (p *calcParser) parseAddSub() (uint64, error) {
	v, err := p.parseMulDiv()
	if err != nil {
		return 0, err
	}
	for {
		if p.matchStr("+") {
			rhs, err := p.parseMulDiv()
			if err != nil {
				return 0, err
			}
			v += rhs
		} else if p.matchStr("-") {
			rhs, err := p.parseMulDiv()
			if err != nil {
				return 0, err
			}
			v -= rhs
		} else {
			break
		}
	}
	return v, nil
}

func (p *calcParser) parseMulDiv() (uint64, error) {
	v, err := p.parseUnary()
	if err != nil {
		return 0, err
	}
	for {
		if p.matchStr("*") {
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			v *= rhs
		} else if p.matchStr("/") {
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			if rhs == 0 {
				return 0, errors.New("0으로 나눌 수 없습니다")
			}
			v /= rhs
		} else if p.matchStr("%") {
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			if rhs == 0 {
				return 0, errors.New("0으로 나머지 연산할 수 없습니다")
			}
			v %= rhs
		} else {
			break
		}
	}
	return v, nil
}

func (p *calcParser) parseUnary() (uint64, error) {
	p.depth++
	if p.depth > maxCalcDepth {
		return 0, errors.New("수식 중첩 깊이 초과")
	}
	defer func() { p.depth-- }()

	if p.matchStr("+") {
		return p.parseUnary()
	}
	if p.matchStr("-") {
		v, err := p.parseUnary()
		if err != nil {
			return 0, err
		}
		return uint64(-int64(v)), nil
	}
	if p.matchStr("~") {
		v, err := p.parseUnary()
		if err != nil {
			return 0, err
		}
		return ^v, nil
	}
	return p.parsePrimary()
}

func (p *calcParser) parsePrimary() (uint64, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return 0, errors.New("수식이 완전하지 않습니다")
	}
	if p.matchStr("(") {
		v, err := p.parseBitOr()
		if err != nil {
			return 0, err
		}
		if !p.matchStr(")") {
			return 0, errors.New("닫는 괄호 ')'가 누락되었습니다")
		}
		return v, nil
	}

	c := p.src[p.pos]
	// Numeric literal
	if c >= '0' && c <= '9' {
		start := p.pos
		for p.pos < len(p.src) {
			ch := p.src[p.pos]
			if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') ||
				ch == 'x' || ch == 'X' || ch == 'b' || ch == 'B' || ch == 'o' || ch == 'O' || ch == '_' {
				p.pos++
				continue
			}
			break
		}
		tok := strings.ReplaceAll(p.src[start:p.pos], "_", "")
		v, err := strconv.ParseUint(tok, 0, 64)
		if err != nil {
			return 0, fmt.Errorf("잘못된 숫자 리터럴 '%s'", tok)
		}
		return v, nil
	}

	// Variable identifier (cur, off, sel, size, u8, u16, u32, u64, ...)
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
		start := p.pos
		for p.pos < len(p.src) {
			ch := p.src[p.pos]
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' {
				p.pos++
				continue
			}
			break
		}
		name := strings.ToLower(p.src[start:p.pos])
		if v, ok := p.vars[name]; ok {
			return v, nil
		}
		return 0, fmt.Errorf("알 수 없는 변수 '%s' (사용 가능: cur, sel, size, u8, u16, u32, u64)", p.src[start:p.pos])
	}

	return 0, fmt.Errorf("해석할 수 없는 토큰 '%c' (위치 %d)", c, p.pos)
}
