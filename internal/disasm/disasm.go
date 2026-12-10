package disasm

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// OperandTokenKind classifies tokens inside a formatted instruction operand string for UI syntax coloring.
type OperandTokenKind int

const (
	TokPlain OperandTokenKind = iota
	TokReg
	TokImm
	TokMem
	TokAddr
)

// OperandToken is one lexed span of Instruction.Operands.
type OperandToken struct {
	Text string
	Kind OperandTokenKind
}

// Instruction represents a single decoded machine instruction.
type Instruction struct {
	Offset   int
	Length   int
	RawBytes []byte
	HexStr   string
	Mnemonic string
	Operands string
	Category string // "FLOW", "STACK", "ALU", "MEM", "NOP", "SYS", "DATA"
	Comment  string
}

var reg64 = [16]string{
	"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}

var reg32 = [16]string{
	"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
	"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
}

var reg16 = [16]string{
	"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
	"r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
}

var reg8 = [16]string{
	"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
	"r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
}

var reg8NoRex = [8]string{
	"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
}

func pickReg8(idx int, is64, hasRex bool) string {
	if !is64 || !hasRex {
		return reg8NoRex[idx&7]
	}
	return reg8[idx&15]
}

func formatTargetAddr(target int, is64 bool) string {
	if is64 {
		return fmt.Sprintf("0x%08X", uint64(int64(target)))
	}
	return fmt.Sprintf("0x%08X", uint32(target))
}

var jccNames = [16]string{
	"jo", "jno", "jb", "jae", "jz", "jnz", "jbe", "ja",
	"js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
}

var armCondNames = [16]string{
	"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
	"hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
}

var grp1Alu = [8]string{
	"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp",
}

var shiftOps = [8]string{
	"rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar",
}

// Disassemble dispatches decoding by architecture ("x86-64", "x86-32", "ARM64", "RISC-V", "MIPS32")
// and annotates internal branch target labels within the decoded window.
func Disassemble(arch string, data []byte, baseOffset int, maxInstructions int) []Instruction {
	var insts []Instruction
	switch strings.ToUpper(strings.TrimSpace(arch)) {
	case "ARM64", "AARCH64":
		insts = DisassembleARM64(data, baseOffset, maxInstructions)
	case "RISC-V", "RISCV", "RV64":
		insts = disassembleRISCV(data, baseOffset, maxInstructions, true)
	case "RV32":
		insts = disassembleRISCV(data, baseOffset, maxInstructions, false)
	case "MIPS32", "MIPS":
		insts = DisassembleMIPS32(data, baseOffset, maxInstructions)
	case "X86-32", "X86", "IA32":
		insts = disassembleX86(data, baseOffset, maxInstructions, false)
	default:
		insts = disassembleX86(data, baseOffset, maxInstructions, true)
	}
	annotateBranchLabels(insts)
	return insts
}

func annotateBranchLabels(insts []Instruction) {
	if len(insts) == 0 {
		return
	}
	idxByOff := make(map[int]int, len(insts))
	for i, inst := range insts {
		idxByOff[inst.Offset] = i
	}
	labeled := make(map[int]bool)
	for i := range insts {
		if insts[i].Category != "FLOW" {
			continue
		}
		target, ok := extractBranchTargetOffset(insts[i].Operands)
		if !ok {
			continue
		}
		if dstIdx, exists := idxByOff[target]; exists {
			lbl := fmt.Sprintf("loc_%X", target)
			if insts[i].Comment != "" {
				insts[i].Comment += " -> " + lbl
			} else {
				insts[i].Comment = "-> " + lbl
			}
			if !labeled[dstIdx] {
				labeled[dstIdx] = true
				if insts[dstIdx].Comment != "" {
					insts[dstIdx].Comment = "[" + lbl + ":] " + insts[dstIdx].Comment
				} else {
					insts[dstIdx].Comment = "[" + lbl + ":]"
				}
			}
		}
	}
}

func extractBranchTargetOffset(ops string) (int, bool) {
	// Branch operands end with a hex address like "0x00001020" or "x0, 0x00001020"
	idx := strings.LastIndex(ops, "0x")
	if idx < 0 {
		return 0, false
	}
	if idx > 0 && ops[idx-1] == '#' {
		return 0, false
	}
	// Ignore memory indirect brackets like "[rip+0x10]"
	if strings.ContainsRune(ops[idx:], ']') {
		return 0, false
	}
	hexPart := ops[idx+2:]
	end := 0
	for end < len(hexPart) {
		c := hexPart[end]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			end++
		} else {
			break
		}
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.ParseUint(hexPart[:end], 16, 64)
	if err != nil {
		return 0, false
	}
	return int(v), true
}

// TokenizeOperands splits an instruction's Operands string into typed tokens for UI syntax highlighting.
func TokenizeOperands(operands string, isFlow bool) []OperandToken {
	if operands == "" {
		return nil
	}
	var out []OperandToken
	i := 0
	n := len(operands)
	for i < n {
		c := operands[i]
		if c == '[' {
			end := strings.IndexByte(operands[i:], ']')
			if end >= 0 {
				out = append(out, OperandToken{Text: operands[i : i+end+1], Kind: TokMem})
				i += end + 1
				continue
			}
		}
		if c == ' ' || c == ',' || c == '(' || c == ')' || c == '!' {
			start := i
			for i < n && (operands[i] == ' ' || operands[i] == ',' || operands[i] == '(' || operands[i] == ')' || operands[i] == '!') {
				i++
			}
			out = append(out, OperandToken{Text: operands[start:i], Kind: TokPlain})
			continue
		}
		start := i
		for i < n && operands[i] != ' ' && operands[i] != ',' && operands[i] != '[' && operands[i] != ']' && operands[i] != '(' && operands[i] != ')' && operands[i] != '!' {
			i++
		}
		word := operands[start:i]
		kind := classifyOperandWord(word, isFlow)
		out = append(out, OperandToken{Text: word, Kind: kind})
	}
	return out
}

func classifyOperandWord(w string, isFlow bool) OperandTokenKind {
	if w == "" {
		return TokPlain
	}
	if strings.HasPrefix(w, "#") {
		return TokImm
	}
	if strings.HasPrefix(w, "0x") || strings.HasPrefix(w, "0X") || strings.HasPrefix(w, "-0x") {
		if isFlow {
			return TokAddr
		}
		return TokImm
	}
	if (w[0] >= '0' && w[0] <= '9') || (w[0] == '-' && len(w) > 1 && w[1] >= '0' && w[1] <= '9') {
		return TokImm
	}
	low := strings.ToLower(w)
	switch low {
	case "byte", "word", "dword", "qword", "ptr", "lsl", "lsr", "asr", "ror":
		return TokPlain
	}
	if strings.HasPrefix(low, "$") {
		return TokReg
	}
	if isKnownDisasmReg(low) {
		return TokReg
	}
	return TokPlain
}

func isKnownDisasmReg(low string) bool {
	if dot := strings.IndexByte(low, '.'); dot > 0 {
		low = low[:dot] // ARM64 NEON vector lanes like v0.16b
	}
	switch low {
	case "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
		"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
		"ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "wsp",
		"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "spl", "bpl", "sil", "dil",
		"rip", "eip", "xzr", "wzr", "lr", "fp",
		"zero", "ra", "gp", "tp":
		return true
	}
	// Patterned registers: r8..r15(d/w/b), xmm/ymm/mm0..15, x/w/q/d/s/h/b/v0..31, t0..6, s0..11, a0..7
	if len(low) >= 2 {
		switch low[0] {
		case 'x', 'w', 'q', 'd', 's', 'h', 'b', 'v', 'a', 't':
			if low[1] >= '0' && low[1] <= '9' {
				return true
			}
		case 'r':
			if low[1] >= '8' && low[1] <= '9' {
				return true
			}
			if len(low) >= 3 && low[1] == '1' && low[2] >= '0' && low[2] <= '5' {
				return true
			}
		}
		if strings.HasPrefix(low, "xmm") || strings.HasPrefix(low, "ymm") || strings.HasPrefix(low, "zmm") || strings.HasPrefix(low, "mm") {
			return true
		}
	}
	return false
}

// Disassemble64 decodes up to maxInstructions x86-64 instructions from data starting at baseOffset.
func Disassemble64(data []byte, baseOffset int, maxInstructions int) []Instruction {
	return disassembleX86(data, baseOffset, maxInstructions, true)
}

func disassembleX86(data []byte, baseOffset int, maxInstructions int, is64 bool) []Instruction {
	if maxInstructions <= 0 {
		maxInstructions = 128
	}
	out := make([]Instruction, 0, 64)
	i := 0
	n := len(data)

	for i < n && len(out) < maxInstructions {
		inst := decodeOneX86(data[i:], baseOffset+i, is64)
		out = append(out, inst)
		i += inst.Length
	}
	return out
}

func formatBytesHex(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, " ")
}

func decodeOneX86(buf []byte, addr int, is64 bool) Instruction {
	avail := len(buf)
	pos := 0

	// 0. Check Intel CET endbr64 / endbr32 (F3 0F 1E FA/FB)
	if avail >= 4 && buf[0] == 0xF3 && buf[1] == 0x0F && buf[2] == 0x1E {
		if buf[3] == 0xFA {
			return finish(buf[:4], addr, "endbr64", "", "SYS", "Intel CET branch target")
		}
		if buf[3] == 0xFB {
			return finish(buf[:4], addr, "endbr32", "", "SYS", "Intel CET branch target")
		}
	}

	// 0b. VEX 2-byte (0xC5) and 3-byte (0xC4) AVX / AVX2 instructions
	if (buf[0] == 0xC5 && avail >= 3) || (buf[0] == 0xC4 && avail >= 4) {
		if inst, ok := decodeVEX(buf, addr, is64); ok {
			return inst
		}
	}

	// Legacy prefixes (66h operand size, F2/F3 rep/SSE, F0 lock, 64/65 fs/gs segment)
	has66 := false
	hasF3 := false
	hasF2 := false
	hasLock := false
	segPrefix := ""
	for pos < avail && pos < 4 {
		switch buf[pos] {
		case 0x66:
			has66 = true
			pos++
		case 0xF3:
			hasF3 = true
			pos++
		case 0xF2:
			hasF2 = true
			pos++
		case 0xF0:
			hasLock = true
			pos++
		case 0x64:
			segPrefix = "fs:"
			pos++
		case 0x65:
			segPrefix = "gs:"
			pos++
		default:
			goto donePrefix
		}
	}
donePrefix:

	applySeg := func(rm string) string {
		if segPrefix == "" {
			return rm
		}
		if idx := strings.IndexByte(rm, '['); idx >= 0 {
			return rm[:idx] + segPrefix + rm[idx:]
		}
		return rm
	}
	finishX86 := func(raw []byte, a int, mn, ops, cat, cmt string) Instruction {
		if hasLock && cat != "DATA" {
			mn = "lock " + mn
		}
		return finish(raw, a, mn, ops, cat, cmt)
	}

	// 1. Optional REX prefix (0x40..0x4F) in 64-bit mode
	var rex byte
	hasRex := false
	if is64 && pos < avail && buf[pos] >= 0x40 && buf[pos] <= 0x4F {
		rex = buf[pos]
		hasRex = true
		pos++
	}
	rexW := (rex & 0x08) != 0
	rexR := int((rex >> 2) & 0x01)
	rexX := int((rex >> 1) & 0x01)
	rexB := int(rex & 0x01)

	if pos >= avail {
		return makeRawDB(buf[:1], addr)
	}

	op := buf[pos]
	pos++

	is16 := has66 && !rexW
	opWidth := 32
	if is64 && rexW {
		opWidth = 64
	} else if is16 {
		opWidth = 16
	}

	pickReg := func(idx int, force64 bool) string {
		if is64 {
			idx &= 15
			if force64 {
				if is16 {
					return reg16[idx]
				}
				return reg64[idx]
			}
			if rexW {
				return reg64[idx]
			}
			if is16 {
				return reg16[idx]
			}
			return reg32[idx]
		}
		idx &= 7
		if is16 {
			return reg16[idx]
		}
		return reg32[idx]
	}

	switch {
	case op == 0x90 && hasF3 && rexB == 0:
		return finish(buf[:pos], addr, "pause", "", "NOP", "Spin-wait hint")

	case op == 0x90 && !hasF3 && rexB == 0:
		return finish(buf[:pos], addr, "nop", "", "NOP", "No operation alignment pad")

	case op == 0x90 && !hasF3 && is64 && rexB == 1:
		return finishX86(buf[:pos], addr, "xchg", fmt.Sprintf("%s, %s", pickReg(8, false), pickReg(0, false)), "MEM", "Register exchange")

	case op >= 0x91 && op <= 0x97:
		rIdx := int(op-0x90) + (rexB << 3)
		return finishX86(buf[:pos], addr, "xchg", fmt.Sprintf("%s, %s", pickReg(0, false), pickReg(rIdx, false)), "MEM", "Register exchange")

	case op == 0x98:
		if is64 && rexW {
			return finishX86(buf[:pos], addr, "cdqe", "", "ALU", "Sign-extend eax -> rax")
		}
		if is16 {
			return finishX86(buf[:pos], addr, "cbw", "", "ALU", "Sign-extend al -> ax")
		}
		return finishX86(buf[:pos], addr, "cwde", "", "ALU", "Sign-extend ax -> eax")

	case op == 0xCC && !hasRex:
		return finish(buf[:pos], addr, "int3", "", "SYS", "Software breakpoint trap")

	case op == 0xCD && pos+1 <= avail:
		vec := buf[pos]
		pos++
		return finish(buf[:pos], addr, "int", fmt.Sprintf("0x%02X", vec), "SYS", "Software interrupt")

	case op == 0xF4:
		return finish(buf[:pos], addr, "hlt", "", "SYS", "Halt processor")

	case op == 0xFA:
		return finish(buf[:pos], addr, "cli", "", "SYS", "Clear interrupt flag")

	case op == 0xFB:
		return finish(buf[:pos], addr, "sti", "", "SYS", "Set interrupt flag")

	case op == 0xFC:
		return finish(buf[:pos], addr, "cld", "", "ALU", "Clear direction flag")

	case op == 0xFD:
		return finish(buf[:pos], addr, "std", "", "ALU", "Set direction flag")

	case op == 0x9C:
		if is64 {
			return finish(buf[:pos], addr, "pushfq", "", "STACK", "Push RFLAGS")
		}
		return finish(buf[:pos], addr, "pushfd", "", "STACK", "Push EFLAGS")

	case op == 0x9D:
		if is64 {
			return finish(buf[:pos], addr, "popfq", "", "STACK", "Pop RFLAGS")
		}
		return finish(buf[:pos], addr, "popfd", "", "STACK", "Pop EFLAGS")

	case op == 0xA4:
		if hasF3 {
			return finishX86(buf[:pos], addr, "rep movsb", "", "MEM", "Repeat byte copy")
		}
		return finishX86(buf[:pos], addr, "movsb", "", "MEM", "")

	case op == 0xA5:
		mn := "movsd"
		if is64 && rexW {
			mn = "movsq"
		} else if is16 {
			mn = "movsw"
		}
		if hasF3 {
			mn = "rep " + mn
		}
		return finishX86(buf[:pos], addr, mn, "", "MEM", "String copy")

	case op == 0xAA:
		if hasF3 {
			return finishX86(buf[:pos], addr, "rep stosb", "", "MEM", "Repeat byte fill")
		}
		return finishX86(buf[:pos], addr, "stosb", "", "MEM", "")

	case op == 0xAB:
		mn := "stosd"
		if is64 && rexW {
			mn = "stosq"
		} else if is16 {
			mn = "stosw"
		}
		if hasF3 {
			mn = "rep " + mn
		}
		return finishX86(buf[:pos], addr, mn, "", "MEM", "String fill")

	case op == 0x63 && is64 && pos < avail:
		// MOVSXD r64/r32, r/m32 (sign-extend 32->64 bit)
		modrm := buf[pos]
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg(regIdx, false)
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 32, hasRex, rexX, rexB)
		if ok {
			pos += consumed
			return finishX86(buf[:pos], addr, "movsxd", fmt.Sprintf("%s, %s", regName, applySeg(rmStr)), "MEM", "Sign-extend dword")
		}

	// Accumulator immediate ALU / TEST (al / ax / eax / rax, imm)
	case op == 0x04 || op == 0x0C || op == 0x14 || op == 0x1C || op == 0x24 || op == 0x2C || op == 0x34 || op == 0x3C || op == 0xA8:
		if pos+1 <= avail {
			imm8 := buf[pos]
			pos++
			mn := "test"
			if op != 0xA8 {
				mn = grp1Alu[(op>>3)&7]
			}
			return finishX86(buf[:pos], addr, mn, fmt.Sprintf("al, 0x%02X", imm8), "ALU", "")
		}

	case op == 0x05 || op == 0x0D || op == 0x15 || op == 0x1D || op == 0x25 || op == 0x2D || op == 0x35 || op == 0x3D || op == 0xA9:
		mn := "test"
		if op != 0xA9 {
			mn = grp1Alu[(op>>3)&7]
		}
		acc := pickReg(0, false)
		if is16 && pos+2 <= avail {
			imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
			pos += 2
			return finishX86(buf[:pos], addr, mn, fmt.Sprintf("%s, 0x%X", acc, imm16), "ALU", "")
		} else if !is16 && pos+4 <= avail {
			imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			return finishX86(buf[:pos], addr, mn, fmt.Sprintf("%s, 0x%X", acc, imm32), "ALU", "")
		}

	case op == 0xA6:
		if hasF3 {
			return finish(buf[:pos], addr, "repe cmpsb", "", "ALU", "Repeat byte compare")
		}
		if hasF2 {
			return finish(buf[:pos], addr, "repne cmpsb", "", "ALU", "Repeat byte compare while not equal")
		}
		return finish(buf[:pos], addr, "cmpsb", "", "ALU", "")

	case op == 0xAE:
		if hasF3 {
			return finish(buf[:pos], addr, "repe scasb", "", "ALU", "Repeat byte scan")
		}
		if hasF2 {
			return finish(buf[:pos], addr, "repne scasb", "", "ALU", "Repeat byte scan while not equal")
		}
		return finish(buf[:pos], addr, "scasb", "", "ALU", "")

	case (op == 0x69 || op == 0x6B) && pos < avail:
		modrm := buf[pos]
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg(regIdx, false)
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
		if ok {
			pos += consumed
			if op == 0x6B && pos+1 <= avail {
				imm8 := int8(buf[pos])
				pos++
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s, 0x%X", regName, rmStr, uint8(imm8)), "ALU", "Signed multiply imm8")
			} else if op == 0x69 && is16 && pos+2 <= avail {
				imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
				pos += 2
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s, 0x%X", regName, rmStr, imm16), "ALU", "Signed multiply imm16")
			} else if op == 0x69 && !is16 && pos+4 <= avail {
				imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
				pos += 4
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s, 0x%X", regName, rmStr, imm32), "ALU", "Signed multiply imm32")
			}
		}

	case op == 0xC3:
		return finish(buf[:pos], addr, "ret", "", "FLOW", "Return from procedure")

	case op == 0xC2 && pos+2 <= avail:
		imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
		pos += 2
		return finish(buf[:pos], addr, "ret", fmt.Sprintf("0x%X", imm16), "FLOW", "Return and pop stack")

	case op == 0xC9:
		return finish(buf[:pos], addr, "leave", "", "STACK", "Restore stack frame")

	case op == 0x99:
		if is64 && rexW {
			return finish(buf[:pos], addr, "cqo", "", "ALU", "Sign-extend rax -> rdx:rax")
		}
		if is16 {
			return finish(buf[:pos], addr, "cwd", "", "ALU", "Sign-extend ax -> dx:ax")
		}
		return finish(buf[:pos], addr, "cdq", "", "ALU", "Sign-extend eax -> edx:eax")

	case op >= 0x50 && op <= 0x57:
		r := pickReg(int(op-0x50)+(rexB<<3), true)
		return finish(buf[:pos], addr, "push", r, "STACK", "")

	case op >= 0x58 && op <= 0x5F:
		r := pickReg(int(op-0x58)+(rexB<<3), true)
		return finish(buf[:pos], addr, "pop", r, "STACK", "")

	case op == 0x6A && pos+1 <= avail:
		imm8 := int8(buf[pos])
		pos++
		return finish(buf[:pos], addr, "push", fmt.Sprintf("0x%X", uint8(imm8)), "STACK", fmt.Sprintf("imm8 (%+d)", imm8))

	case op == 0x68:
		if is16 {
			if pos+2 <= avail {
				imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
				pos += 2
				return finish(buf[:pos], addr, "push", fmt.Sprintf("0x%X", imm16), "STACK", "")
			}
		} else if pos+4 <= avail {
			imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			return finish(buf[:pos], addr, "push", fmt.Sprintf("0x%X", imm32), "STACK", "")
		}

	case op >= 0xB0 && op <= 0xB7 && pos+1 <= avail:
		rIdx := int(op-0xB0) + (rexB << 3)
		imm8 := buf[pos]
		pos++
		return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%02X", pickReg8(rIdx, is64, hasRex), imm8), "MEM", "")

	case op >= 0xB8 && op <= 0xBF:
		rIdx := int(op-0xB8) + (rexB << 3)
		if is64 && rexW {
			if pos+8 <= avail {
				imm64 := binary.LittleEndian.Uint64(buf[pos : pos+8])
				pos += 8
				return finish(buf[:pos], addr, "movabs", fmt.Sprintf("%s, 0x%X", reg64[rIdx&15], imm64), "MEM", "")
			}
		} else if is16 {
			if pos+2 <= avail {
				imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
				pos += 2
				return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", pickReg(rIdx, false), imm16), "MEM", "")
			}
		} else if pos+4 <= avail {
			imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", pickReg(rIdx, false), imm32), "MEM", "")
		}

	case op == 0xE8 && !is16 && pos+4 <= avail:
		rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "call", formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("rel32 (%+d)", rel))

	case op == 0xE9 && !is16 && pos+4 <= avail:
		rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "jmp", formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("rel32 (%+d)", rel))

	case op == 0xEB && pos+1 <= avail:
		rel := int8(buf[pos])
		pos++
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "jmp", formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("short (%+d)", rel))

	case op >= 0x70 && op <= 0x7F && pos+1 <= avail:
		rel := int8(buf[pos])
		pos++
		target := addr + pos + int(rel)
		mn := jccNames[op-0x70]
		return finish(buf[:pos], addr, mn, formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("branch (%+d)", rel))

	// 8-bit Shift/Rotate Group 2: 0xC0 (imm8), 0xD0 (1), 0xD2 (cl)
	case (op == 0xC0 || op == 0xD0 || op == 0xD2) && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
		if ok {
			rmStr = applySeg(rmStr)
			pos += consumed
			if op == 0xC0 && pos+1 <= avail {
				cnt := buf[pos]
				pos++
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 0x%X", rmStr, cnt), "ALU", "8-bit shift/rotate")
			} else if op == 0xD0 {
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 1", rmStr), "ALU", "")
			} else if op == 0xD2 {
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, cl", rmStr), "ALU", "")
			}
		}

	// Shift/Rotate Group 2: 0xC1 (imm8), 0xD1 (1), 0xD3 (cl)
	case (op == 0xC1 || op == 0xD1 || op == 0xD3) && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
		if ok {
			rmStr = applySeg(rmStr)
			pos += consumed
			if op == 0xC1 && pos+1 <= avail {
				cnt := buf[pos]
				pos++
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 0x%X", rmStr, cnt), "ALU", "Bit shift/rotate")
			} else if op == 0xD1 {
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 1", rmStr), "ALU", "")
			} else if op == 0xD3 {
				return finishX86(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, cl", rmStr), "ALU", "")
			}
		}

	// MOV r/m8, imm8 (0xC6 /0)
	case op == 0xC6 && pos < avail:
		modrm := buf[pos]
		if ((modrm >> 3) & 7) == 0 {
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
			if ok && pos+consumed+1 <= avail {
				pos += consumed
				imm8 := buf[pos]
				pos++
				return finishX86(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%02X", applySeg(rmStr), imm8), "MEM", "")
			}
		}

	// Group 1 8-bit Immediate ALU: 0x80
	case op == 0x80 && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
		if ok && pos+consumed+1 <= avail {
			pos += consumed
			imm8 := buf[pos]
			pos++
			return finishX86(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%02X", applySeg(rmStr), imm8), "ALU", "")
		}

	// Group 3 8-bit Unary ALU (0xF6: test/not/neg/mul/imul/div/idiv r/m8)
	case op == 0xF6 && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
		if ok {
			rmStr = applySeg(rmStr)
			pos += consumed
			switch subOp {
			case 0, 1:
				if pos+1 <= avail {
					imm8 := buf[pos]
					pos++
					return finishX86(buf[:pos], addr, "test", fmt.Sprintf("%s, 0x%02X", rmStr, imm8), "ALU", "")
				}
			case 2:
				return finishX86(buf[:pos], addr, "not", rmStr, "ALU", "")
			case 3:
				return finishX86(buf[:pos], addr, "neg", rmStr, "ALU", "")
			case 4:
				return finishX86(buf[:pos], addr, "mul", rmStr, "ALU", "")
			case 5:
				return finishX86(buf[:pos], addr, "imul", rmStr, "ALU", "")
			case 6:
				return finishX86(buf[:pos], addr, "div", rmStr, "ALU", "")
			case 7:
				return finishX86(buf[:pos], addr, "idiv", rmStr, "ALU", "")
			}
		}

	// Group 4 8-bit INC/DEC (0xFE /0, /1)
	case op == 0xFE && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		if subOp == 0 || subOp == 1 {
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				mn := "inc"
				if subOp == 1 {
					mn = "dec"
				}
				return finishX86(buf[:pos], addr, mn, applySeg(rmStr), "ALU", "")
			}
		}

	// 8-bit MOV / ALU / CMP / TEST r/m8, r8 or r8, r/m8
	case (op == 0x88 || op == 0x8A || op == 0x84 || op == 0x00 || op == 0x02 || op == 0x08 || op == 0x0A || op == 0x20 || op == 0x22 || op == 0x28 || op == 0x2A || op == 0x30 || op == 0x32 || op == 0x38 || op == 0x3A) && pos < avail:
		modrm := buf[pos]
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg8(regIdx, is64, hasRex)
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
		if ok {
			rmStr = applySeg(rmStr)
			pos += consumed
			switch op {
			case 0x88:
				return finishX86(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "")
			case 0x8A:
				return finishX86(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "")
			case 0x84:
				return finishX86(buf[:pos], addr, "test", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x00:
				return finishX86(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x02:
				return finishX86(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x08:
				return finishX86(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x0A:
				return finishX86(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x20:
				return finishX86(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x22:
				return finishX86(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x28:
				return finishX86(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x2A:
				return finishX86(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x30:
				return finishX86(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x32:
				return finishX86(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x38:
				return finishX86(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x3A:
				return finishX86(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			}
		}

	// MOV r/m, imm16/imm32 (0xC7 /0)
	case op == 0xC7 && pos < avail:
		modrm := buf[pos]
		if ((modrm >> 3) & 7) == 0 {
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
			if ok {
				if is16 && pos+consumed+2 <= avail {
					pos += consumed
					imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
					pos += 2
					return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", rmStr, imm16), "MEM", "")
				} else if !is16 && pos+consumed+4 <= avail {
					pos += consumed
					imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
					pos += 4
					return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", rmStr, imm32), "MEM", "")
				}
			}
		}

	// Group 1 Immediate ALU: 0x81 (imm16/imm32) or 0x83 (sign-extended imm8)
	case (op == 0x81 || op == 0x83) && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
		if ok {
			pos += consumed
			if op == 0x83 && pos+1 <= avail {
				imm8 := int8(buf[pos])
				pos++
				return finish(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%X", rmStr, uint8(imm8)), "ALU", fmt.Sprintf("imm8 (%+d)", imm8))
			} else if op == 0x81 && is16 && pos+2 <= avail {
				imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
				pos += 2
				return finish(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%X", rmStr, imm16), "ALU", "")
			} else if op == 0x81 && !is16 && pos+4 <= avail {
				imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
				pos += 4
				return finish(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%X", rmStr, imm32), "ALU", "")
			}
		}

	// Group 3 Unary ALU (0xF7: test/not/neg/mul/imul/div/idiv)
	case op == 0xF7 && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
		if ok {
			pos += consumed
			switch subOp {
			case 0, 1:
				if is16 && pos+2 <= avail {
					imm16 := binary.LittleEndian.Uint16(buf[pos : pos+2])
					pos += 2
					return finish(buf[:pos], addr, "test", fmt.Sprintf("%s, 0x%X", rmStr, imm16), "ALU", "")
				} else if !is16 && pos+4 <= avail {
					imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
					pos += 4
					return finish(buf[:pos], addr, "test", fmt.Sprintf("%s, 0x%X", rmStr, imm32), "ALU", "")
				}
			case 2:
				return finish(buf[:pos], addr, "not", rmStr, "ALU", "")
			case 3:
				return finish(buf[:pos], addr, "neg", rmStr, "ALU", "")
			case 4:
				return finish(buf[:pos], addr, "mul", rmStr, "ALU", "Unsigned multiply")
			case 5:
				return finish(buf[:pos], addr, "imul", rmStr, "ALU", "Signed multiply")
			case 6:
				return finish(buf[:pos], addr, "div", rmStr, "ALU", "Unsigned divide")
			case 7:
				return finish(buf[:pos], addr, "idiv", rmStr, "ALU", "Signed divide")
			}
		}

	// Group 5 (0xFF: inc/dec/call/jmp/push r/m)
	case op == 0xFF && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		ffWidth := opWidth
		if is64 && (subOp == 2 || subOp == 4 || subOp == 6) {
			if subOp == 6 && is16 {
				ffWidth = 16
			} else {
				ffWidth = 64
			}
		}
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, ffWidth, hasRex, rexX, rexB)
		if ok {
			pos += consumed
			switch subOp {
			case 0:
				return finish(buf[:pos], addr, "inc", rmStr, "ALU", "")
			case 1:
				return finish(buf[:pos], addr, "dec", rmStr, "ALU", "")
			case 2:
				return finish(buf[:pos], addr, "call", rmStr, "FLOW", "Indirect call")
			case 4:
				return finish(buf[:pos], addr, "jmp", rmStr, "FLOW", "Indirect jump")
			case 6:
				return finish(buf[:pos], addr, "push", rmStr, "STACK", "")
			}
		}

	// MOV / ALU r/m, r or r, r/m
	case (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x87 || op == 0x31 || op == 0x33 || op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B || op == 0x39 || op == 0x3B || op == 0x85 || op == 0x09 || op == 0x0B || op == 0x21 || op == 0x23) && pos < avail:
		modrm := buf[pos]
		if op == 0x8D && (modrm>>6) == 3 {
			break // LEA with register operand (mod==3) is #UD
		}
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg(regIdx, false)
		rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
		if ok {
			rmStr = applySeg(rmStr)
			pos += consumed
			switch op {
			case 0x89:
				return finishX86(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "")
			case 0x8B:
				return finishX86(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "")
			case 0x8D:
				return finishX86(buf[:pos], addr, "lea", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Load effective address")
			case 0x87:
				return finishX86(buf[:pos], addr, "xchg", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "Atomic exchange")
			case 0x31:
				return finishX86(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x33:
				return finishX86(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x01:
				return finishX86(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x03:
				return finishX86(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x29:
				return finishX86(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x2B:
				return finishX86(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x09:
				return finishX86(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x0B:
				return finishX86(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x21:
				return finishX86(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x23:
				return finishX86(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x39:
				return finishX86(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x3B:
				return finishX86(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x85:
				return finishX86(buf[:pos], addr, "test", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			}
		}

	// Two-byte 0x0F escape opcodes
	case op == 0x0F && pos < avail:
		op2 := buf[pos]
		pos++
		switch {
		case op2 == 0x05:
			return finish(buf[:pos], addr, "syscall", "", "SYS", "Fast system call")
		case op2 == 0x0B:
			return finish(buf[:pos], addr, "ud2", "", "SYS", "Undefined instruction trap")
		case op2 == 0x31:
			return finish(buf[:pos], addr, "rdtsc", "", "SYS", "Read timestamp counter")
		case op2 == 0x30:
			return finish(buf[:pos], addr, "wrmsr", "", "SYS", "Write model-specific register")
		case op2 == 0x32:
			return finish(buf[:pos], addr, "rdmsr", "", "SYS", "Read model-specific register")
		case op2 == 0xA2:
			return finish(buf[:pos], addr, "cpuid", "", "SYS", "CPU identification")
		case op2 >= 0xC8 && op2 <= 0xCF:
			rIdx := int(op2-0xC8) + (rexB << 3)
			return finish(buf[:pos], addr, "bswap", pickReg(rIdx, false), "ALU", "Byte-swap endianness")
		case op2 == 0x1F && pos < avail:
			// Multi-byte NOP (0F 1F /0) used for modern function/loop alignment
			if ((buf[pos] >> 3) & 7) == 0 {
				rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
				if ok {
					pos += consumed
					return finish(buf[:pos], addr, "nop", rmStr, "NOP", "Multi-byte alignment NOP")
				}
			}
		case op2 == 0xB8 && hasF3 && pos < avail:
			// POPCNT r, r/m (F3 0F B8)
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				return finish(buf[:pos], addr, "popcnt", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Population bit count (SSE4.2)")
			}
		case op2 == 0x38 && pos+2 <= avail:
			// Three-byte 0F 38 escape (CRC32, MOVBE, PSHUFB, AES-NI)
			op3 := buf[pos]
			pos++
			modrm := buf[pos]
			mod := (modrm >> 6) & 3
			switch op3 {
			case 0xF0, 0xF1:
				regIdx := int((modrm>>3)&7) + (rexR << 3)
				if hasF2 {
					// CRC32 (F2 0F 38 F0/F1): dest is r32 (or r64 if REX.W), src is r/m8 (F0) or r/m16/32/64 (F1)
					dstWidth := 32
					if is64 && rexW {
						dstWidth = 64
					}
					dstReg := reg32[regIdx&7]
					if is64 {
						if dstWidth == 64 {
							dstReg = reg64[regIdx&15]
						} else {
							dstReg = reg32[regIdx&15]
						}
					}
					srcWidth := opWidth
					if op3 == 0xF0 {
						srcWidth = 8
					}
					rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, srcWidth, hasRex, rexX, rexB)
					if ok {
						pos += consumed
						return finish(buf[:pos], addr, "crc32", fmt.Sprintf("%s, %s", dstReg, rmStr), "ALU", "Hardware CRC-32C (SSE4.2)")
					}
				} else if !hasF3 && mod != 3 {
					// MOVBE (0F 38 F0/F1): memory operand only
					regName := pickReg(regIdx, false)
					rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
					if ok {
						pos += consumed
						if op3 == 0xF0 {
							return finish(buf[:pos], addr, "movbe", fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "Move byte-swapped (big-endian load)")
						}
						return finish(buf[:pos], addr, "movbe", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "Move byte-swapped (big-endian store)")
					}
				}
			case 0x00, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF:
				if has66 && !hasF2 && !hasF3 {
					vecMask := 7
					if is64 {
						vecMask = 15
					}
					vecIdx := (int((modrm>>3)&7) + (rexR << 3)) & vecMask
					var rmStr string
					var consumed int
					ok := false
					if mod == 3 {
						rmIdx := (int(modrm&7) + (rexB << 3)) & vecMask
						rmStr = fmt.Sprintf("xmm%d", rmIdx)
						consumed = 1
						ok = true
					} else {
						rmStr, consumed, ok = decodeModRMWidth(buf[pos:], is64, 32, hasRex, rexX, rexB)
					}
					if ok {
						pos += consumed
						var mn, desc string
						switch op3 {
						case 0x00:
							mn, desc = "pshufb", "Packed shuffle bytes (SSSE3)"
						case 0xDB:
							mn, desc = "aesimc", "AES inverse MixColumns (AES-NI)"
						case 0xDC:
							mn, desc = "aesenc", "AES encrypt round (AES-NI)"
						case 0xDD:
							mn, desc = "aesenclast", "AES final encrypt round (AES-NI)"
						case 0xDE:
							mn, desc = "aesdec", "AES decrypt round (AES-NI)"
						case 0xDF:
							mn, desc = "aesdeclast", "AES final decrypt round (AES-NI)"
						}
						return finish(buf[:pos], addr, mn, fmt.Sprintf("xmm%d, %s", vecIdx, rmStr), "ALU", desc)
					}
				}
			}
		case (op2 == 0xBC || op2 == 0xBD || op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xB1 || op2 == 0xC1) && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				switch op2 {
				case 0xBC:
					if hasF3 {
						return finish(buf[:pos], addr, "tzcnt", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Trailing zero count (BMI1)")
					}
					return finish(buf[:pos], addr, "bsf", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Bit scan forward")
				case 0xBD:
					if hasF3 {
						return finish(buf[:pos], addr, "lzcnt", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Leading zero count (LZCNT)")
					}
					return finish(buf[:pos], addr, "bsr", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Bit scan reverse")
				case 0xA3:
					return finish(buf[:pos], addr, "bt", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test")
				case 0xAB:
					return finish(buf[:pos], addr, "bts", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test and set")
				case 0xB3:
					return finish(buf[:pos], addr, "btr", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test and reset")
				case 0xB1:
					return finishX86(buf[:pos], addr, "cmpxchg", fmt.Sprintf("%s, %s", applySeg(rmStr), regName), "MEM", "Compare and exchange")
				case 0xC1:
					return finishX86(buf[:pos], addr, "xadd", fmt.Sprintf("%s, %s", applySeg(rmStr), regName), "ALU", "Exchange and add")
				}
			}
		case op2 == 0xAF && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Signed multiply")
			}
		case (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			srcWidth := 8
			if op2 == 0xB7 || op2 == 0xBF {
				srcWidth = 16
			}
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, srcWidth, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				mn := "movzx"
				if op2 == 0xBE || op2 == 0xBF {
					mn = "movsx"
				}
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "Zero/Sign-extend move")
			}
		case op2 >= 0x40 && op2 <= 0x4F && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, opWidth, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				mn := "cmov" + jccNames[op2-0x40][1:]
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "Conditional move")
			}
		case op2 >= 0x90 && op2 <= 0x9F && pos < avail:
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, 8, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				mn := "set" + jccNames[op2-0x90][1:]
				return finish(buf[:pos], addr, mn, rmStr, "ALU", "Set byte on condition")
			}
		case op2 >= 0x80 && op2 <= 0x8F && !is16 && pos+4 <= avail:
			rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
			pos += 4
			target := addr + pos + int(rel)
			mn := jccNames[op2-0x80]
			return finish(buf[:pos], addr, mn, formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("near branch (%+d)", rel))
		case (op2 == 0x2E || op2 == 0x2F || op2 == 0x57 || op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5E) && pos < avail:
			// SSE scalar/packed FP: ucomiss/ucomisd, comiss/comisd, xorps/xorpd, add/mul/sub/div ss/sd/ps/pd
			modrm := buf[pos]
			mod := (modrm >> 6) & 3
			vecMask := 7
			if is64 {
				vecMask = 15
			}
			vecIdx := (int((modrm>>3)&7) + (rexR << 3)) & vecMask
			var mn string
			switch op2 {
			case 0x2E:
				if has66 {
					mn = "ucomisd"
				} else if !hasF2 && !hasF3 {
					mn = "ucomiss"
				}
			case 0x2F:
				if has66 {
					mn = "comisd"
				} else if !hasF2 && !hasF3 {
					mn = "comiss"
				}
			case 0x57:
				if has66 {
					mn = "xorpd"
				} else if !hasF2 && !hasF3 {
					mn = "xorps"
				}
			case 0x58, 0x59, 0x5C, 0x5E:
				stem := map[byte]string{0x58: "add", 0x59: "mul", 0x5C: "sub", 0x5E: "div"}[op2]
				switch {
				case hasF3:
					mn = stem + "ss"
				case hasF2:
					mn = stem + "sd"
				case has66:
					mn = stem + "pd"
				default:
					mn = stem + "ps"
				}
			}
			if mn != "" {
				var rmStr string
				var consumed int
				ok := false
				if mod == 3 {
					rmIdx := (int(modrm&7) + (rexB << 3)) & vecMask
					rmStr = fmt.Sprintf("xmm%d", rmIdx)
					consumed = 1
					ok = true
				} else {
					rmStr, consumed, ok = decodeModRMWidth(buf[pos:], is64, 32, hasRex, rexX, rexB)
				}
				if ok {
					pos += consumed
					return finishX86(buf[:pos], addr, mn, fmt.Sprintf("xmm%d, %s", vecIdx, applySeg(rmStr)), "ALU", "SSE FP op")
				}
			}
		case (op2 == 0x6E || op2 == 0x7E) && has66 && pos < avail:
			// MOVD/MOVQ xmm, r/m or r/m, xmm
			modrm := buf[pos]
			vecMask := 7
			if is64 {
				vecMask = 15
			}
			vecIdx := (int((modrm>>3)&7) + (rexR << 3)) & vecMask
			w := 32
			mn := "movd"
			if is64 && rexW {
				w = 64
				mn = "movq"
			}
			rmStr, consumed, ok := decodeModRMWidth(buf[pos:], is64, w, hasRex, rexX, rexB)
			if ok {
				pos += consumed
				if op2 == 0x6E {
					return finishX86(buf[:pos], addr, mn, fmt.Sprintf("xmm%d, %s", vecIdx, applySeg(rmStr)), "MEM", "Move GPR to XMM")
				}
				return finishX86(buf[:pos], addr, mn, fmt.Sprintf("%s, xmm%d", applySeg(rmStr), vecIdx), "MEM", "Move XMM to GPR")
			}
		case (op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 || op2 == 0xEF) && pos < avail:
			// SSE movups/movupd/movaps/movapd/movss/movsd/pxor
			modrm := buf[pos]
			mod := (modrm >> 6) & 3
			vecMask := 7
			if is64 {
				vecMask = 15
			}
			regPrefix := "xmm"
			var mn string
			valid := true
			switch op2 {
			case 0x10, 0x11:
				if hasF3 {
					mn = "movss"
				} else if hasF2 {
					mn = "movsd"
				} else if has66 {
					mn = "movupd"
				} else {
					mn = "movups"
				}
			case 0x28, 0x29:
				if hasF2 || hasF3 {
					valid = false
				} else if has66 {
					mn = "movapd"
				} else {
					mn = "movaps"
				}
			case 0xEF:
				if hasF2 || hasF3 {
					valid = false
				} else if has66 {
					mn = "pxor"
				} else {
					mn = "pxor"
					regPrefix = "mm"
					vecMask = 7
				}
			}
			if !valid {
				break
			}
			vecIdx := (int((modrm>>3)&7) + (rexR << 3)) & vecMask
			var rmStr string
			var consumed int
			ok := false
			if mod == 3 {
				rmIdx := (int(modrm&7) + (rexB << 3)) & vecMask
				rmStr = fmt.Sprintf("%s%d", regPrefix, rmIdx)
				consumed = 1
				ok = true
			} else {
				rmStr, consumed, ok = decodeModRMWidth(buf[pos:], is64, 32, hasRex, rexX, rexB)
			}
			if ok {
				pos += consumed
				dst := fmt.Sprintf("%s%d", regPrefix, vecIdx)
				if op2 == 0x11 || op2 == 0x29 {
					return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "SSE vector store")
				}
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "SSE vector op")
			}
		}
	}

	return makeRawDB(buf[:1], addr)
}

func decodeModRMWidth(s []byte, is64 bool, width int, hasRex bool, rexX, rexB int) (string, int, bool) {
	if len(s) == 0 {
		return "", 0, false
	}
	modrm := s[0]
	mod := (modrm >> 6) & 3
	rm := int(modrm&7) + (rexB << 3)
	pos := 1

	ptrPrefix := "dword ptr"
	switch width {
	case 8:
		ptrPrefix = "byte ptr"
	case 16:
		ptrPrefix = "word ptr"
	case 64:
		ptrPrefix = "qword ptr"
	}

	if mod == 3 {
		switch width {
		case 8:
			return pickReg8(rm, is64, hasRex), 1, true
		case 16:
			if is64 {
				return reg16[rm&15], 1, true
			}
			return reg16[rm&7], 1, true
		case 64:
			if is64 {
				return reg64[rm&15], 1, true
			}
			return reg32[rm&7], 1, true
		default:
			if is64 {
				return reg32[rm&15], 1, true
			}
			return reg32[rm&7], 1, true
		}
	}

	addrExpr := reg64[rm&15]
	if !is64 {
		addrExpr = reg32[rm&7]
	}

	// Full SIB byte decoding (scale * index + base)
	hasSIB := false
	sibNoBase := false
	if (rm & 7) == 4 {
		hasSIB = true
		if pos >= len(s) {
			return "", 0, false
		}
		sib := s[pos]
		pos++
		scale := 1 << ((sib >> 6) & 3)
		idxBits := int((sib>>3)&7) + (rexX << 3)
		baseIdx := int(sib&7) + (rexB << 3)
		hasIdx := idxBits != 4
		var idxPart string
		if hasIdx {
			idxReg := reg64[idxBits&15]
			if !is64 {
				idxReg = reg32[idxBits&7]
			}
			if scale > 1 {
				idxPart = fmt.Sprintf("%s*%d", idxReg, scale)
			} else {
				idxPart = idxReg
			}
		}
		if mod == 0 && (baseIdx&7) == 5 {
			sibNoBase = true
			addrExpr = idxPart
		} else {
			baseReg := reg64[baseIdx&15]
			if !is64 {
				baseReg = reg32[baseIdx&7]
			}
			if hasIdx {
				addrExpr = baseReg + "+" + idxPart
			} else {
				addrExpr = baseReg
			}
		}
	}

	switch mod {
	case 0:
		if !hasSIB && (rm&7) == 5 {
			if pos+4 > len(s) {
				return "", 0, false
			}
			disp32 := int32(binary.LittleEndian.Uint32(s[pos : pos+4]))
			pos += 4
			if is64 {
				return fmt.Sprintf("%s [rip%+d]", ptrPrefix, disp32), pos, true
			}
			return fmt.Sprintf("%s [0x%X]", ptrPrefix, uint32(disp32)), pos, true
		}
		if sibNoBase {
			if pos+4 > len(s) {
				return "", 0, false
			}
			raw32 := binary.LittleEndian.Uint32(s[pos : pos+4])
			disp32 := int64(int32(raw32))
			pos += 4
			if addrExpr == "" {
				if is64 && disp32 < 0 {
					return fmt.Sprintf("%s [0x%X]", ptrPrefix, uint64(disp32)), pos, true
				}
				return fmt.Sprintf("%s [0x%X]", ptrPrefix, raw32), pos, true
			}
			sign := "+"
			if disp32 < 0 {
				sign = "-"
				disp32 = -disp32
			}
			return fmt.Sprintf("%s [%s%s0x%X]", ptrPrefix, addrExpr, sign, disp32), pos, true
		}
		return fmt.Sprintf("%s [%s]", ptrPrefix, addrExpr), pos, true

	case 1:
		if pos+1 > len(s) {
			return "", 0, false
		}
		disp8 := int(int8(s[pos]))
		pos++
		sign := "+"
		if disp8 < 0 {
			sign = "-"
			disp8 = -disp8
		}
		return fmt.Sprintf("%s [%s%s0x%X]", ptrPrefix, addrExpr, sign, disp8), pos, true

	case 2:
		if pos+4 > len(s) {
			return "", 0, false
		}
		disp32 := int64(int32(binary.LittleEndian.Uint32(s[pos : pos+4])))
		pos += 4
		sign := "+"
		if disp32 < 0 {
			sign = "-"
			disp32 = -disp32
		}
		return fmt.Sprintf("%s [%s%s0x%X]", ptrPrefix, addrExpr, sign, disp32), pos, true
	}
	return "", 0, false
}

// DisassembleARM64 decodes fixed-width 32-bit AArch64 (ARM64) instructions.
func DisassembleARM64(data []byte, baseOffset int, maxInstructions int) []Instruction {
	if maxInstructions <= 0 {
		maxInstructions = 128
	}
	out := make([]Instruction, 0, 64)
	i := 0
	for ; i+4 <= len(data) && len(out) < maxInstructions; i += 4 {
		raw := data[i : i+4]
		w := binary.LittleEndian.Uint32(raw)
		addr := baseOffset + i
		out = append(out, decodeOneARM64(raw, w, addr))
	}
	for ; i < len(data) && len(out) < maxInstructions; i++ {
		out = append(out, makeRawDB(data[i:i+1], baseOffset+i))
	}
	return out
}

func armReg(r uint32, is64 bool, allowSP bool) string {
	r &= 31
	if r == 31 {
		if allowSP {
			if is64 {
				return "sp"
			}
			return "wsp"
		}
		if is64 {
			return "xzr"
		}
		return "wzr"
	}
	if is64 {
		return fmt.Sprintf("x%d", r)
	}
	return fmt.Sprintf("w%d", r)
}

func decodeOneARM64(raw []byte, w uint32, addr int) Instruction {
	switch {
	case w == 0xD503201F:
		return finish(raw, addr, "nop", "", "NOP", "ARM64 No-op")
	case w == 0xD65F03C0:
		return finish(raw, addr, "ret", "", "FLOW", "Return via x30 (LR)")
	case (w & 0xFFFFFC1F) == 0xD65F0000:
		rn := (w >> 5) & 31
		return finish(raw, addr, "ret", armReg(rn, true, false), "FLOW", "Return via register")
	case (w & 0xFFFFFC1F) == 0xD63F0000:
		rn := (w >> 5) & 31
		return finish(raw, addr, "blr", armReg(rn, true, false), "FLOW", "Indirect branch with link")
	case (w & 0xFFFFFC1F) == 0xD61F0000:
		rn := (w >> 5) & 31
		return finish(raw, addr, "br", armReg(rn, true, false), "FLOW", "Indirect branch")
	case (w & 0xFFE0001F) == 0xD4000001:
		imm16 := (w >> 5) & 0xFFFF
		return finish(raw, addr, "svc", fmt.Sprintf("#0x%X", imm16), "SYS", "Supervisor call")
	case (w & 0xFFE0001F) == 0xD4200000:
		imm16 := (w >> 5) & 0xFFFF
		return finish(raw, addr, "brk", fmt.Sprintf("#0x%X", imm16), "SYS", "Software breakpoint")
	case (w & 0xFC000000) == 0x14000000:
		imm26 := int32(w&0x03FFFFFF) << 6 >> 6
		target := addr + int(imm26)*4
		return finish(raw, addr, "b", formatTargetAddr(target, true), "FLOW", fmt.Sprintf("pc%+d", imm26*4))
	case (w & 0xFC000000) == 0x94000000:
		imm26 := int32(w&0x03FFFFFF) << 6 >> 6
		target := addr + int(imm26)*4
		return finish(raw, addr, "bl", formatTargetAddr(target, true), "FLOW", fmt.Sprintf("call pc%+d", imm26*4))
	case (w & 0xFF000010) == 0x54000000:
		imm19 := int32((w>>5)&0x7FFFF) << 13 >> 13
		cond := armCondNames[w&0xF]
		target := addr + int(imm19)*4
		return finish(raw, addr, "b."+cond, formatTargetAddr(target, true), "FLOW", "Conditional branch")
	case (w & 0x7E000000) == 0x34000000:
		is64 := (w >> 31) != 0
		isNZ := ((w >> 24) & 1) != 0
		imm19 := int32((w>>5)&0x7FFFF) << 13 >> 13
		rt := w & 31
		mn := "cbz"
		if isNZ {
			mn = "cbnz"
		}
		target := addr + int(imm19)*4
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s", armReg(rt, is64, false), formatTargetAddr(target, true)), "FLOW", "Compare & branch")
	case (w & 0x1F800000) == 0x12800000:
		// MOVZ / MOVK / MOVN
		is64 := (w >> 31) != 0
		opc := (w >> 29) & 3
		hwIdx := (w >> 21) & 3
		if opc == 1 || (!is64 && hwIdx >= 2) {
			break // unallocated encoding
		}
		hw := hwIdx * 16
		imm16 := (w >> 5) & 0xFFFF
		rd := w & 31
		mn := "movz"
		if opc == 0 {
			mn = "movn"
		} else if opc == 3 {
			mn = "movk"
		}
		ops := fmt.Sprintf("%s, #0x%X", armReg(rd, is64, false), imm16)
		if hw > 0 {
			ops += fmt.Sprintf(", lsl #%d", hw)
		}
		return finish(raw, addr, mn, ops, "MEM", "Move wide immediate")
	case (w & 0x1F800000) == 0x11000000:
		// ADD / SUB immediate (bits[28:23] == 100010)
		is64 := (w >> 31) != 0
		isSub := ((w >> 30) & 1) != 0
		setFlags := ((w >> 29) & 1) != 0
		sh := (w >> 22) & 1
		imm12 := (w >> 10) & 0xFFF
		rn := (w >> 5) & 31
		rd := w & 31
		mn := "add"
		if isSub {
			mn = "sub"
		}
		if setFlags {
			mn += "s"
		}
		ops := fmt.Sprintf("%s, %s, #0x%X", armReg(rd, is64, !setFlags), armReg(rn, is64, true), imm12)
		if sh == 1 {
			ops += ", lsl #12"
		}
		return finish(raw, addr, mn, ops, "ALU", "")
	case (w & 0x3F000000) == 0x39000000:
		// LDR / STR unsigned offset (V=0, bits[29:24] == 111001)
		size := (w >> 30) & 3
		opc := (w >> 22) & 3
		imm12 := ((w >> 10) & 0xFFF) << size
		rn := (w >> 5) & 31
		rt := w & 31
		var mn string
		rt64 := false
		isPRFM := false
		switch size {
		case 0:
			switch opc {
			case 0:
				mn = "strb"
			case 1:
				mn = "ldrb"
			case 2:
				mn, rt64 = "ldrsb", true
			case 3:
				mn = "ldrsb"
			}
		case 1:
			switch opc {
			case 0:
				mn = "strh"
			case 1:
				mn = "ldrh"
			case 2:
				mn, rt64 = "ldrsh", true
			case 3:
				mn = "ldrsh"
			}
		case 2:
			switch opc {
			case 0:
				mn = "str"
			case 1:
				mn = "ldr"
			case 2:
				mn, rt64 = "ldrsw", true
			}
		case 3:
			switch opc {
			case 0:
				mn, rt64 = "str", true
			case 1:
				mn, rt64 = "ldr", true
			case 2:
				mn, isPRFM = "prfm", true
			}
		}
		if mn == "" {
			break // unallocated size/opc combination
		}
		memOp := fmt.Sprintf("[%s]", armReg(rn, true, true))
		if imm12 != 0 {
			memOp = fmt.Sprintf("[%s, #0x%X]", armReg(rn, true, true), imm12)
		}
		if isPRFM {
			return finish(raw, addr, mn, fmt.Sprintf("#0x%X, %s", rt, memOp), "MEM", "Prefetch memory")
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s", armReg(rt, rt64, false), memOp), "MEM", "")
	case (w & 0x3E000000) == 0x28000000:
		// STP / LDP / STNP / LDNP / LDPSW (V=0, bits[29:25] == 10100)
		opc := (w >> 30) & 3
		mode := (w >> 23) & 3
		isLoad := ((w >> 22) & 1) != 0
		if opc == 3 || (opc == 1 && (!isLoad || mode == 0)) {
			break // unallocated encoding
		}
		is64 := opc == 2 || opc == 1
		scale := 4
		if opc == 2 {
			scale = 8
		}
		imm7 := int32((w>>15)&0x7F) << 25 >> 25
		off := int(imm7) * scale
		rt2 := (w >> 10) & 31
		rn := (w >> 5) & 31
		rt := w & 31
		mn := "stp"
		if mode == 0 {
			mn = "stnp"
			if isLoad {
				mn = "ldnp"
			}
		} else if opc == 1 {
			mn = "ldpsw"
		} else if isLoad {
			mn = "ldp"
		}
		base := armReg(rn, true, true)
		var memOp string
		switch mode {
		case 1:
			memOp = fmt.Sprintf("[%s], #%d", base, off)
		case 3:
			memOp = fmt.Sprintf("[%s, #%d]!", base, off)
		default:
			if off == 0 {
				memOp = fmt.Sprintf("[%s]", base)
			} else {
				memOp = fmt.Sprintf("[%s, #%d]", base, off)
			}
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, %s", armReg(rt, is64, false), armReg(rt2, is64, false), memOp), "STACK", "Pair load/store")
	case (w & 0x1F000000) == 0x10000000:
		// ADR / ADRP (PC-relative address)
		isPage := (w >> 31) != 0
		immlo := (w >> 29) & 3
		immhi := (w >> 5) & 0x7FFFF
		imm21 := int32((immhi<<2)|immlo) << 11 >> 11
		rd := w & 31
		if isPage {
			target := (addr &^ 0xFFF) + int(imm21)*4096
			return finish(raw, addr, "adrp", fmt.Sprintf("%s, %s", armReg(rd, true, false), formatTargetAddr(target, true)), "ALU", "PC-rel page address")
		}
		target := addr + int(imm21)
		return finish(raw, addr, "adr", fmt.Sprintf("%s, %s", armReg(rd, true, false), formatTargetAddr(target, true)), "ALU", "PC-rel address")
	case (w & 0x1F200000) == 0x0A000000:
		// Logical shifted register (N=0): AND / ORR (MOV) / EOR / ANDS
		is64 := (w >> 31) != 0
		opc := (w >> 29) & 3
		shift := (w >> 22) & 3
		rm := (w >> 16) & 31
		imm6 := (w >> 10) & 0x3F
		rn := (w >> 5) & 31
		rd := w & 31
		if !is64 && imm6 >= 32 {
			break // unallocated shift amount for 32-bit
		}
		if opc == 1 && rn == 31 && shift == 0 && imm6 == 0 {
			return finish(raw, addr, "mov", fmt.Sprintf("%s, %s", armReg(rd, is64, false), armReg(rm, is64, false)), "MEM", "Register move")
		}
		names := [4]string{"and", "orr", "eor", "ands"}
		shiftNames := [4]string{"lsl", "lsr", "asr", "ror"}
		ops := fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false))
		if imm6 != 0 {
			ops += fmt.Sprintf(", %s #%d", shiftNames[shift], imm6)
		}
		return finish(raw, addr, names[opc], ops, "ALU", "Logical register")
	case (w & 0x1F200000) == 0x0B000000:
		// ADD / SUB shifted register
		is64 := (w >> 31) != 0
		isSub := ((w >> 30) & 1) != 0
		setFlags := ((w >> 29) & 1) != 0
		shift := (w >> 22) & 3
		rm := (w >> 16) & 31
		imm6 := (w >> 10) & 0x3F
		rn := (w >> 5) & 31
		rd := w & 31
		if shift == 3 || (!is64 && imm6 >= 32) {
			break // reserved shift=11 or imm6>=32 in 32-bit mode
		}
		mn := "add"
		if isSub {
			mn = "sub"
		}
		if setFlags {
			mn += "s"
		}
		shiftNames := [3]string{"lsl", "lsr", "asr"}
		ops := fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false))
		if imm6 != 0 {
			ops += fmt.Sprintf(", %s #%d", shiftNames[shift], imm6)
		}
		return finish(raw, addr, mn, ops, "ALU", "Add/Sub register")
	case (w & 0x7FE0FC00) == 0x1B007C00:
		// MUL (MADD with Ra = xzr/wzr)
		is64 := (w >> 31) != 0
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		return finish(raw, addr, "mul", fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false)), "ALU", "Multiply")
	case (w & 0x7FE0F800) == 0x1AC00800:
		// UDIV / SDIV
		is64 := (w >> 31) != 0
		isSigned := ((w >> 10) & 1) != 0
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		mn := "udiv"
		if isSigned {
			mn = "sdiv"
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false)), "ALU", "Integer divide")
	case (w & 0x7E000000) == 0x36000000:
		// TBZ / TBNZ
		isNZ := ((w >> 24) & 1) != 0
		bit := ((w >> 31) << 5) | ((w >> 19) & 31)
		imm14 := int32((w>>5)&0x3FFF) << 18 >> 18
		rt := w & 31
		mn := "tbz"
		if isNZ {
			mn = "tbnz"
		}
		target := addr + int(imm14)*4
		return finish(raw, addr, mn, fmt.Sprintf("%s, #%d, %s", armReg(rt, bit >= 32, false), bit, formatTargetAddr(target, true)), "FLOW", "Test bit and branch")
	case (w & 0x3F000000) == 0x3D000000:
		// SIMD/FP LDR / STR unsigned offset (V=1, bits[29:24] == 111101)
		size := (w >> 30) & 3
		opc := (w >> 22) & 3
		rn := (w >> 5) & 31
		rt := w & 31
		var regPre string
		var shift uint32
		isLoad := (opc & 1) != 0
		switch {
		case size == 0 && (opc == 0 || opc == 1):
			regPre, shift = "b", 0
		case size == 0 && (opc == 2 || opc == 3):
			regPre, shift = "q", 4 // 128-bit vector register scaled by 16
		case size == 1 && (opc == 0 || opc == 1):
			regPre, shift = "h", 1
		case size == 2 && (opc == 0 || opc == 1):
			regPre, shift = "s", 2
		case size == 3 && (opc == 0 || opc == 1):
			regPre, shift = "d", 3
		}
		if regPre == "" {
			break
		}
		imm := ((w >> 10) & 0xFFF) << shift
		mn := "str"
		if isLoad {
			mn = "ldr"
		}
		memOp := fmt.Sprintf("[%s]", armReg(rn, true, true))
		if imm != 0 {
			memOp = fmt.Sprintf("[%s, #0x%X]", armReg(rn, true, true), imm)
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s%d, %s", regPre, rt, memOp), "MEM", "SIMD/FP load/store")
	case (w & 0x5F200C00) == 0x1E200800:
		// Scalar FP 2-source arithmetic: fmul/fdiv/fadd/fsub (sN/dN)
		ftype := (w >> 22) & 3
		opc := (w >> 12) & 0xF
		if (ftype != 0 && ftype != 1) || opc > 3 {
			break
		}
		fpPre := "s"
		if ftype == 1 {
			fpPre = "d"
		}
		fpNames := [4]string{"fmul", "fdiv", "fadd", "fsub"}
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		return finish(raw, addr, fpNames[opc], fmt.Sprintf("%s%d, %s%d, %s%d", fpPre, rd, fpPre, rn, fpPre, rm), "ALU", "Scalar FP arithmetic")
	case (w & 0x5F3FFC00) == 0x1E204000:
		// Scalar FP register move: fmov sD/dD, sN/dN
		ftype := (w >> 22) & 3
		if ftype != 0 && ftype != 1 {
			break
		}
		fpPre := "s"
		if ftype == 1 {
			fpPre = "d"
		}
		rn := (w >> 5) & 31
		rd := w & 31
		return finish(raw, addr, "fmov", fmt.Sprintf("%s%d, %s%d", fpPre, rd, fpPre, rn), "MEM", "Scalar FP move")
	case (w & 0xBFE0FC00) == 0x2E201C00:
		// NEON Vector EOR (vD.16b/8b, vN, vM)
		q := (w >> 30) & 1
		lane := "8b"
		if q == 1 {
			lane = "16b"
		}
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		return finish(raw, addr, "eor", fmt.Sprintf("v%d.%s, v%d.%s, v%d.%s", rd, lane, rn, lane, rm, lane), "ALU", "NEON vector XOR")
	case (w & 0xBFF8FC00) == 0x0F00E400:
		// NEON Vector MOVI (8-bit immediate, cmode=1110, op=0): movi vD.16b/8b, #0xXX
		q := (w >> 30) & 1
		lane := "8b"
		if q == 1 {
			lane = "16b"
		}
		abc := (w >> 16) & 0x7
		defgh := (w >> 5) & 0x1F
		imm8 := (abc << 5) | defgh
		rd := w & 31
		return finish(raw, addr, "movi", fmt.Sprintf("v%d.%s, #0x%02X", rd, lane, imm8), "MEM", "NEON vector move immediate")
	}

	return finish(raw, addr, ".word", fmt.Sprintf("0x%08X", w), "DATA", "Unrecognized ARM64 word")
}

// decodeVEX decodes 2-byte (0xC5) and 3-byte (0xC4) AVX / AVX2 VEX-prefixed instructions.
func decodeVEX(buf []byte, addr int, is64 bool) (Instruction, bool) {
	avail := len(buf)
	var vexR, vexX, vexB, vexL, vexVVVV, vexMap, vexPP int
	pos := 0

	if buf[0] == 0xC5 {
		if avail < 3 {
			return Instruction{}, false
		}
		b1 := buf[1]
		if !is64 && (b1&0xC0) != 0xC0 {
			return Instruction{}, false // LDS in 32-bit mode
		}
		vexR = int((^b1 >> 7) & 1)
		vexVVVV = int((^b1 >> 3) & 0xF)
		vexL = int((b1 >> 2) & 1)
		vexPP = int(b1 & 3)
		vexMap = 1 // 0F
		pos = 2
	} else {
		if avail < 4 {
			return Instruction{}, false
		}
		b1, b2 := buf[1], buf[2]
		if !is64 && (b1&0xC0) != 0xC0 {
			return Instruction{}, false // LES in 32-bit mode
		}
		vexR = int((^b1 >> 7) & 1)
		vexX = int((^b1 >> 6) & 1)
		vexB = int((^b1 >> 5) & 1)
		vexMap = int(b1 & 0x1F)
		vexVVVV = int((^b2 >> 3) & 0xF)
		vexL = int((b2 >> 2) & 1)
		vexPP = int(b2 & 3)
		pos = 3
	}

	if !is64 {
		// In 32-bit mode, VEX.vvvv bit 3 must be 0 (xmm0..7 only); R/X/B are ignored.
		if vexVVVV >= 8 {
			return Instruction{}, false
		}
		vexR, vexX, vexB = 0, 0, 0
	}

	if pos >= avail {
		return Instruction{}, false
	}
	op := buf[pos]
	pos++

	// vzeroupper (C5 F8 77) / vzeroall (C5 FC 77)
	if vexMap == 1 && op == 0x77 {
		if vexPP != 0 || vexVVVV != 0 {
			return Instruction{}, false
		}
		if vexL == 1 {
			return finish(buf[:pos], addr, "vzeroall", "", "SYS", "AVX zero all YMM registers"), true
		}
		return finish(buf[:pos], addr, "vzeroupper", "", "SYS", "AVX zero upper YMM halves"), true
	}

	if pos >= avail {
		return Instruction{}, false
	}
	modrm := buf[pos]
	regMask := 7
	if is64 {
		regMask = 15
	}
	regIdx := (int((modrm>>3)&7) + (vexR << 3)) & regMask
	mod := (modrm >> 6) & 3
	vecPrefix := "xmm"
	if vexL == 1 {
		vecPrefix = "ymm"
	}

	// Scalar SSE/AVX instructions always use xmm registers regardless of VEX.L.
	isScalar := vexMap == 1 && (vexPP == 2 || vexPP == 3) && (op == 0x10 || op == 0x11 || op == 0x58 || op == 0x59)
	opVecPrefix := vecPrefix
	if isScalar {
		opVecPrefix = "xmm"
	}

	var rmStr string
	var consumed int
	if mod == 3 {
		rmIdx := (int(modrm&7) + (vexB << 3)) & regMask
		rmPrefix := opVecPrefix
		if vexMap == 2 && op == 0x78 {
			rmPrefix = "xmm" // vpbroadcastb source register is always xmm
		}
		rmStr = fmt.Sprintf("%s%d", rmPrefix, rmIdx)
		consumed = 1
	} else {
		var ok bool
		rmStr, consumed, ok = decodeModRMWidth(buf[pos:], is64, 32, false, vexX, vexB)
		if !ok {
			return Instruction{}, false
		}
	}
	pos += consumed
	dst := fmt.Sprintf("%s%d", opVecPrefix, regIdx)
	src1 := fmt.Sprintf("%s%d", opVecPrefix, vexVVVV&regMask)

	if vexMap == 1 {
		switch op {
		case 0x10, 0x11:
			mn := "vmovups"
			if vexPP == 1 {
				mn = "vmovupd"
			} else if vexPP == 2 {
				mn = "vmovss"
			} else if vexPP == 3 {
				mn = "vmovsd"
			}
			if isScalar {
				if mod == 3 {
					if op == 0x11 {
						return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", rmStr, src1, dst), "MEM", "AVX scalar move"), true
					}
					return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "MEM", "AVX scalar move"), true
				}
				if vexVVVV != 0 {
					return Instruction{}, false
				}
				if op == 0x11 {
					return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX scalar store"), true
				}
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX scalar load"), true
			}
			if vexVVVV != 0 {
				return Instruction{}, false
			}
			if op == 0x11 {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX vector store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX vector load"), true
		case 0x28, 0x29:
			if (vexPP != 0 && vexPP != 1) || vexVVVV != 0 {
				return Instruction{}, false
			}
			mn := "vmovaps"
			if vexPP == 1 {
				mn = "vmovapd"
			}
			if op == 0x29 {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX aligned store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX aligned move"), true
		case 0x6F, 0x7F:
			if (vexPP != 1 && vexPP != 2) || vexVVVV != 0 {
				return Instruction{}, false
			}
			mn := "vmovdqu"
			if vexPP == 1 {
				mn = "vmovdqa"
			}
			if op == 0x7F {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX2 integer vector store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX2 integer vector move"), true
		case 0xEF:
			if vexPP != 1 {
				return Instruction{}, false
			}
			return finish(buf[:pos], addr, "vpxor", fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX2 bitwise XOR"), true
		case 0x58:
			var mn string
			switch vexPP {
			case 0:
				mn = "vaddps"
			case 1:
				mn = "vaddpd"
			case 2:
				mn = "vaddss"
			case 3:
				mn = "vaddsd"
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX float add"), true
		case 0x59:
			var mn string
			switch vexPP {
			case 0:
				mn = "vmulps"
			case 1:
				mn = "vmulpd"
			case 2:
				mn = "vmulss"
			case 3:
				mn = "vmulsd"
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX float mul"), true
		case 0xFC, 0xFD, 0xFE:
			if vexPP != 1 {
				return Instruction{}, false
			}
			mn := "vpaddb"
			if op == 0xFD {
				mn = "vpaddw"
			} else if op == 0xFE {
				mn = "vpaddd"
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX2 packed add"), true
		}
	} else if vexMap == 2 {
		switch op {
		case 0x00:
			if vexPP != 1 {
				return Instruction{}, false
			}
			return finish(buf[:pos], addr, "vpshufb", fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX2 byte shuffle"), true
		case 0x78:
			if vexPP != 1 || vexVVVV != 0 {
				return Instruction{}, false
			}
			return finish(buf[:pos], addr, "vpbroadcastb", fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX2 broadcast byte"), true
		}
	}
	return Instruction{}, false
}

func finish(raw []byte, addr int, mn, ops, cat, comment string) Instruction {
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return Instruction{
		Offset:   addr,
		Length:   len(cp),
		RawBytes: cp,
		HexStr:   formatBytesHex(cp),
		Mnemonic: mn,
		Operands: ops,
		Category: cat,
		Comment:  comment,
	}
}

func makeRawDB(raw []byte, addr int) Instruction {
	return finish(raw, addr, "db", fmt.Sprintf("0x%02X", raw[0]), "DATA", "Raw data byte")
}
