package disasm

import (
	"encoding/binary"
	"fmt"
	"strings"
)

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

var reg8 = [16]string{
	"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
	"r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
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

// Disassemble dispatches decoding by architecture ("x86-64", "x86-32", "ARM64", "RISC-V", "MIPS32").
func Disassemble(arch string, data []byte, baseOffset int, maxInstructions int) []Instruction {
	switch strings.ToUpper(strings.TrimSpace(arch)) {
	case "ARM64", "AARCH64":
		return DisassembleARM64(data, baseOffset, maxInstructions)
	case "RISC-V", "RISCV", "RV64", "RV32":
		return DisassembleRISCV(data, baseOffset, maxInstructions)
	case "MIPS32", "MIPS":
		return DisassembleMIPS32(data, baseOffset, maxInstructions)
	case "X86-32", "X86", "IA32":
		return disassembleX86(data, baseOffset, maxInstructions, false)
	default:
		return disassembleX86(data, baseOffset, maxInstructions, true)
	}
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

	// Legacy prefixes (66h operand size, F2/F3 rep/SSE)
	has66 := false
	hasF3 := false
	hasF2 := false
	for pos < avail && pos < 3 {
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
		default:
			goto donePrefix
		}
	}
donePrefix:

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

	pickReg := func(idx int, force64 bool) string {
		idx &= 15
		if is64 && (force64 || rexW) {
			return reg64[idx]
		}
		return reg32[idx&7]
	}
	if is64 {
		pickReg = func(idx int, force64 bool) string {
			idx &= 15
			if force64 || rexW {
				return reg64[idx]
			}
			return reg32[idx]
		}
	}

	switch {
	case op == 0x90 && !hasRex && !hasF3:
		return finish(buf[:pos], addr, "nop", "", "NOP", "No operation alignment pad")

	case op == 0x90 && hasF3:
		return finish(buf[:pos], addr, "pause", "", "NOP", "Spin-wait hint")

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
			return finish(buf[:pos], addr, "rep movsb", "", "MEM", "Repeat byte copy")
		}
		return finish(buf[:pos], addr, "movsb", "", "MEM", "")

	case op == 0xAA:
		if hasF3 {
			return finish(buf[:pos], addr, "rep stosb", "", "MEM", "Repeat byte fill")
		}
		return finish(buf[:pos], addr, "stosb", "", "MEM", "")

	case op == 0xA6:
		if hasF3 {
			return finish(buf[:pos], addr, "repe cmpsb", "", "ALU", "Repeat byte compare")
		}
		return finish(buf[:pos], addr, "cmpsb", "", "ALU", "")

	case op == 0xAE:
		if hasF3 {
			return finish(buf[:pos], addr, "repe scasb", "", "ALU", "Repeat byte scan")
		}
		return finish(buf[:pos], addr, "scasb", "", "ALU", "")

	case (op == 0x69 || op == 0x6B) && pos < avail:
		modrm := buf[pos]
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg(regIdx, false)
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
		if ok {
			pos += consumed
			if op == 0x6B && pos+1 <= avail {
				imm8 := int8(buf[pos])
				pos++
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s, 0x%X", regName, rmStr, uint8(imm8)), "ALU", "Signed multiply imm8")
			} else if op == 0x69 && pos+4 <= avail {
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

	case op == 0x68 && pos+4 <= avail:
		imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
		pos += 4
		return finish(buf[:pos], addr, "push", fmt.Sprintf("0x%X", imm32), "STACK", "")

	case op >= 0xB0 && op <= 0xB7 && pos+1 <= avail:
		rIdx := int(op-0xB0) + (rexB << 3)
		imm8 := buf[pos]
		pos++
		return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%02X", reg8[rIdx&15], imm8), "MEM", "")

	case op >= 0xB8 && op <= 0xBF:
		rIdx := int(op-0xB8) + (rexB << 3)
		if is64 && rexW && pos+8 <= avail {
			imm64 := binary.LittleEndian.Uint64(buf[pos : pos+8])
			pos += 8
			return finish(buf[:pos], addr, "movabs", fmt.Sprintf("%s, 0x%X", reg64[rIdx&15], imm64), "MEM", "")
		} else if pos+4 <= avail {
			imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", reg32[rIdx&15], imm32), "MEM", "")
		}

	case op == 0xE8 && pos+4 <= avail:
		rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "call", fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("rel32 (%+d)", rel))

	case op == 0xE9 && pos+4 <= avail:
		rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "jmp", fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("rel32 (%+d)", rel))

	case op == 0xEB && pos+1 <= avail:
		rel := int8(buf[pos])
		pos++
		target := addr + pos + int(rel)
		return finish(buf[:pos], addr, "jmp", fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("short (%+d)", rel))

	case op >= 0x70 && op <= 0x7F && pos+1 <= avail:
		rel := int8(buf[pos])
		pos++
		target := addr + pos + int(rel)
		mn := jccNames[op-0x70]
		return finish(buf[:pos], addr, mn, fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("branch (%+d)", rel))

	// Shift/Rotate Group 2: 0xC1 (imm8), 0xD1 (1), 0xD3 (cl)
	case (op == 0xC1 || op == 0xD1 || op == 0xD3) && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
		if ok {
			pos += consumed
			if op == 0xC1 && pos+1 <= avail {
				cnt := buf[pos]
				pos++
				return finish(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 0x%X", rmStr, cnt), "ALU", "Bit shift/rotate")
			} else if op == 0xD1 {
				return finish(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, 1", rmStr), "ALU", "")
			} else if op == 0xD3 {
				return finish(buf[:pos], addr, shiftOps[subOp], fmt.Sprintf("%s, cl", rmStr), "ALU", "")
			}
		}

	// MOV r/m, imm32 (0xC7 /0)
	case op == 0xC7 && pos < avail:
		modrm := buf[pos]
		if ((modrm >> 3) & 7) == 0 {
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
			if ok && pos+consumed+4 <= avail {
				pos += consumed
				imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
				pos += 4
				return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, 0x%X", rmStr, imm32), "MEM", "")
			}
		}

	// Group 1 Immediate ALU: 0x81 (imm32) or 0x83 (sign-extended imm8)
	case (op == 0x81 || op == 0x83) && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
		if ok {
			pos += consumed
			if op == 0x83 && pos+1 <= avail {
				imm8 := int8(buf[pos])
				pos++
				return finish(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%X", rmStr, uint8(imm8)), "ALU", fmt.Sprintf("imm8 (%+d)", imm8))
			} else if op == 0x81 && pos+4 <= avail {
				imm32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
				pos += 4
				return finish(buf[:pos], addr, grp1Alu[subOp], fmt.Sprintf("%s, 0x%X", rmStr, imm32), "ALU", "")
			}
		}

	// Group 3 Unary ALU (0xF7: test/not/neg/mul/imul/div/idiv)
	case op == 0xF7 && pos < avail:
		modrm := buf[pos]
		subOp := (modrm >> 3) & 7
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
		if ok {
			pos += consumed
			switch subOp {
			case 0, 1:
				if pos+4 <= avail {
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
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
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
		regIdx := int((modrm>>3)&7) + (rexR << 3)
		regName := pickReg(regIdx, false)
		rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
		if ok {
			pos += consumed
			switch op {
			case 0x89:
				return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "")
			case 0x8B:
				return finish(buf[:pos], addr, "mov", fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "")
			case 0x8D:
				return finish(buf[:pos], addr, "lea", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Load effective address")
			case 0x87:
				return finish(buf[:pos], addr, "xchg", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "Atomic exchange")
			case 0x31:
				return finish(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x33:
				return finish(buf[:pos], addr, "xor", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x01:
				return finish(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x03:
				return finish(buf[:pos], addr, "add", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x29:
				return finish(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x2B:
				return finish(buf[:pos], addr, "sub", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x09:
				return finish(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x0B:
				return finish(buf[:pos], addr, "or", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x21:
				return finish(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x23:
				return finish(buf[:pos], addr, "and", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x39:
				return finish(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
			case 0x3B:
				return finish(buf[:pos], addr, "cmp", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "")
			case 0x85:
				return finish(buf[:pos], addr, "test", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "")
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
		case (op2 == 0xBC || op2 == 0xBD || op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xB1 || op2 == 0xC1) && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
			if ok {
				pos += consumed
				switch op2 {
				case 0xBC:
					return finish(buf[:pos], addr, "bsf", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Bit scan forward")
				case 0xBD:
					return finish(buf[:pos], addr, "bsr", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Bit scan reverse")
				case 0xA3:
					return finish(buf[:pos], addr, "bt", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test")
				case 0xAB:
					return finish(buf[:pos], addr, "bts", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test and set")
				case 0xB3:
					return finish(buf[:pos], addr, "btr", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Bit test and reset")
				case 0xB1:
					return finish(buf[:pos], addr, "cmpxchg", fmt.Sprintf("%s, %s", rmStr, regName), "MEM", "Compare and exchange")
				case 0xC1:
					return finish(buf[:pos], addr, "xadd", fmt.Sprintf("%s, %s", rmStr, regName), "ALU", "Exchange and add")
				}
			}
		case op2 == 0xAF && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
			if ok {
				pos += consumed
				return finish(buf[:pos], addr, "imul", fmt.Sprintf("%s, %s", regName, rmStr), "ALU", "Signed multiply")
			}
		case (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) && pos < avail:
			modrm := buf[pos]
			regIdx := int((modrm>>3)&7) + (rexR << 3)
			regName := pickReg(regIdx, false)
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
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
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
			if ok {
				pos += consumed
				mn := "cmov" + jccNames[op2-0x40][1:]
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", regName, rmStr), "MEM", "Conditional move")
			}
		case op2 >= 0x90 && op2 <= 0x9F && pos < avail:
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, false, rexX, rexB)
			if ok {
				pos += consumed
				mn := "set" + jccNames[op2-0x90][1:]
				return finish(buf[:pos], addr, mn, rmStr, "ALU", "Set byte on condition")
			}
		case op2 >= 0x80 && op2 <= 0x8F && pos+4 <= avail:
			rel := int32(binary.LittleEndian.Uint32(buf[pos : pos+4]))
			pos += 4
			target := addr + pos + int(rel)
			mn := jccNames[op2-0x80]
			return finish(buf[:pos], addr, mn, fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("near branch (%+d)", rel))
		case (op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 || op2 == 0xEF) && pos < avail:
			// SSE movups/movaps/movss/movsd/pxor
			modrm := buf[pos]
			xmmIdx := int((modrm>>3)&7) + (rexR << 3)
			rmStr, consumed, ok := decodeModRM(buf[pos:], is64, rexW, rexX, rexB)
			if ok {
				pos += consumed
				mn := "movups"
				if op2 == 0x28 || op2 == 0x29 {
					mn = "movaps"
				} else if op2 == 0xEF {
					mn = "pxor"
				} else if hasF3 {
					mn = "movss"
				} else if hasF2 {
					mn = "movsd"
				} else if has66 {
					mn = "movupd"
				}
				if op2 == 0x11 || op2 == 0x29 {
					return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, xmm%d", rmStr, xmmIdx&15), "MEM", "SSE vector store")
				}
				return finish(buf[:pos], addr, mn, fmt.Sprintf("xmm%d, %s", xmmIdx&15, rmStr), "MEM", "SSE vector op")
			}
		}
	}

	return makeRawDB(buf[:1], addr)
}

func decodeModRM(s []byte, is64 bool, rexW bool, rexX, rexB int) (string, int, bool) {
	if len(s) == 0 {
		return "", 0, false
	}
	modrm := s[0]
	mod := (modrm >> 6) & 3
	rm := int(modrm&7) + (rexB << 3)
	pos := 1

	ptrPrefix := "dword ptr"
	if is64 && rexW {
		ptrPrefix = "qword ptr"
	}

	if mod == 3 {
		if is64 && rexW {
			return reg64[rm&15], 1, true
		}
		if is64 {
			return reg32[rm&15], 1, true
		}
		return reg32[rm&7], 1, true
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
		hasIdx := (idxBits & 7) != 4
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
			return "sp"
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
		return finish(raw, addr, "b", fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("pc%+d", imm26*4))
	case (w & 0xFC000000) == 0x94000000:
		imm26 := int32(w&0x03FFFFFF) << 6 >> 6
		target := addr + int(imm26)*4
		return finish(raw, addr, "bl", fmt.Sprintf("0x%08X", target), "FLOW", fmt.Sprintf("call pc%+d", imm26*4))
	case (w & 0xFF000010) == 0x54000000:
		imm19 := int32((w>>5)&0x7FFFF) << 13 >> 13
		cond := armCondNames[w&0xF]
		target := addr + int(imm19)*4
		return finish(raw, addr, "b."+cond, fmt.Sprintf("0x%08X", target), "FLOW", "Conditional branch")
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
		return finish(raw, addr, mn, fmt.Sprintf("%s, 0x%08X", armReg(rt, is64, false), target), "FLOW", "Compare & branch")
	case (w & 0x1F800000) == 0x12800000:
		// MOVZ / MOVK / MOVN
		is64 := (w >> 31) != 0
		opc := (w >> 29) & 3
		hw := ((w >> 21) & 3) * 16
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
	case (w & 0x1F000000) == 0x11000000:
		// ADD / SUB immediate
		is64 := (w >> 31) != 0
		isSub := ((w >> 30) & 1) != 0
		setFlags := ((w >> 29) & 1) != 0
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
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, #0x%X", armReg(rd, is64, !setFlags), armReg(rn, is64, true), imm12), "ALU", "")
	case (w & 0x3B000000) == 0x39000000:
		// LDR / STR unsigned offset
		size := (w >> 30) & 3
		isLoad := ((w >> 22) & 1) != 0
		imm12 := ((w >> 10) & 0xFFF) << size
		rn := (w >> 5) & 31
		rt := w & 31
		mn := "str"
		if isLoad {
			mn = "ldr"
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, [%s, #0x%X]", armReg(rt, size == 3, false), armReg(rn, true, true), imm12), "MEM", "")
	case (w & 0x3A000000) == 0x28000000:
		// STP / LDP
		is64 := (w >> 31) != 0
		isLoad := ((w >> 22) & 1) != 0
		rt2 := (w >> 10) & 31
		rn := (w >> 5) & 31
		rt := w & 31
		mn := "stp"
		if isLoad {
			mn = "ldp"
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, [%s]", armReg(rt, is64, false), armReg(rt2, is64, false), armReg(rn, true, true)), "STACK", "Pair load/store")
	case (w & 0x1F000000) == 0x10000000:
		// ADR / ADRP (PC-relative address)
		isPage := (w >> 31) != 0
		immlo := (w >> 29) & 3
		immhi := (w >> 5) & 0x7FFFF
		imm21 := int32((immhi<<2)|immlo) << 11 >> 11
		rd := w & 31
		if isPage {
			target := (addr &^ 0xFFF) + int(imm21)*4096
			return finish(raw, addr, "adrp", fmt.Sprintf("%s, 0x%08X", armReg(rd, true, false), target), "ALU", "PC-rel page address")
		}
		target := addr + int(imm21)
		return finish(raw, addr, "adr", fmt.Sprintf("%s, 0x%08X", armReg(rd, true, false), target), "ALU", "PC-rel address")
	case (w & 0x7F200000) == 0x0A000000:
		// Logical shifted register: AND / ORR (MOV) / EOR
		is64 := (w >> 31) != 0
		opc := (w >> 29) & 3
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		if opc == 1 && rn == 31 && ((w>>10)&0x3F) == 0 {
			return finish(raw, addr, "mov", fmt.Sprintf("%s, %s", armReg(rd, is64, false), armReg(rm, is64, false)), "MEM", "Register move")
		}
		names := [4]string{"and", "orr", "eor", "ands"}
		return finish(raw, addr, names[opc], fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false)), "ALU", "Logical register")
	case (w & 0x1F200000) == 0x0B000000:
		// ADD / SUB shifted register
		is64 := (w >> 31) != 0
		isSub := ((w >> 30) & 1) != 0
		setFlags := ((w >> 29) & 1) != 0
		rm := (w >> 16) & 31
		rn := (w >> 5) & 31
		rd := w & 31
		mn := "add"
		if isSub {
			mn = "sub"
		}
		if setFlags {
			mn += "s"
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, %s", armReg(rd, is64, false), armReg(rn, is64, false), armReg(rm, is64, false)), "ALU", "Add/Sub register")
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
		return finish(raw, addr, mn, fmt.Sprintf("%s, #%d, 0x%08X", armReg(rt, bit >= 32, false), bit, target), "FLOW", "Test bit and branch")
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

	if pos >= avail {
		return Instruction{}, false
	}
	op := buf[pos]
	pos++

	// vzeroupper (C5 F8 77) / vzeroall (C5 FC 77)
	if vexMap == 1 && op == 0x77 {
		if vexL == 1 {
			return finish(buf[:pos], addr, "vzeroall", "", "SYS", "AVX zero all YMM registers"), true
		}
		return finish(buf[:pos], addr, "vzeroupper", "", "SYS", "AVX zero upper YMM halves"), true
	}

	if pos >= avail {
		return Instruction{}, false
	}
	modrm := buf[pos]
	regIdx := int((modrm>>3)&7) + (vexR << 3)
	mod := (modrm >> 6) & 3
	vecPrefix := "xmm"
	if vexL == 1 {
		vecPrefix = "ymm"
	}

	var rmStr string
	var consumed int
	if mod == 3 {
		rmIdx := int(modrm&7) + (vexB << 3)
		rmStr = fmt.Sprintf("%s%d", vecPrefix, rmIdx&15)
		consumed = 1
	} else {
		var ok bool
		rmStr, consumed, ok = decodeModRM(buf[pos:], is64, false, vexX, vexB)
		if !ok {
			return Instruction{}, false
		}
	}
	pos += consumed
	dst := fmt.Sprintf("%s%d", vecPrefix, regIdx&15)
	src1 := fmt.Sprintf("%s%d", vecPrefix, vexVVVV&15)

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
			if op == 0x11 {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX vector store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX vector load"), true
		case 0x28, 0x29:
			mn := "vmovaps"
			if vexPP == 1 {
				mn = "vmovapd"
			}
			if op == 0x29 {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX aligned store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX aligned move"), true
		case 0x6F, 0x7F:
			mn := "vmovdqu"
			if vexPP == 1 {
				mn = "vmovdqa"
			}
			if op == 0x7F {
				return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", rmStr, dst), "MEM", "AVX2 integer vector store"), true
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s", dst, rmStr), "MEM", "AVX2 integer vector move"), true
		case 0xEF:
			return finish(buf[:pos], addr, "vpxor", fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX2 bitwise XOR"), true
		case 0x58:
			mn := "vaddps"
			if vexPP == 1 {
				mn = "vaddpd"
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX float add"), true
		case 0x59:
			mn := "vmulps"
			if vexPP == 1 {
				mn = "vmulpd"
			}
			return finish(buf[:pos], addr, mn, fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX float mul"), true
		case 0xFC, 0xFD, 0xFE:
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
			return finish(buf[:pos], addr, "vpshufb", fmt.Sprintf("%s, %s, %s", dst, src1, rmStr), "ALU", "AVX2 byte shuffle"), true
		case 0x78:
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
