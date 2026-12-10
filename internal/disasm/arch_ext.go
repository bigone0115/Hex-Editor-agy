package disasm

import (
	"encoding/binary"
	"fmt"
)

var riscvRegNames = [32]string{
	"zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
	"s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
	"a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
	"s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
}

var mipsRegNames = [32]string{
	"$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3",
	"$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7",
	"$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7",
	"$t8", "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
}

// DisassembleRISCV decodes fixed-width 32-bit RISC-V (RV64I/M) instructions.
func DisassembleRISCV(data []byte, baseOffset int, maxInstructions int) []Instruction {
	return disassembleRISCV(data, baseOffset, maxInstructions, true)
}

func disassembleRISCV(data []byte, baseOffset int, maxInstructions int, is64 bool) []Instruction {
	if maxInstructions <= 0 {
		maxInstructions = 128
	}
	out := make([]Instruction, 0, 64)
	i := 0
	for ; i+4 <= len(data) && len(out) < maxInstructions; i += 4 {
		raw := data[i : i+4]
		w := binary.LittleEndian.Uint32(raw)
		out = append(out, decodeOneRISCV(raw, w, baseOffset+i, is64))
	}
	for ; i < len(data) && len(out) < maxInstructions; i++ {
		out = append(out, makeRawDB(data[i:i+1], baseOffset+i))
	}
	return out
}

func decodeOneRISCV(raw []byte, w uint32, addr int, is64 bool) Instruction {
	if w == 0x00000013 {
		return finish(raw, addr, "nop", "", "NOP", "addi zero, zero, 0")
	}
	if w == 0x00008067 {
		return finish(raw, addr, "ret", "", "FLOW", "jalr zero, 0(ra)")
	}
	if w == 0x00000073 {
		return finish(raw, addr, "ecall", "", "SYS", "Environment call")
	}
	if w == 0x00100073 {
		return finish(raw, addr, "ebreak", "", "SYS", "Environment breakpoint")
	}

	opcode := w & 0x7F
	rd := (w >> 7) & 31
	funct3 := (w >> 12) & 7
	rs1 := (w >> 15) & 31
	rs2 := (w >> 20) & 31
	funct7 := (w >> 25) & 0x7F

	switch opcode {
	case 0x37: // LUI
		imm := w & 0xFFFFF000
		return finish(raw, addr, "lui", fmt.Sprintf("%s, 0x%X", riscvRegNames[rd], imm>>12), "MEM", "Load upper immediate")
	case 0x17: // AUIPC
		imm := int32(w & 0xFFFFF000)
		return finish(raw, addr, "auipc", fmt.Sprintf("%s, 0x%X", riscvRegNames[rd], uint32(imm)>>12), "ALU", fmt.Sprintf("pc%+d", imm))
	case 0x6F: // JAL
		imm20 := (w >> 31) & 1
		imm10_1 := (w >> 21) & 0x3FF
		imm11 := (w >> 20) & 1
		imm19_12 := (w >> 12) & 0xFF
		rawImm := (imm20 << 20) | (imm19_12 << 12) | (imm11 << 11) | (imm10_1 << 1)
		off := int32(rawImm<<11) >> 11
		target := addr + int(off)
		if rd == 0 {
			return finish(raw, addr, "j", formatTargetAddr(target, is64), "FLOW", fmt.Sprintf("pc%+d", off))
		}
		return finish(raw, addr, "jal", fmt.Sprintf("%s, %s", riscvRegNames[rd], formatTargetAddr(target, is64)), "FLOW", fmt.Sprintf("call pc%+d", off))
	case 0x67: // JALR
		if funct3 != 0 {
			break
		}
		imm := int32(w) >> 20
		return finish(raw, addr, "jalr", fmt.Sprintf("%s, %d(%s)", riscvRegNames[rd], imm, riscvRegNames[rs1]), "FLOW", "Indirect jump/call")
	case 0x63: // Branch
		brNames := [8]string{"beq", "bne", "", "", "blt", "bge", "bltu", "bgeu"}
		if brNames[funct3] == "" {
			break
		}
		imm12 := (w >> 31) & 1
		imm10_5 := (w >> 25) & 0x3F
		imm4_1 := (w >> 8) & 0xF
		imm11 := (w >> 7) & 1
		rawImm := (imm12 << 12) | (imm11 << 11) | (imm10_5 << 5) | (imm4_1 << 1)
		off := int32(rawImm<<19) >> 19
		target := addr + int(off)
		return finish(raw, addr, brNames[funct3], fmt.Sprintf("%s, %s, %s", riscvRegNames[rs1], riscvRegNames[rs2], formatTargetAddr(target, is64)), "FLOW", fmt.Sprintf("pc%+d", off))
	case 0x03: // Load
		ldNames := [8]string{"lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", ""}
		if ldNames[funct3] == "" || (!is64 && (funct3 == 3 || funct3 == 6)) {
			break
		}
		imm := int32(w) >> 20
		return finish(raw, addr, ldNames[funct3], fmt.Sprintf("%s, %d(%s)", riscvRegNames[rd], imm, riscvRegNames[rs1]), "MEM", "Memory load")
	case 0x23: // Store
		stNames := [8]string{"sb", "sh", "sw", "sd", "", "", "", ""}
		if stNames[funct3] == "" || (!is64 && funct3 == 3) {
			break
		}
		imm := int32(((w>>25)<<5)|((w>>7)&0x1F)) << 20 >> 20
		return finish(raw, addr, stNames[funct3], fmt.Sprintf("%s, %d(%s)", riscvRegNames[rs2], imm, riscvRegNames[rs1]), "MEM", "Memory store")
	case 0x13: // OP-IMM
		imm := int32(w) >> 20
		shamt := (w >> 20) & 0x3F
		funct6 := (w >> 26) & 0x3F
		switch funct3 {
		case 0:
			return finish(raw, addr, "addi", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		case 1:
			if funct6 != 0x00 || (!is64 && shamt >= 32) {
				break
			}
			return finish(raw, addr, "slli", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], shamt), "ALU", "")
		case 2:
			return finish(raw, addr, "slti", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		case 3:
			return finish(raw, addr, "sltiu", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		case 4:
			return finish(raw, addr, "xori", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		case 5:
			if !is64 && shamt >= 32 {
				break
			}
			if funct6 == 0x00 {
				return finish(raw, addr, "srli", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], shamt), "ALU", "")
			}
			if funct6 == 0x10 {
				return finish(raw, addr, "srai", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], shamt), "ALU", "")
			}
		case 6:
			return finish(raw, addr, "ori", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		case 7:
			return finish(raw, addr, "andi", fmt.Sprintf("%s, %s, %d", riscvRegNames[rd], riscvRegNames[rs1], imm), "ALU", "")
		}
	case 0x33: // OP (R-type & M-extension)
		if funct7 == 0x01 {
			mNames := [8]string{"mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu"}
			return finish(raw, addr, mNames[funct3], fmt.Sprintf("%s, %s, %s", riscvRegNames[rd], riscvRegNames[rs1], riscvRegNames[rs2]), "ALU", "RV-M multiply/divide")
		}
		if funct7 != 0x00 && funct7 != 0x20 {
			break
		}
		if funct7 == 0x20 && funct3 != 0 && funct3 != 5 {
			break
		}
		var mn string
		switch funct3 {
		case 0:
			mn = "add"
			if funct7 == 0x20 {
				mn = "sub"
			}
		case 1:
			mn = "sll"
		case 2:
			mn = "slt"
		case 3:
			mn = "sltu"
		case 4:
			mn = "xor"
		case 5:
			mn = "srl"
			if funct7 == 0x20 {
				mn = "sra"
			}
		case 6:
			mn = "or"
		case 7:
			mn = "and"
		}
		return finish(raw, addr, mn, fmt.Sprintf("%s, %s, %s", riscvRegNames[rd], riscvRegNames[rs1], riscvRegNames[rs2]), "ALU", "")
	}

	return finish(raw, addr, ".word", fmt.Sprintf("0x%08X", w), "DATA", "Unrecognized RISC-V word")
}

// DisassembleMIPS32 decodes fixed-width 32-bit MIPS32 (Little-Endian) instructions.
func DisassembleMIPS32(data []byte, baseOffset int, maxInstructions int) []Instruction {
	if maxInstructions <= 0 {
		maxInstructions = 128
	}
	out := make([]Instruction, 0, 64)
	i := 0
	for ; i+4 <= len(data) && len(out) < maxInstructions; i += 4 {
		raw := data[i : i+4]
		w := binary.LittleEndian.Uint32(raw)
		out = append(out, decodeOneMIPS32(raw, w, baseOffset+i))
	}
	for ; i < len(data) && len(out) < maxInstructions; i++ {
		out = append(out, makeRawDB(data[i:i+1], baseOffset+i))
	}
	return out
}

func decodeOneMIPS32(raw []byte, w uint32, addr int) Instruction {
	if w == 0x00000000 {
		return finish(raw, addr, "nop", "", "NOP", "sll $zero, $zero, 0")
	}

	op := (w >> 26) & 0x3F
	rs := (w >> 21) & 31
	rt := (w >> 16) & 31
	rd := (w >> 11) & 31
	shamt := (w >> 6) & 31
	funct := w & 0x3F
	imm16 := int16(w & 0xFFFF)
	uimm16 := uint16(w & 0xFFFF)

	switch op {
	case 0x00: // SPECIAL (R-type)
		switch funct {
		case 0x00:
			if rs == 0 {
				return finish(raw, addr, "sll", fmt.Sprintf("%s, %s, %d", mipsRegNames[rd], mipsRegNames[rt], shamt), "ALU", "")
			}
		case 0x02:
			if rs == 0 {
				return finish(raw, addr, "srl", fmt.Sprintf("%s, %s, %d", mipsRegNames[rd], mipsRegNames[rt], shamt), "ALU", "")
			}
		case 0x03:
			if rs == 0 {
				return finish(raw, addr, "sra", fmt.Sprintf("%s, %s, %d", mipsRegNames[rd], mipsRegNames[rt], shamt), "ALU", "")
			}
		case 0x08:
			if rt == 0 && rd == 0 {
				return finish(raw, addr, "jr", mipsRegNames[rs], "FLOW", "Jump register")
			}
		case 0x09:
			if rt == 0 {
				return finish(raw, addr, "jalr", fmt.Sprintf("%s, %s", mipsRegNames[rd], mipsRegNames[rs]), "FLOW", "Jump and link register")
			}
		case 0x0C:
			return finish(raw, addr, "syscall", "", "SYS", "MIPS system call")
		case 0x0D:
			return finish(raw, addr, "break", "", "SYS", "Software breakpoint")
		case 0x10:
			if rs == 0 && rt == 0 && shamt == 0 {
				return finish(raw, addr, "mfhi", mipsRegNames[rd], "ALU", "Move from HI")
			}
		case 0x12:
			if rs == 0 && rt == 0 && shamt == 0 {
				return finish(raw, addr, "mflo", mipsRegNames[rd], "ALU", "Move from LO")
			}
		case 0x18:
			if rd == 0 && shamt == 0 {
				return finish(raw, addr, "mult", fmt.Sprintf("%s, %s", mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x1A:
			if rd == 0 && shamt == 0 {
				return finish(raw, addr, "div", fmt.Sprintf("%s, %s", mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x20:
			if shamt == 0 {
				return finish(raw, addr, "add", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x21:
			if shamt == 0 {
				return finish(raw, addr, "addu", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x22:
			if shamt == 0 {
				return finish(raw, addr, "sub", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x23:
			if shamt == 0 {
				return finish(raw, addr, "subu", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x24:
			if shamt == 0 {
				return finish(raw, addr, "and", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x25:
			if shamt == 0 {
				return finish(raw, addr, "or", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x26:
			if shamt == 0 {
				return finish(raw, addr, "xor", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x27:
			if shamt == 0 {
				return finish(raw, addr, "nor", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		case 0x2A:
			if shamt == 0 {
				return finish(raw, addr, "slt", fmt.Sprintf("%s, %s, %s", mipsRegNames[rd], mipsRegNames[rs], mipsRegNames[rt]), "ALU", "")
			}
		}
	case 0x02: // J
		target := (uint32(addr+4) &^ 0x0FFFFFFF) | ((w & 0x03FFFFFF) << 2)
		return finish(raw, addr, "j", fmt.Sprintf("0x%08X", target), "FLOW", "Jump")
	case 0x03: // JAL
		target := (uint32(addr+4) &^ 0x0FFFFFFF) | ((w & 0x03FFFFFF) << 2)
		return finish(raw, addr, "jal", fmt.Sprintf("0x%08X", target), "FLOW", "Jump and link")
	case 0x04: // BEQ
		target := uint32(addr + 4 + int(imm16)*4)
		return finish(raw, addr, "beq", fmt.Sprintf("%s, %s, 0x%08X", mipsRegNames[rs], mipsRegNames[rt], target), "FLOW", "")
	case 0x05: // BNE
		target := uint32(addr + 4 + int(imm16)*4)
		return finish(raw, addr, "bne", fmt.Sprintf("%s, %s, 0x%08X", mipsRegNames[rs], mipsRegNames[rt], target), "FLOW", "")
	case 0x08:
		return finish(raw, addr, "addi", fmt.Sprintf("%s, %s, %d", mipsRegNames[rt], mipsRegNames[rs], imm16), "ALU", "")
	case 0x09:
		return finish(raw, addr, "addiu", fmt.Sprintf("%s, %s, %d", mipsRegNames[rt], mipsRegNames[rs], imm16), "ALU", "")
	case 0x0A:
		return finish(raw, addr, "slti", fmt.Sprintf("%s, %s, %d", mipsRegNames[rt], mipsRegNames[rs], imm16), "ALU", "")
	case 0x0C:
		return finish(raw, addr, "andi", fmt.Sprintf("%s, %s, 0x%X", mipsRegNames[rt], mipsRegNames[rs], uimm16), "ALU", "")
	case 0x0D:
		return finish(raw, addr, "ori", fmt.Sprintf("%s, %s, 0x%X", mipsRegNames[rt], mipsRegNames[rs], uimm16), "ALU", "")
	case 0x0E:
		return finish(raw, addr, "xori", fmt.Sprintf("%s, %s, 0x%X", mipsRegNames[rt], mipsRegNames[rs], uimm16), "ALU", "")
	case 0x0F:
		if rs == 0 {
			return finish(raw, addr, "lui", fmt.Sprintf("%s, 0x%X", mipsRegNames[rt], uimm16), "MEM", "Load upper immediate")
		}
	case 0x20:
		return finish(raw, addr, "lb", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x21:
		return finish(raw, addr, "lh", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x23:
		return finish(raw, addr, "lw", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x24:
		return finish(raw, addr, "lbu", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x28:
		return finish(raw, addr, "sb", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x29:
		return finish(raw, addr, "sh", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	case 0x2B:
		return finish(raw, addr, "sw", fmt.Sprintf("%s, %d(%s)", mipsRegNames[rt], imm16, mipsRegNames[rs]), "MEM", "")
	}

	return finish(raw, addr, ".word", fmt.Sprintf("0x%08X", w), "DATA", "Unrecognized MIPS32 word")
}
