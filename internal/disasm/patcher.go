package disasm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// NOPBytes returns the canonical single-instruction NOP encoding for arch.
func NOPBytes(arch string) []byte {
	switch normalizeArch(arch) {
	case "ARM64":
		return []byte{0x1F, 0x20, 0x03, 0xD5}
	case "RISC-V":
		return []byte{0x13, 0x00, 0x00, 0x00}
	case "MIPS32":
		return []byte{0x00, 0x00, 0x00, 0x00}
	default:
		return []byte{0x90}
	}
}

func normalizeArch(arch string) string {
	switch strings.ToUpper(strings.TrimSpace(arch)) {
	case "ARM64", "AARCH64":
		return "ARM64"
	case "RISC-V", "RISCV", "RV64", "RV32":
		return "RISC-V"
	case "MIPS32", "MIPS":
		return "MIPS32"
	case "X86-32", "X86", "IA32":
		return "X86-32"
	default:
		return "X86-64"
	}
}

// InvertBranch flips a conditional branch instruction into its exact logical opposite
// (e.g., x86 JE<->JNE, ARM64 B.EQ<->B.NE / CBZ<->CBNZ / TBZ<->TBNZ, RISC-V BEQ<->BNE / BLT<->BGE, MIPS BEQ<->BNE).
func InvertBranch(arch string, raw []byte) ([]byte, string, error) {
	if len(raw) == 0 {
		return nil, "", errors.New("반전할 명령어 바이트가 비어 있습니다")
	}
	out := append([]byte(nil), raw...)
	switch normalizeArch(arch) {
	case "X86-64", "X86-32":
		// Short Jcc: 0x70..0x7F (2 bytes)
		if len(out) >= 2 && out[0] >= 0x70 && out[0] <= 0x7F {
			oldName := jccNames[out[0]-0x70]
			out[0] ^= 0x01
			newName := jccNames[out[0]-0x70]
			return out[:2], fmt.Sprintf("%s -> %s", oldName, newName), nil
		}
		// Near Jcc: 0x0F 0x80..0x8F (6 bytes)
		if len(out) >= 6 && out[0] == 0x0F && out[1] >= 0x80 && out[1] <= 0x8F {
			oldName := jccNames[out[1]-0x80]
			out[1] ^= 0x01
			newName := jccNames[out[1]-0x80]
			return out[:6], fmt.Sprintf("%s -> %s", oldName, newName), nil
		}
		return nil, "", errors.New("선택한 x86 명령어는 조건 분기(Jcc)가 아닙니다")

	case "ARM64":
		if len(out) < 4 {
			return nil, "", errors.New("ARM64 명령어는 4바이트여야 합니다")
		}
		w := binary.LittleEndian.Uint32(out[:4])
		// B.cond: 01010100 imm19 0 cond
		if (w & 0xFF000010) == 0x54000000 {
			cond := w & 0xF
			if cond >= 14 {
				return nil, "", errors.New("무조건(al/nv) 조건 코드는 반전할 수 없습니다")
			}
			oldName := "b." + armCondNames[cond]
			w ^= 1
			newName := "b." + armCondNames[w&0xF]
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], fmt.Sprintf("%s -> %s", oldName, newName), nil
		}
		// CBZ / CBNZ: sf 011010 op imm19 Rt
		if (w & 0x7E000000) == 0x34000000 {
			oldOp := "cbz"
			newOp := "cbnz"
			if (w>>24)&1 == 1 {
				oldOp, newOp = "cbnz", "cbz"
			}
			w ^= 1 << 24
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], fmt.Sprintf("%s -> %s", oldOp, newOp), nil
		}
		// TBZ / TBNZ: b5 011011 op b40 imm14 Rt
		if (w & 0x7E000000) == 0x36000000 {
			oldOp := "tbz"
			newOp := "tbnz"
			if (w>>24)&1 == 1 {
				oldOp, newOp = "tbnz", "tbz"
			}
			w ^= 1 << 24
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], fmt.Sprintf("%s -> %s", oldOp, newOp), nil
		}
		return nil, "", errors.New("선택한 ARM64 명령어는 조건 분기(b.cond/cbz/cbnz/tbz/tbnz)가 아닙니다")

	case "RISC-V":
		if len(out) < 4 {
			return nil, "", errors.New("RISC-V 명령어는 4바이트여야 합니다")
		}
		w := binary.LittleEndian.Uint32(out[:4])
		if (w & 0x7F) != 0x63 {
			return nil, "", errors.New("선택한 RISC-V 명령어는 B-type 조건 분기가 아닙니다")
		}
		funct3 := (w >> 12) & 0x7
		names := map[uint32]string{0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
		oldName, ok := names[funct3]
		if !ok {
			return nil, "", errors.New("지원하지 않는 RISC-V 분기 funct3 코드입니다")
		}
		w ^= 1 << 12
		newName := names[(w>>12)&0x7]
		binary.LittleEndian.PutUint32(out[:4], w)
		return out[:4], fmt.Sprintf("%s -> %s", oldName, newName), nil

	case "MIPS32":
		if len(out) < 4 {
			return nil, "", errors.New("MIPS32 명령어는 4바이트여야 합니다")
		}
		w := binary.LittleEndian.Uint32(out[:4])
		op := (w >> 26) & 0x3F
		switch op {
		case 4: // beq -> bne
			w = (w &^ (0x3F << 26)) | (5 << 26)
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], "beq -> bne", nil
		case 5: // bne -> beq
			w = (w &^ (0x3F << 26)) | (4 << 26)
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], "bne -> beq", nil
		case 6: // blez -> bgtz
			w = (w &^ (0x3F << 26)) | (7 << 26)
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], "blez -> bgtz", nil
		case 7: // bgtz -> blez
			w = (w &^ (0x3F << 26)) | (6 << 26)
			binary.LittleEndian.PutUint32(out[:4], w)
			return out[:4], "bgtz -> blez", nil
		default:
			return nil, "", errors.New("선택한 MIPS32 명령어는 beq/bne/blez/bgtz 조건 분기가 아닙니다")
		}
	}
	return nil, "", errors.New("지원하지 않는 아키텍처입니다")
}

// ForceUnconditionalJump converts a conditional branch instruction into an unconditional jump
// targeting the exact same destination address and preserving instruction slot length.
func ForceUnconditionalJump(arch string, raw []byte) ([]byte, string, error) {
	if len(raw) == 0 {
		return nil, "", errors.New("변환할 명령어 바이트가 비어 있습니다")
	}
	switch normalizeArch(arch) {
	case "X86-64", "X86-32":
		// Short Jcc (2 bytes) -> JMP rel8 (0xEB rel8)
		if len(raw) >= 2 && raw[0] >= 0x70 && raw[0] <= 0x7F {
			return []byte{0xEB, raw[1]}, fmt.Sprintf("%s -> jmp short", jccNames[raw[0]-0x70]), nil
		}
		// Near Jcc (6 bytes: 0F 8x rel32) -> JMP rel32 (E9 newRel32) + NOP (90)
		// Since JMP rel32 is 5 bytes (1 byte shorter than 0F 8x rel32), target = (pc+6)+oldRel = (pc+5)+(oldRel+1).
		if len(raw) >= 6 && raw[0] == 0x0F && raw[1] >= 0x80 && raw[1] <= 0x8F {
			oldRel := int64(int32(binary.LittleEndian.Uint32(raw[2:6])))
			newRel := oldRel + 1
			if newRel > 0x7FFFFFFF || newRel < -0x80000000 {
				return nil, "", errors.New("상대 오프셋이 32비트 범위를 초과했습니다")
			}
			out := make([]byte, 6)
			out[0] = 0xE9
			binary.LittleEndian.PutUint32(out[1:5], uint32(int32(newRel)))
			out[5] = 0x90
			return out, fmt.Sprintf("%s -> jmp near + nop", jccNames[raw[1]-0x80]), nil
		}
		return nil, "", errors.New("선택한 x86 명령어는 조건 분기(Jcc)가 아닙니다")

	case "ARM64":
		if len(raw) < 4 {
			return nil, "", errors.New("ARM64 명령어는 4바이트여야 합니다")
		}
		w := binary.LittleEndian.Uint32(raw[:4])
		var immWords int32
		var oldLabel string
		switch {
		case (w & 0xFF000010) == 0x54000000: // B.cond (imm19)
			immWords = signExtend32((w>>5)&0x7FFFF, 19)
			oldLabel = "b." + armCondNames[w&0xF]
		case (w & 0x7E000000) == 0x34000000: // CBZ / CBNZ (imm19)
			immWords = signExtend32((w>>5)&0x7FFFF, 19)
			oldLabel = "cbz/cbnz"
		case (w & 0x7E000000) == 0x36000000: // TBZ / TBNZ (imm14)
			immWords = signExtend32((w>>5)&0x3FFF, 14)
			oldLabel = "tbz/tbnz"
		default:
			return nil, "", errors.New("선택한 ARM64 명령어는 조건 분기가 아닙니다")
		}
		bInst := uint32(0x14000000) | (uint32(immWords) & 0x03FFFFFF)
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, bInst)
		return out, fmt.Sprintf("%s -> b", oldLabel), nil

	case "RISC-V":
		if len(raw) < 4 {
			return nil, "", errors.New("RISC-V 명령어는 4바이트여야 합니다")
		}
		w := binary.LittleEndian.Uint32(raw[:4])
		if (w & 0x7F) != 0x63 {
			return nil, "", errors.New("선택한 RISC-V 명령어는 B-type 조건 분기가 아닙니다")
		}
		imm := ((w >> 8) & 0xF) << 1
		imm |= ((w >> 25) & 0x3F) << 5
		imm |= ((w >> 7) & 0x1) << 11
		imm |= ((w >> 31) & 0x1) << 12
		rel := signExtend32(imm, 13)
		jal, err := encodeRISCVJal(0, int64(rel))
		if err != nil {
			return nil, "", err
		}
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, jal)
		return out, "b* -> j", nil

	default:
		return nil, "", errors.New("해당 아키텍처에서는 무조건 분기 변환을 지원하지 않습니다")
	}
}

func signExtend32(v uint32, bits uint) int32 {
	shift := 32 - bits
	return int32(v<<shift) >> shift
}

// AssemblePatch encodes one or more semicolon-separated inline assembly instructions for arch
// at baseOffset. When slotLen > 0, the output is validated not to exceed slotLen and any remaining
// bytes are padded with architecture-native NOPs.
func AssemblePatch(arch string, asm string, baseOffset int, slotLen int) ([]byte, string, error) {
	norm := normalizeArch(arch)
	parts := strings.Split(asm, ";")
	var out []byte
	var assembledNames []string

	curOff := baseOffset
	for _, rawPart := range parts {
		stmt := strings.TrimSpace(rawPart)
		if stmt == "" {
			continue
		}
		remSlot := 0
		if slotLen > 0 {
			remSlot = slotLen - len(out)
		}
		var chunk []byte
		var err error
		switch norm {
		case "X86-64", "X86-32":
			chunk, err = assembleX86One(stmt, curOff, remSlot, norm == "X86-64")
		case "ARM64":
			chunk, err = assembleARM64One(stmt, curOff)
		case "RISC-V":
			chunk, err = assembleRISCVOne(stmt, curOff)
		case "MIPS32":
			chunk, err = assembleMIPS32One(stmt)
		default:
			err = fmt.Errorf("지원하지 않는 아키텍처: %s", arch)
		}
		if err != nil {
			return nil, "", err
		}
		out = append(out, chunk...)
		curOff += len(chunk)
		assembledNames = append(assembledNames, stmt)
	}

	if len(out) == 0 {
		return nil, "", errors.New("어셈블리 명령어를 입력하세요 (예: mov eax, 1; ret)")
	}
	if slotLen > 0 {
		if len(out) > slotLen {
			return nil, "", fmt.Errorf("어셈블리 크기(%d B)가 선택 명령어 슬롯(%d B)을 초과합니다", len(out), slotLen)
		}
		pad := slotLen - len(out)
		if pad > 0 {
			nop := NOPBytes(norm)
			if pad%len(nop) != 0 {
				return nil, "", fmt.Errorf("남은 패딩 크기(%d B)가 %s NOP 정렬(%d B)과 맞지 않습니다", pad, norm, len(nop))
			}
			for pad > 0 {
				out = append(out, nop...)
				pad -= len(nop)
			}
		}
	}
	return out, strings.Join(assembledNames, "; "), nil
}

func splitAsmStatement(stmt string) (mnem string, ops []string) {
	stmt = strings.TrimSpace(stmt)
	fields := strings.Fields(stmt)
	if len(fields) == 0 {
		return "", nil
	}
	mnem = strings.ToLower(fields[0])
	rest := strings.TrimSpace(stmt[len(fields[0]):])
	if rest == "" {
		return mnem, nil
	}
	for _, p := range strings.Split(rest, ",") {
		ops = append(ops, strings.TrimSpace(p))
	}
	return mnem, ops
}

func parseAsmInt(s string) (int64, error) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "#"))
	return strconv.ParseInt(s, 0, 64)
}

func lookupRegIdx(name string, table [16]string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	for i, r := range table {
		if r == n {
			return i
		}
	}
	return -1
}

var jccAliasCode = map[string]byte{
	"jo": 0x0, "jno": 0x1,
	"jb": 0x2, "jc": 0x2, "jnae": 0x2,
	"jae": 0x3, "jnb": 0x3, "jnc": 0x3,
	"je": 0x4, "jz": 0x4,
	"jne": 0x5, "jnz": 0x5,
	"jbe": 0x6, "jna": 0x6,
	"ja": 0x7, "jnbe": 0x7,
	"js": 0x8, "jns": 0x9,
	"jp": 0xA, "jpe": 0xA,
	"jnp": 0xB, "jpo": 0xB,
	"jl": 0xC, "jnge": 0xC,
	"jge": 0xD, "jnl": 0xD,
	"jle": 0xE, "jng": 0xE,
	"jg": 0xF, "jnle": 0xF,
}

func assembleX86One(stmt string, curOff int, remSlot int, is64 bool) ([]byte, error) {
	mnem, ops := splitAsmStatement(stmt)
	switch mnem {
	case "nop":
		return []byte{0x90}, nil
	case "int3", "int":
		if mnem == "int3" || (len(ops) == 1 && (ops[0] == "3" || strings.EqualFold(ops[0], "0x3"))) {
			return []byte{0xCC}, nil
		}
		return nil, fmt.Errorf("지원하지 않는 int 명령어: %s", stmt)
	case "ret":
		if len(ops) == 0 {
			return []byte{0xC3}, nil
		}
		if len(ops) == 1 {
			v, err := parseAsmInt(ops[0])
			if err != nil || v < 0 || v > 0xFFFF {
				return nil, fmt.Errorf("ret 즉시값 범위 오류: %s", ops[0])
			}
			return []byte{0xC2, byte(v), byte(v >> 8)}, nil
		}
		return nil, fmt.Errorf("잘못된 ret 문법: %s", stmt)
	case "leave":
		return []byte{0xC9}, nil
	case "syscall":
		if !is64 {
			return nil, errors.New("syscall은 x86-64 전용입니다")
		}
		return []byte{0x0F, 0x05}, nil
	case "push":
		if len(ops) == 1 {
			if idx := lookupRegIdx(ops[0], reg64); is64 && idx >= 0 {
				if idx >= 8 {
					return []byte{0x41, byte(0x50 + (idx - 8))}, nil
				}
				return []byte{byte(0x50 + idx)}, nil
			}
			if idx := lookupRegIdx(ops[0], reg32); !is64 && idx >= 0 && idx < 8 {
				return []byte{byte(0x50 + idx)}, nil
			}
		}
		return nil, fmt.Errorf("지원하지 않는 push 오퍼랜드: %s", stmt)
	case "pop":
		if len(ops) == 1 {
			if idx := lookupRegIdx(ops[0], reg64); is64 && idx >= 0 {
				if idx >= 8 {
					return []byte{0x41, byte(0x58 + (idx - 8))}, nil
				}
				return []byte{byte(0x58 + idx)}, nil
			}
			if idx := lookupRegIdx(ops[0], reg32); !is64 && idx >= 0 && idx < 8 {
				return []byte{byte(0x58 + idx)}, nil
			}
		}
		return nil, fmt.Errorf("지원하지 않는 pop 오퍼랜드: %s", stmt)
	case "xor":
		if len(ops) == 2 {
			if d, s := lookupRegIdx(ops[0], reg32), lookupRegIdx(ops[1], reg32); d >= 0 && s >= 0 {
				if !is64 && (d >= 8 || s >= 8) {
					return nil, fmt.Errorf("x86-32에서는 확장 레지스터를 사용할 수 없습니다: %s", stmt)
				}
				modrm := byte(0xC0 | ((s & 7) << 3) | (d & 7))
				if d >= 8 || s >= 8 {
					rex := byte(0x40)
					if s >= 8 {
						rex |= 0x04
					}
					if d >= 8 {
						rex |= 0x01
					}
					return []byte{rex, 0x31, modrm}, nil
				}
				return []byte{0x31, modrm}, nil
			}
			if d, s := lookupRegIdx(ops[0], reg64), lookupRegIdx(ops[1], reg64); is64 && d >= 0 && s >= 0 {
				rex := byte(0x48)
				if s >= 8 {
					rex |= 0x04
				}
				if d >= 8 {
					rex |= 0x01
				}
				modrm := byte(0xC0 | ((s & 7) << 3) | (d & 7))
				return []byte{rex, 0x31, modrm}, nil
			}
		}
		return nil, fmt.Errorf("지원하지 않는 xor 문법: %s", stmt)
	case "mov":
		if len(ops) == 2 {
			// mov r32, imm32
			if d := lookupRegIdx(ops[0], reg32); d >= 0 {
				if !is64 && d >= 8 {
					return nil, fmt.Errorf("x86-32에서는 확장 레지스터를 사용할 수 없습니다: %s", stmt)
				}
				if v, err := parseAsmInt(ops[1]); err == nil {
					if v < -0x80000000 || v > 0xFFFFFFFF {
						return nil, fmt.Errorf("32비트 즉시값 범위 초과: %s", ops[1])
					}
					var out []byte
					if d >= 8 {
						out = append(out, 0x41)
					}
					out = append(out, byte(0xB8+(d&7)), 0, 0, 0, 0)
					binary.LittleEndian.PutUint32(out[len(out)-4:], uint32(v))
					return out, nil
				}
				if s := lookupRegIdx(ops[1], reg32); s >= 0 && (is64 || s < 8) {
					modrm := byte(0xC0 | ((s & 7) << 3) | (d & 7))
					if d >= 8 || s >= 8 {
						rex := byte(0x40)
						if s >= 8 {
							rex |= 0x04
						}
						if d >= 8 {
							rex |= 0x01
						}
						return []byte{rex, 0x89, modrm}, nil
					}
					return []byte{0x89, modrm}, nil
				}
			}
			// mov r64, imm32 (sign-extended) or mov r64, r64
			if d := lookupRegIdx(ops[0], reg64); is64 && d >= 0 {
				if v, err := parseAsmInt(ops[1]); err == nil {
					if v >= -0x80000000 && v <= 0x7FFFFFFF {
						rex := byte(0x48)
						if d >= 8 {
							rex |= 0x01
						}
						out := []byte{rex, 0xC7, byte(0xC0 | (d & 7)), 0, 0, 0, 0}
						binary.LittleEndian.PutUint32(out[3:7], uint32(int32(v)))
						return out, nil
					}
					return nil, fmt.Errorf("mov r64 즉시값이 32비트 부호 범위를 초과합니다: %s", ops[1])
				}
				if s := lookupRegIdx(ops[1], reg64); s >= 0 {
					rex := byte(0x48)
					if s >= 8 {
						rex |= 0x04
					}
					if d >= 8 {
						rex |= 0x01
					}
					modrm := byte(0xC0 | ((s & 7) << 3) | (d & 7))
					return []byte{rex, 0x89, modrm}, nil
				}
			}
			// mov al/cl/dl/bl, imm8
			if d := lookupRegIdx(ops[0], reg8); d >= 0 && d < 4 {
				if v, err := parseAsmInt(ops[1]); err == nil && v >= -128 && v <= 255 {
					return []byte{byte(0xB0 + d), byte(v)}, nil
				}
			}
		}
		return nil, fmt.Errorf("지원하지 않는 mov 문법: %s", stmt)
	case "jmp":
		if len(ops) == 1 {
			target, err := parseAsmInt(ops[0])
			if err != nil {
				return nil, fmt.Errorf("jmp 대상 주소 오류: %s", ops[0])
			}
			rel8 := target - int64(curOff+2)
			if rel8 >= -128 && rel8 <= 127 && (remSlot <= 0 || remSlot < 5) {
				return []byte{0xEB, byte(int8(rel8))}, nil
			}
			if rel8 >= -128 && rel8 <= 127 {
				return []byte{0xEB, byte(int8(rel8))}, nil
			}
			rel32 := target - int64(curOff+5)
			if rel32 < -0x80000000 || rel32 > 0x7FFFFFFF {
				return nil, errors.New("jmp 대상이 32비트 상대 범위를 초과했습니다")
			}
			out := []byte{0xE9, 0, 0, 0, 0}
			binary.LittleEndian.PutUint32(out[1:5], uint32(int32(rel32)))
			return out, nil
		}
		return nil, fmt.Errorf("잘못된 jmp 문법: %s", stmt)
	case "call":
		if len(ops) == 1 {
			target, err := parseAsmInt(ops[0])
			if err != nil {
				return nil, fmt.Errorf("call 대상 주소 오류: %s", ops[0])
			}
			rel32 := target - int64(curOff+5)
			if rel32 < -0x80000000 || rel32 > 0x7FFFFFFF {
				return nil, errors.New("call 대상이 32비트 상대 범위를 초과했습니다")
			}
			out := []byte{0xE8, 0, 0, 0, 0}
			binary.LittleEndian.PutUint32(out[1:5], uint32(int32(rel32)))
			return out, nil
		}
		return nil, fmt.Errorf("잘못된 call 문법: %s", stmt)
	}

	// Conditional jumps: je/jne/jz/jnz/...
	if cc, ok := jccAliasCode[mnem]; ok && len(ops) == 1 {
		target, err := parseAsmInt(ops[0])
		if err != nil {
			return nil, fmt.Errorf("%s 대상 주소 오류: %s", mnem, ops[0])
		}
		rel8 := target - int64(curOff+2)
		if rel8 >= -128 && rel8 <= 127 {
			return []byte{0x70 + cc, byte(int8(rel8))}, nil
		}
		rel32 := target - int64(curOff+6)
		if rel32 < -0x80000000 || rel32 > 0x7FFFFFFF {
			return nil, errors.New("조건 분기 대상이 32비트 상대 범위를 초과했습니다")
		}
		out := []byte{0x0F, 0x80 + cc, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(out[2:6], uint32(int32(rel32)))
		return out, nil
	}

	return nil, fmt.Errorf("지원하지 않는 x86 어셈블리 명령어: %s", stmt)
}

func parseARM64GPReg(s string) (idx uint32, is64 bool, ok bool) {
	n := strings.ToLower(strings.TrimSpace(s))
	if n == "xzr" {
		return 31, true, true
	}
	if n == "wzr" {
		return 31, false, true
	}
	if len(n) >= 2 && (n[0] == 'x' || n[0] == 'w') {
		v, err := strconv.Atoi(n[1:])
		if err == nil && v >= 0 && v <= 30 {
			return uint32(v), n[0] == 'x', true
		}
	}
	return 0, false, false
}

func assembleARM64One(stmt string, curOff int) ([]byte, error) {
	mnem, ops := splitAsmStatement(stmt)
	var inst uint32
	switch mnem {
	case "nop":
		inst = 0xD503201F
	case "ret":
		inst = 0xD65F03C0
	case "brk":
		imm := int64(0)
		if len(ops) == 1 {
			v, err := parseAsmInt(ops[0])
			if err != nil || v < 0 || v > 0xFFFF {
				return nil, fmt.Errorf("brk 즉시값 범위 오류: %s", ops[0])
			}
			imm = v
		}
		inst = 0xD4200000 | (uint32(imm) << 5)
	case "mov", "movz":
		if len(ops) == 2 {
			rd, is64, ok := parseARM64GPReg(ops[0])
			if !ok {
				return nil, fmt.Errorf("ARM64 대상 레지스터 오류: %s", ops[0])
			}
			v, err := parseAsmInt(ops[1])
			if err != nil || v < 0 || v > 0xFFFF {
				return nil, fmt.Errorf("ARM64 mov 즉시값(0..65535) 오류: %s", ops[1])
			}
			base := uint32(0x52800000)
			if is64 {
				base = 0xD2800000
			}
			inst = base | (uint32(v) << 5) | rd
		} else {
			return nil, fmt.Errorf("잘못된 ARM64 mov 문법: %s", stmt)
		}
	case "b", "bl":
		if len(ops) != 1 {
			return nil, fmt.Errorf("잘못된 ARM64 %s 문법: %s", mnem, stmt)
		}
		target, err := parseAsmInt(ops[0])
		if err != nil {
			return nil, fmt.Errorf("ARM64 분기 주소 오류: %s", ops[0])
		}
		delta := target - int64(curOff)
		if delta%4 != 0 {
			return nil, errors.New("ARM64 분기 대상은 4바이트 정렬이어야 합니다")
		}
		imm26 := delta / 4
		if imm26 < -(1<<25) || imm26 >= (1<<25) {
			return nil, errors.New("ARM64 분기 거리가 26비트 범위를 초과했습니다")
		}
		opBase := uint32(0x14000000)
		if mnem == "bl" {
			opBase = 0x94000000
		}
		inst = opBase | (uint32(imm26) & 0x03FFFFFF)
	default:
		if strings.HasPrefix(mnem, "b.") && len(ops) == 1 {
			condStr := strings.TrimPrefix(mnem, "b.")
			condIdx := -1
			for i, name := range armCondNames {
				if name == condStr {
					condIdx = i
					break
				}
			}
			if condIdx < 0 {
				return nil, fmt.Errorf("알 수 없는 ARM64 조건 코드: %s", condStr)
			}
			target, err := parseAsmInt(ops[0])
			if err != nil {
				return nil, fmt.Errorf("ARM64 분기 주소 오류: %s", ops[0])
			}
			delta := target - int64(curOff)
			if delta%4 != 0 {
				return nil, errors.New("ARM64 분기 대상은 4바이트 정렬이어야 합니다")
			}
			imm19 := delta / 4
			if imm19 < -(1<<18) || imm19 >= (1<<18) {
				return nil, errors.New("ARM64 조건 분기 거리가 19비트 범위를 초과했습니다")
			}
			inst = 0x54000000 | ((uint32(imm19) & 0x7FFFF) << 5) | uint32(condIdx)
		} else {
			return nil, fmt.Errorf("지원하지 않는 ARM64 어셈블리 명령어: %s", stmt)
		}
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, inst)
	return out, nil
}

var riscvRegMap = map[string]uint32{
	"zero": 0, "x0": 0, "ra": 1, "x1": 1, "sp": 2, "x2": 2,
	"a0": 10, "x10": 10, "a1": 11, "x11": 11, "a2": 12, "x12": 12, "a3": 13, "x13": 13,
	"t0": 5, "x5": 5, "t1": 6, "x6": 6, "t2": 7, "x7": 7,
	"s0": 8, "fp": 8, "x8": 8, "s1": 9, "x9": 9,
}

func encodeRISCVJal(rd uint32, rel int64) (uint32, error) {
	if rel%2 != 0 || rel < -(1<<20) || rel >= (1<<20) {
		return 0, errors.New("RISC-V JAL 오프셋이 21비트 정렬 범위를 벗어났습니다")
	}
	u := uint32(int32(rel))
	imm20 := (u >> 20) & 0x1
	imm10_1 := (u >> 1) & 0x3FF
	imm11 := (u >> 11) & 0x1
	imm19_12 := (u >> 12) & 0xFF
	return (imm20 << 31) | (imm10_1 << 21) | (imm11 << 20) | (imm19_12 << 12) | ((rd & 0x1F) << 7) | 0x6F, nil
}

func assembleRISCVOne(stmt string, curOff int) ([]byte, error) {
	mnem, ops := splitAsmStatement(stmt)
	var inst uint32
	switch mnem {
	case "nop":
		inst = 0x00000013 // addi x0, x0, 0
	case "ret":
		inst = 0x00008067 // jalr x0, x1, 0
	case "li":
		if len(ops) != 2 {
			return nil, fmt.Errorf("잘못된 RISC-V li 문법: %s", stmt)
		}
		rd, ok := riscvRegMap[strings.ToLower(ops[0])]
		if !ok {
			return nil, fmt.Errorf("알 수 없는 RISC-V 레지스터: %s", ops[0])
		}
		v, err := parseAsmInt(ops[1])
		if err != nil || v < -2048 || v > 2047 {
			return nil, fmt.Errorf("RISC-V li 즉시값(-2048..2047) 오류: %s", ops[1])
		}
		inst = ((uint32(int32(v)) & 0xFFF) << 20) | (rd << 7) | 0x13
	case "j":
		if len(ops) != 1 {
			return nil, fmt.Errorf("잘못된 RISC-V j 문법: %s", stmt)
		}
		target, err := parseAsmInt(ops[0])
		if err != nil {
			return nil, fmt.Errorf("RISC-V 분기 주소 오류: %s", ops[0])
		}
		jal, err := encodeRISCVJal(0, target-int64(curOff))
		if err != nil {
			return nil, err
		}
		inst = jal
	default:
		return nil, fmt.Errorf("지원하지 않는 RISC-V 어셈블리 명령어: %s", stmt)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, inst)
	return out, nil
}

func assembleMIPS32One(stmt string) ([]byte, error) {
	mnem, ops := splitAsmStatement(stmt)
	var inst uint32
	switch mnem {
	case "nop":
		inst = 0x00000000
	case "jr":
		if len(ops) == 1 && (strings.EqualFold(ops[0], "$ra") || strings.EqualFold(ops[0], "ra")) {
			inst = 0x03E00008
		} else {
			return nil, fmt.Errorf("MIPS32 jr은 $ra만 지원합니다: %s", stmt)
		}
	case "li":
		if len(ops) == 2 && (strings.EqualFold(ops[0], "$v0") || strings.EqualFold(ops[0], "v0")) {
			v, err := parseAsmInt(ops[1])
			if err != nil || v < -32768 || v > 65535 {
				return nil, fmt.Errorf("MIPS32 즉시값 범위 오류: %s", ops[1])
			}
			// addiu $v0 ($2), $zero ($0), imm16
			inst = (9 << 26) | (2 << 16) | (uint32(v) & 0xFFFF)
		} else {
			return nil, fmt.Errorf("지원하지 않는 MIPS32 li 문법: %s", stmt)
		}
	default:
		return nil, fmt.Errorf("지원하지 않는 MIPS32 어셈블리 명령어: %s", stmt)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, inst)
	return out, nil
}
