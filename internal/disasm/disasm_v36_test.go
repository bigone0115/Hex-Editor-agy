package disasm

import (
	"strings"
	"testing"
)

func TestX86SIBMod0Base5Disp32NoDesync(t *testing.T) {
	// mov eax, dword ptr [0x401000] (8B 04 25 00 10 40 00) -> 7 bytes
	// mov rax, qword ptr [rcx*8+0x1000] (48 8B 04 CD 00 10 00 00) -> 8 bytes
	// ret (C3) -> 1 byte
	code := []byte{
		0x8B, 0x04, 0x25, 0x00, 0x10, 0x40, 0x00,
		0x48, 0x8B, 0x04, 0xCD, 0x00, 0x10, 0x00, 0x00,
		0xC3,
	}
	insts := Disassemble("x86-64", code, 0x1000, 10)
	if len(insts) != 3 {
		t.Fatalf("expected 3 instructions without SIB desync, got %d: %+v", len(insts), insts)
	}
	if insts[0].Length != 7 || !strings.Contains(insts[0].Operands, "[0x401000]") {
		t.Fatalf("inst[0] mismatch: len=%d ops=%q", insts[0].Length, insts[0].Operands)
	}
	if insts[1].Length != 8 || !strings.Contains(insts[1].Operands, "[rcx*8+0x1000]") {
		t.Fatalf("inst[1] mismatch: len=%d ops=%q", insts[1].Length, insts[1].Operands)
	}
	if insts[2].Mnemonic != "ret" || insts[2].Offset != 0x100F {
		t.Fatalf("inst[2] desynced: got %s @ 0x%X, want ret @ 0x100F", insts[2].Mnemonic, insts[2].Offset)
	}
}

func TestFixedWidthReservedBitsAndTrailingBytesAsData(t *testing.T) {
	// RISC-V reserved funct7=0x7F on opcode 0x33 + 2 trailing bytes
	rv := []byte{
		0x33, 0x05, 0x05, 0xFE, // funct7 = 0x7F (reserved)
		0x13, 0x15, 0x05, 0xFE, // slli with invalid funct6
		0xAA, 0xBB,             // 2 trailing bytes
	}
	rvInsts := Disassemble("RISC-V", rv, 0, 10)
	if len(rvInsts) != 4 {
		t.Fatalf("expected 4 items (2 .word + 2 db), got %d: %+v", len(rvInsts), rvInsts)
	}
	for i, in := range rvInsts {
		if in.Category != "DATA" {
			t.Errorf("rvInsts[%d] expected Category=DATA, got %s (%s)", i, in.Category, in.Mnemonic)
		}
	}

	// MIPS32 SPECIAL add (funct=0x20) with non-zero shamt=5 -> must be DATA, plus 1 trailing byte
	mips := []byte{0x60, 0x09, 0x02, 0x00, 0xCC} // w = 0x00020960 (funct=0x20, shamt=5)
	mInsts := Disassemble("MIPS32", mips, 0, 10)
	if len(mInsts) != 2 || mInsts[0].Category != "DATA" || mInsts[1].Mnemonic != "db" {
		t.Fatalf("expected MIPS32 invalid shamt + trailing byte as DATA, got %+v", mInsts)
	}

	// ARM64 trailing 3 bytes emitted as db
	arm := []byte{0x1F, 0x20, 0x03, 0xD5, 0x11, 0x22, 0x33}
	aInsts := Disassemble("ARM64", arm, 0, 10)
	if len(aInsts) != 4 || aInsts[0].Mnemonic != "nop" || aInsts[3].Mnemonic != "db" {
		t.Fatalf("unexpected ARM64 trailing decode: %+v", aInsts)
	}
}
