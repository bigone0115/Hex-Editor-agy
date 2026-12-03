package disasm

import (
	"strings"
	"testing"
)

func TestDisassembleX86_64Extended(t *testing.T) {
	// endbr64 (F3 0F 1E FA), movzx eax, byte ptr [rbx] (0F B6 03), cpuid (0F A2), ret (C3)
	code := []byte{
		0xF3, 0x0F, 0x1E, 0xFA,
		0x0F, 0xB6, 0x03,
		0x0F, 0xA2,
		0xC3,
	}
	insts := Disassemble("x86-64", code, 0x1000, 16)
	if len(insts) < 4 {
		t.Fatalf("expected at least 4 instructions, got %d", len(insts))
	}
	if insts[0].Mnemonic != "endbr64" || insts[0].Length != 4 {
		t.Errorf("inst[0]: got %s (len %d), want endbr64 (len 4)", insts[0].Mnemonic, insts[0].Length)
	}
	if insts[1].Mnemonic != "movzx" {
		t.Errorf("inst[1]: got %s, want movzx", insts[1].Mnemonic)
	}
	if insts[2].Mnemonic != "cpuid" {
		t.Errorf("inst[2]: got %s, want cpuid", insts[2].Mnemonic)
	}
	if insts[3].Mnemonic != "ret" {
		t.Errorf("inst[3]: got %s, want ret", insts[3].Mnemonic)
	}
}

func TestDisassembleX86_32(t *testing.T) {
	// push ebp (55), mov ebp, esp (89 E5), ret (C3)
	code := []byte{0x55, 0x89, 0xE5, 0xC3}
	insts := Disassemble("x86-32", code, 0x4000, 10)
	if len(insts) != 3 {
		t.Fatalf("expected 3 x86-32 instructions, got %d", len(insts))
	}
	if insts[0].Mnemonic != "push" || insts[0].Operands != "ebp" {
		t.Errorf("inst[0]: got %s %s, want push ebp", insts[0].Mnemonic, insts[0].Operands)
	}
	if insts[1].Mnemonic != "mov" || insts[1].Operands != "ebp, esp" {
		t.Errorf("inst[1]: got %s %s, want mov ebp, esp", insts[1].Mnemonic, insts[1].Operands)
	}
}

func TestDisassembleARM64(t *testing.T) {
	// AArch64 little-endian:
	// 0xD503201F -> nop
	// 0xD65F03C0 -> ret
	// 0x94000004 -> bl +0x10
	code := []byte{
		0x1F, 0x20, 0x03, 0xD5,
		0xC0, 0x03, 0x5F, 0xD6,
		0x04, 0x00, 0x00, 0x94,
	}
	insts := Disassemble("ARM64", code, 0x8000, 10)
	if len(insts) != 3 {
		t.Fatalf("expected 3 ARM64 instructions, got %d", len(insts))
	}
	if insts[0].Mnemonic != "nop" {
		t.Errorf("inst[0]: got %s, want nop", insts[0].Mnemonic)
	}
	if insts[1].Mnemonic != "ret" {
		t.Errorf("inst[1]: got %s, want ret", insts[1].Mnemonic)
	}
	if insts[2].Mnemonic != "bl" {
		t.Errorf("inst[2]: got %s, want bl", insts[2].Mnemonic)
	}
}

func TestDisassembleAVX_RISCV_MIPS32(t *testing.T) {
	// AVX: vzeroupper (C5 F8 77), vpxor ymm0, ymm0, ymm0 (C5 FD EF C0)
	avx := []byte{0xC5, 0xF8, 0x77, 0xC5, 0xFD, 0xEF, 0xC0}
	avxInsts := Disassemble("x86-64", avx, 0x2000, 10)
	if len(avxInsts) != 2 || avxInsts[0].Mnemonic != "vzeroupper" || avxInsts[1].Mnemonic != "vpxor" {
		t.Fatalf("unexpected AVX decode: %+v", avxInsts)
	}

	// RISC-V: nop (00000013), addi a0, zero, 42 (02A00513), ret (00008067)
	rv := []byte{
		0x13, 0x00, 0x00, 0x00,
		0x13, 0x05, 0xA0, 0x02,
		0x67, 0x80, 0x00, 0x00,
	}
	rvInsts := Disassemble("RISC-V", rv, 0x10000, 10)
	if len(rvInsts) != 3 || rvInsts[0].Mnemonic != "nop" || rvInsts[1].Mnemonic != "addi" || rvInsts[2].Mnemonic != "ret" {
		t.Fatalf("unexpected RISC-V decode: %+v", rvInsts)
	}

	// MIPS32: nop (00000000), jr $ra (03E00008), syscall (0000000C)
	mips := []byte{
		0x00, 0x00, 0x00, 0x00,
		0x08, 0x00, 0xE0, 0x03,
		0x0C, 0x00, 0x00, 0x00,
	}
	mipsInsts := Disassemble("MIPS32", mips, 0x20000, 10)
	if len(mipsInsts) != 3 || mipsInsts[0].Mnemonic != "nop" || mipsInsts[1].Mnemonic != "jr" || mipsInsts[2].Mnemonic != "syscall" {
		t.Fatalf("unexpected MIPS32 decode: %+v", mipsInsts)
	}
}

func TestDisasmEdgeCasesModRMStoreAndRISCVData(t *testing.T) {
	// 1. int8(-128) disp8 and int32(-2147483648) disp32 must not format with double minus ("--")
	code := []byte{
		0x8B, 0x45, 0x80, // mov eax, dword ptr [rbp-0x80]
		0x8B, 0x85, 0x00, 0x00, 0x00, 0x80, // mov eax, dword ptr [rbp-0x80000000]
		0xC5, 0xFE, 0x7F, 0x00, // vmovdqu dword ptr [rax], ymm0 (store!)
	}
	insts := Disassemble("x86-64", code, 0x1000, 10)
	if len(insts) != 3 {
		t.Fatalf("expected 3 instructions, got %d: %+v", len(insts), insts)
	}
	if strings.Contains(insts[0].Operands, "--") || !strings.Contains(insts[0].Operands, "[rbp-0x80]") {
		t.Errorf("disp8 -128 misformatted: %q", insts[0].Operands)
	}
	if strings.Contains(insts[1].Operands, "--") || !strings.Contains(insts[1].Operands, "[rbp-0x80000000]") {
		t.Errorf("disp32 MinInt32 misformatted: %q", insts[1].Operands)
	}
	if insts[2].Mnemonic != "vmovdqu" || !strings.HasPrefix(insts[2].Operands, "dword ptr [rax], ymm0") {
		t.Errorf("vmovdqu store operand order wrong: %s %s", insts[2].Mnemonic, insts[2].Operands)
	}

	// 2. Invalid RISC-V funct3 (branch funct3=2, load funct3=7, store funct3=4) must decode as DATA
	invalidRV := []byte{
		0x63, 0x20, 0x00, 0x00, // opcode 0x63, funct3=2 (reserved)
		0x03, 0x70, 0x00, 0x00, // opcode 0x03, funct3=7 (reserved)
		0x23, 0x40, 0x00, 0x00, // opcode 0x23, funct3=4 (reserved)
	}
	rvInsts := Disassemble("RISC-V", invalidRV, 0, 10)
	for i, inst := range rvInsts {
		if inst.Category != "DATA" || inst.Mnemonic != ".word" {
			t.Errorf("invalid RV[%d] should be DATA/.word, got %s/%s", i, inst.Category, inst.Mnemonic)
		}
	}
}
