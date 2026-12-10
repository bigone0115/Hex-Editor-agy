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

func TestPhase4DisasmFixesX86ARM64MIPSRISCV(t *testing.T) {
	// 1. x86-64: 0x66 16-bit immediate length (66 B8 34 12 C3 -> mov ax, 0x1234; ret — no desync!)
	x16 := []byte{0x66, 0xB8, 0x34, 0x12, 0xC3}
	insts := Disassemble("x86-64", x16, 0x1000, 10)
	if len(insts) != 2 || insts[0].Mnemonic != "mov" || insts[0].Operands != "ax, 0x1234" || insts[1].Mnemonic != "ret" {
		t.Fatalf("0x66 16-bit desync: %+v", insts)
	}

	// 2. x86-64: SIB r12 index (4A 8B 04 20 -> mov rax, qword ptr [rax+r12])
	sibR12 := []byte{0x4A, 0x8B, 0x04, 0x20}
	insts = Disassemble("x86-64", sibR12, 0x1000, 10)
	if len(insts) != 1 || !strings.Contains(insts[0].Operands, "rax+r12") {
		t.Fatalf("SIB r12 index missing: %+v", insts)
	}

	// 3. x86-64: pickReg8 (!hasRex -> ah, hasRex -> spl)
	reg8Code := []byte{0xB4, 0x55, 0x40, 0xB4, 0x66}
	insts = Disassemble("x86-64", reg8Code, 0x1000, 10)
	if len(insts) != 2 || insts[0].Operands != "ah, 0x55" || insts[1].Operands != "spl, 0x66" {
		t.Fatalf("reg8 ah/spl mismatch: %+v", insts)
	}

	// 4. x86-64: truncated movabs (48 B8 + only 4 bytes) must NOT decode as 32-bit mov
	truncMovabs := []byte{0x48, 0xB8, 0x11, 0x22, 0x33, 0x44}
	insts = Disassemble("x86-64", truncMovabs, 0x1000, 10)
	if insts[0].Mnemonic != "db" {
		t.Fatalf("truncated movabs should fall back to db, got %+v", insts[0])
	}

	// 5. x86-64: SSE mod==3 (66 0F EF C0 -> pxor xmm0, xmm0), 66 0F 28 C1 -> movapd xmm0, xmm1
	//    FF D0 -> call rax, 0F 94 C0 -> setz al, 0F B6 03 -> movzx eax, byte ptr [rbx], 48 90 -> nop, F2 AE -> repne scasb, 8D C0 -> LEA mod==3 invalid
	misc := []byte{
		0x66, 0x0F, 0xEF, 0xC0, // pxor xmm0, xmm0
		0x66, 0x0F, 0x28, 0xC1, // movapd xmm0, xmm1
		0xFF, 0xD0, // call rax
		0x0F, 0x94, 0xC0, // setz al
		0x0F, 0xB6, 0x03, // movzx eax, byte ptr [rbx]
		0x48, 0x90, // nop
		0xF2, 0xAE, // repne scasb
	}
	insts = Disassemble("x86-64", misc, 0x1000, 20)
	if len(insts) != 7 {
		t.Fatalf("expected 7 misc x86-64 insts, got %d: %+v", len(insts), insts)
	}
	if insts[0].Mnemonic != "pxor" || insts[0].Operands != "xmm0, xmm0" {
		t.Errorf("pxor reg-reg wrong: %+v", insts[0])
	}
	if insts[1].Mnemonic != "movapd" || insts[1].Operands != "xmm0, xmm1" {
		t.Errorf("movapd wrong: %+v", insts[1])
	}
	if insts[2].Mnemonic != "call" || insts[2].Operands != "rax" {
		t.Errorf("FF /2 should be 64-bit call rax: %+v", insts[2])
	}
	if insts[3].Mnemonic != "setz" || insts[3].Operands != "al" {
		t.Errorf("setz should be 8-bit al: %+v", insts[3])
	}
	if insts[4].Mnemonic != "movzx" || insts[4].Operands != "eax, byte ptr [rbx]" {
		t.Errorf("movzx should use byte ptr: %+v", insts[4])
	}
	if insts[5].Mnemonic != "nop" || insts[5].Length != 2 {
		t.Errorf("48 90 should be 2-byte nop: %+v", insts[5])
	}
	if insts[6].Mnemonic != "repne scasb" {
		t.Errorf("F2 AE should be repne scasb: %+v", insts[6])
	}

	// LEA mod==3 (#UD)
	leaBad := Disassemble("x86-64", []byte{0x8D, 0xC0}, 0x1000, 4)
	if leaBad[0].Mnemonic != "db" {
		t.Errorf("LEA mod==3 should be db, got %+v", leaBad[0])
	}

	// 6. VEX: vaddss (C5 F2 58 C2 -> vaddss xmm0, xmm1, xmm2) & 32-bit VEX vvvv>=8 rejected
	vexScalar := Disassemble("x86-64", []byte{0xC5, 0xF2, 0x58, 0xC2}, 0x1000, 4)
	if len(vexScalar) != 1 || vexScalar[0].Mnemonic != "vaddss" || vexScalar[0].Operands != "xmm0, xmm1, xmm2" {
		t.Errorf("vaddss mismatch: %+v", vexScalar)
	}
	vex32Bad := Disassemble("x86-32", []byte{0xC5, 0xB8, 0x58, 0xC0}, 0x1000, 4) // ~vvvv = 0b0111 -> vvvv=8
	if vex32Bad[0].Mnemonic != "db" {
		t.Errorf("32-bit VEX vvvv>=8 should be rejected, got %+v", vex32Bad[0])
	}

	// 7. ARM64: MOV x0, x1 (0xAA0103E0), LDRSW x0, [x1, #4] (0xB9800420), STP x29, x30, [sp, #-16]! (0xA9BF7BFD), ADD w0, wsp, #1, lsl #12 (0x114007E0)
	armCode := []byte{
		0xE0, 0x03, 0x01, 0xAA, // mov x0, x1 (ORR x0, xzr, x1)
		0x20, 0x04, 0x80, 0xB9, // ldrsw x0, [x1, #0x4]
		0xFD, 0x7B, 0xBF, 0xA9, // stp x29, x30, [sp, #-16]!
		0xE0, 0x07, 0x40, 0x11, // add w0, wsp, #0x1, lsl #12
		0x00, 0x00, 0x40, 0x3D, // SIMD LDR (V=1) must NOT match integer LDR
	}
	armInsts := Disassemble("ARM64", armCode, 0x1000, 10)
	if len(armInsts) != 5 {
		t.Fatalf("expected 5 ARM64 insts, got %d", len(armInsts))
	}
	if armInsts[0].Mnemonic != "mov" || armInsts[0].Operands != "x0, x1" {
		t.Errorf("ARM64 mov wrong: %+v", armInsts[0])
	}
	if armInsts[1].Mnemonic != "ldrsw" || armInsts[1].Operands != "x0, [x1, #0x4]" {
		t.Errorf("ARM64 ldrsw wrong: %+v", armInsts[1])
	}
	if armInsts[2].Mnemonic != "stp" || armInsts[2].Operands != "x29, x30, [sp, #-16]!" {
		t.Errorf("ARM64 stp pre-index wrong: %+v", armInsts[2])
	}
	if armInsts[3].Mnemonic != "add" || armInsts[3].Operands != "w0, wsp, #0x1, lsl #12" {
		t.Errorf("ARM64 add wsp lsl #12 wrong: %+v", armInsts[3])
	}
	if armInsts[4].Mnemonic != "ldr" || armInsts[4].Operands != "b0, [x0]" {
		t.Errorf("ARM64 SIMD V=1 load should decode as SIMD b0 (not GP x0/w0): %+v", armInsts[4])
	}

	// 8. Negative branch target must never print "0x-"
	negBr := Disassemble("x86-64", []byte{0xEB, 0xF0}, 0x0, 2)
	if strings.Contains(negBr[0].Operands, "-") {
		t.Errorf("negative branch target formatted with minus sign: %q", negBr[0].Operands)
	}

	// 9. MIPS32: J delay-slot segment (addr=0x0FFFFFFC -> delay slot in 0x10000000!) & LUI rs!=0 rejected
	mipsJ := []byte{
		0x01, 0x00, 0x00, 0x08, // j target=0x00000004 in delay-slot segment
		0x01, 0x00, 0x21, 0x3C, // op=0x0F, rs=1 (invalid LUI)
	}
	mInsts := Disassemble("MIPS32", mipsJ, 0x0FFFFFFC, 4)
	if mInsts[0].Mnemonic != "j" || mInsts[0].Operands != "0x10000004" {
		t.Errorf("MIPS32 J delay-slot segment wrong: %+v", mInsts[0])
	}
	if mInsts[1].Category != "DATA" {
		t.Errorf("MIPS32 LUI with rs!=0 should be DATA: %+v", mInsts[1])
	}

	// 10. RV32 must reject RV64-only LD instruction (opcode=0x03, funct3=3)
	rvLD := []byte{0x03, 0x35, 0x01, 0x00} // ld a0, 0(sp)
	rv32 := Disassemble("RV32", rvLD, 0, 2)
	rv64 := Disassemble("RV64", rvLD, 0, 2)
	if rv32[0].Category != "DATA" || rv64[0].Mnemonic != "ld" {
		t.Errorf("RV32/RV64 LD distinction failed: rv32=%+v rv64=%+v", rv32[0], rv64[0])
	}
}

func TestTrackA4DisasmCoverageAndLabels(t *testing.T) {
	// 1. x86-64 SSE4/BMI/AES-NI/MOVBE/multi-byte NOP
	x64 := []byte{
		0x0F, 0x1F, 0x44, 0x00, 0x00, // nop dword ptr [rax+rax+0x0]
		0xF3, 0x0F, 0xB8, 0xC1, // popcnt eax, ecx
		0xF3, 0x0F, 0xBC, 0xC1, // tzcnt eax, ecx
		0xF3, 0x0F, 0xBD, 0xC1, // lzcnt eax, ecx
		0xF2, 0x0F, 0x38, 0xF1, 0xC1, // crc32 eax, ecx
		0x0F, 0x38, 0xF0, 0x00, // movbe eax, dword ptr [rax]
		0x66, 0x0F, 0x38, 0x00, 0xC1, // pshufb xmm0, xmm1
		0x66, 0x0F, 0x38, 0xDC, 0xC1, // aesenc xmm0, xmm1
	}
	insts := Disassemble("x86-64", x64, 0x1000, 16)
	wantMn := []string{"nop", "popcnt", "tzcnt", "lzcnt", "crc32", "movbe", "pshufb", "aesenc"}
	if len(insts) != len(wantMn) {
		t.Fatalf("expected %d x86-64 insts, got %d: %+v", len(wantMn), len(insts), insts)
	}
	for i, w := range wantMn {
		if insts[i].Mnemonic != w {
			t.Errorf("inst[%d] got %q (%s), want %q", i, insts[i].Mnemonic, insts[i].Operands, w)
		}
	}

	// 2. ARM64 FP/SIMD: ldr q0, [x1, #0x10]; fadd d0, d1, d2; fmov s0, s1; eor v0.16b, v1.16b, v2.16b; movi v0.16b, #0x00
	armSIMD := []byte{
		0x20, 0x04, 0xC0, 0x3D, // ldr q0, [x1, #0x10] (size=0, V=1, opc=3, imm12=1 -> 1<<4 = 0x10)
		0x20, 0x28, 0x62, 0x1E, // fadd d0, d1, d2
		0x20, 0x40, 0x20, 0x1E, // fmov s0, s1
		0x20, 0x1C, 0x22, 0x6E, // eor v0.16b, v1.16b, v2.16b
		0x00, 0xE4, 0x00, 0x4F, // movi v0.16b, #0x00
	}
	aInsts := Disassemble("ARM64", armSIMD, 0x2000, 8)
	if len(aInsts) != 5 {
		t.Fatalf("expected 5 ARM64 FP/SIMD insts, got %d", len(aInsts))
	}
	if aInsts[0].Mnemonic != "ldr" || aInsts[0].Operands != "q0, [x1, #0x10]" {
		t.Errorf("ARM64 ldr q0 mismatch: %+v", aInsts[0])
	}
	if aInsts[1].Mnemonic != "fadd" || aInsts[1].Operands != "d0, d1, d2" {
		t.Errorf("ARM64 fadd mismatch: %+v", aInsts[1])
	}
	if aInsts[2].Mnemonic != "fmov" || aInsts[2].Operands != "s0, s1" {
		t.Errorf("ARM64 fmov mismatch: %+v", aInsts[2])
	}
	if aInsts[3].Mnemonic != "eor" || aInsts[3].Operands != "v0.16b, v1.16b, v2.16b" {
		t.Errorf("ARM64 NEON eor mismatch: %+v", aInsts[3])
	}
	if aInsts[4].Mnemonic != "movi" || aInsts[4].Operands != "v0.16b, #0x00" {
		t.Errorf("ARM64 NEON movi mismatch: %+v", aInsts[4])
	}

	// 3. Branch target internal label annotation + operand syntax tokenizer
	brCode := []byte{
		0xEB, 0x01, // jmp 0x1003
		0x90, // nop
		0xC3, // ret (target!)
	}
	brInsts := Disassemble("x86-64", brCode, 0x1000, 8)
	if !strings.Contains(brInsts[0].Comment, "-> loc_1003") {
		t.Errorf("expected branch target label in jmp comment, got %q", brInsts[0].Comment)
	}
	if !strings.Contains(brInsts[2].Comment, "[loc_1003:]") {
		t.Errorf("expected target label marker on ret instruction, got %q", brInsts[2].Comment)
	}

	toks := TokenizeOperands("rax, dword ptr [rbx+0x10], 0x20", false)
	gotKinds := map[OperandTokenKind]bool{}
	for _, tk := range toks {
		gotKinds[tk.Kind] = true
	}
	if !gotKinds[TokReg] || !gotKinds[TokMem] || !gotKinds[TokImm] {
		t.Errorf("TokenizeOperands missing expected token kinds: %+v", toks)
	}
}

func TestTrackD6RealCompilerX86Coverage(t *testing.T) {
	// Realistic Windows PE64 / Go / MSVC x86-64 compiled instruction sequence:
	code := []byte{
		0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, // mov rax, qword ptr gs:[0x30] (Win64 TEB!)
		0x48, 0x63, 0xD1, // movsxd rdx, ecx
		0x88, 0x44, 0x24, 0x10, // mov byte ptr [rsp+0x10], al
		0x8A, 0x44, 0x24, 0x10, // mov al, byte ptr [rsp+0x10]
		0x3C, 0x41, // cmp al, 0x41
		0x80, 0x7C, 0x24, 0x10, 0x00, // cmp byte ptr [rsp+0x10], 0x00
		0xF0, 0x48, 0x0F, 0xB1, 0x0B, // lock cmpxchg qword ptr [rbx], rcx
		0x48, 0x98, // cdqe
		0xF3, 0x48, 0xA5, // rep movsq
		0x0F, 0x57, 0xC0, // xorps xmm0, xmm0
		0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0, xmm1
		0x66, 0x48, 0x0F, 0x6E, 0xC0, // movq xmm0, rax
	}
	insts := Disassemble("x86-64", code, 0x140001000, 32)
	want := []struct {
		mn   string
		sub  string
	}{
		{"mov", "gs:"},
		{"movsxd", "rdx, ecx"},
		{"mov", "al"},
		{"mov", "al,"},
		{"cmp", "al, 0x41"},
		{"cmp", "0x00"},
		{"lock cmpxchg", "rcx"},
		{"cdqe", ""},
		{"rep movsq", ""},
		{"xorps", "xmm0, xmm0"},
		{"addsd", "xmm0, xmm1"},
		{"movq", "xmm0, rax"},
	}
	if len(insts) != len(want) {
		t.Fatalf("expected %d decoded instructions (zero DATA fallback), got %d: %+v", len(want), len(insts), insts)
	}
	for i, w := range want {
		if insts[i].Category == "DATA" || insts[i].Mnemonic != w.mn || (w.sub != "" && !strings.Contains(insts[i].Operands, w.sub)) {
			t.Errorf("inst[%d] got %s %s (%s), want %s *%s*", i, insts[i].Mnemonic, insts[i].Operands, insts[i].Category, w.mn, w.sub)
		}
	}
}
