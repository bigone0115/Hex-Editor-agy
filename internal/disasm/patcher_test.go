package disasm

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTrackB2InvertBranchAndForceJump(t *testing.T) {
	// 1. x86 short Jcc: jz +0x10 (74 10) <-> jnz +0x10 (75 10)
	inv, desc, err := InvertBranch("x86-64", []byte{0x74, 0x10})
	if err != nil || !bytes.Equal(inv, []byte{0x75, 0x10}) {
		t.Fatalf("x86 short jz invert failed: got %X (%s) err=%v", inv, desc, err)
	}
	jmp, _, err := ForceUnconditionalJump("x86-64", []byte{0x74, 0x10})
	if err != nil || !bytes.Equal(jmp, []byte{0xEB, 0x10}) {
		t.Fatalf("x86 short jz -> jmp failed: got %X err=%v", jmp, err)
	}

	// 2. x86 near Jcc: 0F 85 10 00 00 00 -> 0F 84 ... and ForceJump -> E9 11 00 00 00 90 (same target!)
	nearJnz := []byte{0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}
	invNear, _, err := InvertBranch("x86-64", nearJnz)
	if err != nil || !bytes.Equal(invNear, []byte{0x0F, 0x84, 0x10, 0x00, 0x00, 0x00}) {
		t.Fatalf("x86 near jnz invert failed: got %X err=%v", invNear, err)
	}
	jmpNear, _, err := ForceUnconditionalJump("x86-64", nearJnz)
	if err != nil || !bytes.Equal(jmpNear, []byte{0xE9, 0x11, 0x00, 0x00, 0x00, 0x90}) {
		t.Fatalf("x86 near jnz -> jmp+nop failed: got %X err=%v", jmpNear, err)
	}
	// Verify disassembly target address matches original near Jcc (0x100 + 6 + 0x10 == 0x116)
	origInst := Disassemble("x86-64", nearJnz, 0x100, 1)[0]
	newInst := Disassemble("x86-64", jmpNear, 0x100, 2)[0]
	if origInst.Operands != newInst.Operands {
		t.Fatalf("near Jcc -> JMP target drifted: orig=%q new=%q", origInst.Operands, newInst.Operands)
	}

	// 3. ARM64 b.eq -> b.ne and cbz -> cbnz and ForceJump -> b
	var armBeq [4]byte
	binary.LittleEndian.PutUint32(armBeq[:], 0x54000040) // b.eq +8
	armInv, _, err := InvertBranch("ARM64", armBeq[:])
	if err != nil || binary.LittleEndian.Uint32(armInv) != 0x54000041 {
		t.Fatalf("ARM64 b.eq invert failed: %X err=%v", armInv, err)
	}
	armJmp, _, err := ForceUnconditionalJump("ARM64", armBeq[:])
	if err != nil || binary.LittleEndian.Uint32(armJmp) != 0x14000002 {
		t.Fatalf("ARM64 b.eq -> b failed: %X err=%v", armJmp, err)
	}

	var armCbz [4]byte
	binary.LittleEndian.PutUint32(armCbz[:], 0xB4000040) // cbz x0, +8
	armCbnz, _, err := InvertBranch("ARM64", armCbz[:])
	if err != nil || binary.LittleEndian.Uint32(armCbnz) != 0xB5000040 {
		t.Fatalf("ARM64 cbz invert failed: %X err=%v", armCbnz, err)
	}

	// 4. RISC-V beq -> bne
	var rvBeq [4]byte
	binary.LittleEndian.PutUint32(rvBeq[:], 0x00050463) // beq a0, zero, +8
	rvBne, _, err := InvertBranch("RISC-V", rvBeq[:])
	if err != nil || binary.LittleEndian.Uint32(rvBne) != 0x00051463 {
		t.Fatalf("RISC-V beq invert failed: %X err=%v", rvBne, err)
	}
	rvJ, _, err := ForceUnconditionalJump("RISC-V", rvBeq[:])
	if err != nil || len(rvJ) != 4 {
		t.Fatalf("RISC-V beq -> j failed: %X err=%v", rvJ, err)
	}
	rvDec := Disassemble("RISC-V", rvJ, 0x100, 1)
	if len(rvDec) == 0 || rvDec[0].Category != "FLOW" {
		t.Fatalf("expected valid FLOW jump after RISC-V ForceJump, got %+v", rvDec)
	}
}

func TestTrackB2InlineAssemblerAndSlotPadding(t *testing.T) {
	// 1. x86-64 compound patch with exact NOP slot padding
	code, _, err := AssemblePatch("x86-64", "xor eax, eax; ret", 0x200, 5)
	if err != nil {
		t.Fatalf("AssemblePatch x86-64 failed: %v", err)
	}
	if !bytes.Equal(code, []byte{0x31, 0xC0, 0xC3, 0x90, 0x90}) {
		t.Fatalf("unexpected x86-64 assembled bytes: %X", code)
	}

	// Slot overflow must be strictly rejected
	if _, _, err := AssemblePatch("x86-64", "mov eax, 1; ret", 0x200, 4); err == nil {
		t.Fatal("expected error when assembled bytes (6B) exceed instruction slot (4B)")
	}

	// 2. x86-64 mov eax, 1; ret (without slot limit -> 6 bytes) and round-trip decode
	ret1, _, err := AssemblePatch("x86-64", "mov eax, 1; ret", 0x200, 0)
	if err != nil || !bytes.Equal(ret1, []byte{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3}) {
		t.Fatalf("unexpected mov eax, 1; ret bytes: %X err=%v", ret1, err)
	}
	dec := Disassemble("x86-64", ret1, 0x200, 2)
	if len(dec) != 2 || dec[0].Mnemonic != "mov" || dec[1].Mnemonic != "ret" {
		t.Fatalf("round-trip decode mismatch: %+v", dec)
	}

	// 3. ARM64 mov x0, #1; ret (8 bytes)
	armCode, _, err := AssemblePatch("ARM64", "mov x0, #1; ret", 0x400, 8)
	if err != nil || len(armCode) != 8 {
		t.Fatalf("ARM64 assemble failed: %X err=%v", armCode, err)
	}
	armDec := Disassemble("ARM64", armCode, 0x400, 2)
	if len(armDec) != 2 || armDec[1].Mnemonic != "ret" {
		t.Fatalf("ARM64 round-trip decode mismatch: %+v", armDec)
	}

	// 4. RISC-V li a0, 1; ret (8 bytes)
	rvCode, _, err := AssemblePatch("RISC-V", "li a0, 1; ret", 0x400, 8)
	if err != nil || len(rvCode) != 8 {
		t.Fatalf("RISC-V assemble failed: %X err=%v", rvCode, err)
	}
}
