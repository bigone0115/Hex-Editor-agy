package disasm

import (
	"strings"
	"testing"
)

func TestExtractBranchTargetAndBuildBasicBlocks(t *testing.T) {
	// x86-64:
	// 0x00: 74 02  jz 0x04
	// 0x02: 90     nop
	// 0x03: c3     ret
	// 0x04: eb fc  jmp 0x02
	code := []byte{0x74, 0x02, 0x90, 0xC3, 0xEB, 0xFC}
	insts := Disassemble("x86-64", code, 0, 16)
	if len(insts) != 4 {
		t.Fatalf("expected 4 instructions, got %d: %+v", len(insts), insts)
	}
	target, ok := ExtractBranchTarget(insts[0])
	if !ok || target != 4 {
		t.Fatalf("expected jz branch target 4, got target=%d ok=%v (ops=%q)", target, ok, insts[0].Operands)
	}

	blocks := BuildBasicBlocks(insts)
	if len(blocks) != 3 {
		t.Fatalf("expected 3 basic blocks (0x00, 0x02..0x03, 0x04), got %d: %+v", len(blocks), blocks)
	}
	if blocks[0].StartOffset != 0 || blocks[0].BranchTarget != 4 || blocks[0].Fallthrough != 2 {
		t.Fatalf("unexpected BB_00: %+v", blocks[0])
	}
	if blocks[1].StartOffset != 2 || blocks[1].InstCount != 2 || blocks[1].BranchKind != "RET" {
		t.Fatalf("unexpected BB_01: %+v", blocks[1])
	}
	if blocks[2].StartOffset != 4 || blocks[2].BranchTarget != 2 || !strings.Contains(blocks[2].EdgeSummary, "JMP→0x2") {
		t.Fatalf("unexpected BB_02: %+v", blocks[2])
	}
}
