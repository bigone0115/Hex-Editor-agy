package disasm

import (
	"fmt"
	"sort"
	"strings"
)

// BasicBlock represents a lightweight static control-flow graph (CFG) node extracted
// from a decoded instruction window.
type BasicBlock struct {
	ID           int
	Label        string
	StartOffset  int
	EndOffset    int
	InstCount    int
	Terminator   string
	BranchKind   string // "COND", "JMP", "CALL", "RET", "FALL"
	BranchTarget int    // -1 if none
	Fallthrough  int    // -1 if none
	EdgeSummary  string
}

// ExtractBranchTarget returns the destination offset encoded in a FLOW instruction's operands.
func ExtractBranchTarget(inst Instruction) (int, bool) {
	if inst.Category != "FLOW" {
		return 0, false
	}
	return extractBranchTargetOffset(inst.Operands)
}

// ClassifyBranchKind categorizes a FLOW instruction across x86-64/32, ARM64, RISC-V, and MIPS32.
func ClassifyBranchKind(inst Instruction) string {
	if inst.Category != "FLOW" {
		return ""
	}
	mn := strings.ToLower(strings.TrimSpace(inst.Mnemonic))
	switch {
	case mn == "ret" || mn == "retq" || mn == "retn" || mn == "iret" || mn == "iretq" || mn == "eret" || mn == "jr" || mn == "jalr":
		if mn == "jalr" && !strings.Contains(strings.ToLower(inst.Operands), "zero") && !strings.Contains(strings.ToLower(inst.Operands), "ra") {
			return "CALL"
		}
		return "RET"
	case mn == "call" || mn == "bl" || mn == "blr" || mn == "jal" || mn == "bal":
		return "CALL"
	case mn == "jmp" || mn == "b" || mn == "br" || mn == "j":
		return "JMP"
	default:
		return "COND"
	}
}

// BuildBasicBlocks partitions a linear instruction stream into lightweight CFG basic blocks
// with branch and fallthrough edges suitable for quick reverse-engineering navigation.
func BuildBasicBlocks(insts []Instruction) []BasicBlock {
	if len(insts) == 0 {
		return nil
	}
	idxByOff := make(map[int]int, len(insts))
	for i, inst := range insts {
		idxByOff[inst.Offset] = i
	}

	leaders := map[int]bool{0: true}
	for i, inst := range insts {
		if inst.Category != "FLOW" {
			continue
		}
		kind := ClassifyBranchKind(inst)
		if target, ok := ExtractBranchTarget(inst); ok {
			if dstIdx, exists := idxByOff[target]; exists {
				leaders[dstIdx] = true
			}
		}
		if (kind == "COND" || kind == "JMP" || kind == "RET") && i+1 < len(insts) {
			leaders[i+1] = true
		}
	}

	leaderIdxs := make([]int, 0, len(leaders))
	for idx := range leaders {
		leaderIdxs = append(leaderIdxs, idx)
	}
	sort.Ints(leaderIdxs)

	blocks := make([]BasicBlock, 0, len(leaderIdxs))
	for bi, startIdx := range leaderIdxs {
		endIdx := len(insts) - 1
		if bi+1 < len(leaderIdxs) {
			endIdx = leaderIdxs[bi+1] - 1
		}
		if endIdx < startIdx {
			continue
		}
		first := insts[startIdx]
		last := insts[endIdx]
		kind := ClassifyBranchKind(last)
		if kind == "" {
			kind = "FALL"
		}
		branchTarget := -1
		if t, ok := ExtractBranchTarget(last); ok {
			branchTarget = t
		}
		fallthroughOff := -1
		if endIdx+1 < len(insts) && kind != "JMP" && kind != "RET" {
			fallthroughOff = insts[endIdx+1].Offset
		}

		var edges []string
		if branchTarget >= 0 {
			switch kind {
			case "CALL":
				edges = append(edges, fmt.Sprintf("CALL→0x%X", branchTarget))
			case "JMP":
				edges = append(edges, fmt.Sprintf("JMP→0x%X", branchTarget))
			default:
				edges = append(edges, fmt.Sprintf("BRANCH→0x%X", branchTarget))
			}
		} else if kind == "RET" {
			edges = append(edges, "RETURN")
		}
		if fallthroughOff >= 0 {
			edges = append(edges, fmt.Sprintf("FALL→0x%X", fallthroughOff))
		}
		edgeSummary := strings.Join(edges, "  |  ")
		if edgeSummary == "" {
			edgeSummary = "END"
		}

		term := strings.TrimSpace(last.Mnemonic + " " + last.Operands)
		blocks = append(blocks, BasicBlock{
			ID:           bi,
			Label:        fmt.Sprintf("BB_%02d", bi),
			StartOffset:  first.Offset,
			EndOffset:    last.Offset + max(1, last.Length) - 1,
			InstCount:    endIdx - startIdx + 1,
			Terminator:   term,
			BranchKind:   kind,
			BranchTarget: branchTarget,
			Fallthrough:  fallthroughOff,
			EdgeSummary:  edgeSummary,
		})
	}
	return blocks
}
