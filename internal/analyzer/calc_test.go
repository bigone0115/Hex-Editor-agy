package analyzer

import "testing"

func TestEvalExpressionOperatorsAndVariables(t *testing.T) {
	vars := BuildCalcContextVars(0x100, 16, 4096, []byte{0x78, 0x56, 0x34, 0x12, 0x01, 0x02, 0x03, 0x04})

	cases := []struct {
		expr string
		want uint64
	}{
		{"0x401000 + 0x240 * 4", 0x401900},
		{"(0x1A2B >> 3) & 0xFF", 0x45},
		{"cur + sel * 2", 0x120},
		{"u32 & 0xFFFF", 0x5678},
		{"u32be >> 24", 0x78},
		{"0b1010_0101 | 0x0F", 0xAF},
		{"(1 << 16) - 1", 0xFFFF},
		{"~0 & 0xFF", 0xFF},
		{"size / 16 % 100", 56},
	}

	for _, tc := range cases {
		res, err := EvalExpression(tc.expr, vars)
		if err != nil {
			t.Fatalf("EvalExpression(%q) error: %v", tc.expr, err)
		}
		if res.Value != tc.want {
			t.Fatalf("EvalExpression(%q) = 0x%X, want 0x%X", tc.expr, res.Value, tc.want)
		}
	}

	if _, err := EvalExpression("10 / 0", vars); err == nil {
		t.Fatalf("expected division by zero error")
	}
	if _, err := EvalExpression("(1 + 2", vars); err == nil {
		t.Fatalf("expected missing paren error")
	}
	if _, err := EvalExpression("unknown_var + 1", vars); err == nil {
		t.Fatalf("expected unknown variable error")
	}
}
