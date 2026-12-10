package crypto

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxPipelineSteps bounds multi-stage transform chains to prevent pathological work.
	MaxPipelineSteps = 8
)

// PipelineStep describes one stage in a chained decryption/decoding/encoding pipeline.
type PipelineStep struct {
	Alg     Algorithm
	Decrypt bool
	KeyRaw  string
	IVRaw   string
}

// Label returns a concise human-readable badge for one pipeline stage.
func (s PipelineStep) Label() string {
	dir := "Dec"
	if !s.Decrypt {
		dir = "Enc"
	}
	if s.Alg == AlgXOR || s.Alg == AlgRC4 || strings.HasPrefix(string(s.Alg), "AES") || s.Alg == AlgChaCha20 {
		k := strings.TrimSpace(s.KeyRaw)
		if len(k) > 10 {
			k = k[:10] + "…"
		}
		if k != "" {
			return fmt.Sprintf("%s(%s,%s)", s.Alg, dir, k)
		}
	}
	return fmt.Sprintf("%s(%s)", s.Alg, dir)
}

// PipelineStageTrace records input/output byte sizes for one executed pipeline stage.
type PipelineStageTrace struct {
	StepIndex int
	Label     string
	InBytes   int
	OutBytes  int
}

// ExecutePipeline runs steps sequentially, piping each stage's output into the next stage's input.
// Intermediate outputs are bounded by MaxDecompressBytes (32 MiB).
func ExecutePipeline(input []byte, steps []PipelineStep) ([]byte, []PipelineStageTrace, error) {
	if len(input) == 0 {
		return nil, nil, errors.New("파이프라인 입력 데이터가 비어 있습니다")
	}
	if len(steps) == 0 {
		return nil, nil, errors.New("실행할 파이프라인 단계가 없습니다")
	}
	if len(steps) > MaxPipelineSteps {
		return nil, nil, fmt.Errorf("파이프라인 단계 수(%d)가 최대 허용치(%d)를 초과했습니다", len(steps), MaxPipelineSteps)
	}

	cur := input
	traces := make([]PipelineStageTrace, 0, len(steps))
	for i, step := range steps {
		keyBytes, err := ParseKeyOrIV(step.KeyRaw)
		if err != nil {
			return nil, traces, fmt.Errorf("단계 %d (%s) Key 파싱 오류: %w", i+1, step.Alg, err)
		}
		ivBytes, err := ParseKeyOrIV(step.IVRaw)
		if err != nil {
			return nil, traces, fmt.Errorf("단계 %d (%s) IV 파싱 오류: %w", i+1, step.Alg, err)
		}
		out, err := Transform(step.Alg, step.Decrypt, cur, keyBytes, ivBytes)
		if err != nil {
			return nil, traces, fmt.Errorf("단계 %d (%s) 실행 실패: %w", i+1, step.Alg, err)
		}
		if len(out) > MaxDecompressBytes {
			return nil, traces, fmt.Errorf("단계 %d (%s) 출력 크기(%d B)가 안전 상한(%d MiB)을 초과했습니다",
				i+1, step.Alg, len(out), MaxDecompressBytes/(1024*1024))
		}
		traces = append(traces, PipelineStageTrace{
			StepIndex: i,
			Label:     step.Label(),
			InBytes:   len(cur),
			OutBytes:  len(out),
		})
		cur = out
	}
	return cur, traces, nil
}

// FormatPipelineChain formats a slice of PipelineSteps as "Step1 → Step2 → Step3".
func FormatPipelineChain(steps []PipelineStep) string {
	if len(steps) == 0 {
		return ""
	}
	parts := make([]string, len(steps))
	for i, s := range steps {
		parts[i] = s.Label()
	}
	return strings.Join(parts, " -> ")
}
