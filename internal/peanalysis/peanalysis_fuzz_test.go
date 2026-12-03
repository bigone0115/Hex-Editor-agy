package peanalysis

import (
	"bytes"
	"path/filepath"
	"runtime/metrics"
	"testing"
	"time"
)

const (
	fuzzMaxInputBytes = 1 << 20
	fuzzMaxDuration   = time.Second
	fuzzMaxAllocBytes = 64 * 1024 * 1024
)

func readHeapAllocs() uint64 {
	var s [1]metrics.Sample
	s[0].Name = "/gc/heap/allocs:bytes"
	metrics.Read(s[:])
	if s[0].Value.Kind() == metrics.KindUint64 {
		return s[0].Value.Uint64()
	}
	return 0
}

func FuzzAnalyzePE(f *testing.F) {
	rules, err := LoadRules(filepath.Join("..", "..", "configs", "pe_capabilities.json"))
	if err != nil {
		f.Fatalf("LoadRules failed: %v", err)
	}
	f.Add(buildSyntheticSuspiciousPE())
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		rep, aerr := Analyze(bytes.NewReader(data), int64(len(data)), rules)
		if aerr == nil && rep != nil {
			_, _ = rep.ToJSON()
		}

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("peanalysis.Analyze exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("peanalysis.Analyze exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}
