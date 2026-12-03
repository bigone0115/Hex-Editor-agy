package yara

import (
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

func FuzzParseAndScanYARA(f *testing.F) {
	f.Add(DefaultSampleRules(), []byte("AGY\x01REV4 AES-256 https://example.local/test"))
	f.Add(`rule H { strings: $h = { 4D 5A ?? [1-4] 50 45 } $t = "test" nocase wide fullword condition: $h and $t and filesize < 1MB }`, []byte{0x4D, 0x5A, 0x90, 0x00, 0x50, 0x45, 'T', 'E', 'S', 'T'})
	f.Add(`rule Bad { strings: $a = "C:\\" condition: !$a }`, []byte(`C:\`))

	f.Fuzz(func(t *testing.T, ruleSrc string, data []byte) {
		if len(ruleSrc) > 64*1024 || len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		rules, err := ParseRules(ruleSrc)
		if err == nil && len(rules) > 0 {
			if len(rules) > 32 {
				rules = rules[:32]
			}
			_ = Scan(rules, data, 16)
		}

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("YARA ParseRules/Scan exceeded time limit: %v (rule=%d, data=%d)", elapsed, len(ruleSrc), len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("YARA ParseRules/Scan exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}
