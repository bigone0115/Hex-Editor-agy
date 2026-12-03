package carve

import (
	"bytes"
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

func FuzzCarve(f *testing.F) {
	f.Add(append(makeTestPNG(), makeTestJPEG()...))
	f.Add(makeTestGzip(makeTestZIP(map[string][]byte{"a.bin": makeTestBMP()})))
	f.Add(makeTestSquashFS())
	f.Add([]byte("7z\xBC\xAF\x27\x1CRar!\x1A\x07\x00\xFD7zXZ\x00"))

	opts := DefaultOptions()
	opts.MaxDepth = 3
	opts.MaxDecompBytes = 2 * 1024 * 1024
	opts.MaxTotalBytes = 8 * 1024 * 1024
	opts.MaxCompRatio = 50

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		rep := Scan(bytes.NewReader(data), int64(len(data)), opts)
		if len(rep.Results) > 0 {
			_, _ = ExtractItem(bytes.NewReader(data), int64(len(data)), rep.Results[0], opts)
		}

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("carve.Scan exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("carve.Scan exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}
