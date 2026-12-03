package patch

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

func FuzzApplyIPS(f *testing.F) {
	orig := []byte("0123456789ABCDEF")
	target := []byte("0123WWWW89ABCDEF")
	ipsPatch, _ := CreateIPS(orig, target)
	f.Add(orig, ipsPatch)
	f.Add(orig, []byte("PATCH\x00\x00\x00\x00\x00\x00\x10\x90EOF"))
	f.Add(orig, []byte("PATCHEOF\x00\x00\x04"))

	f.Fuzz(func(t *testing.T, origData, patchData []byte) {
		if len(origData) > fuzzMaxInputBytes || len(patchData) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		_, _ = ApplyIPS(origData, patchData)

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("ApplyIPS exceeded time limit: %v", elapsed)
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("ApplyIPS exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}

func FuzzApplyBPS(f *testing.F) {
	orig := []byte("AGY-HEX-ORIGINAL-DATA")
	target := []byte("AGY-HEX-MODIFIED-DATA-EXT")
	bpsPatch, _ := CreateBPS(orig, target)
	f.Add(orig, bpsPatch)
	f.Add(orig, []byte("BPS1\x80\x80\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, origData, patchData []byte) {
		if len(origData) > fuzzMaxInputBytes || len(patchData) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		_, _ = ApplyBPS(origData, patchData)

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("ApplyBPS exceeded time limit: %v", elapsed)
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("ApplyBPS exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}

func FuzzApplyBSDiff(f *testing.F) {
	orig := []byte("AGY-HEX-BSDIFF-ORIG-PAYLOAD")
	target := []byte("AGY-HEX-BSDIFF-NEW!-PAYLOAD-1234")
	bsPatch, _ := CreateBSDiff(orig, target)
	f.Add(orig, bsPatch)
	f.Add(orig, []byte("BSDIFF40" + string(make([]byte, 32))))
	f.Add(orig, []byte("BSDIFFZ1" + string(make([]byte, 32))))

	f.Fuzz(func(t *testing.T, origData, patchData []byte) {
		if len(origData) > fuzzMaxInputBytes || len(patchData) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		_, _ = ApplyBSDiff(origData, patchData)

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("ApplyBSDiff exceeded time limit: %v", elapsed)
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("ApplyBSDiff exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}
