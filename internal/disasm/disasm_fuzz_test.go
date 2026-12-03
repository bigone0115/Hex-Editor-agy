package disasm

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

func FuzzDisassembleAllArchs(f *testing.F) {
	archs := []string{"x86-64", "x86-32", "ARM64", "RISC-V", "MIPS32"}
	f.Add(uint8(0), []byte{0xF3, 0x0F, 0x1E, 0xFA, 0xC5, 0xFD, 0xEF, 0xC0, 0x8B, 0x45, 0x80, 0xC3})
	f.Add(uint8(1), []byte{0x55, 0x89, 0xE5, 0x83, 0xEC, 0x10, 0xC9, 0xC3})
	f.Add(uint8(2), []byte{0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6, 0x04, 0x00, 0x00, 0x94})
	f.Add(uint8(3), []byte{0x13, 0x00, 0x00, 0x00, 0x13, 0x05, 0xA0, 0x02, 0x67, 0x80, 0x00, 0x00})
	f.Add(uint8(4), []byte{0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0xE0, 0x03, 0x0C, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, archIdx uint8, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		arch := archs[int(archIdx)%len(archs)]

		allocBefore := readHeapAllocs()
		start := time.Now()

		insts := Disassemble(arch, data, 0x1000, 256)
		consumed := 0
		for _, inst := range insts {
			if inst.Length <= 0 {
				t.Fatalf("arch %s produced non-positive instruction length: %+v", arch, inst)
			}
			consumed += inst.Length
		}
		if consumed > len(data) {
			t.Fatalf("arch %s consumed %d > len(data) %d", arch, consumed, len(data))
		}

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("Disassemble(%s) exceeded time limit: %v (len=%d)", arch, elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("Disassemble(%s) exceeded alloc limit: %d bytes", arch, allocAfter-allocBefore)
		}
	})
}
