package diff

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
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

func fuzzSeedPE() []byte {
	b := make([]byte, 320)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[60:64], 0x40)
	copy(b[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(b[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(b[0x46:0x48], 1)
	binary.LittleEndian.PutUint16(b[0x54:0x56], 0x70)
	binary.LittleEndian.PutUint16(b[0x58:0x5A], 0x20B)
	copy(b[0xC8:0xD0], []byte(".text\x00\x00\x00"))
	return b
}

func fuzzSeedPNG() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	buf.Write([]byte{0, 0, 0, 13, 'I', 'H', 'D', 'R'})
	buf.Write(make([]byte, 13+4))
	buf.Write([]byte{0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82})
	return buf.Bytes()
}

func fuzzSeedZIP() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("entry.bin")
	_, _ = w.Write([]byte("hello"))
	_ = zw.Close()
	return buf.Bytes()
}

func fuzzSeedELF() []byte {
	return buildFullTestELF(elfFullSpec{
		is64:       true,
		symSecName: ".symtab",
		symSecType: shtSymtab,
		syms:       []testSymDef{{name: "main", val: 0x1000, size: 16, info: 0x12, shndx: 1}},
		relSecName: ".rela.text",
		relSecType: shtRela,
		rels:       []testRelDef{{offset: 0x10, symIdx: 0, rType: 2, addend: -4}},
	})
}

func FuzzCompareStructures(f *testing.F) {
	pe := fuzzSeedPE()
	png := fuzzSeedPNG()
	zp := fuzzSeedZIP()
	elf := fuzzSeedELF()
	f.Add(pe, pe)
	f.Add(png, png)
	f.Add(zp, zp)
	f.Add(elf, elf)

	f.Fuzz(func(t *testing.T, left, right []byte) {
		if len(left) > fuzzMaxInputBytes || len(right) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		lr := bytes.NewReader(left)
		rr := bytes.NewReader(right)
		res := CompareStructures(lr, int64(len(left)), rr, int64(len(right)))
		if len(res.LeftNodes) > 0 {
			_ = FindPathAtOffset(res.LeftNodes, 0)
		}

		// Also exercise every adapter directly on left so header mutations still hit deep parser paths.
		if len(left) > 0 {
			_, _, _, _ = peAdapter{}.Extract(lr, int64(len(left)))
			_, _, _, _ = pngAdapter{}.Extract(lr, int64(len(left)))
			_, _, _, _ = zipAdapter{}.Extract(lr, int64(len(left)))
			_, _, _, _ = elfAdapter{}.Extract(lr, int64(len(left)))
		}

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("CompareStructures exceeded time limit: %v (left=%d, right=%d)", elapsed, len(left), len(right))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("CompareStructures exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}
