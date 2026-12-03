package templates

import (
	"encoding/binary"
	"runtime/metrics"
	"testing"
	"time"
)

const (
	fuzzMaxInputBytes = 1 << 20        // 1 MiB
	fuzzMaxDuration   = time.Second    // 1s per input <= 1 MiB
	fuzzMaxAllocBytes = 64 * 1024 * 1024 // 64 MiB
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

func synthMinimalPE() []byte {
	buf := make([]byte, 256)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[60:64], 0x40)
	copy(buf[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(buf[0x46:0x48], 1)
	binary.LittleEndian.PutUint16(buf[0x54:0x56], 0x60)
	binary.LittleEndian.PutUint16(buf[0x58:0x5A], 0x20B)
	copy(buf[0xB8:0xC0], []byte(".text\x00\x00\x00"))
	return buf
}

func synthMinimalELF() []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7F, 'E', 'L', 'F'})
	buf[4] = 2 // 64-bit
	buf[5] = 1 // LE
	return buf
}

func synthMinimalPNG() []byte {
	buf := make([]byte, 0, 64)
	buf = append(buf, 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A)
	buf = append(buf, 0, 0, 0, 13, 'I', 'H', 'D', 'R')
	buf = append(buf, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0)
	buf = append(buf, 0x90, 0x77, 0x53, 0xDE)
	buf = append(buf, 0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82)
	return buf
}

func synthMinimalZIP() []byte {
	buf := make([]byte, 40)
	copy(buf[0:4], []byte{'P', 'K', 0x03, 0x04})
	binary.LittleEndian.PutUint16(buf[26:28], 4)
	copy(buf[30:34], []byte("a.tx"))
	return buf
}

func synthMinimalBMP() []byte {
	buf := make([]byte, 64)
	buf[0], buf[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(buf[2:6], 64)
	binary.LittleEndian.PutUint32(buf[10:14], 54)
	binary.LittleEndian.PutUint32(buf[18:22], 2)
	binary.LittleEndian.PutUint32(buf[22:26], 2)
	binary.LittleEndian.PutUint16(buf[28:30], 24)
	return buf
}

func FuzzParseBuffer(f *testing.F) {
	f.Add(synthMinimalPE())
	f.Add(synthMinimalELF())
	f.Add(synthMinimalPNG())
	f.Add(synthMinimalZIP())
	f.Add(synthMinimalBMP())
	f.Add([]byte("AGY\x01\x01\x04\xEA\x07" + string(make([]byte, 144))))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		_ = ParseBuffer(data)

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("ParseBuffer exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("ParseBuffer exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}

func FuzzScriptTemplate(f *testing.F) {
	f.Add(`name "PKT"; endian little; char[4] m; u32 n; bytes[n] body; checksum(n, "CRC-32", start=0, length=size(), exclude_self=true);`, []byte("AGY!\x04\x00\x00\x00ABCD"))
	f.Add(`for (let i = 0; i < 4; i = i + 1) { u8 b; }`, []byte{1, 2, 3, 4})
	f.Add(`{"name":"T","endian":"le","fields":[{"name":"a","type":"uint32","offset":0}],"checksums":[{"field":"a","algorithm":"CRC-32","start":0,"length":"size()","exclude_self":true}]}`, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	f.Add(`let x = 1 / 0;`, []byte{0})

	f.Fuzz(func(t *testing.T, script string, data []byte) {
		if len(script) > 64*1024 || len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		_, _, _, _ = ParseTemplateAutoWithChecksums([]byte(script), data, int64(len(data)))

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("ParseTemplateAutoWithChecksums exceeded time limit: %v (script=%d, data=%d)", elapsed, len(script), len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("ParseTemplateAutoWithChecksums exceeded alloc limit: %d bytes", allocAfter-allocBefore)
		}
	})
}
