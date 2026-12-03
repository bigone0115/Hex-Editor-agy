package checksum

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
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

func buildSeedZIP() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("hello.txt")
	_, _ = w.Write([]byte("AGY-HEX checksum fuzz seed"))
	_ = zw.Close()
	return buf.Bytes()
}

func buildSeedPNG() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	writeChunk := func(typ string, data []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
		buf.Write(hdr[:])
		buf.WriteString(typ)
		buf.Write(data)
		h := crc32.NewIEEE()
		_, _ = h.Write([]byte(typ))
		_, _ = h.Write(data)
		buf.Write(h.Sum(nil))
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], 16)
	binary.BigEndian.PutUint32(ihdr[4:8], 16)
	ihdr[8] = 8
	writeChunk("IHDR", ihdr)
	writeChunk("tEXt", []byte("key\x00val"))
	writeChunk("IEND", nil)
	return buf.Bytes()
}

func buildSeedPE() []byte {
	buf := make([]byte, 512)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[60:64], 0x80)
	copy(buf[0x80:0x84], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x80+20:0x80+22], 0xF0)
	binary.LittleEndian.PutUint16(buf[0x80+24:0x80+26], 0x20B)
	return buf
}

func FuzzInspectZIP(f *testing.F) {
	f.Add(buildSeedZIP())
	f.Add([]byte("PK\x03\x04" + string(make([]byte, 64)) + "PK\x05\x06" + string(make([]byte, 18))))

	opts := InspectOptions{
		ZIPMaxDecompBytes: 4 * 1024 * 1024, // bounded 4 MiB for fuzz speed & memory cap
		ZIPMaxCompRatio:   50,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		r := bytes.NewReader(data)
		_ = inspectZIP(r, int64(len(data)), opts)

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("inspectZIP exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("inspectZIP exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}

func FuzzInspectPNG(f *testing.F) {
	f.Add(buildSeedPNG())
	f.Add([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		r := bytes.NewReader(data)
		_ = inspectPNG(r, int64(len(data)))

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("inspectPNG exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("inspectPNG exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}

func FuzzInspectPE(f *testing.F) {
	f.Add(buildSeedPE())
	f.Add([]byte{'M', 'Z', 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInputBytes {
			return
		}
		allocBefore := readHeapAllocs()
		start := time.Now()

		r := bytes.NewReader(data)
		_ = inspectPE(r, int64(len(data)))

		elapsed := time.Since(start)
		allocAfter := readHeapAllocs()
		if elapsed > fuzzMaxDuration {
			t.Fatalf("inspectPE exceeded time limit: %v (len=%d)", elapsed, len(data))
		}
		if allocAfter > allocBefore && allocAfter-allocBefore > fuzzMaxAllocBytes {
			t.Fatalf("inspectPE exceeded alloc limit: %d bytes (len=%d)", allocAfter-allocBefore, len(data))
		}
	})
}
