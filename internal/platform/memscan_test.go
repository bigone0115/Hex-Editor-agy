package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

func TestEncodeAndFormatScanValues(t *testing.T) {
	b32, err := EncodeScanValue(ScanInt32, "-123456")
	if err != nil {
		t.Fatalf("EncodeScanValue int32 failed: %v", err)
	}
	if got := FormatScanValue(ScanInt32, b32); got != "-123456" {
		t.Fatalf("expected -123456, got %q", got)
	}

	bf, err := EncodeScanValue(ScanFloat32, "3.25")
	if err != nil {
		t.Fatalf("EncodeScanValue float32 failed: %v", err)
	}
	if got := FormatScanValue(ScanFloat32, bf); got != "3.25" {
		t.Fatalf("expected 3.25, got %q", got)
	}

	bu16, err := EncodeScanValue(ScanUTF16LE, "HP")
	if err != nil {
		t.Fatalf("EncodeScanValue utf16le failed: %v", err)
	}
	if len(bu16) != 4 || FormatScanValue(ScanUTF16LE, bu16) != "HP" {
		t.Fatalf("unexpected utf16le roundtrip: %x (%q)", bu16, FormatScanValue(ScanUTF16LE, bu16))
	}
}

func TestScanBytesAndRefineHits(t *testing.T) {
	mem := make([]byte, 64)
	// Put int32(100) at offsets 8, 24, 40
	binary.LittleEndian.PutUint32(mem[8:12], 100)
	binary.LittleEndian.PutUint32(mem[24:28], 100)
	binary.LittleEndian.PutUint32(mem[40:44], 100)

	const base = uint64(0x100000)
	hits, err := ScanBytesForValue(base, base, uint64(len(mem)), mem, ScanInt32, "100", 100)
	if err != nil {
		t.Fatalf("ScanBytesForValue failed: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("expected 3 int32 hits, got %d", len(hits))
	}

	// Simulate in-process memory mutations:
	// offset 8: 100 -> 150 (increased)
	// offset 24: 100 -> 80 (decreased)
	// offset 40: stays 100 (unchanged)
	binary.LittleEndian.PutUint32(mem[8:12], 150)
	binary.LittleEndian.PutUint32(mem[24:28], 80)

	readAt := func(addr uint64, sz int) ([]byte, error) {
		off := int(addr - base)
		return mem[off : off+sz], nil
	}

	inc, err := RefineScanHits(hits, readAt, ScanInt32, ScanOpIncreased, "")
	if err != nil || len(inc) != 1 || inc[0].Addr != base+8 || inc[0].DisplayValue != "150" || inc[0].PrevDisplay != "100" {
		t.Fatalf("expected increased hit at +8 (100->150), got %+v (err=%v)", inc, err)
	}

	dec, err := RefineScanHits(hits, readAt, ScanInt32, ScanOpDecreased, "")
	if err != nil || len(dec) != 1 || dec[0].Addr != base+24 || dec[0].DisplayValue != "80" {
		t.Fatalf("expected decreased hit at +24 (100->80), got %+v (err=%v)", dec, err)
	}

	unch, err := RefineScanHits(hits, readAt, ScanInt32, ScanOpUnchanged, "")
	if err != nil || len(unch) != 1 || unch[0].Addr != base+40 {
		t.Fatalf("expected unchanged hit at +40, got %+v (err=%v)", unch, err)
	}

	ch, err := RefineScanHits(hits, readAt, ScanInt32, ScanOpChanged, "")
	if err != nil || len(ch) != 2 {
		t.Fatalf("expected 2 changed hits, got %d (err=%v)", len(ch), err)
	}

	ex, err := RefineScanHits(hits, readAt, ScanInt32, ScanOpExact, "80")
	if err != nil || len(ex) != 1 || ex[0].Addr != base+24 {
		t.Fatalf("expected exact hit '80' at +24, got %+v (err=%v)", ex, err)
	}
}

func TestScanFloat32AndStrings(t *testing.T) {
	mem := make([]byte, 64)
	binary.LittleEndian.PutUint32(mem[12:16], math.Float32bits(42.5002))
	copy(mem[24:], []byte("AGY_TOKEN"))

	fhits, err := ScanBytesForValue(0x2000, 0x2000, 64, mem, ScanFloat32, "42.5", 10)
	if err != nil || len(fhits) != 1 || fhits[0].Addr != 0x200C {
		t.Fatalf("expected float32 epsilon hit at 0x200C, got %+v (err=%v)", fhits, err)
	}

	shits, err := ScanBytesForValue(0x2000, 0x2000, 64, mem, ScanASCII, "AGY_TOKEN", 10)
	if err != nil || len(shits) != 1 || shits[0].Addr != 0x2018 {
		t.Fatalf("expected ASCII hit at 0x2018, got %+v (err=%v)", shits, err)
	}
}

func TestScanRegionsWithReaderCtxProgressAndCancel(t *testing.T) {
	chunk := make([]byte, 4096)
	binary.LittleEndian.PutUint32(chunk[16:20], 777)
	regions := []MemoryRegion{
		{BaseAddr: 0x10000, Size: 4096, Protect: "RW-"},
		{BaseAddr: 0x20000, Size: 4096, Protect: "RW-"},
		{BaseAddr: 0x30000, Size: 4096, Protect: "RW-"},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progressCalls := 0
	hits, scannedRegs, err := ScanRegionsWithReaderCtx(ctx, regions, func(addr uint64, sz int) ([]byte, error) {
		return chunk[:sz], nil
	}, ScanInt32, "777", 1024*1024, 100, func(p ScanProgress) {
		progressCalls++
		if p.ScannedRegions == 1 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got err=%v", err)
	}
	if scannedRegs != 1 || len(hits) != 1 || progressCalls == 0 {
		t.Fatalf("expected partial scan stopped at region 1 with 1 hit, got regs=%d hits=%d prog=%d", scannedRegs, len(hits), progressCalls)
	}
}
