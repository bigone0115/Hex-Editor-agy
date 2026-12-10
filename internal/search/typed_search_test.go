package search

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"unicode/utf16"
)

func TestTrackC3TypedValueAndUTF16Search(t *testing.T) {
	// 1. Cross-256KB boundary uint32 BE + float32 LE with tolerance
	size := 256*1024 + 128
	raw := make([]byte, size)
	boundOff := 256*1024 - 2
	binary.BigEndian.PutUint32(raw[boundOff:boundOff+4], 0xDEADBEEF)
	binary.LittleEndian.PutUint32(raw[64:68], math.Float32bits(3.14159))

	mU32, err := SearchValueReader(bytes.NewReader(raw), size, "uint32", "0xDEADBEEF", true, 0, 10)
	if err != nil || len(mU32) != 1 || mU32[0].Offset != boundOff || mU32[0].Length != 4 {
		t.Fatalf("uint32 BE boundary search failed: got %+v err=%v", mU32, err)
	}

	mF32, err := SearchValueReader(bytes.NewReader(raw), size, "float32", "3.14", false, 0.002, 10)
	if err != nil || len(mF32) != 1 || mF32[0].Offset != 64 {
		t.Fatalf("float32 tolerance search failed: got %+v err=%v", mF32, err)
	}

	// Out-of-range integer must return error
	if _, err := SearchValueReader(bytes.NewReader(raw), size, "uint16", "70000", false, 0, 10); err == nil {
		t.Fatal("expected uint16 overflow error")
	}

	// 2. UTF-16LE (Korean + case-insensitive English) and UTF-16BE
	var u16Buf bytes.Buffer
	u16Buf.Write([]byte{0x00, 0x00, 0xAA})
	for _, u := range utf16.Encode([]rune("한글Key")) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], u)
		u16Buf.Write(b[:])
	}
	u16Buf.Write([]byte{0x00, 0x00})
	beStart := u16Buf.Len()
	for _, u := range utf16.Encode([]rune("Token")) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], u)
		u16Buf.Write(b[:])
	}

	data := u16Buf.Bytes()
	mLE, err := SearchUTF16Reader(bytes.NewReader(data), len(data), "한글key", false, false, 10)
	if err != nil || len(mLE) != 1 || mLE[0].Offset != 3 || mLE[0].Length != 10 {
		t.Fatalf("UTF-16LE Korean+CI search failed: got %+v err=%v", mLE, err)
	}
	mBE, err := SearchUTF16Reader(bytes.NewReader(data), len(data), "token", true, false, 10)
	if err != nil || len(mBE) != 1 || mBE[0].Offset != beStart || mBE[0].Length != 10 {
		t.Fatalf("UTF-16BE CI search failed: got %+v err=%v", mBE, err)
	}
}
