package checksum

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"hash/crc64"
	"math/bits"
)

// CustomCRCParams defines Rocksoft parameterized CRC settings for width 8, 16, 32, or 64 bits.
type CustomCRCParams struct {
	Width  int    // Bit width: 8, 16, 32, or 64
	Poly   uint64 // Normal (MSB-first, unreflected) generator polynomial without top 2^Width term
	Init   uint64 // Initial register value
	XorOut uint64 // Final XOR mask
	RefIn  bool   // Reflect each input byte
	RefOut bool   // Reflect final CRC register before XorOut
}

// Built-in 64-bit CRC and cryptographic digest algorithms for dynamic templates.
var (
	AlgCRC64ECMA Algorithm = stdHashAlg{name: "CRC-64/ECMA", size: 8, ctor: func() hash.Hash { return crc64.New(crc64.MakeTable(crc64.ECMA)) }}
	AlgCRC64ISO  Algorithm = stdHashAlg{name: "CRC-64/ISO", size: 8, ctor: func() hash.Hash { return crc64.New(crc64.MakeTable(crc64.ISO)) }}
	AlgSHA256    Algorithm = stdHashAlg{name: "SHA-256", size: 32, ctor: func() hash.Hash { return sha256.New() }}
)

// NewCustomCRCAlgorithm constructs a streaming Rocksoft parameterized CRC Algorithm.
func NewCustomCRCAlgorithm(p CustomCRCParams) (Algorithm, error) {
	if p.Width != 8 && p.Width != 16 && p.Width != 32 && p.Width != 64 {
		return nil, fmt.Errorf("커스텀 CRC 비트 폭(%d)은 8, 16, 32, 64 중 하나여야 합니다", p.Width)
	}
	mask := widthMask(p.Width)
	p.Poly &= mask
	p.Init &= mask
	p.XorOut &= mask
	if p.Poly == 0 {
		return nil, errors.New("커스텀 CRC poly 값은 0일 수 없습니다")
	}
	label := fmt.Sprintf("CRC-%d/CUSTOM (poly=0x%X)", p.Width, p.Poly)
	paramsCopy := p
	return stdHashAlg{
		name: label,
		size: p.Width / 8,
		ctor: func() hash.Hash { return newParamCRC(paramsCopy) },
	}, nil
}

func widthMask(width int) uint64 {
	if width >= 64 {
		return ^uint64(0)
	}
	return (uint64(1) << uint(width)) - 1
}

func reflectBits(v uint64, width int) uint64 {
	r := bits.Reverse64(v)
	return r >> uint(64-width)
}

type paramCRCHash struct {
	params CustomCRCParams
	mask   uint64
	topBit uint64
	cur    uint64
	table  [256]uint64
}

func newParamCRC(p CustomCRCParams) *paramCRCHash {
	mask := widthMask(p.Width)
	h := &paramCRCHash{
		params: p,
		mask:   mask,
		topBit: uint64(1) << uint(p.Width-1),
		cur:    p.Init & mask,
	}
	// Precompute MSB-first lookup table over the top byte of width-bit register
	shift := uint(p.Width - 8)
	for i := 0; i < 256; i++ {
		c := uint64(i) << shift
		for bit := 0; bit < 8; bit++ {
			if (c & h.topBit) != 0 {
				c = ((c << 1) ^ p.Poly) & mask
			} else {
				c = (c << 1) & mask
			}
		}
		h.table[i] = c
	}
	return h
}

func (h *paramCRCHash) Write(data []byte) (int, error) {
	shift := uint(h.params.Width - 8)
	for _, b := range data {
		if h.params.RefIn {
			b = bits.Reverse8(b)
		}
		idx := byte((h.cur >> shift) ^ uint64(b))
		h.cur = ((h.cur << 8) ^ h.table[idx]) & h.mask
	}
	return len(data), nil
}

func (h *paramCRCHash) Sum(dst []byte) []byte {
	v := h.cur & h.mask
	if h.params.RefOut {
		v = reflectBits(v, h.params.Width)
	}
	v = (v ^ h.params.XorOut) & h.mask
	byteLen := h.params.Width / 8
	for i := byteLen - 1; i >= 0; i-- {
		dst = append(dst, byte(v>>uint(i*8)))
	}
	return dst
}

func (h *paramCRCHash) Reset()         { h.cur = h.params.Init & h.mask }
func (h *paramCRCHash) Size() int      { return h.params.Width / 8 }
func (h *paramCRCHash) BlockSize() int { return 1 }

func resolveSpecAlgorithm(spec ChecksumSpec) (Algorithm, error) {
	if spec.CustomCRC != nil {
		return NewCustomCRCAlgorithm(*spec.CustomCRC)
	}
	alg, ok := LookupAlgorithm(spec.AlgorithmName)
	if !ok {
		return nil, fmt.Errorf("지원하지 않는 체크섬 알고리즘: %s", spec.AlgorithmName)
	}
	return alg, nil
}
