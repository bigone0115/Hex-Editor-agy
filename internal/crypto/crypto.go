package crypto

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"sort"
	"strings"
)

const (
	// MaxDecompressBytes guards against zip bombs when decompressing user-selected slices (32 MB).
	MaxDecompressBytes = 32 * 1024 * 1024
)

// Algorithm identifies a supported decryption/decoding/encoding operation.
type Algorithm string

const (
	AlgAES_CBC  Algorithm = "AES-CBC"
	AlgAES_CTR  Algorithm = "AES-CTR"
	AlgAES_ECB  Algorithm = "AES-ECB"
	AlgAES_GCM  Algorithm = "AES-GCM"
	AlgRC4      Algorithm = "RC4"
	AlgChaCha20 Algorithm = "ChaCha20"
	AlgZlib     Algorithm = "Zlib"
	AlgGzip     Algorithm = "Gzip"
	AlgDeflate  Algorithm = "Deflate"
	AlgBase64   Algorithm = "Base64"
	AlgXOR      Algorithm = "XOR"
)

// AllAlgorithms lists the UI selectable pipeline algorithms in order.
var AllAlgorithms = []Algorithm{
	AlgAES_CBC,
	AlgAES_CTR,
	AlgAES_ECB,
	AlgAES_GCM,
	AlgRC4,
	AlgChaCha20,
	AlgZlib,
	AlgGzip,
	AlgDeflate,
	AlgBase64,
	AlgXOR,
}

// ParseKeyOrIV parses a user-entered Key or IV string.
// Prefix "hex:" or "0x" decodes hexadecimal bytes; otherwise uses raw UTF-8 bytes.
func ParseKeyOrIV(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "hex:") || strings.HasPrefix(lower, "0x") {
		hexPart := s
		if strings.HasPrefix(lower, "hex:") {
			hexPart = s[4:]
		} else {
			hexPart = s[2:]
		}
		hexPart = strings.ReplaceAll(hexPart, " ", "")
		hexPart = strings.ReplaceAll(hexPart, "-", "")
		if hexPart == "" {
			return nil, errors.New("Hex 키/IV 값이 비어 있습니다")
		}
		if len(hexPart)%2 != 0 {
			return nil, errors.New("Hex 키/IV는 짝수 길이여야 합니다")
		}
		return hex.DecodeString(hexPart)
	}
	return []byte(s), nil
}

// Transform executes the requested decryption/decoding (decrypt=true) or encryption/encoding (decrypt=false).
func Transform(alg Algorithm, decrypt bool, input, key, iv []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("변환할 입력 데이터가 비어 있습니다")
	}

	switch alg {
	case AlgAES_CBC:
		return transformAESCBC(decrypt, input, key, iv)
	case AlgAES_CTR:
		return transformAESCTR(input, key, iv)
	case AlgAES_ECB:
		return transformAESECB(decrypt, input, key)
	case AlgAES_GCM:
		return transformAESGCM(decrypt, input, key, iv)
	case AlgRC4:
		if len(key) < 1 || len(key) > 256 {
			return nil, errors.New("RC4 키는 1~256 바이트여야 합니다")
		}
		c, err := rc4.NewCipher(key)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(input))
		c.XORKeyStream(out, input)
		return out, nil
	case AlgChaCha20:
		return transformChaCha20(input, key, iv)
	case AlgZlib:
		if decrypt {
			r, err := zlib.NewReader(bytes.NewReader(input))
			if err != nil {
				return nil, fmt.Errorf("Zlib 해제 실패: %w", err)
			}
			out, rerr := readBounded(r, MaxDecompressBytes)
			cerr := r.Close()
			if rerr != nil {
				return nil, rerr
			}
			if cerr != nil {
				return nil, fmt.Errorf("Zlib 무결성 검증 실패: %w", cerr)
			}
			return out, nil
		}
		var out bytes.Buffer
		w := zlib.NewWriter(&out)
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	case AlgGzip:
		if decrypt {
			r, err := gzip.NewReader(bytes.NewReader(input))
			if err != nil {
				return nil, fmt.Errorf("Gzip 해제 실패: %w", err)
			}
			out, rerr := readBounded(r, MaxDecompressBytes)
			cerr := r.Close()
			if rerr != nil {
				return nil, rerr
			}
			if cerr != nil {
				return nil, fmt.Errorf("Gzip 무결성 검증 실패: %w", cerr)
			}
			return out, nil
		}
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	case AlgDeflate:
		if decrypt {
			r := flate.NewReader(bytes.NewReader(input))
			out, rerr := readBounded(r, MaxDecompressBytes)
			cerr := r.Close()
			if rerr != nil {
				return nil, rerr
			}
			if cerr != nil {
				return nil, fmt.Errorf("Deflate 스트림 종료 오류: %w", cerr)
			}
			return out, nil
		}
		var out bytes.Buffer
		w, err := flate.NewWriter(&out, flate.DefaultCompression)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	case AlgBase64:
		if decrypt {
			cleaned := strings.TrimSpace(string(input))
			if out, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
				return out, nil
			}
			if out, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
				return out, nil
			}
			if out, err := base64.URLEncoding.DecodeString(cleaned); err == nil {
				return out, nil
			}
			return base64.RawURLEncoding.DecodeString(cleaned)
		}
		return []byte(base64.StdEncoding.EncodeToString(input)), nil
	case AlgXOR:
		if len(key) == 0 {
			return nil, errors.New("XOR 키를 입력하세요 (예: 0x5A 또는 문자열)")
		}
		out := make([]byte, len(input))
		for i, b := range input {
			out[i] = b ^ key[i%len(key)]
		}
		return out, nil
	default:
		return nil, fmt.Errorf("지원하지 않는 알고리즘: %s", alg)
	}
}

// XORCandidate represents one scored single-byte XOR brute-force result.
type XORCandidate struct {
	Key            byte
	Score          float64
	PrintableRatio float64
	Entropy        float64
	Preview        string
	Decoded        []byte
}

// BruteForceXOR tests all 256 single-byte XOR keys (0x00..0xFF) and returns the topN highest-scoring candidates.
func BruteForceXOR(data []byte, topN int) []XORCandidate {
	if len(data) == 0 {
		return nil
	}
	if topN <= 0 {
		topN = 12
	} else if topN > 256 {
		topN = 256
	}
	// Cap scoring window to 64KB for responsiveness.
	sample := data
	if len(sample) > 65536 {
		sample = data[:65536]
	}

	cands := make([]XORCandidate, 0, 256)
	buf := make([]byte, len(sample))
	for k := 0; k < 256; k++ {
		key := byte(k)
		for i, b := range sample {
			buf[i] = b ^ key
		}
		score, printRatio, ent := scorePlaintext(buf)
		cands = append(cands, XORCandidate{
			Key:            key,
			Score:          score,
			PrintableRatio: printRatio,
			Entropy:        ent,
			Preview:        makeSafePreview(buf, 48),
		})
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Score != cands[j].Score {
			return cands[i].Score > cands[j].Score
		}
		return cands[i].Key < cands[j].Key
	})

	if len(cands) > topN {
		cands = cands[:topN]
	}

	// Guard against OOM when a large slice is brute-forced with a high topN:
	// keep total decoded allocation across candidates bounded to MaxDecompressBytes (32 MiB).
	decodeLen := len(data)
	if len(cands) > 0 && int64(decodeLen)*int64(len(cands)) > MaxDecompressBytes {
		perCand := int(MaxDecompressBytes / int64(len(cands)))
		if perCand < len(sample) {
			perCand = len(sample)
		}
		if perCand < decodeLen {
			decodeLen = perCand
		}
	}
	for i := range cands {
		n := decodeLen
		if i == 0 && len(data) <= MaxDecompressBytes {
			n = len(data)
		}
		dec := make([]byte, n)
		k := cands[i].Key
		for j := 0; j < n; j++ {
			dec[j] = data[j] ^ k
		}
		cands[i].Decoded = dec
	}
	return cands
}

// --- AES Helpers ---

func validateAESKey(key []byte) (cipher.Block, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, fmt.Errorf("AES 키 길이는 16/24/32바이트여야 합니다 (현재 %d바이트)", len(key))
	}
	return aes.NewCipher(key)
}

func transformAESCBC(decrypt bool, input, key, iv []byte) ([]byte, error) {
	block, err := validateAESKey(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("AES-CBC IV는 16바이트여야 합니다 (현재 %d바이트)", len(iv))
	}
	if decrypt {
		if len(input)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("AES-CBC 복호화 입력은 16바이트 배수여야 합니다 (현재 %d바이트)", len(input))
		}
		out := make([]byte, len(input))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, input)
		if unpadded, ok := pkcs7Unpad(out, aes.BlockSize); ok {
			return unpadded, nil
		}
		return out, nil
	}
	padded := pkcs7Pad(input, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func transformAESCTR(input, key, iv []byte) ([]byte, error) {
	block, err := validateAESKey(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("AES-CTR IV/Counter는 16바이트여야 합니다 (현재 %d바이트)", len(iv))
	}
	out := make([]byte, len(input))
	cipher.NewCTR(block, iv).XORKeyStream(out, input)
	return out, nil
}

func transformAESECB(decrypt bool, input, key []byte) ([]byte, error) {
	block, err := validateAESKey(key)
	if err != nil {
		return nil, err
	}
	if decrypt {
		if len(input)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("AES-ECB 복호화 입력은 16바이트 배수여야 합니다 (현재 %d바이트)", len(input))
		}
		out := make([]byte, len(input))
		for off := 0; off < len(input); off += aes.BlockSize {
			block.Decrypt(out[off:off+aes.BlockSize], input[off:off+aes.BlockSize])
		}
		if unpadded, ok := pkcs7Unpad(out, aes.BlockSize); ok {
			return unpadded, nil
		}
		return out, nil
	}
	padded := pkcs7Pad(input, aes.BlockSize)
	out := make([]byte, len(padded))
	for off := 0; off < len(padded); off += aes.BlockSize {
		block.Encrypt(out[off:off+aes.BlockSize], padded[off:off+aes.BlockSize])
	}
	return out, nil
}

func transformAESGCM(decrypt bool, input, key, nonce []byte) ([]byte, error) {
	block, err := validateAESKey(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("AES-GCM Nonce(IV)는 %d바이트여야 합니다 (현재 %d바이트)", gcm.NonceSize(), len(nonce))
	}
	if decrypt {
		return gcm.Open(nil, nonce, input, nil)
	}
	return gcm.Seal(nil, nonce, input, nil), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, false
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, false
		}
	}
	return data[:len(data)-pad], true
}

// --- Pure Go RFC 8439 ChaCha20 ---

func transformChaCha20(input, key, nonce []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("ChaCha20 키는 32바이트여야 합니다 (현재 %d바이트)", len(key))
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("ChaCha20 Nonce(IV)는 12바이트여야 합니다 (현재 %d바이트)", len(nonce))
	}
	out := make([]byte, len(input))
	var counter uint32 = 1
	var keystream [64]byte

	for off := 0; off < len(input); off += 64 {
		chacha20Block(key, counter, nonce, &keystream)
		counter++
		n := 64
		if off+n > len(input) {
			n = len(input) - off
		}
		for i := 0; i < n; i++ {
			out[off+i] = input[off+i] ^ keystream[i]
		}
	}
	return out, nil
}

func chacha20Block(key []byte, counter uint32, nonce []byte, out *[64]byte) {
	var state [16]uint32
	state[0] = 0x61707865
	state[1] = 0x3320646e
	state[2] = 0x79622d32
	state[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		state[4+i] = binary.LittleEndian.Uint32(key[i*4 : i*4+4])
	}
	state[12] = counter
	state[13] = binary.LittleEndian.Uint32(nonce[0:4])
	state[14] = binary.LittleEndian.Uint32(nonce[4:8])
	state[15] = binary.LittleEndian.Uint32(nonce[8:12])

	working := state
	for i := 0; i < 10; i++ {
		// Column rounds
		qr(&working, 0, 4, 8, 12)
		qr(&working, 1, 5, 9, 13)
		qr(&working, 2, 6, 10, 14)
		qr(&working, 3, 7, 11, 15)
		// Diagonal rounds
		qr(&working, 0, 5, 10, 15)
		qr(&working, 1, 6, 11, 12)
		qr(&working, 2, 7, 8, 13)
		qr(&working, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], working[i]+state[i])
	}
}

func qr(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

// --- Bounded Reader & Plaintext Scorer ---

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("압축 해제 결과가 안전 상한(%d MB)을 초과했습니다", limit/(1024*1024))
	}
	return data, nil
}

func scorePlaintext(buf []byte) (score float64, printRatio float64, entropy float64) {
	if len(buf) == 0 {
		return 0, 0, 0
	}
	var counts [256]int
	printable := 0
	letters := 0
	common := 0
	for _, b := range buf {
		counts[b]++
		if (b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
		lo := b
		if lo >= 'A' && lo <= 'Z' {
			lo += 32
		}
		if (lo >= 'a' && lo <= 'z') || lo == ' ' {
			letters++
			switch lo {
			case 'e', 't', 'a', 'o', 'i', 'n', 's', 'h', 'r', ' ':
				common++
			}
		}
	}
	n := float64(len(buf))
	printRatio = float64(printable) / n
	letterRatio := float64(letters) / n
	commonRatio := float64(common) / n

	uniqueBytes := 0
	for _, c := range counts {
		if c > 0 {
			uniqueBytes++
			p := float64(c) / n
			entropy -= p * math.Log2(p)
		}
	}

	// Higher printable + English letter density + moderate/low entropy -> higher score.
	// Penalize degenerate zero-entropy / single-character runs (e.g. 0x00^'e' == "eeee...")
	// so uniform padding never outscores genuine varied plaintext.
	score = printRatio*55.0 + letterRatio*30.0 + commonRatio*25.0 - math.Abs(entropy-4.2)*4.0
	if len(buf) >= 4 && uniqueBytes <= 1 {
		score -= 45.0
	} else if len(buf) >= 8 && entropy < 0.5 {
		score -= (0.5 - entropy) * 70.0
	}
	return score, printRatio, entropy
}

func makeSafePreview(b []byte, maxLen int) string {
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}
