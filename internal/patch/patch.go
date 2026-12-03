package patch

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxPatchOutputSize caps reconstructed output size to guard against malformed/malicious patches (64 MB).
	MaxPatchOutputSize = 64 * 1024 * 1024
	ipsMaxOffset       = 0xFFFFFF
	ipsEOFMarker       = 0x454F46 // "EOF"
)

// Format identifies supported binary patch export/apply formats.
type Format string

const (
	FormatIPS    Format = "IPS"
	FormatBPS    Format = "BPS"
	FormatBSDiff Format = "BSDIFF"
	FormatC      Format = "C"
	FormatPython Format = "PYTHON"
)

// Hunk represents a contiguous byte modification span between original and modified buffers.
type Hunk struct {
	Offset int
	Data   []byte
}

// ExtractHunks computes contiguous modified spans between orig and target.
func ExtractHunks(orig, target []byte) []Hunk {
	var hunks []Hunk
	i := 0
	n := len(target)
	for i < n {
		if i < len(orig) && orig[i] == target[i] {
			i++
			continue
		}
		start := i
		for i < n && (i >= len(orig) || orig[i] != target[i]) {
			i++
		}
		cp := make([]byte, i-start)
		copy(cp, target[start:i])
		hunks = append(hunks, Hunk{Offset: start, Data: cp})
	}
	return hunks
}

// CreateIPS generates a standard IPS binary patch ("PATCH" ... "EOF") from orig to target.
// IPS supports offsets up to 16MB - 1 (0xFFFFFF) and optional truncation extension when target < orig.
func CreateIPS(orig, target []byte) ([]byte, error) {
	if len(target) > ipsMaxOffset {
		return nil, fmt.Errorf("IPS 포맷은 최대 16MB(0xFFFFFF) 오프셋까지만 지원합니다 (현재 %d bytes)", len(target))
	}

	var out bytes.Buffer
	out.WriteString("PATCH")

	hunks := ExtractHunks(orig, target)
	for _, h := range hunks {
		off := h.Offset
		data := h.Data
		for len(data) > 0 {
			// Avoid writing offset 0x454F46 ("EOF") by stepping back 1 byte if possible.
			if off == ipsEOFMarker && off > 0 {
				off--
				prevByte := byte(0)
				if off < len(target) {
					prevByte = target[off]
				}
				data = append([]byte{prevByte}, data...)
			}

			// Check for RLE opportunity (>= 8 identical bytes)
			if len(data) >= 8 && isUniformRun(data[:8]) {
				runLen := 1
				for runLen < len(data) && runLen < 0xFFFF && data[runLen] == data[0] {
					runLen++
				}
				writeUint24BE(&out, off)
				binary.Write(&out, binary.BigEndian, uint16(0)) // RLE marker
				binary.Write(&out, binary.BigEndian, uint16(runLen))
				out.WriteByte(data[0])
				off += runLen
				data = data[runLen:]
				continue
			}

			chunkLen := len(data)
			if chunkLen > 0xFFFF {
				chunkLen = 0xFFFF
			}
			writeUint24BE(&out, off)
			binary.Write(&out, binary.BigEndian, uint16(chunkLen))
			out.Write(data[:chunkLen])
			off += chunkLen
			data = data[chunkLen:]
		}
	}

	out.WriteString("EOF")
	// IPS truncation extension (3-byte big-endian target size) if target is shorter than orig
	if len(target) < len(orig) {
		writeUint24BE(&out, len(target))
	}
	return out.Bytes(), nil
}

// ApplyIPS applies an IPS patch to orig and returns the patched byte slice.
func ApplyIPS(orig, patchData []byte) ([]byte, error) {
	if len(patchData) < 8 || string(patchData[:5]) != "PATCH" {
		return nil, errors.New("유효한 IPS 패치 헤더('PATCH')가 아닙니다")
	}

	out := make([]byte, len(orig))
	copy(out, orig)

	pos := 5
	for {
		if pos+3 > len(patchData) {
			return nil, errors.New("IPS 패치가 예기치 않게 종료되었습니다 (EOF 누락)")
		}
		if string(patchData[pos:pos+3]) == "EOF" {
			pos += 3
			// Optional 3-byte truncation length
			if pos+3 == len(patchData) {
				truncSize := readUint24BE(patchData[pos : pos+3])
				if truncSize < len(out) {
					out = out[:truncSize]
				}
			}
			break
		}

		offset := readUint24BE(patchData[pos : pos+3])
		pos += 3
		if pos+2 > len(patchData) {
			return nil, errors.New("IPS 레코드 크기가 손상되었습니다")
		}
		size := int(binary.BigEndian.Uint16(patchData[pos : pos+2]))
		pos += 2

		if size == 0 {
			// RLE record
			if pos+3 > len(patchData) {
				return nil, errors.New("IPS RLE 레코드가 손상되었습니다")
			}
			rleLen := int(binary.BigEndian.Uint16(patchData[pos : pos+2]))
			val := patchData[pos+2]
			pos += 3

			end := offset + rleLen
			if end > MaxPatchOutputSize {
				return nil, fmt.Errorf("IPS 출력 크기가 안전 상한(%d bytes)을 초과했습니다", MaxPatchOutputSize)
			}
			if end > len(out) {
				grown := make([]byte, end)
				copy(grown, out)
				out = grown
			}
			for i := offset; i < end; i++ {
				out[i] = val
			}
		} else {
			if pos+size > len(patchData) {
				return nil, errors.New("IPS 데이터 페이로드가 손상되었습니다")
			}
			end := offset + size
			if end > MaxPatchOutputSize {
				return nil, fmt.Errorf("IPS 출력 크기가 안전 상한(%d bytes)을 초과했습니다", MaxPatchOutputSize)
			}
			if end > len(out) {
				grown := make([]byte, end)
				copy(grown, out)
				out = grown
			}
			copy(out[offset:end], patchData[pos:pos+size])
			pos += size
		}
	}

	return out, nil
}

// CreateBPS generates a standard BPS ("BPS1") binary patch with CRC32 integrity verification.
func CreateBPS(orig, target []byte) ([]byte, error) {
	if len(target) > MaxPatchOutputSize {
		return nil, fmt.Errorf("BPS 대상 크기가 안전 상한(%d bytes)을 초과했습니다", MaxPatchOutputSize)
	}

	var out bytes.Buffer
	out.WriteString("BPS1")
	writeBPSNumber(&out, uint64(len(orig)))
	writeBPSNumber(&out, uint64(len(target)))
	writeBPSNumber(&out, 0) // metadata length = 0

	// Emit SourceRead (action 0) for matching runs, TargetRead (action 1) for differing runs.
	i := 0
	for i < len(target) {
		if i < len(orig) && orig[i] == target[i] {
			start := i
			for i < len(target) && i < len(orig) && orig[i] == target[i] {
				i++
			}
			length := uint64(i - start)
			writeBPSNumber(&out, ((length-1)<<2)|0) // SourceRead
		} else {
			start := i
			for i < len(target) && (i >= len(orig) || orig[i] != target[i]) {
				i++
			}
			length := uint64(i - start)
			writeBPSNumber(&out, ((length-1)<<2)|1) // TargetRead
			out.Write(target[start:i])
		}
	}

	srcCRC := crc32.ChecksumIEEE(orig)
	dstCRC := crc32.ChecksumIEEE(target)
	binary.Write(&out, binary.LittleEndian, srcCRC)
	binary.Write(&out, binary.LittleEndian, dstCRC)
	patchCRC := crc32.ChecksumIEEE(out.Bytes())
	binary.Write(&out, binary.LittleEndian, patchCRC)

	return out.Bytes(), nil
}

// ApplyBPS applies a standard BPS ("BPS1") binary patch with full Source/Target/Patch CRC32 validation.
func ApplyBPS(orig, patchData []byte) ([]byte, error) {
	if len(patchData) < 16 || string(patchData[:4]) != "BPS1" {
		return nil, errors.New("유효한 BPS 패치 헤더('BPS1')가 아닙니다")
	}

	footerStart := len(patchData) - 12
	expectedPatchCRC := binary.LittleEndian.Uint32(patchData[len(patchData)-4:])
	actualPatchCRC := crc32.ChecksumIEEE(patchData[:len(patchData)-4])
	if expectedPatchCRC != actualPatchCRC {
		return nil, fmt.Errorf("BPS 패치 파일 CRC32 불일치 (기대: 0x%08X, 실제: 0x%08X)", expectedPatchCRC, actualPatchCRC)
	}

	expectedSrcCRC := binary.LittleEndian.Uint32(patchData[footerStart : footerStart+4])
	expectedDstCRC := binary.LittleEndian.Uint32(patchData[footerStart+4 : footerStart+8])
	actualSrcCRC := crc32.ChecksumIEEE(orig)
	if expectedSrcCRC != actualSrcCRC {
		return nil, fmt.Errorf("원본 파일 CRC32 불일치 (기대: 0x%08X, 실제: 0x%08X) — 원본 파일이 패치 대상과 다릅니다", expectedSrcCRC, actualSrcCRC)
	}

	pos := 4
	srcSize, n, err := readBPSNumber(patchData[pos:footerStart])
	if err != nil {
		return nil, fmt.Errorf("BPS 원본 크기 파싱 실패: %w", err)
	}
	pos += n
	if srcSize != uint64(len(orig)) {
		return nil, fmt.Errorf("원본 파일 크기 불일치 (패치 기대: %d, 현재: %d)", srcSize, len(orig))
	}

	dstSize, n, err := readBPSNumber(patchData[pos:footerStart])
	if err != nil {
		return nil, fmt.Errorf("BPS 대상 크기 파싱 실패: %w", err)
	}
	pos += n
	if dstSize > MaxPatchOutputSize {
		return nil, fmt.Errorf("BPS 출력 크기가 안전 상한(%d bytes)을 초과했습니다", MaxPatchOutputSize)
	}

	metaLen, n, err := readBPSNumber(patchData[pos:footerStart])
	if err != nil {
		return nil, fmt.Errorf("BPS 메타데이터 길이 파싱 실패: %w", err)
	}
	pos += n
	if metaLen > uint64(footerStart-pos) {
		return nil, errors.New("BPS 메타데이터 범위가 손상되었습니다")
	}
	pos += int(metaLen)

	out := make([]byte, dstSize)
	outOff := 0
	srcRelOff := int64(0)
	dstRelOff := int64(0)

	for pos < footerStart {
		data, n, err := readBPSNumber(patchData[pos:footerStart])
		if err != nil {
			return nil, fmt.Errorf("BPS 액션 디코딩 실패: %w", err)
		}
		pos += n

		cmd := data & 3
		cmdLen := (data >> 2) + 1
		if cmdLen == 0 || cmdLen > uint64(len(out)-outOff) {
			return nil, errors.New("BPS 출력 버퍼 범위를 초과했습니다")
		}
		length := int(cmdLen)

		switch cmd {
		case 0: // SourceRead
			if outOff > len(orig) || length > len(orig)-outOff {
				return nil, errors.New("BPS SourceRead가 원본 범위를 초과했습니다")
			}
			copy(out[outOff:outOff+length], orig[outOff:outOff+length])
			outOff += length
		case 1: // TargetRead
			if length > footerStart-pos {
				return nil, errors.New("BPS TargetRead 데이터가 손상되었습니다")
			}
			copy(out[outOff:outOff+length], patchData[pos:pos+length])
			pos += length
			outOff += length
		case 2: // SourceCopy
			delta, n, err := readBPSNumber(patchData[pos:footerStart])
			if err != nil {
				return nil, fmt.Errorf("BPS SourceCopy 오프셋 파싱 실패: %w", err)
			}
			pos += n
			d, ok := decodeBPSSigned(delta)
			if !ok {
				return nil, errors.New("BPS SourceCopy 오프셋 오버플로")
			}
			nextSrc, ok := checkedAddInt64(srcRelOff, d)
			if !ok || nextSrc < 0 || int64(length) > int64(len(orig))-nextSrc {
				return nil, errors.New("BPS SourceCopy가 원본 범위를 초과했습니다")
			}
			srcRelOff = nextSrc
			copy(out[outOff:outOff+length], orig[srcRelOff:srcRelOff+int64(length)])
			srcRelOff += int64(length)
			outOff += length
		case 3: // TargetCopy
			delta, n, err := readBPSNumber(patchData[pos:footerStart])
			if err != nil {
				return nil, fmt.Errorf("BPS TargetCopy 오프셋 파싱 실패: %w", err)
			}
			pos += n
			d, ok := decodeBPSSigned(delta)
			if !ok {
				return nil, errors.New("BPS TargetCopy 오프셋 오버플로")
			}
			nextDst, ok := checkedAddInt64(dstRelOff, d)
			if !ok || nextDst < 0 || nextDst >= int64(outOff) {
				return nil, errors.New("BPS TargetCopy 오프셋이 유효하지 않습니다")
			}
			dstRelOff = nextDst
			for i := 0; i < length; i++ {
				out[outOff] = out[dstRelOff]
				outOff++
				dstRelOff++
			}
		}
	}

	if outOff != len(out) {
		return nil, fmt.Errorf("BPS 출력 길이가 불완전합니다 (%d / %d)", outOff, len(out))
	}
	actualDstCRC := crc32.ChecksumIEEE(out)
	if expectedDstCRC != actualDstCRC {
		return nil, fmt.Errorf("BPS 적용 결과 CRC32 불일치 (기대: 0x%08X, 실제: 0x%08X)", expectedDstCRC, actualDstCRC)
	}

	return out, nil
}

// CreateBSDiff generates a bsdiff-structured patch ("BSDIFFZ1" using zlib compression for ctrl/diff/extra streams,
// pure Go without CGO). ApplyBSDiff supports both standard "BSDIFF40" (bzip2) and "BSDIFFZ1" (zlib).
func CreateBSDiff(orig, target []byte) ([]byte, error) {
	if len(target) > MaxPatchOutputSize {
		return nil, fmt.Errorf("BSDiff 대상 크기가 안전 상한(%d bytes)을 초과했습니다", MaxPatchOutputSize)
	}

	var ctrlRaw, diffRaw, extraRaw bytes.Buffer
	minLen := len(orig)
	if len(target) < minLen {
		minLen = len(target)
	}

	// Control tuple: (addLen, extraLen, seekOffset)
	addLen := int64(minLen)
	extraLen := int64(0)
	if len(target) > len(orig) {
		extraLen = int64(len(target) - len(orig))
	}

	writeOfftin(&ctrlRaw, addLen)
	writeOfftin(&ctrlRaw, extraLen)
	writeOfftin(&ctrlRaw, 0)

	diffBytes := make([]byte, minLen)
	for i := 0; i < minLen; i++ {
		diffBytes[i] = target[i] - orig[i]
	}
	diffRaw.Write(diffBytes)
	if extraLen > 0 {
		extraRaw.Write(target[minLen:])
	}

	ctrlZ, err := zlibCompress(ctrlRaw.Bytes())
	if err != nil {
		return nil, err
	}
	diffZ, err := zlibCompress(diffRaw.Bytes())
	if err != nil {
		return nil, err
	}
	extraZ, err := zlibCompress(extraRaw.Bytes())
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.WriteString("BSDIFFZ1")
	writeOfftin(&out, int64(len(ctrlZ)))
	writeOfftin(&out, int64(len(diffZ)))
	writeOfftin(&out, int64(len(target)))
	out.Write(ctrlZ)
	out.Write(diffZ)
	out.Write(extraZ)
	return out.Bytes(), nil
}

// ApplyBSDiff applies either a standard "BSDIFF40" (bzip2) or "BSDIFFZ1" (zlib) patch to orig.
func ApplyBSDiff(orig, patchData []byte) ([]byte, error) {
	if len(patchData) < 32 {
		return nil, errors.New("BSDiff 패치 파일이 너무 짧습니다")
	}
	magic := string(patchData[:8])
	if magic != "BSDIFF40" && magic != "BSDIFFZ1" {
		return nil, fmt.Errorf("지원하지 않는 BSDiff 헤더입니다: %q", magic)
	}

	ctrlLen := readOfftin(patchData[8:16])
	diffLen := readOfftin(patchData[16:24])
	newSize := readOfftin(patchData[24:32])
	if ctrlLen < 0 || diffLen < 0 || newSize < 0 || newSize > MaxPatchOutputSize {
		return nil, errors.New("BSDiff 헤더 크기가 유효하지 않거나 안전 상한을 초과했습니다")
	}
	availPayload := int64(len(patchData)) - 32
	if ctrlLen > availPayload || diffLen > availPayload-ctrlLen {
		return nil, errors.New("BSDiff 스트림 오프셋이 파일 범위를 초과했습니다")
	}

	ctrlSlice := patchData[32 : 32+ctrlLen]
	diffSlice := patchData[32+ctrlLen : 32+ctrlLen+diffLen]
	extraSlice := patchData[32+ctrlLen+diffLen:]

	var ctrlR, diffR, extraR io.Reader
	if magic == "BSDIFF40" {
		ctrlR = bzip2.NewReader(bytes.NewReader(ctrlSlice))
		diffR = bzip2.NewReader(bytes.NewReader(diffSlice))
		extraR = bzip2.NewReader(bytes.NewReader(extraSlice))
	} else {
		ctrlRC, err := zlib.NewReader(bytes.NewReader(ctrlSlice))
		if err != nil {
			return nil, fmt.Errorf("BSDiff ctrl 스트림 압축 해제 실패: %w", err)
		}
		defer ctrlRC.Close()
		diffRC, err := zlib.NewReader(bytes.NewReader(diffSlice))
		if err != nil {
			return nil, fmt.Errorf("BSDiff diff 스트림 압축 해제 실패: %w", err)
		}
		defer diffRC.Close()
		extraRC, err := zlib.NewReader(bytes.NewReader(extraSlice))
		if err != nil {
			return nil, fmt.Errorf("BSDiff extra 스트림 압축 해제 실패: %w", err)
		}
		defer extraRC.Close()
		ctrlR, diffR, extraR = ctrlRC, diffRC, extraRC
	}

	out := make([]byte, newSize)
	oldPos := int64(0)
	newPos := int64(0)
	zeroProgressCount := 0
	var ctrlBuf [24]byte

	for newPos < newSize {
		if _, err := io.ReadFull(ctrlR, ctrlBuf[:]); err != nil {
			return nil, fmt.Errorf("BSDiff ctrl 블록 읽기 실패: %w", err)
		}
		addLen := readOfftin(ctrlBuf[0:8])
		extraLen := readOfftin(ctrlBuf[8:16])
		seekOff := readOfftin(ctrlBuf[16:24])

		if addLen < 0 || extraLen < 0 || addLen > newSize-newPos {
			return nil, errors.New("BSDiff add 길이가 유효하지 않습니다")
		}
		if addLen == 0 && extraLen == 0 {
			zeroProgressCount++
			if zeroProgressCount > 1024 {
				return nil, errors.New("BSDiff 컨트롤 스트림에 진행 없는 블록이 과도하게 포함되어 있습니다")
			}
		} else {
			zeroProgressCount = 0
		}
		if addLen > 0 {
			if _, err := io.ReadFull(diffR, out[newPos:newPos+addLen]); err != nil {
				return nil, fmt.Errorf("BSDiff diff 스트림 읽기 실패: %w", err)
			}
			origLen := int64(len(orig))
			for i := int64(0); i < addLen; i++ {
				if oldPos >= 0 {
					if oldPos < origLen && i < origLen-oldPos {
						out[newPos+i] += orig[oldPos+i]
					}
				} else {
					idx := oldPos + i
					if idx >= 0 && idx < origLen {
						out[newPos+i] += orig[idx]
					}
				}
			}
		}
		newPos += addLen
		nextOld, ok := checkedAddInt64(oldPos, addLen)
		if !ok {
			return nil, errors.New("BSDiff oldPos 정수 오버플로")
		}
		oldPos = nextOld

		if extraLen > newSize-newPos {
			return nil, errors.New("BSDiff extra 길이가 유효하지 않습니다")
		}
		if extraLen > 0 {
			if _, err := io.ReadFull(extraR, out[newPos:newPos+extraLen]); err != nil {
				return nil, fmt.Errorf("BSDiff extra 스트림 읽기 실패: %w", err)
			}
		}
		newPos += extraLen
		nextOld, ok = checkedAddInt64(oldPos, seekOff)
		if !ok {
			return nil, errors.New("BSDiff seekOff 정수 오버플로")
		}
		oldPos = nextOld
	}

	return out, nil
}

// ApplyAuto detects the patch format (IPS / BPS / BSDIFF40 / BSDIFFZ1) by magic bytes and applies it.
func ApplyAuto(orig, patchData []byte) ([]byte, Format, error) {
	if len(patchData) >= 5 && string(patchData[:5]) == "PATCH" {
		res, err := ApplyIPS(orig, patchData)
		return res, FormatIPS, err
	}
	if len(patchData) >= 4 && string(patchData[:4]) == "BPS1" {
		res, err := ApplyBPS(orig, patchData)
		return res, FormatBPS, err
	}
	if len(patchData) >= 8 && (string(patchData[:8]) == "BSDIFF40" || string(patchData[:8]) == "BSDIFFZ1") {
		res, err := ApplyBSDiff(orig, patchData)
		return res, FormatBSDiff, err
	}
	return nil, "", errors.New("지원하지 않는 패치 파일 포맷입니다 (.ips, .bps, .bsdiff 지원)")
}

// GeneratePythonPatcher generates a standalone Python 3 patcher script with SHA-256 verification and .bak backup.
func GeneratePythonPatcher(orig, target []byte, targetName string) string {
	if targetName == "" {
		targetName = "target.bin"
	}
	hunks := ExtractHunks(orig, target)
	origHash := sha256.Sum256(orig)
	dstHash := sha256.Sum256(target)

	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env python3\n")
	sb.WriteString("# Auto-generated standalone binary patcher by AGY-HEX v3.1\n")
	sb.WriteString("import hashlib, os, shutil, sys\n\n")
	sb.WriteString(fmt.Sprintf("ORIG_SIZE = %d\n", len(orig)))
	sb.WriteString(fmt.Sprintf("TARGET_SIZE = %d\n", len(target)))
	sb.WriteString(fmt.Sprintf("ORIG_SHA256 = %q\n", hex.EncodeToString(origHash[:])))
	sb.WriteString(fmt.Sprintf("TARGET_SHA256 = %q\n\n", hex.EncodeToString(dstHash[:])))
	sb.WriteString("PATCH_HUNKS = [\n")
	for _, h := range hunks {
		sb.WriteString(fmt.Sprintf("    (0x%08X, bytes.fromhex(%q)),\n", h.Offset, hex.EncodeToString(h.Data)))
	}
	sb.WriteString("]\n\n")
	sb.WriteString(fmt.Sprintf(`def apply_patch(path: str) -> None:
    with open(path, "rb") as f:
        data = bytearray(f.read())
    if len(data) != ORIG_SIZE or hashlib.sha256(data).hexdigest() != ORIG_SHA256:
        raise RuntimeError("Original file checksum/size mismatch! Aborting patch.")
    backup = path + ".bak"
    shutil.copy2(path, backup)
    if len(data) < TARGET_SIZE:
        data.extend(b"\x00" * (TARGET_SIZE - len(data)))
    elif len(data) > TARGET_SIZE:
        del data[TARGET_SIZE:]
    for off, payload in PATCH_HUNKS:
        data[off:off+len(payload)] = payload
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise RuntimeError("Post-patch SHA-256 verification failed!")
    tmp = path + ".agy_tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    print(f"[OK] Patched {path} ({len(PATCH_HUNKS)} hunks, backup: {backup})")

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else %q
    apply_patch(target)
`, targetName))
	return sb.String()
}

// GenerateCPatcher generates a standalone C99 binary patcher source file.
func GenerateCPatcher(orig, target []byte, targetName string) string {
	if targetName == "" {
		targetName = "target.bin"
	}
	hunks := ExtractHunks(orig, target)
	var sb strings.Builder
	sb.WriteString("/* Auto-generated standalone C99 binary patcher by AGY-HEX v3.1 */\n")
	sb.WriteString("#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <string.h>\n\n")
	sb.WriteString(fmt.Sprintf("#define ORIG_SIZE %dUL\n", len(orig)))
	sb.WriteString(fmt.Sprintf("#define TARGET_SIZE %dUL\n\n", len(target)))

	for idx, h := range hunks {
		sb.WriteString(fmt.Sprintf("static const uint8_t hunk_%d[] = { ", idx))
		for j, b := range h.Data {
			if j > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(fmt.Sprintf("0x%02X", b))
		}
		sb.WriteString(" };\n")
	}

	sb.WriteString("\ntypedef struct { size_t offset; const uint8_t *data; size_t len; } PatchHunk;\n")
	sb.WriteString(fmt.Sprintf("#define HUNKS_COUNT %dUL\n", len(hunks)))
	sb.WriteString("static const PatchHunk HUNKS[] = {\n")
	if len(hunks) == 0 {
		sb.WriteString("    { 0UL, NULL, 0UL }\n")
	} else {
		for idx, h := range hunks {
			sb.WriteString(fmt.Sprintf("    { 0x%08XUL, hunk_%d, %dUL },\n", h.Offset, idx, len(h.Data)))
		}
	}
	sb.WriteString("};\n\n")

	sb.WriteString(fmt.Sprintf(`int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : %q;
    FILE *in = fopen(path, "rb");
    if (!in) { perror("fopen"); return 1; }
    fseek(in, 0, SEEK_END);
    long fsz = ftell(in);
    fseek(in, 0, SEEK_SET);
    if (fsz != (long)ORIG_SIZE) {
        fprintf(stderr, "Error: size mismatch (expected %%lu, got %%ld)\n", (unsigned long)ORIG_SIZE, fsz);
        fclose(in);
        return 1;
    }
    size_t allocSz = (TARGET_SIZE > ORIG_SIZE) ? TARGET_SIZE : ORIG_SIZE;
    uint8_t *buf = (uint8_t *)calloc(allocSz ? allocSz : 1, 1);
    if (!buf) { fclose(in); return 1; }
    if (ORIG_SIZE > 0 && fread(buf, 1, ORIG_SIZE, in) != ORIG_SIZE) {
        fprintf(stderr, "Error: read failed\n"); free(buf); fclose(in); return 1;
    }
    fclose(in);

    size_t count = HUNKS_COUNT;
    for (size_t i = 0; i < count; i++) {
        memcpy(buf + HUNKS[i].offset, HUNKS[i].data, HUNKS[i].len);
    }

    FILE *out = fopen(path, "wb");
    if (!out) { perror("fopen write"); free(buf); return 1; }
    if (TARGET_SIZE > 0 && fwrite(buf, 1, TARGET_SIZE, out) != TARGET_SIZE) {
        fprintf(stderr, "Error: write failed\n"); free(buf); fclose(out); return 1;
    }
    fclose(out);
    free(buf);
    printf("[OK] Patched %%s (%%zu hunks)\n", path, count);
    return 0;
}
`, targetName))
	return sb.String()
}

// WriteFileAtomic writes data to path via a temp file + Flush + Sync + Close + atomic Rename.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agy_patch_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriterSize(tmp, 256*1024)
	if _, err := bw.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- Internal helpers ---

func isUniformRun(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	v := b[0]
	for _, c := range b[1:] {
		if c != v {
			return false
		}
	}
	return true
}

func writeUint24BE(w *bytes.Buffer, v int) {
	w.WriteByte(byte((v >> 16) & 0xFF))
	w.WriteByte(byte((v >> 8) & 0xFF))
	w.WriteByte(byte(v & 0xFF))
}

func readUint24BE(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

func writeBPSNumber(w *bytes.Buffer, data uint64) {
	for {
		x := byte(data & 0x7F)
		data >>= 7
		if data == 0 {
			w.WriteByte(0x80 | x)
			break
		}
		w.WriteByte(x)
		data--
	}
}

func readBPSNumber(b []byte) (uint64, int, error) {
	var data uint64
	var shift uint64 = 1
	for i := 0; i < len(b); i++ {
		x := b[i]
		v := uint64(x & 0x7F)
		if v > 0 && v > (math.MaxUint64-data)/shift {
			return 0, 0, errors.New("BPS VLQ 오버플로")
		}
		data += v * shift
		if (x & 0x80) != 0 {
			return data, i + 1, nil
		}
		if shift > math.MaxUint64>>7 {
			return 0, 0, errors.New("BPS VLQ 오버플로")
		}
		shift <<= 7
		if data > math.MaxUint64-shift {
			return 0, 0, errors.New("BPS VLQ 오버플로")
		}
		data += shift
	}
	return 0, 0, errors.New("BPS VLQ 조기 종료")
}

func decodeBPSSigned(v uint64) (int64, bool) {
	mag := v >> 1
	if mag > math.MaxInt64 {
		return 0, false
	}
	if (v & 1) != 0 {
		return -int64(mag), true
	}
	return int64(mag), true
}

func checkedAddInt64(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}

func writeOfftin(w *bytes.Buffer, x int64) {
	var buf [8]byte
	neg := x < 0
	var y uint64
	if neg {
		y = uint64(-x)
	} else {
		y = uint64(x)
	}
	for i := 0; i < 8; i++ {
		buf[i] = byte(y & 0xFF)
		y >>= 8
	}
	if neg {
		buf[7] |= 0x80
	}
	w.Write(buf[:])
}

func readOfftin(b []byte) int64 {
	var y uint64
	for i := 7; i >= 0; i-- {
		v := b[i]
		if i == 7 {
			v &= 0x7F
		}
		y = (y << 8) | uint64(v)
	}
	if (b[7] & 0x80) != 0 {
		return -int64(y)
	}
	return int64(y)
}

func zlibCompress(in []byte) ([]byte, error) {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	if _, err := zw.Write(in); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
