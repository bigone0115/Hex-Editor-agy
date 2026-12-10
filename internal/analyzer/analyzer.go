package analyzer

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

// HashEntry holds a single checksum or cryptographic digest result.
type HashEntry struct {
	Algorithm string
	Digest    string
}

// BlockEntropy holds the Shannon entropy of a single file block.
type BlockEntropy struct {
	Offset  int
	Entropy float64
}

// EntropyReport summarizes statistical byte distribution, entropy, and randomness tests across a payload.
type EntropyReport struct {
	OverallEntropy     float64
	Classification     string
	ByteCounts         [256]int
	MaxCount           int
	BlockEntropies     []BlockEntropy
	NullByteRatio      float64
	PrintableRatio     float64
	MostFrequentByte   byte
	MostFrequentCount  int
	ChiSquare          float64
	ArithmeticMean     float64
	SerialCorrelation  float64
	MonteCarloPi       float64
	MonteCarloPiErrPct float64
	RandomnessVerdict  string
}

type magicSig struct {
	prefix []byte
	label  string
}

var magicSignatures = []magicSig{
	{[]byte("AGY\x01"), "AGY Embedded Firmware Image (v1)"},
	{[]byte("ElfFile\x00"), "Windows Event Log (EVTX)"},
	{[]byte("regf"), "Windows Registry Hive (REGF)"},
	{[]byte("MAM\x04"), "Windows Compressed Prefetch (PF)"},
	{[]byte("\x4C\x00\x00\x00\x01\x14\x02\x00"), "Windows Shell Link Shortcut (LNK)"},
	{[]byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), "OLE2 Compound Document (DOC/XLS/MSI)"},
	{[]byte("EVF\x09\x0D\x0A\xFF\x00"), "EnCase Forensic Disk Image (E01/EWF)"},
	{[]byte("vhdxfile"), "Hyper-V Virtual Hard Disk (VHDX)"},
	{[]byte("KDMV"), "VMware Virtual Disk (VMDK)"},
	{[]byte("QFI\xFB"), "QEMU Copy-On-Write Disk (QCOW2)"},
	{[]byte("EFI PART"), "GUID Partition Table Header (GPT)"},
	{[]byte("LUKS\xBA\xBE"), "LUKS Encrypted Volume"},
	{[]byte("\x0A\x0D\x0D\x0A"), "PCAP Next Generation Capture (PCAPNG)"},
	{[]byte("\xD4\xC3\xB2\xA1"), "Packet Capture (PCAP Little-Endian)"},
	{[]byte("\xA1\xB2\xC3\xD4"), "Packet Capture (PCAP Big-Endian)"},
	{[]byte("\x4D\x3C\xB2\xA1"), "Packet Capture (PCAP Nanosecond LE)"},
	{[]byte("\xA1\xB2\x3C\x4D"), "Packet Capture (PCAP Nanosecond BE)"},
	{[]byte("\x7FELF"), "Linux / System V ELF Executable"},
	{[]byte("\xFE\xED\xFA\xCF"), "macOS Mach-O 64-bit Executable (BE)"},
	{[]byte("\xCF\xFA\xED\xFE"), "macOS Mach-O 64-bit Executable (LE)"},
	{[]byte("\xFE\xED\xFA\xCE"), "macOS Mach-O 32-bit Executable (BE)"},
	{[]byte("\xCE\xFA\xED\xFE"), "macOS Mach-O 32-bit Executable (LE)"},
	{[]byte("dex\n"), "Android Dalvik Executable (DEX)"},
	{[]byte("\x89PNG\r\n\x1A\n"), "PNG Image Data"},
	{[]byte("GIF87a"), "GIF Image (87a)"},
	{[]byte("GIF89a"), "GIF Image (89a)"},
	{[]byte("\xFF\xD8\xFF"), "JPEG Image Stream"},
	{[]byte("PK\x03\x04"), "ZIP / JAR / DOCX Archive"},
	{[]byte("Rar!\x1A\x07"), "RAR Archive"},
	{[]byte("7z\xBC\xAF\x27\x1C"), "7-Zip Archive"},
	{[]byte("\xFD7zXZ\x00"), "XZ Compressed Archive"},
	{[]byte("\x28\xB5\x2F\xFD"), "Zstandard Compressed Stream (ZSTD)"},
	{[]byte("BZh"), "BZip2 Compressed Stream"},
	{[]byte("\x1F\x8B\x08"), "GZIP Compressed Stream"},
	{[]byte("hsqs"), "SquashFS Filesystem Image (LE)"},
	{[]byte("sqsh"), "SquashFS Filesystem Image (BE)"},
	{[]byte("%PDF-"), "Adobe PDF Document"},
	{[]byte("SQLite format 3\x00"), "SQLite 3 Database"},
	{[]byte("\x00asm"), "WebAssembly (WASM) Binary Module"},
	{[]byte("\xCA\xFE\xBA\xBE"), "Java Class / Mach-O Fat Binary"},
	{[]byte("RIFF"), "RIFF Container (WAV / AVI / WebP)"},
	{[]byte("OggS"), "Ogg Multimedia Container"},
}

// DetectFileSignature identifies the binary format from magic bytes, sector/header offsets, or character heuristics.
func DetectFileSignature(data []byte) string {
	if len(data) == 0 {
		return "Empty Buffer (0 bytes)"
	}
	head := data
	if len(head) > 32 {
		head = head[:32]
	}
	for _, sig := range magicSignatures {
		if bytes.HasPrefix(head, sig.prefix) {
			return sig.label
		}
	}

	// Validated 2-byte signatures ("MZ" PE/DOS, "BM" BMP) to avoid plaintext false positives.
	if isValidMZHeader(data) {
		return "Windows PE / DOS Executable (MZ/COFF)"
	}
	if isValidBMPHeader(data) {
		return "Windows Bitmap (BMP)"
	}

	// Offset-based forensic & disk volume signatures
	if len(data) >= 8 && bytes.Equal(data[4:8], []byte("SCCA")) {
		return "Windows Prefetch Artifact (PF)"
	}
	if len(data) >= 11 && bytes.Equal(data[3:11], []byte("-FVE-FS-")) {
		return "BitLocker Encrypted Volume (FVE)"
	}
	if len(data) >= 11 && bytes.Equal(data[3:11], []byte("NTFS    ")) {
		return "NTFS Volume Boot Record (VBR)"
	}
	if len(data) >= 262 && bytes.Equal(data[257:262], []byte("ustar")) {
		return "POSIX TAR Archive (ustar)"
	}
	if len(data) >= 0x8006 && bytes.Equal(data[0x8001:0x8006], []byte("CD001")) {
		return "ISO 9660 Optical Disc Image"
	}
	if len(data) >= 520 && data[510] == 0x55 && data[511] == 0xAA && bytes.Equal(data[512:520], []byte("EFI PART")) {
		return "Disk Image — Protective MBR + GPT Partition Table"
	}
	if len(data) >= 512 && data[510] == 0x55 && data[511] == 0xAA {
		return "Master Boot Record / Boot Sector (0x55AA)"
	}

	if isUTF8Plaintext(data) {
		return "ASCII / UTF-8 Plaintext Data"
	}
	return "Raw Binary Stream (Unclassified)"
}

func isValidMZHeader(data []byte) bool {
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	if len(data) >= 64 {
		lfanew := binary.LittleEndian.Uint32(data[0x3C:0x40])
		if lfanew >= 64 && uint64(lfanew)+4 <= uint64(len(data)) && bytes.Equal(data[lfanew:lfanew+4], []byte("PE\x00\x00")) {
			return true
		}
	}
	// Classic DOS stub header ("MZ\x90\x00")
	if len(data) >= 4 && data[2] == 0x90 && data[3] == 0x00 {
		return true
	}
	// General DOS MZ executable header validation (rejects ASCII text like "MZ_REPORT: ...")
	if len(data) >= 28 {
		cblp := binary.LittleEndian.Uint16(data[2:4])
		cp := binary.LittleEndian.Uint16(data[4:6])
		cparhdr := binary.LittleEndian.Uint16(data[8:10])
		if cblp <= 512 && cp > 0 && cparhdr >= 2 && cparhdr <= 64 {
			limit := len(data)
			if limit > 64 {
				limit = 64
			}
			for _, b := range data[2:limit] {
				if b == 0 || b < 9 || (b > 13 && b < 32) || b >= 127 {
					return true
				}
			}
		}
	}
	return false
}

func isValidBMPHeader(data []byte) bool {
	if len(data) < 18 || data[0] != 'B' || data[1] != 'M' {
		return false
	}
	bfSize := binary.LittleEndian.Uint32(data[2:6])
	bfRes1 := binary.LittleEndian.Uint16(data[6:8])
	bfRes2 := binary.LittleEndian.Uint16(data[8:10])
	bfOffBits := binary.LittleEndian.Uint32(data[10:14])
	dibSize := binary.LittleEndian.Uint32(data[14:18])
	if bfRes1 != 0 || bfRes2 != 0 {
		return false
	}
	switch dibSize {
	case 12, 40, 52, 56, 64, 108, 124:
	default:
		return false
	}
	if bfOffBits < 14+dibSize {
		return false
	}
	if bfSize != 0 && bfSize < bfOffBits {
		return false
	}
	return true
}

func isUTF8Plaintext(data []byte) bool {
	sample := data
	truncated := false
	if len(sample) > 512 {
		sample = sample[:512]
		truncated = true
	}
	// Strip UTF-8 BOM if present
	if len(sample) >= 3 && sample[0] == 0xEF && sample[1] == 0xBB && sample[2] == 0xBF {
		sample = sample[3:]
	}
	if len(sample) == 0 {
		return false
	}
	// Trim trailing incomplete multi-byte UTF-8 rune caused by 512B sample cutoff
	if truncated {
		for cut := 1; cut <= 3 && cut < len(sample); cut++ {
			b := sample[len(sample)-cut]
			if b&0xC0 != 0x80 { // start byte
				if !utf8.FullRune(sample[len(sample)-cut:]) {
					sample = sample[:len(sample)-cut]
				}
				break
			}
		}
	}
	if len(sample) == 0 {
		return false
	}
	validBytes := 0
	for i := 0; i < len(sample); {
		b := sample[i]
		if b == 0 {
			return false // NUL byte disqualifies plaintext
		}
		if b < 0x80 {
			if (b >= 32 && b <= 126) || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v' {
				validBytes++
			}
			i++
			continue
		}
		r, sz := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && sz == 1 {
			i++
			continue
		}
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			validBytes += sz
		}
		i += sz
	}
	return float64(validBytes)/float64(len(sample)) > 0.92
}

// ComputeHashes calculates 8 checksum and cryptographic hash digests for data.
func ComputeHashes(data []byte) []HashEntry {
	var sum8 uint8
	var sum16 uint16
	var sum32 uint32
	for _, b := range data {
		sum8 += b
		sum16 += uint16(b)
		sum32 += uint32(b)
	}
	crc := crc32.ChecksumIEEE(data)
	adler := adler32.Checksum(data)
	m5 := md5.Sum(data)
	s1 := sha1.Sum(data)
	s256 := sha256.Sum256(data)

	return []HashEntry{
		{"Checksum-8 (Sum8)", fmt.Sprintf("0x%02X", sum8)},
		{"Checksum-16 (Sum16)", fmt.Sprintf("0x%04X", sum16)},
		{"Checksum-32 (Sum32)", fmt.Sprintf("0x%08X", sum32)},
		{"CRC-32 (IEEE 802.3)", fmt.Sprintf("0x%08X", crc)},
		{"Adler-32", fmt.Sprintf("0x%08X", adler)},
		{"MD5", strings.ToUpper(hex.EncodeToString(m5[:]))},
		{"SHA-1", strings.ToUpper(hex.EncodeToString(s1[:]))},
		{"SHA-256", strings.ToUpper(hex.EncodeToString(s256[:]))},
	}
}

// ComputeHashesReader streams through r in 64 KB chunks to compute all 8 digests with zero full-file copy.
func ComputeHashesReader(r io.Reader) ([]HashEntry, error) {
	if r == nil {
		return nil, nil
	}
	var sum8 uint8
	var sum16 uint16
	var sum32 uint32
	hCRC := crc32.NewIEEE()
	hAdler := adler32.New()
	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()

	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			for _, b := range chunk {
				sum8 += b
				sum16 += uint16(b)
				sum32 += uint32(b)
			}
			_, _ = hCRC.Write(chunk)
			_, _ = hAdler.Write(chunk)
			_, _ = hMD5.Write(chunk)
			_, _ = hSHA1.Write(chunk)
			_, _ = hSHA256.Write(chunk)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	return []HashEntry{
		{"Checksum-8 (Sum8)", fmt.Sprintf("0x%02X", sum8)},
		{"Checksum-16 (Sum16)", fmt.Sprintf("0x%04X", sum16)},
		{"Checksum-32 (Sum32)", fmt.Sprintf("0x%08X", sum32)},
		{"CRC-32 (IEEE 802.3)", fmt.Sprintf("0x%08X", hCRC.Sum32())},
		{"Adler-32", fmt.Sprintf("0x%08X", hAdler.Sum32())},
		{"MD5", strings.ToUpper(hex.EncodeToString(hMD5.Sum(nil)))},
		{"SHA-1", strings.ToUpper(hex.EncodeToString(hSHA1.Sum(nil)))},
		{"SHA-256", strings.ToUpper(hex.EncodeToString(hSHA256.Sum(nil)))},
	}, nil
}

// ShannonEntropy computes the information entropy in bits per byte (0.0 .. 8.0).
func ShannonEntropy(data []byte) float64 {
	total := len(data)
	if total == 0 {
		return 0.0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var ent float64
	invTotal := 1.0 / float64(total)
	for _, c := range counts {
		if c > 0 {
			p := float64(c) * invTotal
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

// ClassifyEntropy returns an engineering interpretation of the entropy score.
func ClassifyEntropy(entropy float64) string {
	switch {
	case entropy < 0.05:
		return "Uniform Padding / Single Byte (0.00 bits)"
	case entropy < 3.5:
		return "Low Entropy (Structured Header / Sparse Table)"
	case entropy < 5.3:
		return "Plaintext / Structured Text"
	case entropy < 6.8:
		return "Native Machine Code / Mixed Executable"
	default:
		return "High-Density Compressed or Encrypted Payload (> 6.8 bits)"
	}
}

func entropyFromCounts(counts *[256]int, n int) float64 {
	if n <= 0 {
		return 0.0
	}
	var ent float64
	invTotal := 1.0 / float64(n)
	for _, c := range counts {
		if c > 0 {
			p := float64(c) * invTotal
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

func resolveBlockSize(total, blockSize int) int {
	if blockSize < 16 {
		blockSize = 256
	}
	const maxBlocks = 256
	if (total+blockSize-1)/blockSize > maxBlocks {
		blockSize = (total + maxBlocks - 1) / maxBlocks
		if blockSize < 16 {
			blockSize = 16
		}
	}
	return blockSize
}

type statAccumulator struct {
	count      int64
	sum        float64
	sumSq      float64
	sumProd    float64
	firstByte  byte
	prevByte   byte
	hasFirst   bool
	mcBuf      [6]byte
	mcPos      int
	mcInside   int64
	mcTotal    int64
}

func (a *statAccumulator) feed(chunk []byte) {
	const mcRadiusSq = float64(0xFFFFFF) * float64(0xFFFFFF)
	for _, b := range chunk {
		fb := float64(b)
		a.sum += fb
		a.sumSq += fb * fb
		if !a.hasFirst {
			a.firstByte = b
			a.hasFirst = true
		} else {
			a.sumProd += float64(a.prevByte) * fb
		}
		a.prevByte = b
		a.count++

		a.mcBuf[a.mcPos] = b
		a.mcPos++
		if a.mcPos == 6 {
			x := float64(uint32(a.mcBuf[0])<<16 | uint32(a.mcBuf[1])<<8 | uint32(a.mcBuf[2]))
			y := float64(uint32(a.mcBuf[3])<<16 | uint32(a.mcBuf[4])<<8 | uint32(a.mcBuf[5]))
			if x*x+y*y <= mcRadiusSq {
				a.mcInside++
			}
			a.mcTotal++
			a.mcPos = 0
		}
	}
}

func finalizeEntropyReport(rep *EntropyReport, sampled int, acc *statAccumulator) {
	if sampled <= 0 {
		rep.Classification = "No Data"
		rep.RandomnessVerdict = "데이터 없음"
		return
	}
	invTotal := 1.0 / float64(sampled)
	expected := float64(sampled) / 256.0
	printableCount := 0
	var chiSq float64
	for i, c := range rep.ByteCounts {
		if c > 0 {
			p := float64(c) * invTotal
			rep.OverallEntropy -= p * math.Log2(p)
		}
		if expected > 0 {
			diff := float64(c) - expected
			chiSq += (diff * diff) / expected
		}
		if c > rep.MaxCount {
			rep.MaxCount = c
			rep.MostFrequentByte = byte(i)
			rep.MostFrequentCount = c
		}
		if i >= 0x20 && i <= 0x7E {
			printableCount += c
		}
	}
	rep.Classification = ClassifyEntropy(rep.OverallEntropy)
	rep.NullByteRatio = float64(rep.ByteCounts[0]) * invTotal
	rep.PrintableRatio = float64(printableCount) * invTotal
	rep.ChiSquare = chiSq

	if acc != nil && acc.count > 0 {
		n := float64(acc.count)
		rep.ArithmeticMean = acc.sum / n
		if acc.count >= 2 {
			// Circular wrap-around serial correlation (ent standard definition)
			sumProd := acc.sumProd + float64(acc.prevByte)*float64(acc.firstByte)
			denom := n*acc.sumSq - acc.sum*acc.sum
			if math.Abs(denom) > 1e-12 {
				rep.SerialCorrelation = (n*sumProd - acc.sum*acc.sum) / denom
			}
		}
		if acc.mcTotal > 0 {
			rep.MonteCarloPi = 4.0 * float64(acc.mcInside) / float64(acc.mcTotal)
			rep.MonteCarloPiErrPct = math.Abs(rep.MonteCarloPi-math.Pi) / math.Pi * 100.0
		}
	}

	switch {
	case rep.OverallEntropy >= 7.8 && rep.ChiSquare <= 360 && math.Abs(rep.ArithmeticMean-127.5) <= 5.0 && math.Abs(rep.SerialCorrelation) <= 0.06:
		rep.RandomnessVerdict = "강한 무작위 / 암호화 가능성 높음"
	case rep.OverallEntropy >= 6.8:
		rep.RandomnessVerdict = "고밀도 압축 스트림 또는 편향 난수"
	case rep.OverallEntropy >= 4.5:
		rep.RandomnessVerdict = "실행 코드 / 혼합 구조 데이터"
	default:
		rep.RandomnessVerdict = "저엔트로피 텍스트 / 구조화·패딩 데이터"
	}
}

// AnalyzeDistribution builds a full 256-bin histogram, block entropy heatmap, and randomness tests in a single pass.
func AnalyzeDistribution(data []byte, blockSize int) EntropyReport {
	var rep EntropyReport
	total := len(data)
	if total == 0 {
		rep.Classification = "No Data"
		rep.RandomnessVerdict = "데이터 없음"
		return rep
	}

	blockSize = resolveBlockSize(total, blockSize)
	rep.BlockEntropies = make([]BlockEntropy, 0, (total+blockSize-1)/blockSize)

	var blockCounts [256]int
	var acc statAccumulator
	for start := 0; start < total; start += blockSize {
		end := start + blockSize
		if end > total {
			end = total
		}
		blockCounts = [256]int{}
		slice := data[start:end]
		acc.feed(slice)
		for _, b := range slice {
			blockCounts[b]++
		}
		for i, c := range blockCounts {
			rep.ByteCounts[i] += c
		}
		rep.BlockEntropies = append(rep.BlockEntropies, BlockEntropy{
			Offset:  start,
			Entropy: entropyFromCounts(&blockCounts, len(slice)),
		})
	}
	finalizeEntropyReport(&rep, total, &acc)
	return rep
}

// AnalyzeDistributionReader builds a 256-bin histogram, block entropy heatmap, and randomness tests via bounded ReadAt chunks
// without materializing the entire file in memory.
func AnalyzeDistributionReader(r io.ReaderAt, total int, blockSize int) EntropyReport {
	var rep EntropyReport
	if r == nil || total <= 0 {
		rep.Classification = "No Data"
		rep.RandomnessVerdict = "데이터 없음"
		return rep
	}

	blockSize = resolveBlockSize(total, blockSize)

	const maxBlockSample = 64 * 1024
	allocLen := maxBlockSample
	if total < allocLen {
		allocLen = total
	}
	chunkBuf := make([]byte, allocLen)
	sampled := 0
	rep.BlockEntropies = make([]BlockEntropy, 0, (total+blockSize-1)/blockSize)

	var blockCounts [256]int
	var acc statAccumulator
	for start := 0; start < total; start += blockSize {
		end := start + blockSize
		if end > total {
			end = total
		}
		readLen := end - start
		if readLen > maxBlockSample {
			readLen = maxBlockSample
		}
		n, rerr := r.ReadAt(chunkBuf[:readLen], int64(start))
		if n <= 0 {
			break
		}
		blockCounts = [256]int{}
		slice := chunkBuf[:n]
		acc.feed(slice)
		for _, b := range slice {
			blockCounts[b]++
		}
		for i, c := range blockCounts {
			rep.ByteCounts[i] += c
		}
		sampled += n
		rep.BlockEntropies = append(rep.BlockEntropies, BlockEntropy{
			Offset:  start,
			Entropy: entropyFromCounts(&blockCounts, n),
		})
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			break
		}
	}

	finalizeEntropyReport(&rep, sampled, &acc)
	return rep
}
