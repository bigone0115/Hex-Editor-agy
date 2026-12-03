package analyzer

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"strings"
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

// EntropyReport summarizes statistical byte distribution and entropy across a payload.
type EntropyReport struct {
	OverallEntropy    float64
	Classification    string
	ByteCounts        [256]int
	MaxCount          int
	BlockEntropies    []BlockEntropy
	NullByteRatio     float64
	PrintableRatio    float64
	MostFrequentByte  byte
	MostFrequentCount int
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
	{[]byte("MZ"), "Windows PE / DOS Executable (MZ/COFF)"},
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
	{[]byte("BM"), "Windows Bitmap (BMP)"},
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

	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	printable := 0
	for _, b := range sample {
		if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 {
			printable++
		}
	}
	if float64(printable)/float64(len(sample)) > 0.92 {
		return "ASCII / UTF-8 Plaintext Data"
	}
	return "Raw Binary Stream (Unclassified)"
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

// AnalyzeDistribution builds a full 256-bin histogram and block entropy heatmap.
func AnalyzeDistribution(data []byte, blockSize int) EntropyReport {
	var rep EntropyReport
	total := len(data)
	if total == 0 {
		rep.Classification = "No Data"
		return rep
	}

	if total > 0 {
		// For very large binaries (>8MB), stride-sample for overall distribution so UI remains instant.
		stride := 1
		if total > 8*1024*1024 {
			stride = total / (4 * 1024 * 1024)
			if stride < 1 {
				stride = 1
			}
		}
		sampled := 0
		for i := 0; i < total; i += stride {
			rep.ByteCounts[data[i]]++
			sampled++
		}
		invTotal := 1.0 / float64(sampled)
		printableCount := 0
		for i, c := range rep.ByteCounts {
			if c > 0 {
				p := float64(c) * invTotal
				rep.OverallEntropy -= p * math.Log2(p)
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
	}

	if blockSize < 16 {
		blockSize = 256
	}
	if total/blockSize > 256 {
		blockSize = total / 256
		if blockSize < 16 {
			blockSize = 16
		}
	}

	rep.BlockEntropies = make([]BlockEntropy, 0, (total+blockSize-1)/blockSize)
	for start := 0; start < total; start += blockSize {
		end := start + blockSize
		if end > total {
			end = total
		}
		rep.BlockEntropies = append(rep.BlockEntropies, BlockEntropy{
			Offset:  start,
			Entropy: ShannonEntropy(data[start:end]),
		})
	}
	return rep
}

// AnalyzeDistributionReader builds a 256-bin histogram and block entropy heatmap via bounded ReadAt chunks
// without materializing the entire file in memory.
func AnalyzeDistributionReader(r io.ReaderAt, total int, blockSize int) EntropyReport {
	var rep EntropyReport
	if r == nil || total <= 0 {
		rep.Classification = "No Data"
		return rep
	}

	if blockSize < 16 {
		blockSize = 256
	}
	if total/blockSize > 256 {
		blockSize = total / 256
		if blockSize < 16 {
			blockSize = 16
		}
	}

	const maxBlockSample = 64 * 1024
	allocLen := maxBlockSample
	if total < allocLen {
		allocLen = total
	}
	chunkBuf := make([]byte, allocLen)
	sampled := 0
	rep.BlockEntropies = make([]BlockEntropy, 0, (total+blockSize-1)/blockSize)

	for start := 0; start < total; start += blockSize {
		end := start + blockSize
		if end > total {
			end = total
		}
		readLen := end - start
		if readLen > maxBlockSample {
			readLen = maxBlockSample
		}
		n, _ := r.ReadAt(chunkBuf[:readLen], int64(start))
		if n <= 0 {
			break
		}
		slice := chunkBuf[:n]
		for _, b := range slice {
			rep.ByteCounts[b]++
		}
		sampled += n
		rep.BlockEntropies = append(rep.BlockEntropies, BlockEntropy{
			Offset:  start,
			Entropy: ShannonEntropy(slice),
		})
	}

	if sampled > 0 {
		invTotal := 1.0 / float64(sampled)
		printableCount := 0
		for i, c := range rep.ByteCounts {
			if c > 0 {
				p := float64(c) * invTotal
				rep.OverallEntropy -= p * math.Log2(p)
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
	}
	return rep
}
