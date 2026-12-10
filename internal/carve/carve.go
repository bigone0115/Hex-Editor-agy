package carve

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/patch"
)

const (
	DefaultMaxDepth          = 4
	MaxAllowedDepth          = 8
	DefaultMaxTotalBytes     = 256 * 1024 * 1024 // 256 MiB
	MaxAllowedTotalBytes     = 512 * 1024 * 1024 // 512 MiB
	DefaultEntropyThreshold  = 7.5
	DefaultEntropyMinSpan    = 4096
	DefaultEntropyWindowSize = 1024

	streamChunkSize       = 256 * 1024
	streamOverlap         = 32
	maxCandidates         = 2048
	maxCandidateEvals     = 32768
	maxFailedDecompProbes = 1024
	maxPNGChunks          = 65536
	maxJPEGMarkers        = 65536
	maxZIPEntries         = 256
	maxZIPScanWindow      = 64 * 1024 * 1024
)

// Options configures streaming carving, recursive extraction limits, and high-entropy detection.
type Options struct {
	MaxDepth          int
	MaxTotalBytes     int64
	MaxDecompBytes    int64
	MaxCompRatio      int
	EntropyThreshold  float64
	EntropyMinSpan    int64
	EntropyWindowSize int
}

// DefaultOptions returns factory-safe carving limits aligned with checksum ZIP safety defaults.
func DefaultOptions() Options {
	csDef := checksum.DefaultInspectOptions()
	return Options{
		MaxDepth:          DefaultMaxDepth,
		MaxTotalBytes:     DefaultMaxTotalBytes,
		MaxDecompBytes:    csDef.ZIPMaxDecompBytes,
		MaxCompRatio:      csDef.ZIPMaxCompRatio,
		EntropyThreshold:  DefaultEntropyThreshold,
		EntropyMinSpan:    DefaultEntropyMinSpan,
		EntropyWindowSize: DefaultEntropyWindowSize,
	}
}

// OptionsFromChecksum builds carving options reusing the user's configured ZIP Deflate limits.
func OptionsFromChecksum(csOpts checksum.InspectOptions) Options {
	csOpts = checksum.SanitizeInspectOptions(csOpts)
	opts := DefaultOptions()
	opts.MaxDecompBytes = csOpts.ZIPMaxDecompBytes
	opts.MaxCompRatio = csOpts.ZIPMaxCompRatio
	return opts
}

// SanitizeOptions clamps Options into safe non-zero bounded limits.
func SanitizeOptions(opts Options) Options {
	def := DefaultOptions()
	if opts.MaxDepth < 0 || opts.MaxDepth > MaxAllowedDepth {
		opts.MaxDepth = def.MaxDepth
	}
	if opts.MaxTotalBytes <= 0 || opts.MaxTotalBytes > MaxAllowedTotalBytes {
		opts.MaxTotalBytes = def.MaxTotalBytes
	}
	csSan := checksum.SanitizeInspectOptions(checksum.InspectOptions{
		ZIPMaxDecompBytes: opts.MaxDecompBytes,
		ZIPMaxCompRatio:   opts.MaxCompRatio,
	})
	opts.MaxDecompBytes = csSan.ZIPMaxDecompBytes
	opts.MaxCompRatio = csSan.ZIPMaxCompRatio
	if math.IsNaN(opts.EntropyThreshold) || math.IsInf(opts.EntropyThreshold, 0) || opts.EntropyThreshold <= 0 || opts.EntropyThreshold > 8.0 {
		opts.EntropyThreshold = def.EntropyThreshold
	}
	if opts.EntropyMinSpan < 512 {
		opts.EntropyMinSpan = def.EntropyMinSpan
	}
	if opts.EntropyWindowSize < 256 || opts.EntropyWindowSize > 65536 {
		opts.EntropyWindowSize = def.EntropyWindowSize
	}
	return opts
}

// extractStep records one hop from root binary to a carved item so payloads can be re-extracted on demand.
type extractStep struct {
	Kind       string // "SLICE", "GZIP", "ZLIB", "ZIP_ENTRY"
	Offset     int64
	Length     int64
	EntryName  string
	EntryIndex int
}

// Result represents a single carved embedded file or container (optionally with recursive children).
type Result struct {
	ID              string
	ParentID        string
	Depth           int
	Offset          int64
	Length          int64
	LengthConfirmed bool
	Format          string
	Extension       string
	Confidence      int // 0..100
	Reason          string
	SourcePath      string
	RootOffset      int64 // Top-level offset in the root buffer for Hex Canvas jump
	RootLength      int64 // Top-level length in the root buffer
	Children        []Result

	steps       []extractStep
	skipRecurse bool
}

// HighEntropySpan marks a contiguous region suspected to be compressed or encrypted.
type HighEntropySpan struct {
	Offset  int64
	Length  int64
	Entropy float64
}

// Report aggregates all carved items, high-entropy suspicious spans, and safety diagnostics.
type Report struct {
	Results          []Result
	HighEntropySpans []HighEntropySpan
	TotalScanned     int64
	TotalExtracted   int64
	Warnings         []string
}

// FlatRow flattens the recursive carve tree for UI rendering or reporting.
type FlatRow struct {
	Item Result
}

// FlattenResults returns all carved results in pre-order depth-first traversal.
func FlattenResults(results []Result) []Result {
	var out []Result
	var walk func(list []Result)
	walk = func(list []Result) {
		for _, item := range list {
			out = append(out, item)
			if len(item.Children) > 0 {
				walk(item.Children)
			}
		}
	}
	walk(results)
	return out
}

// ToReportRows formats carved items into 5-column rows for Notion Markdown reports.
func (r Report) ToReportRows() [][5]string {
	flat := FlattenResults(r.Results)
	out := make([][5]string, 0, len(flat))
	for _, it := range flat {
		indent := ""
		if it.Depth > 0 {
			indent = strings.Repeat("└ ", it.Depth)
		}
		lenTxt := fmt.Sprintf("%d B (확정)", it.Length)
		if !it.LengthConfirmed {
			lenTxt = fmt.Sprintf("~%d B (길이 미확정)", it.Length)
		}
		out = append(out, [5]string{
			indent + it.SourcePath,
			it.Format,
			fmt.Sprintf("0x%08X", it.Offset),
			lenTxt,
			fmt.Sprintf("%d%% — %s", it.Confidence, it.Reason),
		})
	}
	return out
}

// ToEntropyReportRows formats high-entropy spans into 3-column rows for Notion Markdown reports.
func (r Report) ToEntropyReportRows() [][3]string {
	out := make([][3]string, 0, len(r.HighEntropySpans))
	for _, sp := range r.HighEntropySpans {
		out = append(out, [3]string{
			fmt.Sprintf("0x%08X", sp.Offset),
			fmt.Sprintf("%d B", sp.Length),
			fmt.Sprintf("%.3f bits/byte (압축/암호화 의심 구간)", sp.Entropy),
		})
	}
	return out
}

type scanState struct {
	opts           Options
	nextID         int
	totalExtracted int64
	warnings       []string
}

func (s *scanState) allocID() string {
	s.nextID++
	return fmt.Sprintf("carve_%04d", s.nextID)
}

func (s *scanState) addWarning(msg string) {
	if len(s.warnings) < 64 {
		s.warnings = append(s.warnings, msg)
	}
}

// Scan streams through r (of total length size) to locate embedded files, determine their lengths,
// recursively scan decompressed containers up to opts.MaxDepth, and detect high-entropy spans.
func Scan(r io.ReaderAt, size int64, opts Options) Report {
	opts = SanitizeOptions(opts)
	rep := Report{TotalScanned: size}
	if r == nil || size <= 0 {
		rep.Warnings = []string{"카빙할 바이너리 데이터가 비어 있습니다."}
		return rep
	}

	st := &scanState{opts: opts}
	rep.Results = st.scanStream(r, size, 0, "", "", nil, 0, 0)
	rep.HighEntropySpans = DetectHighEntropySpans(r, size, opts)
	rep.TotalExtracted = st.totalExtracted
	rep.Warnings = st.warnings
	return rep
}

// DetectHighEntropySpans scans r via streaming chunks and returns contiguous spans whose Shannon
// entropy exceeds opts.EntropyThreshold with length >= opts.EntropyMinSpan.
func DetectHighEntropySpans(r io.ReaderAt, size int64, opts Options) []HighEntropySpan {
	opts = SanitizeOptions(opts)
	if r == nil || size < opts.EntropyMinSpan {
		return nil
	}
	winSz := int64(opts.EntropyWindowSize)
	if winSz <= 0 {
		winSz = DefaultEntropyWindowSize
	}

	buf := make([]byte, 64*1024)
	var spans []HighEntropySpan
	var curStart int64 = -1
	var curLen int64
	var entWeightedSum float64

	flush := func() {
		if curStart >= 0 && curLen >= opts.EntropyMinSpan {
			spans = append(spans, HighEntropySpan{
				Offset:  curStart,
				Length:  curLen,
				Entropy: entWeightedSum / float64(curLen),
			})
		}
		curStart = -1
		curLen = 0
		entWeightedSum = 0
	}

	for base := int64(0); base < size; {
		toRead := int64(len(buf))
		if toRead > size-base {
			toRead = size - base
		}
		// Align chunk to window multiple when possible
		if toRead > winSz {
			toRead = (toRead / winSz) * winSz
		}
		n, err := r.ReadAt(buf[:toRead], base)
		if n <= 0 {
			break
		}
		chunk := buf[:n]
		for off := int64(0); off < int64(n); off += winSz {
			end := off + winSz
			if end > int64(n) {
				end = int64(n)
			}
			wLen := end - off
			if wLen < 256 {
				flush()
				continue
			}
			ent := analyzer.ShannonEntropy(chunk[off:end])
			if ent > opts.EntropyThreshold {
				if curStart < 0 {
					curStart = base + off
				}
				curLen += wLen
				entWeightedSum += ent * float64(wLen)
			} else {
				flush()
			}
		}
		base += int64(n)
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
	}
	flush()
	return spans
}

type rawCandidate struct {
	offset int64
	format string
	ext    string
}

func (s *scanState) scanStream(
	r io.ReaderAt,
	size int64,
	depth int,
	parentID string,
	parentPath string,
	parentSteps []extractStep,
	rootOff int64,
	rootLen int64,
) []Result {
	if r == nil || size < 2 {
		return nil
	}

	buf := make([]byte, streamChunkSize+streamOverlap)
	var results []Result
	var skipUntil int64
	evalCount := 0
	failedDecompProbes := 0
	decompCapWarned := false
	stopped := false

	for base := int64(0); base < size && !stopped; {
		if base < skipUntil {
			base = skipUntil
		}
		if base >= size {
			break
		}
		toRead := int64(streamChunkSize + streamOverlap)
		if toRead > size-base {
			toRead = size - base
		}
		n, err := r.ReadAt(buf[:toRead], base)
		if n < 2 {
			break
		}
		limit := n
		if limit > streamChunkSize {
			limit = streamChunkSize
		}

		for i := 0; i < limit; i++ {
			off := base + int64(i)
			if off < skipUntil {
				nextI := skipUntil - base
				if nextI >= int64(limit) {
					break
				}
				i = int(nextI) - 1
				continue
			}

			c, found := detectCandidateAt(buf[i:n], off, size)
			if !found {
				continue
			}

			if len(results) >= maxCandidates {
				s.addWarning(fmt.Sprintf("카빙 후보 수 상한(%d건)에 도달해 오프셋 0x%X 이후 탐색을 중단했습니다", maxCandidates, off))
				stopped = true
				break
			}
			if evalCount >= maxCandidateEvals {
				s.addWarning(fmt.Sprintf("카빙 시그니처 검사 상한(%d건)에 도달해 오프셋 0x%X 이후 탐색을 중단했습니다", maxCandidateEvals, off))
				stopped = true
				break
			}
			if (c.format == "GZIP" || c.format == "ZLIB") && failedDecompProbes >= maxFailedDecompProbes {
				if !decompCapWarned {
					s.addWarning(fmt.Sprintf("압축 스트림 실패 검사 상한(%d건) 도달로 오프셋 0x%X 이후 GZIP/ZLIB 추가 탐지를 생략합니다", maxFailedDecompProbes, off))
					decompCapWarned = true
				}
				continue
			}
			evalCount++

			res, ok := s.evaluateCandidate(r, size, c, depth)
			if !ok {
				if c.format == "GZIP" || c.format == "ZLIB" {
					failedDecompProbes++
				}
				continue
			}

			res.ID = s.allocID()
			res.ParentID = parentID
			res.Depth = depth
			label := fmt.Sprintf("%s@0x%X", res.Format, res.Offset)
			if parentPath != "" {
				res.SourcePath = parentPath + " -> " + label
			} else {
				res.SourcePath = label
			}

			step := extractStep{Kind: "SLICE", Offset: res.Offset, Length: res.Length}
			steps := make([]extractStep, len(parentSteps)+1)
			copy(steps, parentSteps)
			steps[len(parentSteps)] = step
			res.steps = steps

			if depth == 0 {
				res.RootOffset = res.Offset
				res.RootLength = res.Length
			} else {
				res.RootOffset = rootOff
				res.RootLength = rootLen
			}

			results = append(results, res)

			// Advance past confirmed solid binary containers to avoid noisy internal false positives
			// (e.g., zlib streams inside PNG IDAT chunks). Recursive formats are unpacked explicitly below.
			if res.LengthConfirmed && res.Length > 0 && (res.Format == "PNG" || res.Format == "JPEG" || res.Format == "GIF" || res.Format == "PDF" || res.Format == "SQLITE3" || res.Format == "EVTX" || res.Format == "ZIP" || res.Format == "GZIP" || res.Format == "ZLIB" || res.Format == "BMP" || res.Format == "SQUASHFS") {
				if res.Offset <= size-res.Length {
					skipUntil = res.Offset + res.Length
				}
			}
		}

		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
		nextBase := base + int64(limit)
		if skipUntil > nextBase {
			nextBase = skipUntil
		}
		base = nextBase
	}

	if len(results) == 0 {
		return nil
	}

	// Post-pass: bound any unconfirmed lengths to the next candidate's offset (or EOF).
	for i := range results {
		if !results[i].LengthConfirmed {
			upper := size - results[i].Offset
			if i+1 < len(results) && results[i+1].Offset > results[i].Offset {
				upper = results[i+1].Offset - results[i].Offset
			}
			if upper < 0 {
				upper = 0
			}
			results[i].Length = upper
			if len(results[i].steps) > 0 {
				results[i].steps[len(results[i].steps)-1].Length = upper
			}
			if results[i].Depth == 0 {
				results[i].RootLength = upper
			}
		}
	}

	// Recursive extraction pass for confirmed compressed streams and ZIP archives
	if depth < s.opts.MaxDepth {
		for i := range results {
			it := &results[i]
			if !it.LengthConfirmed || it.Length <= 0 || it.skipRecurse {
				continue
			}
			switch it.Format {
			case "GZIP", "ZLIB":
				s.recurseCompressed(r, it)
			case "ZIP":
				s.recurseZIP(r, it)
			}
		}
	}

	return results
}

func detectCandidateAt(win []byte, off, size int64) (rawCandidate, bool) {
	rem := len(win)
	if rem < 2 {
		return rawCandidate{}, false
	}
	b0 := win[0]
	switch b0 {
	case 'P': // ZIP: PK\x03\x04
		if rem >= 4 && win[1] == 'K' && win[2] == 0x03 && win[3] == 0x04 {
			return rawCandidate{off, "ZIP", ".zip"}, true
		}
	case 0x1F: // GZIP: 1F 8B 08
		if rem >= 3 && win[1] == 0x8B && win[2] == 0x08 {
			return rawCandidate{off, "GZIP", ".gz"}, true
		}
	case 0x78: // ZLIB common CMF=0x78
		if rem >= 2 {
			b1 := win[1]
			if (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA) && (int(b0)*256+int(b1))%31 == 0 {
				return rawCandidate{off, "ZLIB", ".zlib"}, true
			}
		}
	case 0x89: // PNG
		if rem >= 8 && bytes.Equal(win[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}) {
			return rawCandidate{off, "PNG", ".png"}, true
		}
	case 0xFF: // JPEG
		if rem >= 4 && win[1] == 0xD8 && win[2] == 0xFF && isValidJPEGSecondMarker(win[3]) {
			return rawCandidate{off, "JPEG", ".jpg"}, true
		}
	case 0x7F: // ELF
		if rem >= 6 && win[1] == 'E' && win[2] == 'L' && win[3] == 'F' &&
			(win[4] == 1 || win[4] == 2) && (win[5] == 1 || win[5] == 2) {
			return rawCandidate{off, "ELF", ".elf"}, true
		}
	case 'M': // PE (MZ)
		if rem >= 2 && win[1] == 'Z' && size-off >= 64 {
			return rawCandidate{off, "PE", ".exe"}, true
		}
	case 'B': // BMP
		if rem >= 14 && win[1] == 'M' && win[6] == 0 && win[7] == 0 && win[8] == 0 && win[9] == 0 {
			return rawCandidate{off, "BMP", ".bmp"}, true
		}
	case 'h': // SquashFS LE: "hsqs"
		if rem >= 4 && win[1] == 's' && win[2] == 'q' && win[3] == 's' {
			return rawCandidate{off, "SQUASHFS", ".sqfs"}, true
		}
	case 's': // SquashFS BE: "sqsh"
		if rem >= 4 && win[1] == 'q' && win[2] == 's' && win[3] == 'h' {
			return rawCandidate{off, "SQUASHFS", ".sqfs"}, true
		}
	case '7': // 7-Zip: 37 7A BC AF 27 1C
		if rem >= 6 && bytes.Equal(win[:6], []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}) {
			return rawCandidate{off, "7Z", ".7z"}, true
		}
	case 'R': // RAR4 / RAR5
		if rem >= 7 && bytes.Equal(win[:6], []byte{'R', 'a', 'r', '!', 0x1A, 0x07}) && (win[6] == 0x00 || win[6] == 0x01) {
			return rawCandidate{off, "RAR", ".rar"}, true
		}
	case 0xFD: // XZ: FD 37 7A 58 5A 00
		if rem >= 6 && bytes.Equal(win[:6], []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}) {
			return rawCandidate{off, "XZ", ".xz"}, true
		}
	case 0x5D: // LZMA-alone header (props=0x5D, dictSize power-of-2 4KiB..256MiB, 8-byte uncomp size)
		if rem >= 13 && win[1] == 0x00 && isPlausibleLZMAHeader(win[:13]) {
			return rawCandidate{off, "LZMA", ".lzma"}, true
		}
	case '%': // PDF: %PDF-1.x / %PDF-2.x
		if rem >= 7 && bytes.Equal(win[:5], []byte("%PDF-")) && (win[5] == '1' || win[5] == '2') && win[6] == '.' {
			return rawCandidate{off, "PDF", ".pdf"}, true
		}
	case 'S': // SQLite 3: "SQLite format 3\x00"
		if rem >= 16 && bytes.Equal(win[:16], []byte("SQLite format 3\x00")) {
			return rawCandidate{off, "SQLITE3", ".sqlite"}, true
		}
	case 'G': // GIF87a / GIF89a
		if rem >= 6 && (bytes.Equal(win[:6], []byte("GIF87a")) || bytes.Equal(win[:6], []byte("GIF89a"))) {
			return rawCandidate{off, "GIF", ".gif"}, true
		}
	case 'E': // Windows Event Log: "ElfFile\x00"
		if rem >= 8 && bytes.Equal(win[:8], []byte("ElfFile\x00")) {
			return rawCandidate{off, "EVTX", ".evtx"}, true
		}
	}
	return rawCandidate{}, false
}

func isValidJPEGSecondMarker(m byte) bool {
	return (m >= 0xE0 && m <= 0xEF) || m == 0xDB || m == 0xC0 || m == 0xC2 || m == 0xFE
}

func isPlausibleLZMAHeader(hdr []byte) bool {
	if len(hdr) < 13 || hdr[0] != 0x5D {
		return false
	}
	dict := binary.LittleEndian.Uint32(hdr[1:5])
	if dict < 4096 || dict > 256*1024*1024 || (dict&(dict-1)) != 0 {
		return false
	}
	uncomp := binary.LittleEndian.Uint64(hdr[5:13])
	return uncomp == math.MaxUint64 || (uncomp > 0 && uncomp <= 1024*1024*1024)
}

func (s *scanState) evaluateCandidate(r io.ReaderAt, size int64, c rawCandidate, _ int) (Result, bool) {
	base := Result{
		Offset:    c.offset,
		Format:    c.format,
		Extension: c.ext,
	}

	switch c.format {
	case "PNG":
		l, conf, ok, reason := determinePNGLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 98
		if !conf {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "JPEG":
		l, conf, ok, reason := determineJPEGLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 92
		if !conf {
			base.Confidence = 50
		}
		base.Reason = reason
		return base, true

	case "BMP":
		l, ok, reason := determineBMPLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = l > 0 && l <= size-c.offset
		base.Confidence = 90
		if !base.LengthConfirmed {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "PE":
		l, conf, ok, reason := determinePELength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf && l > 0 && l <= size-c.offset
		base.Confidence = 95
		if !base.LengthConfirmed {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "ELF":
		l, conf, ok, reason := determineELFLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf && l > 0 && l <= size-c.offset
		base.Confidence = 95
		if !base.LengthConfirmed {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "SQUASHFS":
		l, ok, reason := determineSquashFSLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = l > 0 && l <= size-c.offset
		base.Confidence = 95
		base.Reason = reason
		return base, true

	case "ZIP":
		l, conf, ok, reason := determineZIPLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 96
		if !conf {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "GZIP":
		l, conf, ok, skipRec, reason, warn := determineGzipLength(r, size, c.offset, s.opts)
		if warn != "" {
			s.addWarning(fmt.Sprintf("0x%X GZIP: %s", c.offset, warn))
		}
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.skipRecurse = skipRec
		base.Confidence = 94
		if !conf {
			base.Confidence = 45
		}
		base.Reason = reason
		return base, true

	case "ZLIB":
		l, conf, ok, skipRec, reason, warn := determineZlibLength(r, size, c.offset, s.opts)
		if warn != "" {
			s.addWarning(fmt.Sprintf("0x%X ZLIB: %s", c.offset, warn))
		}
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.skipRecurse = skipRec
		base.Confidence = 88
		if !conf {
			base.Confidence = 45
		}
		base.Reason = reason
		return base, true

	case "PDF":
		l, conf, ok, reason := determinePDFLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 94
		if !conf {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "SQLITE3":
		l, conf, ok, reason := determineSQLiteLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 97
		if !conf {
			base.Confidence = 60
		}
		base.Reason = reason
		return base, true

	case "GIF":
		l, conf, ok, reason := determineGIFLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 95
		if !conf {
			base.Confidence = 55
		}
		base.Reason = reason
		return base, true

	case "EVTX":
		l, conf, ok, reason := determineEVTXLength(r, size, c.offset)
		if !ok {
			return Result{}, false
		}
		base.Length = l
		base.LengthConfirmed = conf
		base.Confidence = 96
		if !conf {
			base.Confidence = 60
		}
		base.Reason = reason
		return base, true

	case "7Z", "RAR", "XZ", "LZMA":
		sigLabel := analyzer.DetectFileSignature(readHeadAt(r, c.offset, size, 16))
		if strings.HasPrefix(sigLabel, "Raw Binary") || strings.HasPrefix(sigLabel, "ASCII") {
			sigLabel = c.format + " 헤더 서명"
		}
		base.Length = 0
		base.LengthConfirmed = false
		base.Confidence = 70
		if c.format == "LZMA" {
			base.Confidence = 55
		}
		base.Reason = fmt.Sprintf("%s 탐지 (길이 미확정 — 다음 후보까지 상한 적용)", sigLabel)
		return base, true
	}

	return Result{}, false
}

// --- Format-Specific Length Determiners ---

func determinePNGLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 33 {
		return 0, false, false, ""
	}
	pos := off + 8
	var hdr [8]byte
	for idx := 0; idx < maxPNGChunks && pos <= size-12; idx++ {
		if err := readFullAt(r, hdr[:], pos); err != nil {
			break
		}
		cLen := int64(binary.BigEndian.Uint32(hdr[0:4]))
		if cLen > 0x7FFFFFFF {
			return 0, false, idx > 0, "PNG 청크 길이 손상 (길이 미확정)"
		}
		for _, ch := range hdr[4:8] {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
				if idx == 0 {
					return 0, false, false, ""
				}
				return 0, false, true, "PNG 청크 타입 손상 (길이 미확정)"
			}
		}
		if idx == 0 && string(hdr[4:8]) != "IHDR" {
			return 0, false, false, ""
		}
		if cLen > size-pos-12 {
			return 0, false, true, fmt.Sprintf("PNG 잘림 (%s 청크가 EOF 초과, 길이 미확정)", string(hdr[4:8]))
		}
		pos += 12 + cLen
		if string(hdr[4:8]) == "IEND" {
			return pos - off, true, true, fmt.Sprintf("PNG IEND 청크까지 %d개 청크 확정", idx+1)
		}
	}
	return 0, false, true, "PNG IEND 청크 누락 (길이 미확정)"
}

func determineJPEGLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 16 {
		return 0, false, false, ""
	}
	pos := off + 2
	var mHdr [4]byte
	for seg := 0; seg < maxJPEGMarkers && pos < size-1; seg++ {
		if err := readFullAt(r, mHdr[:2], pos); err != nil {
			break
		}
		if mHdr[0] != 0xFF {
			if seg == 0 {
				return 0, false, false, ""
			}
			return 0, false, true, "JPEG 마커 동기 손실 (길이 미확정)"
		}
		// Skip fill 0xFF bytes
		for mHdr[1] == 0xFF && pos < size-2 {
			pos++
			if err := readFullAt(r, mHdr[:2], pos); err != nil {
				return 0, false, true, "JPEG 잘림 (길이 미확정)"
			}
		}
		marker := mHdr[1]
		pos += 2
		if marker == 0xD9 { // EOI
			return pos - off, true, true, "JPEG EOI(FF D9) 마커 확정"
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			continue
		}
		if pos+2 > size {
			return 0, false, true, "JPEG 세그먼트 길이 잘림 (길이 미확정)"
		}
		if err := readFullAt(r, mHdr[:2], pos); err != nil {
			return 0, false, true, "JPEG 세그먼트 읽기 실패 (길이 미확정)"
		}
		segLen := int64(binary.BigEndian.Uint16(mHdr[:2]))
		if segLen < 2 || segLen > size-pos {
			if seg == 0 {
				return 0, false, false, ""
			}
			return 0, false, true, "JPEG 세그먼트 범위 초과 (길이 미확정)"
		}
		pos += segLen

		if marker == 0xDA { // SOS: scan entropy-coded stream to next marker / EOI
			nextPos, foundEOI, foundMarker := scanJPEGEntropyStream(r, size, pos)
			if foundEOI {
				return nextPos - off, true, true, "JPEG SOS -> EOI(FF D9) 확정"
			}
			if foundMarker {
				pos = nextPos
				continue
			}
			return 0, false, true, "JPEG EOI(FF D9) 누락 (길이 미확정)"
		}
	}
	return 0, false, true, "JPEG EOI(FF D9) 미발견 (길이 미확정)"
}

func scanJPEGEntropyStream(r io.ReaderAt, size, start int64) (int64, bool, bool) {
	buf := make([]byte, 32*1024)
	pos := start
	for pos < size {
		toRead := int64(len(buf))
		if toRead > size-pos {
			toRead = size - pos
		}
		n, err := r.ReadAt(buf[:toRead], pos)
		if n <= 0 {
			break
		}
		for i := 0; i < n; i++ {
			if buf[i] != 0xFF {
				continue
			}
			if i+1 >= n {
				// If we are at EOF or made no progress, stop immediately (prevents infinite loop on trailing 0xFF).
				if pos+int64(n) >= size || i == 0 {
					return pos + int64(n), false, false
				}
				// Re-read boundary byte with next chunk
				pos += int64(i)
				goto nextChunk
			}
			m := buf[i+1]
			if m == 0x00 || (m >= 0xD0 && m <= 0xD7) || m == 0xFF {
				if m != 0xFF {
					i++
				}
				continue
			}
			if m == 0xD9 {
				return pos + int64(i) + 2, true, false
			}
			return pos + int64(i), false, true
		}
		pos += int64(n)
	nextChunk:
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
		if pos == start && n == 1 {
			break
		}
	}
	return pos, false, false
}

func determineBMPLength(r io.ReaderAt, size, off int64) (int64, bool, string) {
	if size-off < 54 {
		return 0, false, ""
	}
	var hdr [54]byte
	if err := readFullAt(r, hdr[:], off); err != nil {
		return 0, false, ""
	}
	bfSize := int64(binary.LittleEndian.Uint32(hdr[2:6]))
	bfOffBits := int64(binary.LittleEndian.Uint32(hdr[10:14]))
	dibSize := binary.LittleEndian.Uint32(hdr[14:18])
	width := int32(binary.LittleEndian.Uint32(hdr[18:22]))
	height := int32(binary.LittleEndian.Uint32(hdr[22:26]))
	planes := binary.LittleEndian.Uint16(hdr[26:28])
	bpp := binary.LittleEndian.Uint16(hdr[28:30])
	compression := binary.LittleEndian.Uint32(hdr[30:34])

	if dibSize != 40 && dibSize != 52 && dibSize != 56 && dibSize != 108 && dibSize != 124 {
		return 0, false, ""
	}
	if width <= 0 || width > 65536 || height == 0 || height == math.MinInt32 {
		return 0, false, ""
	}
	absH := height
	if absH < 0 {
		absH = -absH
	}
	if absH > 65536 {
		return 0, false, ""
	}
	if planes != 1 || (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) {
		return 0, false, ""
	}
	if compression > 6 && (compression < 11 || compression > 13) {
		return 0, false, ""
	}
	minHdr := 14 + int64(dibSize)
	if bfSize < minHdr || bfOffBits < minHdr || bfOffBits > bfSize {
		return 0, false, ""
	}
	if bfSize > size-off {
		return 0, true, fmt.Sprintf("BMP 헤더 크기(%d B)가 파일 끝을 초과 (잘림)", bfSize)
	}
	return bfSize, true, fmt.Sprintf("BMP 헤더 bfSize=%d B (%dx%d %d bpp) 확정", bfSize, width, absH, bpp)
}

func determinePELength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	avail := size - off
	if avail < 64 {
		return 0, false, false, ""
	}
	var dos [64]byte
	if err := readFullAt(r, dos[:], off); err != nil {
		return 0, false, false, ""
	}
	lfanew := int64(binary.LittleEndian.Uint32(dos[60:64]))
	if lfanew < 64 || lfanew > avail-24 {
		return 0, false, false, ""
	}
	var nt [24]byte
	if err := readFullAt(r, nt[:], off+lfanew); err != nil {
		return 0, false, false, ""
	}
	if !bytes.Equal(nt[0:4], []byte{'P', 'E', 0, 0}) {
		return 0, false, false, ""
	}
	numSec := int(binary.LittleEndian.Uint16(nt[6:8]))
	optSize := int64(binary.LittleEndian.Uint16(nt[20:22]))
	if optSize < 24 || lfanew+24+optSize > avail {
		return 0, false, false, ""
	}

	optRead := optSize
	if optRead > 256 {
		optRead = 256
	}
	opt := make([]byte, optRead)
	if err := readFullAt(r, opt, off+lfanew+24); err != nil {
		return 0, false, false, ""
	}
	magic := binary.LittleEndian.Uint16(opt[0:2])
	if magic != 0x10B && magic != 0x20B {
		return 0, false, false, ""
	}
	peKind := "PE32"
	if magic == 0x20B {
		peKind = "PE32+"
	}

	truncated := false
	maxEnd := lfanew + 24 + optSize
	if len(opt) >= 64 {
		hdrSz := int64(binary.LittleEndian.Uint32(opt[60:64]))
		if hdrSz > avail {
			truncated = true
		} else if hdrSz > maxEnd {
			maxEnd = hdrSz
		}
	}

	// Optional Security Directory (Authenticode overlay)
	secDirOff := 128
	if magic == 0x20B {
		secDirOff = 144
	}
	if len(opt) >= secDirOff+8 {
		certOff := int64(binary.LittleEndian.Uint32(opt[secDirOff : secDirOff+4]))
		certSz := int64(binary.LittleEndian.Uint32(opt[secDirOff+4 : secDirOff+8]))
		if certOff > 0 && certSz > 0 {
			if certOff > avail || certSz > avail-certOff {
				truncated = true
			} else if certOff+certSz > maxEnd {
				maxEnd = certOff + certSz
			}
		}
	}

	secTable := lfanew + 24 + optSize
	secCap := numSec
	if secCap > 128 {
		secCap = 128
		truncated = true
	}
	var secHdr [40]byte
	for i := 0; i < secCap; i++ {
		so := secTable + int64(i)*40
		if so > avail || avail-so < 40 {
			truncated = true
			break
		}
		if err := readFullAt(r, secHdr[:], off+so); err != nil {
			truncated = true
			break
		}
		if so+40 > maxEnd {
			maxEnd = so + 40
		}
		rawSz := int64(binary.LittleEndian.Uint32(secHdr[16:20]))
		rawPtr := int64(binary.LittleEndian.Uint32(secHdr[20:24]))
		if rawSz > 0 {
			if rawPtr > avail || rawSz > avail-rawPtr {
				truncated = true
			} else if rawPtr+rawSz > maxEnd {
				maxEnd = rawPtr + rawSz
			}
		}
	}
	if truncated {
		return 0, false, true, fmt.Sprintf("%s 헤더/섹션(%d개) 범위가 EOF 초과 (잘림 — 길이 미확정)", peKind, numSec)
	}
	if maxEnd > avail {
		maxEnd = avail
	}
	return maxEnd, true, true, fmt.Sprintf("%s 헤더/섹션(%d개) 기반 최대 범위 확정", peKind, numSec)
}

func determineELFLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	avail := size - off
	if avail < 52 {
		return 0, false, false, ""
	}
	var ident [16]byte
	if err := readFullAt(r, ident[:], off); err != nil {
		return 0, false, false, ""
	}
	class := ident[4]
	dataEnc := ident[5]
	if (class != 1 && class != 2) || (dataEnc != 1 && dataEnc != 2) {
		return 0, false, false, ""
	}
	is64 := class == 2
	hdrLen := int64(52)
	if is64 {
		hdrLen = 64
	}
	if avail < hdrLen {
		return 0, false, false, ""
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if dataEnc == 2 {
		bo = binary.BigEndian
	}

	hdr := make([]byte, hdrLen)
	if err := readFullAt(r, hdr, off); err != nil {
		return 0, false, false, ""
	}

	var ePHOff, eSHOff uint64
	var ePHEnt, ePHNum, eSHEnt, eSHNum uint16
	if is64 {
		ePHOff = bo.Uint64(hdr[32:40])
		eSHOff = bo.Uint64(hdr[40:48])
		ePHEnt = bo.Uint16(hdr[54:56])
		ePHNum = bo.Uint16(hdr[56:58])
		eSHEnt = bo.Uint16(hdr[58:60])
		eSHNum = bo.Uint16(hdr[60:62])
	} else {
		ePHOff = uint64(bo.Uint32(hdr[28:32]))
		eSHOff = uint64(bo.Uint32(hdr[32:36]))
		ePHEnt = bo.Uint16(hdr[42:44])
		ePHNum = bo.Uint16(hdr[44:46])
		eSHEnt = bo.Uint16(hdr[46:48])
		eSHNum = bo.Uint16(hdr[48:50])
	}

	maxEnd := uint64(hdrLen)
	uAvail := uint64(avail)
	truncated := false
	updateMax := func(start, length uint64) {
		if length == 0 {
			return
		}
		if start > uAvail || length > uAvail-start {
			truncated = true
			return
		}
		if start+length > maxEnd {
			maxEnd = start + length
		}
	}

	minPH := uint16(32)
	if is64 {
		minPH = 56
	}
	if ePHOff > 0 && ePHNum > 0 && ePHEnt >= minPH {
		cnt := int(ePHNum)
		if cnt > 256 {
			cnt = 256
			truncated = true
		}
		phBuf := make([]byte, minPH)
		for i := 0; i < cnt; i++ {
			delta := uint64(i) * uint64(ePHEnt)
			if ePHOff > uAvail || delta > uAvail-ePHOff {
				truncated = true
				break
			}
			po := ePHOff + delta
			if uAvail-po < uint64(ePHEnt) {
				truncated = true
				break
			}
			updateMax(po, uint64(ePHEnt))
			if err := readFullAt(r, phBuf, off+int64(po)); err != nil {
				truncated = true
				break
			}
			var pOff, pFileSz uint64
			if is64 {
				pOff = bo.Uint64(phBuf[8:16])
				pFileSz = bo.Uint64(phBuf[32:40])
			} else {
				pOff = uint64(bo.Uint32(phBuf[4:8]))
				pFileSz = uint64(bo.Uint32(phBuf[16:20]))
			}
			updateMax(pOff, pFileSz)
		}
	}

	minSH := uint16(40)
	if is64 {
		minSH = 64
	}
	if eSHOff > 0 && eSHNum > 0 && eSHEnt >= minSH {
		cnt := int(eSHNum)
		if cnt > 512 {
			cnt = 512
			truncated = true
		}
		shBuf := make([]byte, minSH)
		for i := 0; i < cnt; i++ {
			delta := uint64(i) * uint64(eSHEnt)
			if eSHOff > uAvail || delta > uAvail-eSHOff {
				truncated = true
				break
			}
			so := eSHOff + delta
			if uAvail-so < uint64(eSHEnt) {
				truncated = true
				break
			}
			updateMax(so, uint64(eSHEnt))
			if err := readFullAt(r, shBuf, off+int64(so)); err != nil {
				truncated = true
				break
			}
			shType := bo.Uint32(shBuf[4:8])
			if shType == 8 { // SHT_NOBITS occupies no file bytes
				continue
			}
			var sOff, sSz uint64
			if is64 {
				sOff = bo.Uint64(shBuf[24:32])
				sSz = bo.Uint64(shBuf[32:40])
			} else {
				sOff = uint64(bo.Uint32(shBuf[16:20]))
				sSz = uint64(bo.Uint32(shBuf[20:24]))
			}
			updateMax(sOff, sSz)
		}
	}

	kind := "ELF32"
	if is64 {
		kind = "ELF64"
	}
	if truncated {
		return 0, false, true, fmt.Sprintf("%s 헤더/PH(%d)/SH(%d) 범위가 EOF 초과 (잘림 — 길이 미확정)", kind, ePHNum, eSHNum)
	}
	return int64(maxEnd), true, true, fmt.Sprintf("%s 헤더/PH(%d)/SH(%d) 기반 최대 범위 확정", kind, ePHNum, eSHNum)
}

func determineSquashFSLength(r io.ReaderAt, size, off int64) (int64, bool, string) {
	avail := size - off
	if avail < 96 {
		return 0, false, ""
	}
	var sb [96]byte
	if err := readFullAt(r, sb[:], off); err != nil {
		return 0, false, ""
	}
	var bo binary.ByteOrder
	endianLbl := "LE"
	if bytes.Equal(sb[0:4], []byte("hsqs")) {
		bo = binary.LittleEndian
	} else if bytes.Equal(sb[0:4], []byte("sqsh")) {
		bo = binary.BigEndian
		endianLbl = "BE"
	} else {
		return 0, false, ""
	}
	blockSize := bo.Uint32(sb[12:16])
	sMajor := bo.Uint16(sb[28:30])
	sMinor := bo.Uint16(sb[30:32])
	bytesUsed := bo.Uint64(sb[40:48])

	if sMajor != 4 || blockSize < 4096 || blockSize > 1048576 || (blockSize&(blockSize-1)) != 0 {
		return 0, false, ""
	}
	if bytesUsed < 96 || bytesUsed > uint64(avail) {
		return 0, true, fmt.Sprintf("SquashFS v%d.%d(%s) superblock bytes_used(%d B)가 파일 범위 초과", sMajor, sMinor, endianLbl, bytesUsed)
	}
	return int64(bytesUsed), true, fmt.Sprintf("SquashFS v%d.%d(%s) superblock bytes_used=%d B 확정", sMajor, sMinor, endianLbl, bytesUsed)
}

func determineZIPLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	avail := size - off
	if avail < 30 {
		return 0, false, false, ""
	}
	var lfh [30]byte
	if err := readFullAt(r, lfh[:], off); err != nil {
		return 0, false, false, ""
	}
	method := binary.LittleEndian.Uint16(lfh[8:10])
	nameLen := int64(binary.LittleEndian.Uint16(lfh[26:28]))
	extraLen := int64(binary.LittleEndian.Uint16(lfh[28:30]))
	if method > 99 || 30+nameLen+extraLen > avail {
		return 0, false, false, ""
	}

	// Scan forward for matching EOCD (PK\x05\x06) within bounded window
	scanMax := avail
	if scanMax > maxZIPScanWindow {
		scanMax = maxZIPScanWindow
	}
	lfhMinEnd := uint64(30 + nameLen + extraLen)
	chunk := make([]byte, 64*1024+22)
	for rel := int64(30); rel < scanMax; rel += 64 * 1024 {
		toRead := int64(len(chunk))
		if toRead > scanMax-rel {
			toRead = scanMax - rel
		}
		n, err := r.ReadAt(chunk[:toRead], off+rel)
		if n < 22 {
			break
		}
		limit := n - 21
		for i := 0; i < limit; i++ {
			if chunk[i] == 'P' && chunk[i+1] == 'K' && chunk[i+2] == 0x05 && chunk[i+3] == 0x06 {
				entries := binary.LittleEndian.Uint16(chunk[i+10 : i+12])
				cdSize := uint64(binary.LittleEndian.Uint32(chunk[i+12 : i+16]))
				cdOff := uint64(binary.LittleEndian.Uint32(chunk[i+16 : i+20]))
				commentLen := int64(binary.LittleEndian.Uint16(chunk[i+20 : i+22]))
				eocdRel := rel + int64(i)
				totalLen := eocdRel + 22 + commentLen
				if totalLen > avail {
					continue
				}
				// We started from a Local File Header (PK\x03\x04), so an empty-archive EOCD (entries==0, cdSize==0)
				// cannot belong to this ZIP (likely a Stored inner empty ZIP!).
				if entries == 0 || cdSize == 0 {
					continue
				}
				// Standard ZIP: Central Directory must sit strictly after first LFH and immediately precede EOCD.
				if cdOff >= lfhMinEnd && cdOff < uint64(eocdRel) && cdSize == uint64(eocdRel)-cdOff {
					var cdSig [4]byte
					if readFullAt(r, cdSig[:], off+int64(cdOff)) == nil && bytes.Equal(cdSig[:], []byte{'P', 'K', 0x01, 0x02}) {
						return totalLen, true, true, fmt.Sprintf("ZIP EOCD 기반 확정 (%d개 엔트리)", entries)
					}
				}
				// ZIP64: verify 20-byte ZIP64 EOCD Locator (PK\x06\x07) directly before EOCD and PK\x06\x06 adjacency.
				if eocdRel >= 20 {
					var loc [20]byte
					if readFullAt(r, loc[:], off+eocdRel-20) == nil && bytes.Equal(loc[0:4], []byte{'P', 'K', 0x06, 0x07}) {
						z64Off := binary.LittleEndian.Uint64(loc[8:16])
						if z64Off >= lfhMinEnd && z64Off+56 <= uint64(eocdRel-20) {
							var z64 [56]byte
							if readFullAt(r, z64[:], off+int64(z64Off)) == nil && bytes.Equal(z64[0:4], []byte{'P', 'K', 0x06, 0x06}) {
								z64Entries := binary.LittleEndian.Uint64(z64[32:40])
								z64CDSize := binary.LittleEndian.Uint64(z64[40:48])
								z64CDOff := binary.LittleEndian.Uint64(z64[48:56])
								if z64Entries > 0 && z64CDOff >= lfhMinEnd && z64CDOff < z64Off && z64CDSize == z64Off-z64CDOff {
									var cdSig [4]byte
									if readFullAt(r, cdSig[:], off+int64(z64CDOff)) == nil && bytes.Equal(cdSig[:], []byte{'P', 'K', 0x01, 0x02}) {
										return totalLen, true, true, fmt.Sprintf("ZIP64 EOCD 기반 확정 (%d개 엔트리)", z64Entries)
									}
								}
							}
						}
					}
				}
			}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
	}
	return 0, false, true, "ZIP LFH 탐지 (EOCD 미발견 — 길이 미확정)"
}

// countingReader tracks exact bytes read from an underlying io.Reader while supporting io.ByteReader.
type countingReader struct {
	br   *bufio.Reader
	read int64
}

func newCountingReader(r io.Reader) *countingReader {
	return &countingReader{br: bufio.NewReaderSize(r, 4096)}
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.br.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *countingReader) ReadByte() (byte, error) {
	b, err := c.br.ReadByte()
	if err == nil {
		c.read++
	}
	return b, err
}

func clampRatioCap(readCap int64, compSize uint64, maxRatio int) int64 {
	if compSize == 0 || maxRatio <= 0 || readCap <= 0 {
		return readCap
	}
	if compSize > uint64(math.MaxInt64/int64(maxRatio)) {
		return readCap
	}
	maxByRatio := int64(compSize) * int64(maxRatio)
	if maxByRatio < 4095 {
		// Outputs under 4096 B are exempt from ratio blocking.
		maxByRatio = 4095
	}
	if maxByRatio < readCap {
		return maxByRatio
	}
	return readCap
}

// probeDecompressStream reads a GZIP/ZLIB stream into a scratch buffer while dynamically enforcing
// both MaxDecompBytes and countingReader-based high compression ratio cutoffs before full expansion.
func probeDecompressStream(rc io.ReadCloser, cr *countingReader, opts Options) (written int64, hitSizeCap bool, hitRatioCap bool, ratioDetected int64, err error) {
	var scratch [32 * 1024]byte
	for {
		n, rerr := rc.Read(scratch[:])
		if n > 0 {
			written += int64(n)
			if written > opts.MaxDecompBytes {
				_ = rc.Close()
				return written, true, false, 0, nil
			}
			// Dynamic countingReader-based ratio guard to abort multi-megabyte bombs early.
			if cr.read > 0 {
				curRatio := written / cr.read
				if (written >= 256*1024 && curRatio > int64(opts.MaxCompRatio)*4) ||
					(written >= 1024*1024 && curRatio > int64(opts.MaxCompRatio)) {
					_ = rc.Close()
					return written, false, true, curRatio, nil
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = rc.Close()
			return written, false, false, 0, rerr
		}
	}
	if cerr := rc.Close(); cerr != nil {
		return written, false, false, 0, cerr
	}
	return written, false, false, 0, nil
}

func determineGzipLength(r io.ReaderAt, size, off int64, opts Options) (int64, bool, bool, bool, string, string) {
	avail := size - off
	if avail < 18 {
		return 0, false, false, false, "", ""
	}
	sr := io.NewSectionReader(r, off, avail)
	cr := newCountingReader(sr)
	gz, err := gzip.NewReader(cr)
	if err != nil {
		return 0, false, false, false, "", ""
	}
	gz.Multistream(false)

	written, hitSize, hitRatio, detRatio, derr := probeDecompressStream(gz, cr, opts)
	if hitSize {
		return 0, false, true, true, "GZIP 압축 해제 크기 상한 초과 (길이 미확정)", fmt.Sprintf("최대 비압축 출력 크기(%d MiB) 초과로 차단", opts.MaxDecompBytes/(1024*1024))
	}
	if hitRatio {
		return 0, false, true, true, fmt.Sprintf("GZIP 고압축비 폭탄 의심 (%d:1 조기 차단, 길이 미확정)", detRatio),
			fmt.Sprintf("압축비 상한(%d:1) 초과 (감지 %d:1) — 조기 차단 및 재귀 해제 생략", opts.MaxCompRatio, detRatio)
	}
	if derr != nil {
		return 0, false, false, false, "", ""
	}
	compLen := cr.read
	if compLen < 18 || compLen > avail {
		return 0, false, false, false, "", ""
	}
	if compLen > 0 && written >= 4096 && written/compLen > int64(opts.MaxCompRatio) {
		return compLen, true, true, true, fmt.Sprintf("GZIP 스트림 확정 (원본 %d B, 고압축비 %d:1 경고)", written, written/compLen),
			fmt.Sprintf("압축비 상한(%d:1) 초과 (감지 %d:1) — 재귀 해제 차단", opts.MaxCompRatio, written/compLen)
	}
	return compLen, true, true, false, fmt.Sprintf("GZIP 실제 디코딩 확정 (압축 %d B -> 원본 %d B)", compLen, written), ""
}

func determineZlibLength(r io.ReaderAt, size, off int64, opts Options) (int64, bool, bool, bool, string, string) {
	avail := size - off
	if avail < 8 {
		return 0, false, false, false, "", ""
	}
	sr := io.NewSectionReader(r, off, avail)
	cr := newCountingReader(sr)
	zr, err := zlib.NewReader(cr)
	if err != nil {
		return 0, false, false, false, "", ""
	}
	written, hitSize, hitRatio, detRatio, derr := probeDecompressStream(zr, cr, opts)
	if hitSize {
		return 0, false, false, true, "", fmt.Sprintf("ZLIB 최대 비압축 출력 크기(%d MiB) 초과로 차단", opts.MaxDecompBytes/(1024*1024))
	}
	if hitRatio {
		return 0, false, true, true, fmt.Sprintf("ZLIB 고압축비 폭탄 의심 (%d:1 조기 차단, 길이 미확정)", detRatio),
			fmt.Sprintf("압축비 상한(%d:1) 초과 (감지 %d:1) — 조기 차단 및 재귀 해제 생략", opts.MaxCompRatio, detRatio)
	}
	if derr != nil || written <= 0 {
		return 0, false, false, false, "", ""
	}
	compLen := cr.read
	if compLen < 6 || compLen > avail {
		return 0, false, false, false, "", ""
	}
	if compLen > 0 && written >= 4096 && written/compLen > int64(opts.MaxCompRatio) {
		return compLen, true, true, true, fmt.Sprintf("ZLIB 스트림 확정 (원본 %d B, 고압축비 %d:1 경고)", written, written/compLen),
			fmt.Sprintf("압축비 상한(%d:1) 초과 (감지 %d:1) — 재귀 해제 차단", opts.MaxCompRatio, written/compLen)
	}
	return compLen, true, true, false, fmt.Sprintf("ZLIB 실제 디코딩 확정 (압축 %d B -> 원본 %d B)", compLen, written), ""
}

// --- Recursive Container Extraction ---

func (s *scanState) recurseCompressed(r io.ReaderAt, parent *Result) {
	remBudget := s.opts.MaxTotalBytes - s.totalExtracted
	if remBudget <= 0 {
		s.addWarning(fmt.Sprintf("총 재귀 추출 상한(%d MiB) 도달로 %s 재귀 스캔 중단", s.opts.MaxTotalBytes/(1024*1024), parent.SourcePath))
		return
	}
	readCap := s.opts.MaxDecompBytes
	if readCap > remBudget {
		readCap = remBudget
	}

	raw, consumed, err := decompressStream(r, parent.Offset, parent.Length, parent.Format, readCap, s.opts.MaxCompRatio)
	if consumed > 0 {
		deduct := consumed
		if deduct > readCap {
			deduct = readCap
		}
		s.totalExtracted += deduct
	}
	if err != nil {
		s.addWarning(fmt.Sprintf("%s 재귀 해제 차단: %v", parent.SourcePath, err))
		return
	}
	if len(raw) == 0 {
		return
	}

	nextSteps := make([]extractStep, len(parent.steps)+1)
	copy(nextSteps, parent.steps)
	nextSteps[len(parent.steps)] = extractStep{Kind: parent.Format}

	children := s.scanStream(bytes.NewReader(raw), int64(len(raw)), parent.Depth+1, parent.ID, parent.SourcePath, nextSteps, parent.RootOffset, parent.RootLength)
	if len(children) > 0 {
		parent.Children = append(parent.Children, children...)
	}
}

func (s *scanState) recurseZIP(r io.ReaderAt, parent *Result) {
	sr := io.NewSectionReader(r, parent.Offset, parent.Length)
	zr, err := zip.NewReader(sr, parent.Length)
	if err != nil {
		s.addWarning(fmt.Sprintf("%s ZIP 재귀 열기 실패: %v", parent.SourcePath, err))
		return
	}

	for idx, f := range zr.File {
		if idx >= maxZIPEntries {
			s.addWarning(fmt.Sprintf("%s ZIP 엔트리 수 상한(%d개) 초과", parent.SourcePath, maxZIPEntries))
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if (f.Flags & 0x0001) != 0 {
			s.addWarning(fmt.Sprintf("%s/%s: 암호화된 ZIP 엔트리 건너뜀", parent.SourcePath, f.Name))
			continue
		}

		remBudget := s.opts.MaxTotalBytes - s.totalExtracted
		if remBudget <= 0 {
			s.addWarning(fmt.Sprintf("총 재귀 추출 상한(%d MiB) 도달로 ZIP 재귀 스캔 중단", s.opts.MaxTotalBytes/(1024*1024)))
			break
		}
		readCap := s.opts.MaxDecompBytes
		if readCap > remBudget {
			readCap = remBudget
		}
		effCap := clampRatioCap(readCap, f.CompressedSize64, s.opts.MaxCompRatio)
		ratioClamped := effCap < readCap

		rc, oerr := f.Open()
		if oerr != nil {
			s.addWarning(fmt.Sprintf("%s/%s 열기 실패: %v", parent.SourcePath, f.Name, oerr))
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, effCap+1))
		cerr := rc.Close()

		// Always charge decompressed bytes against the cumulative budget, even if blocked.
		deduct := int64(len(data))
		if deduct > readCap {
			deduct = readCap
		}
		s.totalExtracted += deduct

		if int64(len(data)) > effCap {
			if ratioClamped {
				s.addWarning(fmt.Sprintf("%s/%s: 압축비 상한(%d:1) 초과로 차단", parent.SourcePath, f.Name, s.opts.MaxCompRatio))
			} else {
				s.addWarning(fmt.Sprintf("%s/%s: 비압축 출력 크기 상한 초과로 차단", parent.SourcePath, f.Name))
			}
			continue
		}
		if rerr != nil || cerr != nil {
			s.addWarning(fmt.Sprintf("%s/%s 해제 오류로 건너뜀", parent.SourcePath, f.Name))
			continue
		}
		if f.CompressedSize64 > 0 && len(data) >= 4096 && uint64(len(data))/f.CompressedSize64 > uint64(s.opts.MaxCompRatio) {
			s.addWarning(fmt.Sprintf("%s/%s: 압축비 상한(%d:1) 초과로 차단", parent.SourcePath, f.Name, s.opts.MaxCompRatio))
			continue
		}

		entrySteps := make([]extractStep, len(parent.steps)+1)
		copy(entrySteps, parent.steps)
		entrySteps[len(parent.steps)] = extractStep{Kind: "ZIP_ENTRY", EntryName: f.Name, EntryIndex: idx}

		entryPath := fmt.Sprintf("%s -> %s", parent.SourcePath, f.Name)
		childSig := analyzer.DetectFileSignature(data)
		ext := sanitizeExtension(filepath.Ext(f.Name))
		entryNode := Result{
			ID:              s.allocID(),
			ParentID:        parent.ID,
			Depth:           parent.Depth + 1,
			Offset:          0,
			Length:          int64(len(data)),
			LengthConfirmed: true,
			Format:          "ZIP_ENTRY",
			Extension:       ext,
			Confidence:      95,
			Reason:          fmt.Sprintf("ZIP 내부 엔트리 '%s' (%s)", f.Name, childSig),
			SourcePath:      entryPath,
			RootOffset:      parent.RootOffset,
			RootLength:      parent.RootLength,
			steps:           entrySteps,
		}
		if parent.Depth+1 < s.opts.MaxDepth && len(data) >= 4 {
			sub := s.scanStream(bytes.NewReader(data), int64(len(data)), parent.Depth+2, entryNode.ID, entryPath, entrySteps, parent.RootOffset, parent.RootLength)
			if len(sub) > 0 {
				entryNode.Children = sub
			}
		}
		parent.Children = append(parent.Children, entryNode)
	}
}

func decompressStream(r io.ReaderAt, off, length int64, format string, maxBytes int64, maxRatio int) ([]byte, int64, error) {
	if length <= 0 || maxBytes <= 0 {
		return nil, 0, errors.New("유효하지 않은 스트림 길이 또는 상한")
	}
	effCap := clampRatioCap(maxBytes, uint64(length), maxRatio)
	ratioClamped := effCap < maxBytes

	sr := io.NewSectionReader(r, off, length)
	var rc io.ReadCloser
	var err error
	switch format {
	case "GZIP":
		gz, gerr := gzip.NewReader(sr)
		if gerr != nil {
			return nil, 0, gerr
		}
		gz.Multistream(false)
		rc = gz
	case "ZLIB":
		rc, err = zlib.NewReader(sr)
		if err != nil {
			return nil, 0, err
		}
	default:
		return nil, 0, fmt.Errorf("재귀 해제를 지원하지 않는 포맷: %s", format)
	}

	out, rerr := io.ReadAll(io.LimitReader(rc, effCap+1))
	cerr := rc.Close()
	consumed := int64(len(out))
	if int64(len(out)) > effCap {
		if ratioClamped {
			return nil, consumed, fmt.Errorf("압축비 상한(%d:1) 초과로 차단", maxRatio)
		}
		return nil, consumed, fmt.Errorf("비압축 출력 크기 상한(%d B) 초과", maxBytes)
	}
	if rerr != nil {
		return nil, consumed, rerr
	}
	if cerr != nil {
		return nil, consumed, cerr
	}
	if length > 0 && len(out) >= 4096 && int64(len(out))/length > int64(maxRatio) {
		return nil, consumed, fmt.Errorf("압축비 상한(%d:1) 초과 (감지 %d:1)", maxRatio, int64(len(out))/length)
	}
	return out, consumed, nil
}

// ExtractItem reconstructs the exact payload bytes of a top-level or nested carved Result on demand
// without keeping all carved payloads resident in memory.
func ExtractItem(r io.ReaderAt, size int64, item Result, opts Options) ([]byte, error) {
	opts = SanitizeOptions(opts)
	if r == nil || size <= 0 {
		return nil, errors.New("원본 버퍼가 비어 있습니다")
	}
	if len(item.steps) == 0 {
		// Fallback for manually constructed top-level Result
		if item.Offset < 0 || item.Length <= 0 || item.Offset > size || item.Length > size-item.Offset {
			return nil, errors.New("유효하지 않은 추출 범위입니다")
		}
		if item.Length > opts.MaxDecompBytes {
			return nil, fmt.Errorf("단일 추출 크기(%d B)가 안전 상한(%d B)을 초과했습니다", item.Length, opts.MaxDecompBytes)
		}
		out := make([]byte, item.Length)
		if err := readFullAt(r, out, item.Offset); err != nil {
			return nil, err
		}
		return out, nil
	}

	curR := r
	curSize := size
	var curData []byte

	for _, st := range item.steps {
		switch st.Kind {
		case "SLICE":
			if st.Offset < 0 || st.Length <= 0 || st.Offset > curSize || st.Length > curSize-st.Offset {
				return nil, fmt.Errorf("슬라이스 범위 초과 (0x%X + %d B)", st.Offset, st.Length)
			}
			if st.Length > opts.MaxTotalBytes {
				return nil, fmt.Errorf("추출 크기가 안전 상한(%d B)을 초과했습니다", opts.MaxTotalBytes)
			}
			buf := make([]byte, st.Length)
			if err := readFullAt(curR, buf, st.Offset); err != nil {
				return nil, err
			}
			curData = buf
			curR = bytes.NewReader(curData)
			curSize = int64(len(curData))

		case "GZIP", "ZLIB":
			dec, _, err := decompressStream(curR, 0, curSize, st.Kind, opts.MaxDecompBytes, opts.MaxCompRatio)
			if err != nil {
				return nil, err
			}
			curData = dec
			curR = bytes.NewReader(curData)
			curSize = int64(len(curData))

		case "ZIP_ENTRY":
			zr, err := zip.NewReader(curR, curSize)
			if err != nil {
				return nil, err
			}
			var target *zip.File
			if st.EntryIndex >= 0 && st.EntryIndex < len(zr.File) && zr.File[st.EntryIndex].Name == st.EntryName {
				target = zr.File[st.EntryIndex]
			} else {
				for _, f := range zr.File {
					if f.Name == st.EntryName {
						target = f
						break
					}
				}
			}
			if target == nil {
				return nil, fmt.Errorf("ZIP 엔트리 %q를 찾을 수 없습니다", st.EntryName)
			}
			effCap := clampRatioCap(opts.MaxDecompBytes, target.CompressedSize64, opts.MaxCompRatio)
			ratioClamped := effCap < opts.MaxDecompBytes
			rc, oerr := target.Open()
			if oerr != nil {
				return nil, oerr
			}
			dec, rerr := io.ReadAll(io.LimitReader(rc, effCap+1))
			cerr := rc.Close()
			if int64(len(dec)) > effCap {
				if ratioClamped {
					return nil, fmt.Errorf("ZIP 엔트리 '%s' 압축비 상한 초과", target.Name)
				}
				return nil, fmt.Errorf("ZIP 엔트리 '%s' 해제 크기 상한 초과", target.Name)
			}
			if rerr != nil {
				return nil, rerr
			}
			if cerr != nil {
				return nil, cerr
			}
			if target.CompressedSize64 > 0 && len(dec) >= 4096 && uint64(len(dec))/target.CompressedSize64 > uint64(opts.MaxCompRatio) {
				return nil, fmt.Errorf("ZIP 엔트리 '%s' 압축비 상한 초과", target.Name)
			}
			curData = dec
			curR = bytes.NewReader(curData)
			curSize = int64(len(curData))
		}
	}

	return curData, nil
}

// ExtractAllToDir atomically exports all carved items from rep into outDir using sanitized filenames.
func ExtractAllToDir(r io.ReaderAt, size int64, rep Report, outDir string, opts Options) (int, error) {
	opts = SanitizeOptions(opts)
	if strings.TrimSpace(outDir) == "" {
		return 0, errors.New("추출 대상 폴더가 지정되지 않았습니다")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return 0, err
	}

	flat := FlattenResults(rep.Results)
	var totalWritten int64
	exported := 0
	var lastErr error

	for idx, it := range flat {
		if totalWritten >= opts.MaxTotalBytes {
			return exported, fmt.Errorf("총 추출 상한(%d MiB)에 도달해 중단했습니다", opts.MaxTotalBytes/(1024*1024))
		}
		payload, err := ExtractItem(r, size, it, opts)
		if err != nil {
			lastErr = err
			continue
		}
		if totalWritten+int64(len(payload)) > opts.MaxTotalBytes {
			return exported, fmt.Errorf("총 추출 상한(%d MiB)을 초과해 중단했습니다", opts.MaxTotalBytes/(1024*1024))
		}
		ext := sanitizeExtension(it.Extension)
		safeFmt := sanitizeFilenamePart(it.Format)
		fileName := fmt.Sprintf("%03d_d%d_0x%08X_%s%s", idx+1, it.Depth, it.Offset, safeFmt, ext)
		fullPath := filepath.Join(outDir, fileName)
		if err := patch.WriteFileAtomic(fullPath, payload); err != nil {
			return exported, fmt.Errorf("파일 저장 실패 (%s): %w", fileName, err)
		}
		totalWritten += int64(len(payload))
		exported++
	}
	if exported == 0 && len(flat) > 0 && lastErr != nil {
		return 0, fmt.Errorf("모든 카빙 항목 추출 실패: %w", lastErr)
	}
	return exported, nil
}

func looksLikePDFContinuation(r io.ReaderAt, size, absOff int64) bool {
	if absOff >= size {
		return false
	}
	var peek [64]byte
	toRead := int64(len(peek))
	if toRead > size-absOff {
		toRead = size - absOff
	}
	n, _ := r.ReadAt(peek[:toRead], absOff)
	i := 0
	for i < n && (peek[i] == ' ' || peek[i] == '\t' || peek[i] == '\r' || peek[i] == '\n') {
		i++
	}
	if i >= n {
		return false
	}
	rest := peek[i:n]
	if bytes.HasPrefix(rest, []byte("%PDF-")) {
		return false
	}
	if bytes.HasPrefix(rest, []byte("xref")) || rest[0] == '%' {
		return true
	}
	// Incremental indirect object starts with "<digits> <digits> obj"
	if rest[0] >= '0' && rest[0] <= '9' {
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j < len(rest) && (rest[j] == ' ' || rest[j] == '\t') {
			return true
		}
	}
	return false
}

func determinePDFLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 18 {
		return 0, false, false, ""
	}
	const maxPDFScan = 64 * 1024 * 1024
	const maxIncrementalGap = 4 * 1024 * 1024
	rem := size - off
	if rem > maxPDFScan {
		rem = maxPDFScan
	}
	const chunkSz = 64 * 1024
	buf := make([]byte, chunkSz+16)
	var lastEOFEnd int64 = -1

	for rel := int64(0); rel < rem; rel += chunkSz {
		if lastEOFEnd > 0 && rel-lastEOFEnd > maxIncrementalGap {
			break
		}
		toRead := int64(chunkSz + 16)
		if rel+toRead > rem {
			toRead = rem - rel
		}
		n, _ := r.ReadAt(buf[:toRead], off+rel)
		if n < 5 {
			break
		}
		window := buf[:n]
		// Stop if a subsequent independent %PDF- header begins after the first 8 bytes
		searchStart := 0
		if rel == 0 {
			searchStart = 8
		}
		if nextHdr := bytes.Index(window[searchStart:], []byte("%PDF-")); nextHdr >= 0 {
			window = window[:searchStart+nextHdr]
			rem = rel + int64(len(window))
		}
		idx := 0
		for {
			j := bytes.Index(window[idx:], []byte("%%EOF"))
			if j < 0 {
				break
			}
			eofEnd := rel + int64(idx+j+5)
			// Consume optional trailing CR/LF
			k := idx + j + 5
			if k < len(window) && window[k] == '\r' {
				eofEnd++
				k++
			}
			if k < len(window) && window[k] == '\n' {
				eofEnd++
			}
			lastEOFEnd = eofEnd
			// Only keep scanning past %%EOF if immediately followed by a PDF incremental update;
			// prevents greedily swallowing subsequent unrelated embedded files.
			if !looksLikePDFContinuation(r, size, off+eofEnd) {
				return lastEOFEnd, true, true, fmt.Sprintf("PDF %%%%EOF 트레일러 확정 (%d B)", lastEOFEnd)
			}
			idx += j + 5
		}
	}
	if lastEOFEnd > 0 {
		return lastEOFEnd, true, true, fmt.Sprintf("PDF %%%%EOF 트레일러 확정 (%d B)", lastEOFEnd)
	}
	return 0, false, true, "PDF %%EOF 트레일러 미발견 (길이 미확정)"
}

func determineSQLiteLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 100 {
		return 0, false, false, ""
	}
	var hdr [100]byte
	if err := readFullAt(r, hdr[:], off); err != nil {
		return 0, false, false, ""
	}
	// Fixed SQLite payload fraction bytes: 64, 32, 32
	if hdr[21] != 64 || hdr[22] != 32 || hdr[23] != 32 {
		return 0, false, false, ""
	}
	rawPageSz := binary.BigEndian.Uint16(hdr[16:18])
	pageSz := int64(rawPageSz)
	if rawPageSz == 1 {
		pageSz = 65536
	} else if pageSz < 512 || pageSz > 32768 || (pageSz&(pageSz-1)) != 0 {
		return 0, false, false, ""
	}
	pageCnt := int64(binary.BigEndian.Uint32(hdr[28:32]))
	if pageCnt <= 0 {
		return 0, false, true, "SQLite 헤더 페이지 수 0 (길이 미확정)"
	}
	if pageCnt > (math.MaxInt64 / pageSz) {
		return 0, false, false, ""
	}
	total := pageSz * pageCnt
	if total <= size-off {
		return total, true, true, fmt.Sprintf("SQLite 페이지 크기(%d B) × %d 페이지 확정", pageSz, pageCnt)
	}
	return 0, false, true, fmt.Sprintf("SQLite 헤더 크기(%d B)가 잔여 파일 범위 초과 (길이 미확정)", total)
}

func determineGIFLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 14 {
		return 0, false, false, ""
	}
	var lsd [13]byte
	if err := readFullAt(r, lsd[:], off); err != nil {
		return 0, false, false, ""
	}
	w := binary.LittleEndian.Uint16(lsd[6:8])
	h := binary.LittleEndian.Uint16(lsd[8:10])
	if w == 0 || h == 0 {
		return 0, false, false, ""
	}
	pos := off + 13
	if (lsd[10] & 0x80) != 0 {
		gctColors := 1 << ((lsd[10] & 0x07) + 1)
		pos += int64(3 * gctColors)
	}

	skipSubBlocks := func(p int64) (int64, bool) {
		var b [1]byte
		for steps := 0; steps < 262144 && p < size; steps++ {
			if err := readFullAt(r, b[:], p); err != nil {
				return p, false
			}
			p++
			if b[0] == 0x00 {
				return p, true
			}
			p += int64(b[0])
		}
		return p, false
	}

	var tag [10]byte
	for blocks := 0; blocks < 65536 && pos < size; blocks++ {
		if err := readFullAt(r, tag[:1], pos); err != nil {
			break
		}
		switch tag[0] {
		case 0x3B: // GIF Trailer ';'
			pos++
			return pos - off, true, true, fmt.Sprintf("GIF %dx%d 트레일러(0x3B) 확정", w, h)
		case 0x21: // Extension Introducer
			if pos+2 > size {
				return 0, false, true, "GIF 확장 블록 잘림 (길이 미확정)"
			}
			nextPos, ok := skipSubBlocks(pos + 2)
			if !ok {
				return 0, false, true, "GIF 서브블록 잘림 (길이 미확정)"
			}
			pos = nextPos
		case 0x2C: // Image Descriptor (10 bytes total including 0x2C)
			if err := readFullAt(r, tag[:10], pos); err != nil {
				return 0, false, true, "GIF 이미지 디스크립터 잘림 (길이 미확정)"
			}
			pos += 10
			if (tag[9] & 0x80) != 0 {
				lctColors := 1 << ((tag[9] & 0x07) + 1)
				pos += int64(3 * lctColors)
			}
			if pos >= size {
				return 0, false, true, "GIF LZW 헤더 잘림 (길이 미확정)"
			}
			// Skip LZW minimum code size byte (1B) + data sub-blocks
			nextPos, ok := skipSubBlocks(pos + 1)
			if !ok {
				return 0, false, true, "GIF LZW 데이터 잘림 (길이 미확정)"
			}
			pos = nextPos
		case 0x00:
			pos++
		default:
			if blocks == 0 {
				return 0, false, false, ""
			}
			return 0, false, true, "GIF 블록 마커 비정상 (길이 미확정)"
		}
	}
	return 0, false, true, "GIF 트레일러(0x3B) 누락 (길이 미확정)"
}

func determineEVTXLength(r io.ReaderAt, size, off int64) (int64, bool, bool, string) {
	if size-off < 128 {
		return 0, false, false, ""
	}
	var hdr [128]byte
	if err := readFullAt(r, hdr[:], off); err != nil {
		return 0, false, false, ""
	}
	majVer := binary.LittleEndian.Uint16(hdr[38:40])
	hdrBlkSz := int64(binary.LittleEndian.Uint16(hdr[40:42]))
	numChunks := int64(binary.LittleEndian.Uint16(hdr[42:44]))
	flags := binary.LittleEndian.Uint32(hdr[120:124])
	if majVer != 3 || hdrBlkSz != 4096 {
		return 0, false, false, ""
	}
	// Bit 0 (ELF_LOGFILE_HEADER_DIRTY): header chunk count is stale/unreliable on live dirty logs.
	if (flags & 0x00000001) != 0 {
		return 0, false, true, fmt.Sprintf("EVTX v3 Dirty 플래그 감지 — 헤더 청크 수(%d개) 신뢰 불가 (길이 미확정)", numChunks)
	}
	total := hdrBlkSz + numChunks*65536
	if total <= size-off {
		return total, true, true, fmt.Sprintf("EVTX v3 헤더(4096 B) + %d개 청크 확정", numChunks)
	}
	return 0, false, true, fmt.Sprintf("EVTX 헤더 크기(%d B)가 잔여 파일 범위 초과 (길이 미확정)", total)
}

func sanitizeExtension(ext string) string {
	if len(ext) < 2 || len(ext) > 16 || ext[0] != '.' {
		return ".bin"
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return ".bin"
		}
	}
	return ext
}

func sanitizeFilenamePart(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	if sb.Len() == 0 {
		return "item"
	}
	return sb.String()
}

func readFullAt(r io.ReaderAt, dst []byte, off int64) error {
	if len(dst) == 0 {
		return nil
	}
	n, err := r.ReadAt(dst, off)
	if n == len(dst) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func readHeadAt(r io.ReaderAt, off, size, maxLen int64) []byte {
	if off < 0 || off >= size || maxLen <= 0 {
		return nil
	}
	n := maxLen
	if n > size-off {
		n = size - off
	}
	buf := make([]byte, n)
	got, _ := r.ReadAt(buf, off)
	return buf[:got]
}
