package diff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// ResyncEntry describes a resynchronized byte difference with independent left and right offsets.
type ResyncEntry struct {
	LeftOffset  int
	LeftLength  int
	RightOffset int
	RightLength int
	LeftHex     string
	RightHex    string
	Kind        string // "MODIFIED", "INSERTED", "DELETED"
}

// ResyncOptions configures the sliding-window anchor resynchronization diff engine.
type ResyncOptions struct {
	WindowSize int // Lookahead window in bytes on each mismatch (default 4096, max 16384)
	MinSyncLen int // Minimum consecutive equal bytes required to re-lock alignment (default 8, min 4)
	MaxEntries int // Maximum diff entries collected (default 1000)
	MaxBytes   int // Maximum bytes scanned per side in Reader mode (default 16 MiB)
}

// ResyncResult holds resynchronized diff blocks and alignment-aware similarity metrics.
type ResyncResult struct {
	Entries       []ResyncEntry
	Stats         DiffStats
	Truncated     bool
	TruncatedNote string
}

// DefaultResyncOptions returns safe, responsive defaults for binary resynchronization diffing.
func DefaultResyncOptions() ResyncOptions {
	return ResyncOptions{
		WindowSize: 4096,
		MinSyncLen: 8,
		MaxEntries: 1000,
		MaxBytes:   16 * 1024 * 1024,
	}
}

func normalizeResyncOptions(opts ResyncOptions) ResyncOptions {
	def := DefaultResyncOptions()
	if opts.WindowSize <= 0 {
		opts.WindowSize = def.WindowSize
	}
	if opts.WindowSize > 16384 {
		opts.WindowSize = 16384
	}
	if opts.MinSyncLen <= 0 {
		opts.MinSyncLen = def.MinSyncLen
	}
	if opts.MinSyncLen < 4 {
		opts.MinSyncLen = 4
	}
	if opts.MinSyncLen > 64 {
		opts.MinSyncLen = 64
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = def.MaxEntries
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = def.MaxBytes
	}
	return opts
}

type anchorPosPair struct {
	p0    int32
	p1    int32
	count uint8
}

// CompareResync performs sliding-window anchor resynchronization between left and right,
// detecting true INSERTED, DELETED, and MODIFIED hunks even when earlier bytes shift offsets.
func CompareResync(left, right []byte, opts ResyncOptions) ResyncResult {
	opts = normalizeResyncOptions(opts)
	lLen, rLen := len(left), len(right)
	maxLen := lLen
	if rLen > maxLen {
		maxLen = rLen
	}
	minLen := lLen
	if rLen < minLen {
		minLen = rLen
	}

	res := ResyncResult{
		Entries: make([]ResyncEntry, 0, 32),
		Stats: DiffStats{
			LeftSize:    int64(lLen),
			RightSize:   int64(rLen),
			CommonSize:  int64(minLen),
			LengthDelta: int64(rLen - lLen),
		},
	}
	if maxLen == 0 {
		res.Stats.SimilarityPct = 100.0
		return res
	}

	emit := func(lOff, lSz, rOff, rSz int) {
		if lSz == 0 && rSz == 0 {
			return
		}
		if len(res.Entries) >= opts.MaxEntries {
			res.Truncated = true
			return
		}
		var kind, lHex, rHex string
		switch {
		case lSz == 0 && rSz > 0:
			kind = "INSERTED"
			lHex = "(없음)"
			rHex = formatHexSlice(right[rOff:rOff+rSz], 16)
		case lSz > 0 && rSz == 0:
			kind = "DELETED"
			lHex = formatHexSlice(left[lOff:lOff+lSz], 16)
			rHex = "(없음)"
		default:
			kind = "MODIFIED"
			lHex = formatHexSlice(left[lOff:lOff+lSz], 16)
			rHex = formatHexSlice(right[rOff:rOff+rSz], 16)
		}
		res.Entries = append(res.Entries, ResyncEntry{
			LeftOffset:  lOff,
			LeftLength:  lSz,
			RightOffset: rOff,
			RightLength: rSz,
			LeftHex:     lHex,
			RightHex:    rHex,
			Kind:        kind,
		})
	}

	// Reusable 4-byte anchor index for lookahead windows (allocated lazily only when needed).
	var rightIndex map[uint32]anchorPosPair

	findAnchor := func(lBase, rBase int) (bestDL, bestDR int, found bool) {
		lAvail := lLen - lBase
		rAvail := rLen - rBase
		minSync := opts.MinSyncLen
		if lAvail < minSync || rAvail < minSync {
			return 0, 0, false
		}
		maxDL := lAvail - minSync
		if maxDL > opts.WindowSize {
			maxDL = opts.WindowSize
		}
		maxDR := rAvail - minSync
		if maxDR > opts.WindowSize {
			maxDR = opts.WindowSize
		}

		bestCost := opts.WindowSize*2 + 1
		consider := func(dl, dr int) {
			cost := dl + dr
			// Slight preference for in-place equal-length modification on ties.
			better := !found || cost < bestCost || (cost == bestCost && dl == dr && bestDL != bestDR)
			if better {
				bestDL, bestDR = dl, dr
				bestCost = cost
				found = true
			}
		}

		// Fast path: check small pure insertion, pure deletion, or in-place replacement (<= 64B).
		fastLim := 64
		if fastLim > maxDR {
			fastLim = maxDR
		}
		for dr := 1; dr <= fastLim; dr++ {
			if bytes.Equal(left[lBase:lBase+minSync], right[rBase+dr:rBase+dr+minSync]) {
				consider(0, dr)
				break
			}
		}
		fastLimL := 64
		if fastLimL > maxDL {
			fastLimL = maxDL
		}
		for dl := 1; dl <= fastLimL; dl++ {
			if bytes.Equal(left[lBase+dl:lBase+dl+minSync], right[rBase:rBase+minSync]) {
				consider(dl, 0)
				break
			}
		}
		fastDiag := fastLim
		if fastLimL < fastDiag {
			fastDiag = fastLimL
		}
		for k := 1; k <= fastDiag; k++ {
			if 2*k > bestCost {
				break
			}
			if bytes.Equal(left[lBase+k:lBase+k+minSync], right[rBase+k:rBase+k+minSync]) {
				consider(k, k)
				break
			}
		}
		if found && bestCost <= 64 {
			return bestDL, bestDR, true
		}

		// Indexed 4-byte anchor search over the bounded lookahead window.
		if rightIndex == nil {
			rightIndex = make(map[uint32]anchorPosPair, 512)
		} else {
			clear(rightIndex)
		}
		for dr := 0; dr <= maxDR; dr++ {
			key := binary.LittleEndian.Uint32(right[rBase+dr : rBase+dr+4])
			pair := rightIndex[key]
			if pair.count == 0 {
				pair.p0 = int32(dr)
				pair.count = 1
				rightIndex[key] = pair
			} else if pair.count == 1 {
				pair.p1 = int32(dr)
				pair.count = 2
				rightIndex[key] = pair
			}
		}

		for dl := 0; dl <= maxDL; dl++ {
			if found && dl >= bestCost {
				break
			}
			key := binary.LittleEndian.Uint32(left[lBase+dl : lBase+dl+4])
			pair, ok := rightIndex[key]
			if !ok {
				continue
			}
			candidates := [2]int{int(pair.p0), int(pair.p1)}
			for c := 0; c < int(pair.count); c++ {
				dr := candidates[c]
				if found && dl+dr > bestCost {
					continue
				}
				if bytes.Equal(left[lBase+dl:lBase+dl+minSync], right[rBase+dr:rBase+dr+minSync]) {
					consider(dl, dr)
				}
			}
		}
		return bestDL, bestDR, found
	}

	var matched int64
	i, j := 0, 0
	inPending := false
	pendLStart, pendRStart := 0, 0

	flushPending := func(lEnd, rEnd int) {
		if !inPending {
			return
		}
		emit(pendLStart, lEnd-pendLStart, pendRStart, rEnd-pendRStart)
		inPending = false
	}

	for i < lLen && j < rLen {
		if left[i] == right[j] {
			if inPending {
				flushPending(i, j)
			}
			matched++
			i++
			j++
			continue
		}

		dl, dr, ok := findAnchor(i, j)
		if ok {
			if !inPending {
				pendLStart, pendRStart = i, j
				inPending = true
			}
			i += dl
			j += dr
			flushPending(i, j)
			continue
		}

		// No anchor inside lookahead window: coalesce and step forward in bounded strides.
		if !inPending {
			pendLStart, pendRStart = i, j
			inPending = true
		}
		step := opts.WindowSize / 2
		if step < 64 {
			step = 64
		}
		remL := lLen - i
		remR := rLen - j
		if step > remL {
			step = remL
		}
		if step > remR {
			step = remR
		}
		if step <= 0 {
			break
		}
		i += step
		j += step
	}

	if inPending {
		// Absorb any trailing bytes into the open pending block if one side hit EOF simultaneously.
		if i == lLen && j < rLen {
			j = rLen
		} else if j == rLen && i < lLen {
			i = lLen
		}
		flushPending(i, j)
	} else {
		if i < lLen {
			emit(i, lLen-i, j, 0)
		} else if j < rLen {
			emit(i, 0, j, rLen-j)
		}
	}

	res.Stats.MatchingBytes = matched
	res.Stats.DifferentBytes = int64(maxLen) - matched
	if res.Stats.DifferentBytes < 0 {
		res.Stats.DifferentBytes = 0
	}
	res.Stats.SimilarityPct = (float64(matched) / float64(maxLen)) * 100.0
	return res
}

// CompareResyncReader loads up to opts.MaxBytes from each io.ReaderAt without materializing
// full Piece Table buffers and executes sliding-window anchor resynchronization diff.
func CompareResyncReader(left io.ReaderAt, leftSize int64, right io.ReaderAt, rightSize int64, opts ResyncOptions) ResyncResult {
	opts = normalizeResyncOptions(opts)
	if leftSize < 0 {
		leftSize = 0
	}
	if rightSize < 0 {
		rightSize = 0
	}
	lRead := leftSize
	rRead := rightSize
	truncatedSize := false
	if lRead > int64(opts.MaxBytes) {
		lRead = int64(opts.MaxBytes)
		truncatedSize = true
	}
	if rRead > int64(opts.MaxBytes) {
		rRead = int64(opts.MaxBytes)
		truncatedSize = true
	}

	readBounded := func(r io.ReaderAt, sz int64) []byte {
		if r == nil || sz <= 0 {
			return nil
		}
		buf := make([]byte, sz)
		var off int64
		for off < sz {
			n, err := r.ReadAt(buf[off:], off)
			off += int64(n)
			if err != nil {
				break
			}
			if n == 0 {
				break
			}
		}
		return buf[:off]
	}

	lBytes := readBounded(left, lRead)
	rBytes := readBounded(right, rRead)
	res := CompareResync(lBytes, rBytes, opts)
	res.Stats.LeftSize = leftSize
	res.Stats.RightSize = rightSize
	res.Stats.LengthDelta = rightSize - leftSize
	if truncatedSize {
		res.Truncated = true
		res.TruncatedNote = fmt.Sprintf("재동기화 Diff는 메모리 보호를 위해 앞 %d MiB 구간만 분석했습니다.", opts.MaxBytes/(1024*1024))
	}
	return res
}
