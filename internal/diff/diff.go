package diff

import (
	"fmt"
	"io"
	"strings"
)

// Entry represents a contiguous byte difference block between two buffers.
type Entry struct {
	Offset   int
	Length   int
	LeftHex  string
	RightHex string
	Kind     string // "MODIFIED", "ADDED", "REMOVED"
}

// DiffStats summarizes byte-level similarity and differences between two buffers.
type DiffStats struct {
	LeftSize       int64
	RightSize      int64
	CommonSize     int64
	MatchingBytes  int64
	DifferentBytes int64
	LengthDelta    int64 // RightSize - LeftSize
	SimilarityPct  float64
}

// ComputeStatsReader computes exact byte-level similarity statistics via 64 KiB streaming reads
// without materializing large Piece Table buffers in RAM.
func ComputeStatsReader(left io.ReaderAt, leftSize int64, right io.ReaderAt, rightSize int64) DiffStats {
	if leftSize < 0 {
		leftSize = 0
	}
	if rightSize < 0 {
		rightSize = 0
	}
	minLen := leftSize
	maxLen := rightSize
	if rightSize < minLen {
		minLen = rightSize
		maxLen = leftSize
	}
	st := DiffStats{
		LeftSize:    leftSize,
		RightSize:   rightSize,
		CommonSize:  minLen,
		LengthDelta: rightSize - leftSize,
	}
	if maxLen == 0 {
		st.SimilarityPct = 100.0
		return st
	}

	var matched, diffInCommon int64
	if left != nil && right != nil && minLen > 0 {
		const chunkSz = 64 * 1024
		bufL := make([]byte, chunkSz)
		bufR := make([]byte, chunkSz)
		for base := int64(0); base < minLen; {
			toRead := int64(chunkSz)
			if toRead > minLen-base {
				toRead = minLen - base
			}
			nL, errL := left.ReadAt(bufL[:toRead], base)
			nR, errR := right.ReadAt(bufR[:toRead], base)
			n := nL
			if nR < n {
				n = nR
			}
			if n <= 0 {
				diffInCommon += minLen - base
				break
			}
			for i := 0; i < n; i++ {
				if bufL[i] == bufR[i] {
					matched++
				} else {
					diffInCommon++
				}
			}
			base += int64(n)
			if (errL != nil && errL != io.EOF) || (errR != nil && errR != io.EOF) {
				if base < minLen {
					diffInCommon += minLen - base
				}
				break
			}
		}
	} else {
		diffInCommon = minLen
	}

	st.MatchingBytes = matched
	st.DifferentBytes = diffInCommon + (maxLen - minLen)
	st.SimilarityPct = (float64(matched) / float64(maxLen)) * 100.0
	return st
}

// Compare compares left and right byte slices and returns up to maxEntries diff blocks.
func Compare(left, right []byte, maxEntries int) []Entry {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	entries := make([]Entry, 0, 32)
	minLen := len(left)
	if len(right) < minLen {
		minLen = len(right)
	}

	i := 0
	for i < minLen && len(entries) < maxEntries {
		if left[i] != right[i] {
			start := i
			for i < minLen && left[i] != right[i] {
				i++
			}
			entries = append(entries, Entry{
				Offset:   start,
				Length:   i - start,
				LeftHex:  formatHexSlice(left[start:i], 16),
				RightHex: formatHexSlice(right[start:i], 16),
				Kind:     "MODIFIED",
			})
		} else {
			i++
		}
	}

	if len(left) != len(right) && len(entries) < maxEntries {
		if len(left) > len(right) {
			extra := len(left) - minLen
			entries = append(entries, Entry{
				Offset:   minLen,
				Length:   extra,
				LeftHex:  formatHexSlice(left[minLen:], 8),
				RightHex: "(EOF)",
				Kind:     "REMOVED",
			})
		} else {
			extra := len(right) - minLen
			entries = append(entries, Entry{
				Offset:   minLen,
				Length:   extra,
				LeftHex:  "(EOF)",
				RightHex: formatHexSlice(right[minLen:], 8),
				Kind:     "ADDED",
			})
		}
	}

	return entries
}

// CompareReader streams left and right via io.ReaderAt in 64 KiB chunks without materializing
// full buffers in RAM, producing contiguous diff entries identical to Compare.
func CompareReader(left io.ReaderAt, leftSize int64, right io.ReaderAt, rightSize int64, maxEntries int) []Entry {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	if leftSize < 0 {
		leftSize = 0
	}
	if rightSize < 0 {
		rightSize = 0
	}
	entries := make([]Entry, 0, 32)
	minLen := leftSize
	if rightSize < minLen {
		minLen = rightSize
	}

	const chunkSz = 64 * 1024
	if left != nil && right != nil && minLen > 0 {
		bufL := make([]byte, chunkSz)
		bufR := make([]byte, chunkSz)

		inDiff := false
		var diffStart int64
		var diffLen int64
		var leftPrev [17]byte
		var rightPrev [17]byte
		prevCount := 0

		flush := func() {
			if !inDiff {
				return
			}
			entries = append(entries, Entry{
				Offset:   int(diffStart),
				Length:   int(diffLen),
				LeftHex:  formatHexSlice(leftPrev[:prevCount], 16),
				RightHex: formatHexSlice(rightPrev[:prevCount], 16),
				Kind:     "MODIFIED",
			})
			inDiff = false
			diffLen = 0
			prevCount = 0
		}

		for base := int64(0); base < minLen && len(entries) < maxEntries; {
			toRead := int64(chunkSz)
			if toRead > minLen-base {
				toRead = minLen - base
			}
			nL, errL := left.ReadAt(bufL[:toRead], base)
			nR, errR := right.ReadAt(bufR[:toRead], base)
			n := nL
			if nR < n {
				n = nR
			}
			if n <= 0 {
				break
			}
			for i := 0; i < n; i++ {
				if bufL[i] != bufR[i] {
					if !inDiff {
						inDiff = true
						diffStart = base + int64(i)
						diffLen = 0
						prevCount = 0
					}
					if prevCount < len(leftPrev) {
						leftPrev[prevCount] = bufL[i]
						rightPrev[prevCount] = bufR[i]
						prevCount++
					}
					diffLen++
				} else if inDiff {
					flush()
					if len(entries) >= maxEntries {
						break
					}
				}
			}
			base += int64(n)
			if (errL != nil && errL != io.EOF) || (errR != nil && errR != io.EOF) {
				break
			}
		}
		if inDiff && len(entries) < maxEntries {
			flush()
		}
	}

	if leftSize != rightSize && len(entries) < maxEntries {
		var tailBuf [9]byte
		if leftSize > rightSize {
			extra := leftSize - minLen
			n := 0
			if left != nil {
				toRead := int64(len(tailBuf))
				if toRead > extra {
					toRead = extra
				}
				n, _ = left.ReadAt(tailBuf[:toRead], minLen)
			}
			entries = append(entries, Entry{
				Offset:   int(minLen),
				Length:   int(extra),
				LeftHex:  formatHexSlice(tailBuf[:n], 8),
				RightHex: "(EOF)",
				Kind:     "REMOVED",
			})
		} else {
			extra := rightSize - minLen
			n := 0
			if right != nil {
				toRead := int64(len(tailBuf))
				if toRead > extra {
					toRead = extra
				}
				n, _ = right.ReadAt(tailBuf[:toRead], minLen)
			}
			entries = append(entries, Entry{
				Offset:   int(minLen),
				Length:   int(extra),
				LeftHex:  "(EOF)",
				RightHex: formatHexSlice(tailBuf[:n], 8),
				Kind:     "ADDED",
			})
		}
	}

	return entries
}

func formatHexSlice(b []byte, capLen int) string {
	n := len(b)
	truncated := false
	if n > capLen {
		n = capLen
		truncated = true
	}
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = fmt.Sprintf("%02X", b[i])
	}
	out := strings.Join(parts, " ")
	if truncated {
		out += " …"
	}
	return out
}
