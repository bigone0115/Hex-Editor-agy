package diff

import (
	"fmt"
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
			for i < minLen && left[i] != right[i] && (i-start) < 16 {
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
