package buffer

import "io"

// piece represents a contiguous byte span sourced either from the immutable
// original mmap backing (fromAdd == false) or the append-only edit buffer (fromAdd == true).
type piece struct {
	fromAdd bool
	start   int
	length  int
}

// pieceTable enables O(pieces) zero-copy editing (overwrite/insert/delete) on
// multi-gigabyte memory-mapped files without duplicating the original file in RAM.
type pieceTable struct {
	orig     []byte
	add      []byte
	pieces   []piece
	totalLen int
}

func newPieceTable(orig []byte) *pieceTable {
	pt := &pieceTable{
		orig:     orig,
		totalLen: len(orig),
	}
	if len(orig) > 0 {
		pt.pieces = []piece{{fromAdd: false, start: 0, length: len(orig)}}
	}
	return pt
}

func (pt *pieceTable) Len() int {
	return pt.totalLen
}

func (pt *pieceTable) isPristine() bool {
	if len(pt.orig) == 0 {
		return len(pt.pieces) == 0
	}
	return len(pt.pieces) == 1 && !pt.pieces[0].fromAdd && pt.pieces[0].start == 0 && pt.pieces[0].length == len(pt.orig)
}

func (pt *pieceTable) maxOrigEnd() int {
	maxEnd := 0
	for _, p := range pt.pieces {
		if !p.fromAdd {
			if end := p.start + p.length; end > maxEnd {
				maxEnd = end
			}
		}
	}
	return maxEnd
}

func (pt *pieceTable) sliceOf(p piece) []byte {
	if p.fromAdd {
		return pt.add[p.start : p.start+p.length]
	}
	return pt.orig[p.start : p.start+p.length]
}

func (pt *pieceTable) GetByte(offset int) (byte, bool) {
	if offset < 0 || offset >= pt.totalLen {
		return 0, false
	}
	cur := 0
	for _, p := range pt.pieces {
		if offset < cur+p.length {
			local := offset - cur
			if p.fromAdd {
				return pt.add[p.start+local], true
			}
			return pt.orig[p.start+local], true
		}
		cur += p.length
	}
	return 0, false
}

func (pt *pieceTable) ReadAt(offset, length int) []byte {
	if offset < 0 || offset >= pt.totalLen || length <= 0 {
		return nil
	}
	if length > pt.totalLen-offset {
		length = pt.totalLen - offset
	}
	out := make([]byte, length)
	written := 0
	cur := 0
	for _, p := range pt.pieces {
		pEnd := cur + p.length
		if pEnd <= offset {
			cur = pEnd
			continue
		}
		if cur >= offset+length {
			break
		}
		localStart := 0
		if offset > cur {
			localStart = offset - cur
		}
		avail := p.length - localStart
		need := length - written
		take := avail
		if take > need {
			take = need
		}
		src := pt.sliceOf(p)
		copy(out[written:written+take], src[localStart:localStart+take])
		written += take
		cur = pEnd
		if written >= length {
			break
		}
	}
	return out
}

func (pt *pieceTable) Insert(offset int, payload []byte) {
	if len(payload) == 0 {
		return
	}
	if offset < 0 {
		offset = 0
	}
	if offset > pt.totalLen {
		offset = pt.totalLen
	}
	addStart := len(pt.add)
	pt.add = append(pt.add, payload...)
	newP := piece{fromAdd: true, start: addStart, length: len(payload)}

	if len(pt.pieces) == 0 {
		pt.pieces = []piece{newP}
		pt.totalLen += len(payload)
		return
	}

	next := make([]piece, 0, len(pt.pieces)+2)
	cur := 0
	inserted := false
	for _, p := range pt.pieces {
		pEnd := cur + p.length
		if !inserted && offset <= pEnd {
			if offset == cur {
				next = append(next, newP, p)
			} else if offset == pEnd {
				next = append(next, p, newP)
			} else {
				leftLen := offset - cur
				rightLen := p.length - leftLen
				next = append(next,
					piece{fromAdd: p.fromAdd, start: p.start, length: leftLen},
					newP,
					piece{fromAdd: p.fromAdd, start: p.start + leftLen, length: rightLen},
				)
			}
			inserted = true
		} else {
			next = append(next, p)
		}
		cur = pEnd
	}
	if !inserted {
		next = append(next, newP)
	}
	pt.pieces = coalescePieces(next)
	pt.totalLen += len(payload)
}

func (pt *pieceTable) Delete(offset, length int) {
	if length <= 0 || offset < 0 || offset >= pt.totalLen {
		return
	}
	if length > pt.totalLen-offset {
		length = pt.totalLen - offset
	}
	end := offset + length
	actualDel := length

	next := make([]piece, 0, len(pt.pieces)+1)
	cur := 0
	for _, p := range pt.pieces {
		pEnd := cur + p.length
		if pEnd <= offset || cur >= end {
			// Entirely outside deleted range
			next = append(next, p)
		} else {
			// Overlaps [offset, end)
			if cur < offset {
				leftLen := offset - cur
				next = append(next, piece{fromAdd: p.fromAdd, start: p.start, length: leftLen})
			}
			if pEnd > end {
				rightSkip := end - cur
				rightLen := pEnd - end
				next = append(next, piece{fromAdd: p.fromAdd, start: p.start + rightSkip, length: rightLen})
			}
		}
		cur = pEnd
	}
	pt.pieces = coalescePieces(next)
	pt.totalLen -= actualDel
}

func (pt *pieceTable) Overwrite(offset int, payload []byte) {
	if len(payload) == 0 || offset < 0 || offset >= pt.totalLen {
		return
	}
	writeLen := len(payload)
	if writeLen > pt.totalLen-offset {
		writeLen = pt.totalLen - offset
	}
	pt.Delete(offset, writeLen)
	pt.Insert(offset, payload[:writeLen])
}

// ForEachChunk iterates over pieces covering [offset, offset+length) without allocating a contiguous copy.
func (pt *pieceTable) ForEachChunk(offset, length int, fn func([]byte) bool) {
	if offset < 0 || offset >= pt.totalLen || length <= 0 || fn == nil {
		return
	}
	if length > pt.totalLen-offset {
		length = pt.totalLen - offset
	}
	remaining := length
	cur := 0
	for _, p := range pt.pieces {
		pEnd := cur + p.length
		if pEnd <= offset {
			cur = pEnd
			continue
		}
		if remaining <= 0 {
			break
		}
		localStart := 0
		if offset > cur {
			localStart = offset - cur
		}
		avail := p.length - localStart
		take := avail
		if take > remaining {
			take = remaining
		}
		src := pt.sliceOf(p)
		if !fn(src[localStart : localStart+take]) {
			return
		}
		remaining -= take
		cur = pEnd
	}
}

func (pt *pieceTable) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for _, p := range pt.pieces {
		if p.length <= 0 {
			continue
		}
		n, err := w.Write(pt.sliceOf(p))
		total += int64(n)
		if err != nil {
			return total, err
		}
		if n != p.length {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (pt *pieceTable) Materialize() []byte {
	out := make([]byte, pt.totalLen)
	pos := 0
	for _, p := range pt.pieces {
		src := pt.sliceOf(p)
		copy(out[pos:pos+p.length], src)
		pos += p.length
	}
	return out
}

func coalescePieces(in []piece) []piece {
	if len(in) <= 1 {
		return in
	}
	out := make([]piece, 0, len(in))
	for _, p := range in {
		if p.length <= 0 {
			continue
		}
		if len(out) > 0 {
			last := &out[len(out)-1]
			if last.fromAdd == p.fromAdd && last.start+last.length == p.start {
				last.length += p.length
				continue
			}
		}
		out = append(out, p)
	}
	return out
}
