package checksum

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"strings"

	"hex_editor_agy/internal/buffer"
)

const (
	streamBufSize          = 64 * 1024
	maxPNGChunks           = 65536
	maxZIPEntries          = 4096
	DefaultZIPMaxDecompMiB = 32
	MinZIPMaxDecompMiB     = 1
	MaxZIPMaxDecompMiB     = 512
	DefaultZIPMaxCompRatio = 100
	MinZIPMaxCompRatio     = 2
	MaxZIPMaxCompRatio     = 1000
	maxZIPDecompBytes      = DefaultZIPMaxDecompMiB * 1024 * 1024
	maxZIPCompressionRatio = DefaultZIPMaxCompRatio
)

// InspectOptions holds an immutable snapshot of safety limits for a single checksum inspection run.
// No "unlimited" mode is permitted; invalid values are rejected or sanitized to safe defaults.
type InspectOptions struct {
	ZIPMaxDecompBytes int64
	ZIPMaxCompRatio   int
}

// DefaultInspectOptions returns the factory-safe ZIP Deflate limits (32 MiB, 100:1).
func DefaultInspectOptions() InspectOptions {
	return InspectOptions{
		ZIPMaxDecompBytes: DefaultZIPMaxDecompMiB * 1024 * 1024,
		ZIPMaxCompRatio:   DefaultZIPMaxCompRatio,
	}
}

// ValidateZIPLimits validates user-supplied ZIP Deflate safety limits before saving or running.
func ValidateZIPLimits(maxDecompMiB, maxCompRatio int) (InspectOptions, error) {
	if maxDecompMiB < MinZIPMaxDecompMiB || maxDecompMiB > MaxZIPMaxDecompMiB {
		return DefaultInspectOptions(), fmt.Errorf("ZIP 최대 비압축 출력 크기는 %d~%d MiB 범위여야 합니다 (입력: %d)", MinZIPMaxDecompMiB, MaxZIPMaxDecompMiB, maxDecompMiB)
	}
	if maxCompRatio < MinZIPMaxCompRatio || maxCompRatio > MaxZIPMaxCompRatio {
		return DefaultInspectOptions(), fmt.Errorf("ZIP 최대 압축비는 %d:1~%d:1 범위여야 합니다 (입력: %d)", MinZIPMaxCompRatio, MaxZIPMaxCompRatio, maxCompRatio)
	}
	return InspectOptions{
		ZIPMaxDecompBytes: int64(maxDecompMiB) * 1024 * 1024,
		ZIPMaxCompRatio:   maxCompRatio,
	}, nil
}

// SanitizeInspectOptions ensures opts always stays within safe non-zero bounded limits.
func SanitizeInspectOptions(opts InspectOptions) InspectOptions {
	def := DefaultInspectOptions()
	minBytes := int64(MinZIPMaxDecompMiB) * 1024 * 1024
	maxBytes := int64(MaxZIPMaxDecompMiB) * 1024 * 1024
	if opts.ZIPMaxDecompBytes < minBytes || opts.ZIPMaxDecompBytes > maxBytes {
		opts.ZIPMaxDecompBytes = def.ZIPMaxDecompBytes
	}
	if opts.ZIPMaxCompRatio < MinZIPMaxCompRatio || opts.ZIPMaxCompRatio > MaxZIPMaxCompRatio {
		opts.ZIPMaxCompRatio = def.ZIPMaxCompRatio
	}
	return opts
}

// Status classifies the verification state of a detected checksum field.
type Status string

const (
	StatusOK          Status = "OK"
	StatusMismatch    Status = "MISMATCH"
	StatusUnsupported Status = "UNSUPPORTED"
	StatusError       Status = "ERROR"
)

// Algorithm defines an extensible streaming checksum interface.
type Algorithm interface {
	Name() string
	Size() int
	NewHash() hash.Hash
}

type stdHashAlg struct {
	name string
	size int
	ctor func() hash.Hash
}

func (a stdHashAlg) Name() string       { return a.name }
func (a stdHashAlg) Size() int          { return a.size }
func (a stdHashAlg) NewHash() hash.Hash { return a.ctor() }

// Registry of built-in generic checksum algorithms (extensible for dynamic templates).
var (
	AlgCRC32IEEE   Algorithm = stdHashAlg{name: "CRC-32 (IEEE)", size: 4, ctor: func() hash.Hash { return crc32.NewIEEE() }}
	AlgCRC32C      Algorithm = stdHashAlg{name: "CRC-32C (Castagnoli)", size: 4, ctor: func() hash.Hash { return crc32.New(crc32.MakeTable(crc32.Castagnoli)) }}
	AlgAdler32     Algorithm = stdHashAlg{name: "Adler-32", size: 4, ctor: func() hash.Hash { return adler32.New() }}
	AlgCRC16CCITT  Algorithm = stdHashAlg{name: "CRC-16/CCITT-FALSE", size: 2, ctor: func() hash.Hash { return newCRC16(0x1021, 0xFFFF, false) }}
	AlgCRC16IBM    Algorithm = stdHashAlg{name: "CRC-16/IBM (ARC)", size: 2, ctor: func() hash.Hash { return newCRC16(0xA001, 0x0000, true) }}
	AlgCRC16MODBUS Algorithm = stdHashAlg{name: "CRC-16/MODBUS", size: 2, ctor: func() hash.Hash { return newCRC16(0xA001, 0xFFFF, true) }}
)

// LookupAlgorithm resolves a generic checksum algorithm by name (for template/script extensions).
func LookupAlgorithm(name string) (Algorithm, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "CRC32", "CRC-32", "CRC32_IEEE", "CRC-32 (IEEE)":
		return AlgCRC32IEEE, true
	case "CRC32C", "CRC-32C", "CRC32_CASTAGNOLI", "CRC-32C (CASTAGNOLI)":
		return AlgCRC32C, true
	case "ADLER32", "ADLER-32":
		return AlgAdler32, true
	case "CRC16", "CRC-16", "CRC16_CCITT", "CRC-16/CCITT-FALSE":
		return AlgCRC16CCITT, true
	case "CRC16_IBM", "CRC-16/IBM", "CRC16_ARC", "CRC-16/ARC", "CRC-16/IBM (ARC)":
		return AlgCRC16IBM, true
	case "CRC16_MODBUS", "CRC-16/MODBUS":
		return AlgCRC16MODBUS, true
	case "CRC64", "CRC-64", "CRC64_ECMA", "CRC64-ECMA", "CRC-64/ECMA":
		return AlgCRC64ECMA, true
	case "CRC64_ISO", "CRC64-ISO", "CRC-64/ISO":
		return AlgCRC64ISO, true
	case "SHA256", "SHA-256":
		return AlgSHA256, true
	default:
		return nil, false
	}
}

// ChecksumSpec is the declarative extension point allowing JSON and .hexpat dynamic templates
// to declare checksum fields without modifying core engine code.
type ChecksumSpec struct {
	TemplateName       string
	Path               string
	Label              string
	AlgorithmName      string
	FieldOffset        int64
	FieldLength        int
	BigEndian          bool
	RangeOffset        int64
	RangeLength        int64
	ExcludeSelf        bool
	ExcludeSelfExplicit bool
	ReadOnly           bool
	SourceLine         int
	DeclError          string
	CustomCRC          *CustomCRCParams
}

// FieldTarget describes one concrete byte span that will be patched when repairing an Entry
// (e.g., ZIP Local File Header + Central Directory + Data Descriptor CRC-32 fields).
type FieldTarget struct {
	Label      string // e.g., "LFH", "CD", "DD"
	Offset     int64
	Length     int
	CurrentHex string
}

// Entry represents a single inspected checksum field and its verification/repair metadata.
type Entry struct {
	ID            string
	Format        string // "PNG", "PE", "ZIP", "ZIP64", "CUSTOM"
	Path          string
	Algorithm     string
	FieldOffset   int64
	FieldLength   int
	Targets       []FieldTarget // Multi-field repair targets (if empty, FieldOffset/FieldLength is used)
	RangeOffset   int64
	RangeLength   int64
	ExcludeSelf   bool
	CurrentBytes  []byte
	ExpectedBytes []byte
	CurrentHex    string
	ExpectedHex   string
	Status        Status
	CanRepair     bool
	Reason        string

	spec *ChecksumSpec // retained for topological DAG cascading recomputation during ApplyRepairs
}

// Report aggregates all detected checksum fields and diagnostic warnings for a binary.
type Report struct {
	Format         string
	Entries        []Entry
	Warnings       []string
	AppliedOptions InspectOptions
}

// ToReportRows converts Report entries into the 5-column slice expected by exporter.ForensicReportInput.Checksums.
func (r Report) ToReportRows() [][5]string {
	out := make([][5]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		statusText := string(e.Status)
		if e.Reason != "" {
			statusText += " — " + e.Reason
		}
		out = append(out, [5]string{
			e.Path,
			e.Algorithm,
			e.CurrentHex,
			e.ExpectedHex,
			statusText,
		})
	}
	return out
}

// Inspect analyzes r (of total byte length size) using streaming reads with default safety limits.
func Inspect(r io.ReaderAt, size int64) Report {
	return InspectWithOptions(r, size, DefaultInspectOptions())
}

// InspectWithOptions analyzes r using an immutable snapshot of InspectOptions.
func InspectWithOptions(r io.ReaderAt, size int64, opts InspectOptions) Report {
	opts = SanitizeInspectOptions(opts)
	if r == nil || size <= 0 {
		return Report{AppliedOptions: opts, Warnings: []string{"검사할 바이너리 데이터가 비어 있습니다."}}
	}
	var magic [8]byte
	n, err := r.ReadAt(magic[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return Report{AppliedOptions: opts, Warnings: []string{"파일 헤더 읽기 실패: " + err.Error()}}
	}
	head := magic[:n]

	var rep Report
	switch {
	case len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}):
		rep = inspectPNG(r, size)
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		rep = inspectPE(r, size)
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(head[:4], []byte{'P', 'K', 0x05, 0x06})):
		rep = inspectZIP(r, size, opts)
	default:
		rep = Report{
			Format:   "UNKNOWN",
			Warnings: []string{"자동 체크섬 복구를 지원하는 포맷(PNG, PE/MZ, ZIP)이 아닙니다."},
		}
	}
	rep.AppliedOptions = opts
	return rep
}

// EvaluateSpec evaluates a declarative ChecksumSpec (extension point for dynamic templates)
// using streaming reads with optional self-field exclusion and ReadOnly enforcement.
func EvaluateSpec(r io.ReaderAt, size int64, spec ChecksumSpec) Entry {
	return evaluateSpecWithBuf(r, size, spec, nil)
}

func evaluateSpecWithBuf(r io.ReaderAt, size int64, spec ChecksumSpec, streamBuf []byte) Entry {
	fmtName := "TEMPLATE"
	if spec.TemplateName != "" {
		fmtName = "TEMPLATE:" + spec.TemplateName
	}
	spCopy := spec
	e := Entry{
		ID:          spec.Path,
		Format:      fmtName,
		Path:        spec.Path,
		Algorithm:   spec.AlgorithmName,
		FieldOffset: spec.FieldOffset,
		FieldLength: spec.FieldLength,
		RangeOffset: spec.RangeOffset,
		RangeLength: spec.RangeLength,
		ExcludeSelf: spec.ExcludeSelf,
		CurrentHex:  "-",
		ExpectedHex: "-",
		spec:        &spCopy,
	}
	if spec.DeclError != "" {
		e.Status = StatusError
		e.Reason = spec.DeclError
		return e
	}
	alg, algErr := resolveSpecAlgorithm(spec)
	if algErr != nil {
		e.Status = StatusUnsupported
		e.Reason = algErr.Error()
		return e
	}
	e.Algorithm = alg.Name()
	if spec.FieldLength != alg.Size() {
		e.Status = StatusError
		e.Reason = fmt.Sprintf("저장 폭(%d B)이 알고리즘 크기(%d B)와 일치하지 않습니다", spec.FieldLength, alg.Size())
		return e
	}
	if spec.RangeLength <= 0 {
		e.Status = StatusError
		e.Reason = fmt.Sprintf("계산 대상 길이(%d B)는 1 이상이어야 합니다", spec.RangeLength)
		return e
	}
	if !validSpan(spec.FieldOffset, int64(spec.FieldLength), size) || !validSpan(spec.RangeOffset, spec.RangeLength, size) {
		e.Status = StatusError
		e.Reason = fmt.Sprintf("필드(0x%X+%d) 또는 계산 범위(0x%X+%d)가 파일 크기(0x%X)를 벗어났습니다",
			spec.FieldOffset, spec.FieldLength, spec.RangeOffset, spec.RangeLength, size)
		return e
	}

	// If the checksum field overlaps the calculation range, ExcludeSelf policy must be explicitly declared
	// when ExcludeSelfExplicit is tracked (preventing silent ambiguous self-inclusion).
	fieldOverlaps := spansOverlap(spec.FieldOffset, int64(spec.FieldLength), spec.RangeOffset, spec.RangeLength)
	if fieldOverlaps && !spec.ExcludeSelfExplicit && spec.TemplateName != "" {
		e.Status = StatusError
		e.Reason = "체크섬 필드가 계산 범위에 포함되지만 exclude_self 정책(true/false)이 명시되지 않았습니다"
		return e
	}

	cur := make([]byte, spec.FieldLength)
	if err := readFullAt(r, cur, spec.FieldOffset); err != nil {
		e.Status = StatusError
		e.Reason = "현재 체크섬 필드 읽기 실패: " + err.Error()
		return e
	}

	h := alg.NewHash()
	if err := streamRangeIntoHashWithBuf(r, h, spec.RangeOffset, spec.RangeLength, spec.ExcludeSelf, spec.FieldOffset, int64(spec.FieldLength), streamBuf); err != nil {
		e.Status = StatusError
		e.Reason = "대상 범위 스트리밍 계산 실패: " + err.Error()
		return e
	}
	sumBE := h.Sum(nil)
	exp := make([]byte, len(sumBE))
	copy(exp, sumBE)
	// Cryptographic digests (SHA-256 = 32B) are byte-order-neutral sequences; only reverse integer checksums for Little-Endian.
	if !spec.BigEndian && len(exp) <= 8 {
		reverseBytes(exp)
	}

	e.CurrentBytes = cur
	e.ExpectedBytes = exp
	e.CurrentHex = formatHexBEorRaw(cur)
	e.ExpectedHex = formatHexBEorRaw(exp)

	labelPrefix := ""
	if spec.Label != "" {
		labelPrefix = "[" + spec.Label + "] "
	}
	if bytes.Equal(cur, exp) {
		e.Status = StatusOK
		e.Reason = labelPrefix + "정상"
	} else {
		e.Status = StatusMismatch
		if spec.ReadOnly {
			e.CanRepair = false
			e.Reason = labelPrefix + "체크섬 불일치 (템플릿 readonly 제약으로 수정 차단)"
		} else if fieldOverlaps && !spec.ExcludeSelf {
			// Self-inclusive checksum (exclude_self=false): writing ExpectedBytes mutates the
			// calculation range itself, invalidating the checksum immediately.
			e.CanRepair = false
			e.Reason = labelPrefix + "체크섬 불일치 (자기 포함 exclude_self=false 범위는 자동 복구 차단)"
		} else {
			e.CanRepair = true
			e.Reason = labelPrefix + "체크섬 불일치"
		}
	}
	return e
}

// EvaluateTemplateSpecs validates inter-spec dependencies (detecting circular dependencies,
// conflicting overlapping checksum fields, and nested DAG repair ordering) and evaluates all
// template-declared checksums via streaming reads.
func EvaluateTemplateSpecs(r io.ReaderAt, size int64, specs []ChecksumSpec) []Entry {
	if len(specs) == 0 {
		return nil
	}
	n := len(specs)
	entries := make([]Entry, n)

	// 1. Detect circular dependencies: edge i -> j means spec[i]'s range covers spec[j]'s field (i != j).
	adj := make([][]int, n)
	conflictField := make([]bool, n)
	for i := 0; i < n; i++ {
		if specs[i].DeclError != "" {
			continue
		}
		for j := 0; j < n; j++ {
			if i == j || specs[j].DeclError != "" {
				continue
			}
			if spansOverlap(specs[i].FieldOffset, int64(specs[i].FieldLength), specs[j].FieldOffset, int64(specs[j].FieldLength)) {
				conflictField[i] = true
				conflictField[j] = true
			}
			if spansOverlap(specs[i].RangeOffset, specs[i].RangeLength, specs[j].FieldOffset, int64(specs[j].FieldLength)) {
				adj[i] = append(adj[i], j)
			}
		}
	}

	inCycle := detectCycles(n, adj)

	// 2. Evaluate each spec with cycle/conflict diagnostics using a single reusable streaming buffer.
	streamBuf := make([]byte, streamBufSize)
	for i, sp := range specs {
		if inCycle[i] {
			sp.DeclError = "체크섬 선언 간 순환 의존(상호 참조)이 감지되어 검사/복구를 차단합니다"
		} else if conflictField[i] && sp.DeclError == "" {
			sp.DeclError = "동일하거나 겹치는 오프셋에 중복된 체크섬 필드가 선언되어 복구를 차단합니다"
		}
		entries[i] = evaluateSpecWithBuf(r, size, sp, streamBuf)
	}

	// 3. Acyclic (DAG) nested checksum annotation:
	// Outer checksums covering a repairable inner checksum remain repairable because ApplyRepairs
	// topologically sorts (inner -> outer) and cascade-recomputes outer digests over an overlay reader.
	depMemo := make([]string, n)
	depVisited := make([]bool, n)
	var findRepairableDep func(u int) string
	findRepairableDep = func(u int) string {
		if depVisited[u] {
			return depMemo[u]
		}
		depVisited[u] = true
		if inCycle[u] {
			return ""
		}
		for _, v := range adj[u] {
			if inCycle[v] {
				continue
			}
			if entries[v].CanRepair {
				depMemo[u] = entries[v].Path
				return depMemo[u]
			}
			if sub := findRepairableDep(v); sub != "" {
				depMemo[u] = sub
				return sub
			}
		}
		return ""
	}
	for i := 0; i < n; i++ {
		if !entries[i].CanRepair || inCycle[i] {
			continue
		}
		if innerPath := findRepairableDep(i); innerPath != "" {
			entries[i].Reason += fmt.Sprintf(" (하위 '%s' 포함 — 동시 선택 시 내측→외측 자동 위상 정렬 복구)", innerPath)
		}
	}

	return entries
}

func spansOverlap(aOff, aLen, bOff, bLen int64) bool {
	if aOff < 0 || bOff < 0 || aLen <= 0 || bLen <= 0 {
		return false
	}
	if aOff < bOff {
		return bOff-aOff < aLen
	}
	return aOff-bOff < bLen
}

// detectCycles identifies all nodes participating in any directed cycle in O(N+E) using Tarjan's SCC algorithm.
func detectCycles(n int, adj [][]int) []bool {
	inCycle := make([]bool, n)
	indices := make([]int, n)
	lowlink := make([]int, n)
	onStack := make([]bool, n)
	for i := range indices {
		indices[i] = -1
	}
	index := 0
	stack := make([]int, 0, n)

	var strongConnect func(v int)
	strongConnect = func(v int) {
		indices[v] = index
		lowlink[v] = index
		index++
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adj[v] {
			if w == v {
				inCycle[v] = true
			}
			if indices[w] == -1 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			sccStart := len(stack) - 1
			for sccStart >= 0 && stack[sccStart] != v {
				sccStart--
			}
			scc := stack[sccStart:]
			stack = stack[:sccStart]
			for _, u := range scc {
				onStack[u] = false
				if len(scc) > 1 {
					inCycle[u] = true
				}
			}
		}
	}

	for v := 0; v < n; v++ {
		if indices[v] == -1 {
			strongConnect(v)
		}
	}
	return inCycle
}

// BuildPatchOps converts user-selected repairable entries into atomic BinaryBuffer patch operations.
// Multi-target entries are validated all-or-nothing so partial LFH/CD/DD repairs are never emitted.
func BuildPatchOps(entries []Entry, selected []bool) []buffer.PatchOp {
	ops := make([]buffer.PatchOp, 0, len(entries))
	for i, e := range entries {
		if i >= len(selected) || !selected[i] {
			continue
		}
		if !e.CanRepair || e.Status != StatusMismatch || len(e.ExpectedBytes) == 0 {
			continue
		}
		if len(e.Targets) > 0 {
			allValid := true
			for _, t := range e.Targets {
				if t.Offset < 0 || t.Offset > int64(math.MaxInt) || t.Length != len(e.ExpectedBytes) {
					allValid = false
					break
				}
			}
			if !allValid {
				continue
			}
			for _, t := range e.Targets {
				cp := make([]byte, len(e.ExpectedBytes))
				copy(cp, e.ExpectedBytes)
				ops = append(ops, buffer.PatchOp{
					Offset: int(t.Offset),
					Data:   cp,
				})
			}
			continue
		}
		if e.FieldOffset < 0 || e.FieldOffset > int64(math.MaxInt) {
			continue
		}
		cp := make([]byte, len(e.ExpectedBytes))
		copy(cp, e.ExpectedBytes)
		ops = append(ops, buffer.PatchOp{
			Offset: int(e.FieldOffset),
			Data:   cp,
		})
	}
	return ops
}

type overlayReaderAt struct {
	base io.ReaderAt
	ops  []buffer.PatchOp
}

func (o *overlayReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := o.base.ReadAt(p, off)
	if n > 0 && len(o.ops) > 0 {
		readEnd := off + int64(n)
		for _, op := range o.ops {
			opStart := int64(op.Offset)
			opEnd := opStart + int64(len(op.Data))
			if opEnd <= off || opStart >= readEnd {
				continue
			}
			lo := off
			if opStart > lo {
				lo = opStart
			}
			hi := readEnd
			if opEnd < hi {
				hi = opEnd
			}
			copy(p[lo-off:hi-off], op.Data[lo-opStart:hi-opStart])
		}
	}
	return n, err
}

func recomputeEntryOverReader(r io.ReaderAt, size int64, e Entry, streamBuf []byte) ([]byte, error) {
	if e.spec != nil {
		re := evaluateSpecWithBuf(r, size, *e.spec, streamBuf)
		if re.Status == StatusError || re.Status == StatusUnsupported || len(re.ExpectedBytes) == 0 {
			return nil, fmt.Errorf("연쇄 체크섬 '%s' 재계산 실패: %s", e.Path, re.Reason)
		}
		return re.ExpectedBytes, nil
	}
	if e.Format == "PE" && e.Path == "PE.OptionalHeader.CheckSum" {
		rep := inspectPE(r, size)
		for _, peEnt := range rep.Entries {
			if peEnt.Path == e.Path && len(peEnt.ExpectedBytes) > 0 {
				return peEnt.ExpectedBytes, nil
			}
		}
		return nil, fmt.Errorf("연쇄 PE 체크섬 '%s' 재계산 실패", e.Path)
	}
	if e.Format == "PNG" && e.RangeLength > 0 {
		h := crc32.NewIEEE()
		if err := streamRangeIntoHashWithBuf(r, h, e.RangeOffset, e.RangeLength, false, 0, 0, streamBuf); err != nil {
			return nil, fmt.Errorf("연쇄 PNG 체크섬 '%s' 재계산 실패: %w", e.Path, err)
		}
		return h.Sum(nil), nil
	}
	return nil, fmt.Errorf("체크섬 '%s'의 연쇄 재계산 메타데이터가 없어 동시 복구를 차단합니다", e.Path)
}

func entryToPatchOps(e Entry, expected []byte) []buffer.PatchOp {
	if len(expected) == 0 {
		return nil
	}
	if len(e.Targets) > 0 {
		for _, t := range e.Targets {
			if t.Offset < 0 || t.Offset > int64(math.MaxInt) || t.Length != len(expected) {
				return nil
			}
		}
		ops := make([]buffer.PatchOp, 0, len(e.Targets))
		for _, t := range e.Targets {
			cp := make([]byte, len(expected))
			copy(cp, expected)
			ops = append(ops, buffer.PatchOp{
				Offset: int(t.Offset),
				Data:   cp,
			})
		}
		return ops
	}
	if e.FieldOffset < 0 || e.FieldOffset > int64(math.MaxInt) {
		return nil
	}
	cp := make([]byte, len(expected))
	copy(cp, expected)
	return []buffer.PatchOp{{
		Offset: int(e.FieldOffset),
		Data:   cp,
	}}
}

// ApplyRepairs applies only the user-selected repairable checksum entries in a single Undo batch.
// Acyclic nested (DAG) checksum dependencies among selected entries are automatically topologically
// sorted (inner -> outer) and cascade-recomputed over a zero-copy streaming overlay reader.
// Never saves to disk automatically.
func ApplyRepairs(buf *buffer.BinaryBuffer, entries []Entry, selected []bool) (int, error) {
	if buf == nil {
		return 0, errors.New("활성 버퍼가 없습니다")
	}
	if buf.ReadOnly {
		return 0, errors.New("읽기 전용 버퍼에는 체크섬을 복구할 수 없습니다")
	}

	var selEntries []Entry
	for i, e := range entries {
		if i < len(selected) && selected[i] && e.CanRepair && e.Status == StatusMismatch && len(e.ExpectedBytes) > 0 {
			selEntries = append(selEntries, e)
		}
	}
	if len(selEntries) == 0 {
		return 0, errors.New("적용할 수 있는 선택된 체크섬 항목이 없습니다")
	}

	finalOps, err := buildCascadedOps(buf, nil, int64(buf.Len()), selEntries)
	if err != nil {
		return 0, err
	}
	if len(finalOps) == 0 {
		return 0, errors.New("적용할 수 있는 선택된 체크섬 항목이 없습니다")
	}
	if !buf.WriteBatch(finalOps, fmt.Sprintf("체크섬 자동 복구 (%d건)", len(finalOps))) {
		return 0, errors.New("버퍼 트랜잭션 적용 실패 (오프셋 범위 초과 또는 변경 없음)")
	}
	return len(finalOps), nil
}

func entryTargetSpans(e Entry) [][2]int64 {
	if len(e.Targets) > 0 {
		out := make([][2]int64, 0, len(e.Targets))
		for _, t := range e.Targets {
			out = append(out, [2]int64{t.Offset, int64(t.Length)})
		}
		return out
	}
	return [][2]int64{{e.FieldOffset, int64(len(e.ExpectedBytes))}}
}

// buildCascadedOps orders selEntries topologically (inner -> outer DAG), detects overlaps or cycles,
// and recomputes dependent entries over a zero-copy overlayReaderAt seeded with baseOps.
func buildCascadedOps(base io.ReaderAt, baseOps []buffer.PatchOp, bufSize int64, selEntries []Entry) ([]buffer.PatchOp, error) {
	m := len(selEntries)
	if m == 0 {
		return nil, nil
	}
	dependents := make([][]int, m) // j -> list of outer i that depend on j
	indeg := make([]int, m)        // number of inner j that i depends on
	hasDep := make([]bool, m)

	for i := 0; i < m; i++ {
		tI := entryTargetSpans(selEntries[i])
		for j := 0; j < m; j++ {
			if i == j {
				continue
			}
			tJ := entryTargetSpans(selEntries[j])
			for _, a := range tI {
				for _, b := range tJ {
					if spansOverlap(a[0], a[1], b[0], b[1]) {
						return nil, fmt.Errorf("선택된 체크섬 항목('%s' / '%s')의 기록 오프셋이 서로 겹쳐 적용을 차단합니다", selEntries[i].Path, selEntries[j].Path)
					}
				}
			}
			if selEntries[i].RangeLength > 0 {
				depends := false
				for _, b := range tJ {
					if spansOverlap(selEntries[i].RangeOffset, selEntries[i].RangeLength, b[0], b[1]) {
						depends = true
						break
					}
				}
				if depends {
					dependents[j] = append(dependents[j], i)
					indeg[i]++
					hasDep[i] = true
				}
			}
		}
	}

	queue := make([]int, 0, m)
	for i := 0; i < m; i++ {
		if indeg[i] == 0 {
			queue = append(queue, i)
		}
	}
	order := make([]int, 0, m)
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		order = append(order, u)
		for _, v := range dependents[u] {
			indeg[v]--
			if indeg[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	if len(order) != m {
		return nil, errors.New("선택된 체크섬 항목 간 순환 의존이 감지되어 동시 복구를 차단합니다")
	}

	overlay := &overlayReaderAt{base: base}
	if len(baseOps) > 0 {
		overlay.ops = append(overlay.ops, baseOps...)
	}
	var streamBuf []byte
	finalOps := make([]buffer.PatchOp, 0, m)

	for _, idx := range order {
		e := selEntries[idx]
		exp := e.ExpectedBytes
		if hasDep[idx] {
			if streamBuf == nil {
				streamBuf = make([]byte, streamBufSize)
			}
			recomputed, err := recomputeEntryOverReader(overlay, bufSize, e, streamBuf)
			if err != nil {
				return nil, err
			}
			exp = recomputed
		}
		eOps := entryToPatchOps(e, exp)
		if len(eOps) == 0 {
			continue
		}
		finalOps = append(finalOps, eOps...)
		overlay.ops = append(overlay.ops, eOps...)
	}
	return finalOps, nil
}

// ApplyEditWithCascade applies primaryOps (e.g., an inline template field edit) and automatically
// recomputes any affected built-in (PNG/PE/ZIP) and custom-template checksums over a zero-copy
// post-edit overlay, committing all bytes in a single BinaryBuffer.WriteBatch (single Undo/Redo).
func ApplyEditWithCascade(
	buf *buffer.BinaryBuffer,
	primaryOps []buffer.PatchOp,
	templateSpecs []ChecksumSpec,
	opts InspectOptions,
	desc string,
) (repairedPaths []string, skippedReasons []string, applied bool, err error) {
	if buf == nil {
		return nil, nil, false, errors.New("대상 버퍼가 비어 있습니다")
	}
	if buf.ReadOnly {
		return nil, nil, false, errors.New("읽기 전용 버퍼는 수정할 수 없습니다")
	}
	if len(primaryOps) == 0 {
		return nil, nil, false, errors.New("적용할 수정 데이터가 없습니다")
	}
	bufLen := buf.Len()
	for _, op := range primaryOps {
		if op.Offset < 0 || len(op.Data) == 0 || op.Offset+len(op.Data) > bufLen {
			return nil, nil, false, fmt.Errorf("수정 범위(0x%X, %dB)가 버퍼 크기(%dB)를 벗어났습니다", op.Offset, len(op.Data), bufLen)
		}
	}

	size := int64(bufLen)
	overlay := &overlayReaderAt{base: buf, ops: append([]buffer.PatchOp(nil), primaryOps...)}
	opts = SanitizeInspectOptions(opts)

	// Evaluate built-in and custom-template checksums against the post-edit overlay.
	var candidates []Entry
	builtinRep := InspectWithOptions(overlay, size, opts)
	candidates = append(candidates, builtinRep.Entries...)
	if len(templateSpecs) > 0 {
		candidates = append(candidates, EvaluateTemplateSpecs(overlay, size, templateSpecs)...)
	}

	overlapsPrimary := func(e Entry) bool {
		for _, span := range entryTargetSpans(e) {
			for _, op := range primaryOps {
				if spansOverlap(span[0], span[1], int64(op.Offset), int64(len(op.Data))) {
					return true
				}
			}
		}
		return false
	}

	var toRepair []Entry
	for _, e := range candidates {
		if e.Status != StatusMismatch {
			continue
		}
		// Never overwrite a checksum field that the user explicitly edited directly.
		if overlapsPrimary(e) {
			continue
		}
		if e.CanRepair {
			toRepair = append(toRepair, e)
		} else if e.Reason != "" {
			skippedReasons = append(skippedReasons, fmt.Sprintf("%s: %s", e.Path, e.Reason))
		}
	}

	var cascadeOps []buffer.PatchOp
	if len(toRepair) > 0 {
		cOps, cerr := buildCascadedOps(buf, primaryOps, size, toRepair)
		if cerr != nil {
			// If cascaded checksums have a cycle/conflict, still apply the primary edit safely and report why auto-checksum skipped.
			skippedReasons = append(skippedReasons, cerr.Error())
		} else {
			cascadeOps = cOps
			for _, e := range toRepair {
				repairedPaths = append(repairedPaths, e.Path)
			}
		}
	}

	allOps := make([]buffer.PatchOp, 0, len(primaryOps)+len(cascadeOps))
	allOps = append(allOps, primaryOps...)
	allOps = append(allOps, cascadeOps...)
	if desc == "" {
		desc = "템플릿 필드 편집"
	}
	if !buf.WriteBatch(allOps, desc) {
		return nil, skippedReasons, false, nil
	}
	return repairedPaths, skippedReasons, true, nil
}

// --- PNG Inspector (Chunk CRC-32 IEEE over Type + Data, excluding CRC field itself) ---

func inspectPNG(r io.ReaderAt, size int64) Report {
	rep := Report{Format: "PNG"}
	off := int64(8)
	var hdr [8]byte
	var crcBuf [4]byte
	streamBuf := make([]byte, streamBufSize)
	sawIEND := false
	stoppedWithErr := false
	idx := 0

	for ; off < size && idx < maxPNGChunks; idx++ {
		if size-off < 12 {
			rep.Entries = append(rep.Entries, Entry{
				ID:          fmt.Sprintf("png_trunc_%d", idx),
				Format:      "PNG",
				Path:        fmt.Sprintf("PNG.chunk[%d]", idx),
				Algorithm:   AlgCRC32IEEE.Name(),
				FieldOffset: off,
				Status:      StatusError,
				Reason:      fmt.Sprintf("오프셋 0x%X에서 청크 헤더가 잘렸습니다 (남은 크기 %d B < 12 B)", off, size-off),
			})
			stoppedWithErr = true
			break
		}
		if err := readFullAt(r, hdr[:], off); err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("PNG 청크[%d] 읽기 실패: %v", idx, err))
			stoppedWithErr = true
			break
		}
		chunkLen := int64(binary.BigEndian.Uint32(hdr[0:4]))
		chunkType := sanitizeTag(hdr[4:8])
		// PNG spec forbids length > 0x7FFFFFFF; also guard 64-bit overflow and EOF truncation.
		if chunkLen > 0x7FFFFFFF || !validSpan(off, 12+chunkLen, size) {
			rep.Entries = append(rep.Entries, Entry{
				ID:          fmt.Sprintf("png_badlen_%d", idx),
				Format:      "PNG",
				Path:        fmt.Sprintf("PNG.chunk[%d](%s).CRC", idx, chunkType),
				Algorithm:   AlgCRC32IEEE.Name(),
				FieldOffset: off,
				Status:      StatusError,
				Reason:      fmt.Sprintf("손상된 청크 길이(%d B) — 파일 범위(0x%X) 초과", chunkLen, size),
			})
			stoppedWithErr = true
			break
		}

		crcOff := off + 8 + chunkLen
		if err := readFullAt(r, crcBuf[:], crcOff); err != nil {
			rep.Entries = append(rep.Entries, Entry{
				ID:          fmt.Sprintf("png_crcread_%d", idx),
				Format:      "PNG",
				Path:        fmt.Sprintf("PNG.chunk[%d](%s).CRC", idx, chunkType),
				Algorithm:   AlgCRC32IEEE.Name(),
				FieldOffset: crcOff,
				FieldLength: 4,
				Status:      StatusError,
				Reason:      "CRC 필드 읽기 실패: " + err.Error(),
			})
			stoppedWithErr = true
			break
		}

		// PNG CRC-32 covers [off+4, off+8+chunkLen): Chunk Type (4B) + Chunk Data (chunkLen B), excluding CRC itself.
		h := crc32.NewIEEE()
		if err := streamRangeIntoHashWithBuf(r, h, off+4, 4+chunkLen, false, 0, 0, streamBuf); err != nil {
			rep.Entries = append(rep.Entries, Entry{
				ID:          fmt.Sprintf("png_hasherr_%d", idx),
				Format:      "PNG",
				Path:        fmt.Sprintf("PNG.chunk[%d](%s).CRC", idx, chunkType),
				Algorithm:   AlgCRC32IEEE.Name(),
				FieldOffset: crcOff,
				FieldLength: 4,
				Status:      StatusError,
				Reason:      "CRC 스트리밍 계산 실패: " + err.Error(),
			})
			stoppedWithErr = true
			break
		}

		cur := append([]byte(nil), crcBuf[:]...)
		exp := h.Sum(nil) // crc32.Sum returns 4-byte Big-Endian
		entry := Entry{
			ID:            fmt.Sprintf("png_%d_%s", idx, chunkType),
			Format:        "PNG",
			Path:          fmt.Sprintf("PNG.chunk[%d](%s).CRC", idx, chunkType),
			Algorithm:     AlgCRC32IEEE.Name(),
			FieldOffset:   crcOff,
			FieldLength:   4,
			RangeOffset:   off + 4,
			RangeLength:   4 + chunkLen,
			ExcludeSelf:   true,
			CurrentBytes:  cur,
			ExpectedBytes: exp,
			CurrentHex:    fmt.Sprintf("0x%08X", binary.BigEndian.Uint32(cur)),
			ExpectedHex:   fmt.Sprintf("0x%08X", binary.BigEndian.Uint32(exp)),
		}
		if bytes.Equal(cur, exp) {
			entry.Status = StatusOK
			entry.Reason = "정상"
		} else {
			entry.Status = StatusMismatch
			entry.CanRepair = true
			entry.Reason = "청크 CRC-32 불일치"
		}
		rep.Entries = append(rep.Entries, entry)

		off += 12 + chunkLen
		if chunkType == "IEND" {
			sawIEND = true
			break
		}
	}
	if !sawIEND && !stoppedWithErr {
		if idx >= maxPNGChunks && off < size {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("PNG 청크 수가 상한(%d)을 초과해 일부 청크만 검사했습니다.", maxPNGChunks))
		} else {
			rep.Warnings = append(rep.Warnings, "PNG 스트림이 IEND 청크 없이 종료되었습니다 (파일 절단 가능성).")
		}
	}
	return rep
}

// --- PE Inspector (OptionalHeader.CheckSum using Microsoft MapFileAndCheckSum 16-bit carry-folded sum) ---

func inspectPE(r io.ReaderAt, size int64) Report {
	rep := Report{Format: "PE"}
	if size < 64 {
		rep.Entries = append(rep.Entries, Entry{
			ID:     "pe_dos_trunc",
			Format: "PE",
			Path:   "PE.DOSHeader",
			Status: StatusError,
			Reason: "DOS 헤더가 64바이트보다 짧습니다",
		})
		return rep
	}

	var lfaBuf [4]byte
	if err := readFullAt(r, lfaBuf[:], 60); err != nil {
		rep.Warnings = append(rep.Warnings, "e_lfanew 읽기 실패: "+err.Error())
		return rep
	}
	lfanew := int64(binary.LittleEndian.Uint32(lfaBuf[:]))
	if !validSpan(lfanew, 24, size) {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "pe_lfanew_oob",
			Format:      "PE",
			Path:        "PE.NTHeaders",
			FieldOffset: lfanew,
			Status:      StatusError,
			Reason:      fmt.Sprintf("e_lfanew(0x%X)가 파일 범위(0x%X)를 벗어납니다", lfanew, size),
		})
		return rep
	}

	var ntHdr [24]byte
	if err := readFullAt(r, ntHdr[:], lfanew); err != nil {
		rep.Warnings = append(rep.Warnings, "PE NT 헤더 읽기 실패: "+err.Error())
		return rep
	}
	if !bytes.Equal(ntHdr[0:4], []byte{'P', 'E', 0, 0}) {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "pe_bad_sig",
			Format:      "PE",
			Path:        "PE.NTHeaders.Signature",
			FieldOffset: lfanew,
			FieldLength: 4,
			Status:      StatusError,
			Reason:      "유효한 'PE\\0\\0' 시그니처가 아닙니다",
		})
		return rep
	}

	optSize := int64(binary.LittleEndian.Uint16(ntHdr[20:22]))
	optOff := lfanew + 24
	if optSize < 68 || !validSpan(optOff, optSize, size) {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "pe_opt_trunc",
			Format:      "PE",
			Path:        "PE.OptionalHeader.CheckSum",
			FieldOffset: optOff,
			Status:      StatusError,
			Reason:      fmt.Sprintf("Optional Header 크기(%d B)가 부족하거나 파일 범위를 벗어납니다", optSize),
		})
		return rep
	}

	var optMagicBuf [2]byte
	if err := readFullAt(r, optMagicBuf[:], optOff); err != nil {
		rep.Warnings = append(rep.Warnings, "Optional Header Magic 읽기 실패: "+err.Error())
		return rep
	}
	optMagic := binary.LittleEndian.Uint16(optMagicBuf[:])
	if optMagic != 0x10B && optMagic != 0x20B {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "pe_opt_magic",
			Format:      "PE",
			Path:        "PE.OptionalHeader.Magic",
			FieldOffset: optOff,
			FieldLength: 2,
			Status:      StatusUnsupported,
			Reason:      fmt.Sprintf("알 수 없는 Optional Header Magic (0x%04X)", optMagic),
		})
		return rep
	}

	csumOff := optOff + 64
	var curBuf [4]byte
	if err := readFullAt(r, curBuf[:], csumOff); err != nil {
		rep.Warnings = append(rep.Warnings, "PE CheckSum 필드 읽기 실패: "+err.Error())
		return rep
	}
	curVal := binary.LittleEndian.Uint32(curBuf[:])

	calcVal, err := computePECheckSumStreaming(r, size, csumOff)
	if err != nil {
		rep.Entries = append(rep.Entries, Entry{
			ID:          "pe_csum_err",
			Format:      "PE",
			Path:        "PE.OptionalHeader.CheckSum",
			Algorithm:   "PE CheckSum (MapFileAndCheckSum)",
			FieldOffset: csumOff,
			FieldLength: 4,
			Status:      StatusError,
			Reason:      "PE CheckSum 스트리밍 계산 실패: " + err.Error(),
		})
		return rep
	}

	var expBuf [4]byte
	binary.LittleEndian.PutUint32(expBuf[:], calcVal)
	entry := Entry{
		ID:            "pe_optional_checksum",
		Format:        "PE",
		Path:          "PE.OptionalHeader.CheckSum",
		Algorithm:     "PE CheckSum (MapFileAndCheckSum)",
		FieldOffset:   csumOff,
		FieldLength:   4,
		RangeOffset:   0,
		RangeLength:   size,
		ExcludeSelf:   true,
		CurrentBytes:  append([]byte(nil), curBuf[:]...),
		ExpectedBytes: append([]byte(nil), expBuf[:]...),
		CurrentHex:    fmt.Sprintf("0x%08X", curVal),
		ExpectedHex:   fmt.Sprintf("0x%08X", calcVal),
	}
	if curVal == calcVal {
		entry.Status = StatusOK
		entry.Reason = "정상"
	} else {
		entry.Status = StatusMismatch
		entry.CanRepair = true
		if curVal == 0 {
			entry.Reason = "현재 CheckSum이 0(미설정)입니다 — 필요 시 선택하여 적용할 수 있습니다"
		} else {
			entry.Reason = "PE OptionalHeader CheckSum 불일치"
		}
	}
	rep.Entries = append(rep.Entries, entry)
	return rep
}

// computePECheckSumStreaming computes the exact Microsoft PE image checksum over [0, size)
// using 64KB streaming chunks while treating the 4-byte CheckSum field [csumOff, csumOff+4) as zero.
func computePECheckSumStreaming(r io.ReaderAt, size int64, csumOff int64) (uint32, error) {
	buf := make([]byte, streamBufSize)
	var sum uint64
	var pos int64

	for pos < size {
		toRead := int64(len(buf))
		if size-pos < toRead {
			toRead = size - pos
		}
		chunk := buf[:toRead]
		if err := readFullAt(r, chunk, pos); err != nil {
			return 0, err
		}

		// Zero out any overlap with the 4-byte CheckSum field itself (ExcludeSelf = true)
		if pos < csumOff+4 && pos+toRead > csumOff {
			ovStart := csumOff - pos
			if ovStart < 0 {
				ovStart = 0
			}
			ovEnd := (csumOff + 4) - pos
			if ovEnd > toRead {
				ovEnd = toRead
			}
			for i := ovStart; i < ovEnd; i++ {
				chunk[i] = 0
			}
		}

		// 16-bit little-endian word carry-folded accumulation
		i := 0
		for i+1 < len(chunk) {
			w := uint64(chunk[i]) | (uint64(chunk[i+1]) << 8)
			sum += w
			sum = (sum & 0xFFFF) + (sum >> 16)
			i += 2
		}
		if i < len(chunk) {
			sum += uint64(chunk[i])
			sum = (sum & 0xFFFF) + (sum >> 16)
		}
		pos += toRead
	}

	sum = (sum & 0xFFFF) + (sum >> 16)
	sum = (sum & 0xFFFF) + (sum >> 16)
	return uint32(sum) + uint32(size), nil
}

// --- Pure Go Streaming CRC-16 Implementation ---

type crc16Hash struct {
	table   [256]uint16
	initVal uint16
	cur     uint16
	reflect bool
}

func newCRC16(poly, initVal uint16, reflect bool) *crc16Hash {
	h := &crc16Hash{initVal: initVal, cur: initVal, reflect: reflect}
	if reflect {
		for i := 0; i < 256; i++ {
			c := uint16(i)
			for j := 0; j < 8; j++ {
				if (c & 1) != 0 {
					c = (c >> 1) ^ poly
				} else {
					c >>= 1
				}
			}
			h.table[i] = c
		}
	} else {
		for i := 0; i < 256; i++ {
			c := uint16(i) << 8
			for j := 0; j < 8; j++ {
				if (c & 0x8000) != 0 {
					c = (c << 1) ^ poly
				} else {
					c <<= 1
				}
			}
			h.table[i] = c
		}
	}
	return h
}

func (h *crc16Hash) Write(p []byte) (int, error) {
	if h.reflect {
		for _, b := range p {
			h.cur = (h.cur >> 8) ^ h.table[byte(h.cur)^b]
		}
	} else {
		for _, b := range p {
			h.cur = (h.cur << 8) ^ h.table[byte(h.cur>>8)^b]
		}
	}
	return len(p), nil
}

func (h *crc16Hash) Sum(b []byte) []byte {
	return append(b, byte(h.cur>>8), byte(h.cur))
}

func (h *crc16Hash) Reset()         { h.cur = h.initVal }
func (h *crc16Hash) Size() int      { return 2 }
func (h *crc16Hash) BlockSize() int { return 1 }

// --- Streaming & Validation Helpers ---

func validSpan(off, length, total int64) bool {
	if off < 0 || length < 0 || total < 0 {
		return false
	}
	if off > total || length > total-off {
		return false
	}
	return true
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

func streamRangeIntoHash(r io.ReaderAt, h hash.Hash, start, length int64, excludeSelf bool, selfOff, selfLen int64) error {
	return streamRangeIntoHashWithBuf(r, h, start, length, excludeSelf, selfOff, selfLen, nil)
}

func streamRangeIntoHashWithBuf(r io.ReaderAt, h hash.Hash, start, length int64, excludeSelf bool, selfOff, selfLen int64, buf []byte) error {
	if length <= 0 {
		return nil
	}
	if len(buf) == 0 {
		alloc := int64(streamBufSize)
		if length < alloc {
			alloc = length
		}
		buf = make([]byte, alloc)
	}
	pos := start
	end := start + length
	for pos < end {
		toRead := int64(len(buf))
		if end-pos < toRead {
			toRead = end - pos
		}
		chunk := buf[:toRead]
		if err := readFullAt(r, chunk, pos); err != nil {
			return err
		}
		if excludeSelf && selfLen > 0 && pos < selfOff+selfLen && pos+toRead > selfOff {
			ovStart := selfOff - pos
			if ovStart < 0 {
				ovStart = 0
			}
			ovEnd := (selfOff + selfLen) - pos
			if ovEnd > toRead {
				ovEnd = toRead
			}
			if ovStart > 0 {
				_, _ = h.Write(chunk[:ovStart])
			}
			if ovEnd < toRead {
				_, _ = h.Write(chunk[ovEnd:])
			}
		} else {
			_, _ = h.Write(chunk)
		}
		pos += toRead
	}
	return nil
}

func reverseBytes(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

func formatHexBEorRaw(b []byte) string {
	return "0x" + strings.ToUpper(hex.EncodeToString(b))
}

func sanitizeTag(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('?')
		}
	}
	return sb.String()
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
