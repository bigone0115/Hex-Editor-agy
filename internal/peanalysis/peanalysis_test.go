package peanalysis

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"
)

func buildSyntheticSuspiciousPE() []byte {
	buf := make([]byte, 0x2000)
	buf[0], buf[1] = 'M', 'Z'

	// Rich Header at 0x80
	const xorKey uint32 = 0x55667788
	putR := func(off int, v uint32) {
		binary.LittleEndian.PutUint32(buf[off:off+4], v^xorKey)
	}
	putR(0x80, 0x536E6144) // DanS
	putR(0x84, 0)
	putR(0x88, 0)
	putR(0x8C, 0)
	putR(0x90, (0x0105<<16)|31500)
	putR(0x94, 3)
	copy(buf[0x98:0x9C], []byte("Rich"))
	binary.LittleEndian.PutUint32(buf[0x9C:0xA0], xorKey)

	const lfanew = 0xC0
	binary.LittleEndian.PutUint32(buf[60:64], lfanew)
	copy(buf[lfanew:lfanew+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[lfanew+4:lfanew+6], 0x8664)
	binary.LittleEndian.PutUint16(buf[lfanew+6:lfanew+8], 2) // 2 sections
	// Future timestamp (year 2035)
	binary.LittleEndian.PutUint32(buf[lfanew+8:lfanew+12], uint32(time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC).Unix()))
	binary.LittleEndian.PutUint16(buf[lfanew+20:lfanew+22], 0xF0)

	opt := lfanew + 24
	binary.LittleEndian.PutUint16(buf[opt:opt+2], 0x20B)       // PE32+
	binary.LittleEndian.PutUint32(buf[opt+16:opt+20], 0x2010)  // EntryPoint in LAST section (UPX1)
	binary.LittleEndian.PutUint64(buf[opt+24:opt+32], 0x140000000)
	binary.LittleEndian.PutUint32(buf[opt+108:opt+112], 16)
	// Import Directory at RVA 0x1000
	binary.LittleEndian.PutUint32(buf[opt+112+8:opt+112+12], 0x1000)
	binary.LittleEndian.PutUint32(buf[opt+112+12:opt+112+16], 40)

	// Section 0: .rdata -> VA 0x1000, Raw 0x400, Size 0x800
	sec0 := opt + 0xF0
	copy(buf[sec0:sec0+8], []byte(".rdata\x00\x00"))
	binary.LittleEndian.PutUint32(buf[sec0+8:sec0+12], 0x800)
	binary.LittleEndian.PutUint32(buf[sec0+12:sec0+16], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec0+16:sec0+20], 0x800)
	binary.LittleEndian.PutUint32(buf[sec0+20:sec0+24], 0x400)
	binary.LittleEndian.PutUint32(buf[sec0+36:sec0+40], 0x40000040)

	// Section 1: UPX1 (RWX + high entropy + EntryPoint) -> VA 0x2000, Raw 0xC00, Size 0x1000
	sec1 := sec0 + 40
	copy(buf[sec1:sec1+8], []byte("UPX1\x00\x00\x00\x00"))
	binary.LittleEndian.PutUint32(buf[sec1+8:sec1+12], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec1+12:sec1+16], 0x2000)
	binary.LittleEndian.PutUint32(buf[sec1+16:sec1+20], 0x1000)
	binary.LittleEndian.PutUint32(buf[sec1+20:sec1+24], 0xC00)
	binary.LittleEndian.PutUint32(buf[sec1+36:sec1+40], 0xE0000020) // RWX

	// Fill UPX1 with high-entropy pseudo-random bytes (> 7.5 bits/byte)
	var seed uint32 = 0xDEADBEEF
	for i := 0xC00; i < 0x1C00; i++ {
		seed = 1664525*seed + 1013904223
		buf[i] = byte(seed >> 16)
	}

	// Import descriptors at file 0x400 (RVA 0x1000): KERNEL32.dll + ADVAPI32.dll
	// Desc 0: KERNEL32
	binary.LittleEndian.PutUint32(buf[0x400:0x404], 0x1060)
	binary.LittleEndian.PutUint32(buf[0x40C:0x410], 0x1100)
	binary.LittleEndian.PutUint32(buf[0x410:0x414], 0x1060)
	// Desc 1: ADVAPI32
	binary.LittleEndian.PutUint32(buf[0x414:0x418], 0x10B0)
	binary.LittleEndian.PutUint32(buf[0x420:0x424], 0x1110)
	binary.LittleEndian.PutUint32(buf[0x424:0x428], 0x10B0)

	// KERNEL32 ILT at file 0x460 (RVA 0x1060)
	namesK32 := []string{"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent"}
	copy(buf[0x500:], []byte("KERNEL32.dll\x00"))
	nameCursor := 0x540
	for i, fn := range namesK32 {
		rva := uint64(0x1000 + (nameCursor - 0x400))
		binary.LittleEndian.PutUint64(buf[0x460+i*8:0x460+i*8+8], rva)
		copy(buf[nameCursor+2:], append([]byte(fn), 0))
		nameCursor += 2 + len(fn) + 2
	}

	// ADVAPI32 ILT at file 0x4B0 (RVA 0x10B0)
	copy(buf[0x510:], []byte("ADVAPI32.dll\x00"))
	rvaReg := uint64(0x1000 + (nameCursor - 0x400))
	binary.LittleEndian.PutUint64(buf[0x4B0:0x4B8], rvaReg)
	copy(buf[nameCursor+2:], []byte("RegSetValueExW\x00"))

	// Embedded persistence Run key string inside .rdata
	copy(buf[0x700:], []byte(`Software\Microsoft\Windows\CurrentVersion\Run`+"\x00"))

	return buf
}

func TestAnalyzeSyntheticPECapabilitiesAndHeuristics(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "configs", "pe_capabilities.json")
	rules, err := LoadRules(rulesPath)
	if err != nil {
		t.Fatalf("LoadRules failed: %v", err)
	}
	if len(rules) < 8 {
		t.Fatalf("expected >= 8 capability rules, got %d", len(rules))
	}

	pe := buildSyntheticSuspiciousPE()
	rep, err := analyzeAtTime(bytes.NewReader(pe), int64(len(pe)), rules, time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	if rep.RichHeader == nil || !rep.RichHeader.Found || rep.RichHeader.XORKey != 0x55667788 {
		t.Fatalf("expected decoded Rich Header, got %+v", rep.RichHeader)
	}

	gotAttack := map[string]bool{}
	for _, f := range rep.Findings {
		gotAttack[f.AttackID] = true
		if len(f.Evidences) == 0 {
			t.Errorf("finding %s missing evidences", f.RuleID)
		}
	}
	for _, want := range []string{"T1055", "T1622", "T1547.001"} {
		if !gotAttack[want] {
			t.Errorf("expected ATT&CK %s to match; got findings=%+v", want, rep.Findings)
		}
	}

	gotHeur := map[string]bool{}
	for _, h := range rep.Heuristics {
		gotHeur[h.Kind] = true
	}
	for _, want := range []string{"PACKER", "ENTROPY", "RWX", "ENTRYPOINT", "TIMESTAMP"} {
		if !gotHeur[want] {
			t.Errorf("expected heuristic %s; got=%+v", want, rep.Heuristics)
		}
	}

	// Verify JSON serialization round-trip for future --cli reuse
	js, err := rep.ToJSON()
	if err != nil || len(js) == 0 {
		t.Fatalf("ToJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(js, &decoded); err != nil {
		t.Fatalf("Report JSON unmarshal failed: %v", err)
	}
	if !decoded.IsPE || len(decoded.Findings) != len(rep.Findings) {
		t.Fatalf("Report JSON round-trip mismatch")
	}
}

func TestAnalyzeHarmlessGoBuiltPE(t *testing.T) {
	// Build a tiny harmless Go program into a real PE executable in t.TempDir() and analyze it statically.
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "hello.go")
	exePath := filepath.Join(tmpDir, "hello.exe")
	src := `package main
import "fmt"
func main() { fmt.Println("AGY-HEX harmless test PE") }
`
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", exePath, srcPath)
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build harmless test PE: %v\n%s", err, string(out))
	}

	f, err := os.Open(exePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	rules, err := LoadRules(filepath.Join("..", "..", "configs", "pe_capabilities.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Analyze(f, st.Size(), rules)
	if err != nil {
		t.Fatalf("Analyze real Go PE failed: %v", err)
	}
	if !rep.IsPE || !rep.Is64 || len(rep.Sections) == 0 || rep.TotalImports == 0 {
		t.Fatalf("expected valid 64-bit Go PE with sections & imports, got sections=%d imports=%d", len(rep.Sections), rep.TotalImports)
	}
}

type sparseOverlayReader struct {
	base    []byte
	tailOff int64
	tail    []byte
	totalSz int64
}

func (s *sparseOverlayReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= s.totalSz {
		return 0, io.EOF
	}
	avail := s.totalSz - off
	n := len(p)
	if int64(n) > avail {
		n = int(avail)
	}
	clear(p[:n])
	// Copy base header region if overlapping
	if off < int64(len(s.base)) {
		copy(p[:n], s.base[off:])
	}
	// Copy tail region if overlapping
	end := off + int64(n)
	if end > s.tailOff && off < s.tailOff+int64(len(s.tail)) {
		dstStart := int64(0)
		srcStart := off - s.tailOff
		if srcStart < 0 {
			dstStart = -srcStart
			srcStart = 0
		}
		copy(p[dstStart:n], s.tail[srcStart:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestPhase6PEAnalysisFixes(t *testing.T) {
	// 1. UTF-16LE string search in findStr matches Windows Unicode PE persistence string
	t.Run("UTF16LEStringCondition", func(t *testing.T) {
		pe := buildSyntheticSuspiciousPE()
		// Erase ASCII CurrentVersion\Run at 0x700 and write UTF-16LE instead
		clear(pe[0x700:0x780])
		u16 := utf16.Encode([]rune(`Software\Microsoft\Windows\CurrentVersion\Run`))
		for i, cp := range u16 {
			binary.LittleEndian.PutUint16(pe[0x700+i*2:0x700+i*2+2], cp)
		}
		rep, err := Analyze(bytes.NewReader(pe), int64(len(pe)), DefaultRules())
		if err != nil {
			t.Fatalf("Analyze failed: %v", err)
		}
		foundRun := false
		for _, f := range rep.Findings {
			if f.RuleID == "persistence_registry_run" {
				for _, ev := range f.Evidences {
					if ev.Kind == "STRING" && ev.Length == len(`CurrentVersion\Run`)*2 {
						foundRun = true
					}
				}
			}
		}
		if !foundRun {
			t.Fatalf("expected persistence_registry_run to match UTF-16LE string, got findings=%+v", rep.Findings)
		}
	})

	// 2. Fair section entropy budget distribution (6 sections where first 5 > 16 MiB must NOT starve 6th)
	//    + truncated section with readLen < 512 must NOT trigger false ENTROPY alert
	t.Run("FairEntropyBudgetAndReadLenGuard", func(t *testing.T) {
		hdr := make([]byte, 0x1000)
		hdr[0], hdr[1] = 'M', 'Z'
		const lfanew = 0x80
		binary.LittleEndian.PutUint32(hdr[60:64], lfanew)
		copy(hdr[lfanew:], []byte{'P', 'E', 0, 0})
		binary.LittleEndian.PutUint16(hdr[lfanew+4:lfanew+6], 0x8664)
		binary.LittleEndian.PutUint16(hdr[lfanew+6:lfanew+8], 6) // 6 sections
		binary.LittleEndian.PutUint16(hdr[lfanew+20:lfanew+22], 0xF0)
		opt := lfanew + 24
		binary.LittleEndian.PutUint16(hdr[opt:opt+2], 0x20B)
		binary.LittleEndian.PutUint32(hdr[opt+108:opt+112], 16)

		secBase := opt + 0xF0
		// 5 large 4 MiB sections at offsets 0x1000..0x1401000 (20 MiB > 16 MiB total budget)
		for i := 0; i < 5; i++ {
			so := secBase + i*40
			copy(hdr[so:so+8], []byte{'.', 's', 'e', 'c', byte('0' + i), 0, 0, 0})
			rawOff := uint32(0x1000 + i*0x400000)
			binary.LittleEndian.PutUint32(hdr[so+8:so+12], 0x400000)
			binary.LittleEndian.PutUint32(hdr[so+12:so+16], rawOff)
			binary.LittleEndian.PutUint32(hdr[so+16:so+20], 0x400000)
			binary.LittleEndian.PutUint32(hdr[so+20:so+24], rawOff)
			binary.LittleEndian.PutUint32(hdr[so+36:so+40], 0x40000040)
		}
		// 6th section: high-entropy 4 KiB at 0x1401000
		tailOff := int64(0x1000 + 5*0x400000)
		so5 := secBase + 5*40
		copy(hdr[so5:so5+8], []byte(".packed\x00"))
		binary.LittleEndian.PutUint32(hdr[so5+8:so5+12], 0x1000)
		binary.LittleEndian.PutUint32(hdr[so5+12:so5+16], uint32(tailOff))
		binary.LittleEndian.PutUint32(hdr[so5+16:so5+20], 0x1000)
		binary.LittleEndian.PutUint32(hdr[so5+20:so5+24], uint32(tailOff))
		binary.LittleEndian.PutUint32(hdr[so5+36:so5+40], 0x60000020)

		hiEnt := make([]byte, 0x1000)
		var seed uint32 = 0x13579BDF
		for i := range hiEnt {
			seed = 1664525*seed + 1013904223
			hiEnt[i] = byte(seed >> 16)
		}
		sr := &sparseOverlayReader{base: hdr, tailOff: tailOff, tail: hiEnt, totalSz: tailOff + int64(len(hiEnt))}
		rep, err := Analyze(sr, sr.totalSz, DefaultRules())
		if err != nil {
			t.Fatalf("Analyze large multi-section PE failed: %v", err)
		}
		if len(rep.Sections) != 6 || rep.Sections[5].Entropy <= 7.2 {
			t.Fatalf("expected 6th section .packed to receive fair entropy budget (>7.2), got %+v", rep.Sections)
		}
		gotEntAlert := false
		for _, h := range rep.Heuristics {
			if h.Kind == "ENTROPY" {
				gotEntAlert = true
			}
		}
		if !gotEntAlert {
			t.Fatalf("expected ENTROPY alert for 6th section .packed")
		}

		// Truncated section claiming RawSize=4096 with only 256 bytes before EOF -> must NOT alert ENTROPY
		truncPE := make([]byte, 0x300)
		copy(truncPE, hdr[:0x200])
		binary.LittleEndian.PutUint16(truncPE[lfanew+6:lfanew+8], 1)
		so0 := opt + 0xF0
		copy(truncPE[so0:so0+8], []byte(".trunc\x00\x00"))
		binary.LittleEndian.PutUint32(truncPE[so0+16:so0+20], 4096) // claims 4096 B
		binary.LittleEndian.PutUint32(truncPE[so0+20:so0+24], 0x200)
		for i := 0; i < 256; i++ {
			truncPE[0x200+i] = byte(i) // entropy=8.0, but readLen=256 < 512!
		}
		truncRep, err := Analyze(bytes.NewReader(truncPE), int64(len(truncPE)), DefaultRules())
		if err != nil {
			t.Fatalf("Analyze truncated PE failed: %v", err)
		}
		for _, h := range truncRep.Heuristics {
			if h.Kind == "ENTROPY" {
				t.Fatalf("expected truncated section (readLen=256 < 512) not to trigger ENTROPY alert: %+v", h)
			}
		}
	})

	// 3. UPX .UPX0/.UPX1 section names + trailing UPX! signature at file tail
	t.Run("UPXDotSectionAndTrailingSignature", func(t *testing.T) {
		pe := buildSyntheticSuspiciousPE()
		// Rename UPX1 -> .UPX1
		sec1Off := 0xC0 + 24 + 0xF0 + 40
		copy(pe[sec1Off:sec1Off+8], []byte(".UPX1\x00\x00\x00"))
		rep, err := Analyze(bytes.NewReader(pe), int64(len(pe)), DefaultRules())
		if err != nil {
			t.Fatalf("Analyze .UPX1 failed: %v", err)
		}
		foundPacker := false
		for _, h := range rep.Heuristics {
			if h.Kind == "PACKER" {
				foundPacker = true
			}
		}
		if !foundPacker {
			t.Fatalf("expected .UPX1 section name to trigger PACKER alert")
		}

		// Rename .UPX1 -> .code, extend file to 24 KiB, and place "UPX!" at file tail (past 8 KiB)
		big := make([]byte, 24*1024)
		copy(big, pe)
		copy(big[sec1Off:sec1Off+8], []byte(".code\x00\x00\x00"))
		tailUpxOff := int64(len(big) - 64)
		copy(big[tailUpxOff:], []byte("UPX!"))
		tailRep, err := Analyze(bytes.NewReader(big), int64(len(big)), DefaultRules())
		if err != nil {
			t.Fatalf("Analyze tail UPX! failed: %v", err)
		}
		foundTail := false
		for _, h := range tailRep.Heuristics {
			if h.Kind == "PACKER" && h.Offset == tailUpxOff {
				foundTail = true
			}
		}
		if !foundTail {
			t.Fatalf("expected trailing UPX! at 0x%X to trigger PACKER alert, got %+v", tailUpxOff, tailRep.Heuristics)
		}
	})

	// 4. Reject bare "*" and whitespace patterns in ParseRulesJSON & matchImportedAPI
	t.Run("RejectBareWildcardAndBlankPatterns", func(t *testing.T) {
		badRules := []string{
			`{"version":"1","rules":[{"id":"r1","apis":{"any":["*"]}}]}`,
			`{"version":"1","rules":[{"id":"r2","apis":{"all":["   "]}}]}`,
			`{"version":"1","rules":[{"id":"r3","strings":{"any":["  \t "]}}]}`,
		}
		for _, raw := range badRules {
			if _, err := ParseRulesJSON([]byte(raw)); err == nil {
				t.Fatalf("expected ParseRulesJSON to reject invalid pattern: %s", raw)
			}
		}
		pe := buildSyntheticSuspiciousPE()
		rep, err := Analyze(bytes.NewReader(pe), int64(len(pe)), []CapabilityRule{
			{ID: "wildcard_test", APIs: APIMatchCondition{Any: []string{"*"}}},
		})
		if err != nil {
			t.Fatalf("Analyze failed: %v", err)
		}
		if len(rep.Findings) != 0 {
			t.Fatalf("expected bare '*' API pattern not to match anything, got %+v", rep.Findings)
		}
	})

	// 5. .NET CLR executable importing only mscoree.dll!_CorExeMain must NOT trigger IMPORT_COUNT false positive
	t.Run("DotNetMscoreeNoImportCountFalsePositive", func(t *testing.T) {
		pe := buildSyntheticSuspiciousPE()
		// Keep only 1 Import Descriptor pointing to mscoree.dll!_CorExeMain
		clear(pe[0x400:0x600])
		binary.LittleEndian.PutUint32(pe[0x400:0x404], 0x1060) // OriginalFirstThunk
		binary.LittleEndian.PutUint32(pe[0x40C:0x410], 0x1100) // Name RVA -> 0x500
		binary.LittleEndian.PutUint32(pe[0x410:0x414], 0x1060) // FirstThunk
		copy(pe[0x500:], []byte("mscoree.dll\x00"))
		binary.LittleEndian.PutUint64(pe[0x460:0x468], 0x1140) // Hint/Name RVA -> 0x540
		copy(pe[0x542:], []byte("_CorExeMain\x00"))

		rep, err := Analyze(bytes.NewReader(pe), int64(len(pe)), DefaultRules())
		if err != nil {
			t.Fatalf("Analyze .NET PE failed: %v", err)
		}
		if rep.TotalImports != 1 {
			t.Fatalf("expected 1 .NET import, got %d", rep.TotalImports)
		}
		for _, h := range rep.Heuristics {
			if h.Kind == "IMPORT_COUNT" {
				t.Fatalf("expected .NET mscoree.dll!_CorExeMain stub NOT to trigger IMPORT_COUNT alert: %+v", h)
			}
		}
	})
}
