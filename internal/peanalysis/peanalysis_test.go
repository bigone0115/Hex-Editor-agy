package peanalysis

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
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
