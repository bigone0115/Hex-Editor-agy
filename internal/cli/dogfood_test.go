package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/disasm"
	"hex_editor_agy/internal/templates"
	"hex_editor_agy/internal/xref"
)

func TestTrackD7RealWorldBinaryDogfooding(t *testing.T) {
	// 1. Real embedded PNG asset (internal/ui/icon_brand.png)
	pngPath := filepath.Join("..", "ui", "icon_brand.png")
	if raw, err := os.ReadFile(pngPath); err == nil && len(raw) > 32 {
		var out bytes.Buffer
		if err := Run(Config{Files: []string{pngPath}, Format: "json"}, &out); err != nil {
			t.Fatalf("CLI JSON failed on real PNG %s: %v", pngPath, err)
		}
		var rep FileReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON for real PNG: %v", err)
		}
		if len(rep.Checksums) == 0 {
			t.Fatalf("expected PNG chunk checksums verified on real PNG, got 0")
		}
		for _, cs := range rep.Checksums {
			if cs.Status != "OK" {
				t.Errorf("real PNG checksum unexpectedly not OK: %+v", cs)
			}
		}
		fields := templates.ParseBuffer(raw)
		if len(fields) < 3 {
			t.Fatalf("expected parsed PNG structure fields on real PNG, got %d", len(fields))
		}
	}

	// 2. Demo firmware Resync Diff with 1-byte header insertion
	demoBuf := buffer.CreateDemoFirmware("")
	orig := demoBuf.Bytes()
	shifted := append([]byte{0x90}, orig...)
	resync := diff.CompareResync(orig, shifted, diff.DefaultResyncOptions())
	if len(resync.Entries) != 1 || resync.Entries[0].Kind != "INSERTED" || resync.Stats.SimilarityPct < 99.5 {
		t.Fatalf("resync diff failed on 1-byte shifted firmware: entries=%+v stats=%+v", resync.Entries, resync.Stats)
	}

	// 3. Real Windows PE64 binary dogfooding (notepad.exe when available)
	if runtime.GOOS == "windows" {
		notepad := `C:\Windows\System32\notepad.exe`
		if st, err := os.Stat(notepad); err == nil && !st.IsDir() && st.Size() > 4096 {
			var sarifOut bytes.Buffer
			if err := Run(Config{Files: []string{notepad}, Format: "sarif"}, &sarifOut); err != nil {
				t.Fatalf("CLI SARIF failed on real PE64 notepad.exe: %v", err)
			}
			var doc map[string]any
			if err := json.Unmarshal(sarifOut.Bytes(), &doc); err != nil {
				t.Fatalf("invalid SARIF JSON on real notepad.exe: %v", err)
			}
			if doc["version"] != "2.1.0" {
				t.Fatalf("unexpected SARIF version: %v", doc["version"])
			}

			// Verify streaming XREF + Demangler + Disassembler on real PE64 .text section
			b, err := buffer.FromFile(notepad)
			if err != nil {
				t.Fatalf("FromFile(notepad.exe) failed: %v", err)
			}
			defer b.Close()

			idx := xref.BuildIndex(b, int64(b.Len()))
			if idx == nil || len(idx.Symbols) == 0 {
				t.Fatalf("expected symbols extracted from real notepad.exe")
			}

			// Disassemble first 256 instructions from PE .text (offset 0x400 or first exec section)
			codeOff := 0x400
			if len(idx.Symbols) > 0 && idx.Symbols[0].FileOffset > 0 && int(idx.Symbols[0].FileOffset) < b.Len()-512 {
				codeOff = int(idx.Symbols[0].FileOffset)
			}
			win := b.GetSlice(codeOff, 2048)
			insts := disasm.Disassemble("x86-64", win, codeOff, 128)
			if len(insts) == 0 {
				t.Fatalf("expected disassembled instructions from real notepad.exe")
			}
			dataCount := 0
			for _, in := range insts {
				if in.Category == "DATA" {
					dataCount++
				}
			}
			decodedPct := float64(len(insts)-dataCount) / float64(len(insts)) * 100.0
			if decodedPct < 75.0 {
				t.Errorf("real PE64 x86-64 decode coverage too low: %.1f%% (%d/%d DATA)", decodedPct, dataCount, len(insts))
			}
		}
	}
}
