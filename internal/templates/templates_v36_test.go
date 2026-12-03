package templates

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestBuiltInForensicTemplatesAndScriptStringEscape(t *testing.T) {
	// 1. SQLite 3 header
	sqlite := make([]byte, 100)
	copy(sqlite, []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(sqlite[16:18], 4096)
	binary.BigEndian.PutUint32(sqlite[28:32], 12)
	binary.BigEndian.PutUint32(sqlite[56:60], 1)
	fields := ParseBuffer(sqlite)
	if len(fields) == 0 || fields[0].Name != "SQLITE3_DATABASE_HEADER" {
		t.Fatalf("expected SQLITE3_DATABASE_HEADER, got %+v", fields)
	}

	// 2. EVTX header
	evtx := make([]byte, 128)
	copy(evtx, []byte("ElfFile\x00"))
	binary.LittleEndian.PutUint16(evtx[38:40], 3)
	binary.LittleEndian.PutUint16(evtx[40:42], 4096)
	binary.LittleEndian.PutUint16(evtx[42:44], 5)
	if f := ParseBuffer(evtx); len(f) == 0 || f[0].Name != "EVTX_FILE_HEADER" {
		t.Fatalf("expected EVTX_FILE_HEADER, got %+v", f)
	}

	// 3. Registry Hive (regf)
	regf := make([]byte, 64)
	copy(regf, []byte("regf"))
	binary.LittleEndian.PutUint32(regf[4:8], 7)
	binary.LittleEndian.PutUint32(regf[8:12], 7)
	if f := ParseBuffer(regf); len(f) == 0 || f[0].Name != "REGISTRY_HIVE_HEADER" {
		t.Fatalf("expected REGISTRY_HIVE_HEADER, got %+v", f)
	}

	// 4. Protective MBR + GPT Header
	disk := make([]byte, 1024)
	disk[446+4] = 0xEE // GPT Protective
	disk[510], disk[511] = 0x55, 0xAA
	copy(disk[512:], []byte("EFI PART"))
	binary.LittleEndian.PutUint32(disk[512+80:512+84], 128)
	df := ParseBuffer(disk)
	foundGPT := false
	for _, fld := range df {
		if fld.Name == "GPT_PARTITION_HEADER" {
			foundGPT = true
		}
	}
	if !foundGPT {
		t.Fatalf("expected MBR + GPT_PARTITION_HEADER fields, got %+v", df)
	}

	// 5. .hexpat script string literal with escaped quotes \"
	script := `
name "Escaped \"Quote\" Test";
u32 magic;
`
	name, sf, err := ParseScriptTemplate(script, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatalf("ParseScriptTemplate escaped quote failed: %v", err)
	}
	if !strings.Contains(name, `"Quote"`) || len(sf) < 2 {
		t.Fatalf("unexpected template name %q / fields %+v", name, sf)
	}
}
