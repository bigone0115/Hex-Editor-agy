package yara

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestYARAWideFullwordXORUintAndStreamingScanReader(t *testing.T) {
	ruleSrc := `
rule Wide_Fullword_Check {
    strings:
        $w = "cmd" wide fullword
    condition:
        #w == 1
}

rule SingleByte_XOR_Check {
    strings:
        $x = "secret_key" xor
    condition:
        $x
}

rule PE_Uint_Pointer_Check {
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and not (uint32(9999999) != 0)
}
`
	rules, err := ParseRules(ruleSrc)
	if err != nil {
		t.Fatalf("ParseRules failed: %v", err)
	}

	// Build a > 1.2 MiB buffer so ScanReader exercises multi-chunk streaming + uint32 offset reads
	buf := make([]byte, 1200*1024)
	// MZ + e_lfanew=0x80 -> PE\x00\x00
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], 0x80)
	copy(buf[0x80:], []byte{'P', 'E', 0, 0})

	// Wide substring "mycmdtool" (must NOT match wide fullword!) at 0x200
	badWide := toUTF16LE([]byte("mycmdtool"))
	copy(buf[0x200:], badWide)

	// Standalone wide "cmd" past 1 MiB chunk boundary (must match!)
	goodWide := toUTF16LE([]byte("cmd"))
	copy(buf[1100*1024:], goodWide)

	// XOR-encoded "secret_key" with key 0x5A at 1150 KiB
	plain := []byte("secret_key")
	for i, b := range plain {
		buf[1150*1024+i] = b ^ 0x5A
	}

	matches := ScanReader(rules, bytes.NewReader(buf), int64(len(buf)), 64)
	if len(matches) != 3 {
		t.Fatalf("expected all 3 rules to match via ScanReader, got %d: %+v", len(matches), matches)
	}
}
