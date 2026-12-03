package analyzer

import (
	"strings"
	"testing"
)

func TestDetectForensicSignatures(t *testing.T) {
	cases := []struct {
		name string
		make func() []byte
		want string
	}{
		{"EVTX", func() []byte { return []byte("ElfFile\x00____") }, "EVTX"},
		{"REGF", func() []byte { return []byte("regf____") }, "Registry Hive"},
		{"PrefetchSCCA", func() []byte { return []byte("\x1E\x00\x00\x00SCCA") }, "Prefetch"},
		{"LNK", func() []byte { return []byte("\x4C\x00\x00\x00\x01\x14\x02\x00") }, "LNK"},
		{"OLE2", func() []byte { return []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") }, "OLE2"},
		{"PCAPNG", func() []byte { return []byte("\x0A\x0D\x0D\x0A\x1C\x00\x00\x00") }, "PCAPNG"},
		{"E01", func() []byte { return []byte("EVF\x09\x0D\x0A\xFF\x00") }, "E01"},
		{"BitLocker", func() []byte { return []byte("\xEB\x58\x90-FVE-FS-") }, "BitLocker"},
		{"TAR", func() []byte {
			b := make([]byte, 512)
			copy(b[257:], []byte("ustar"))
			return b
		}, "TAR"},
		{"MBR_GPT", func() []byte {
			b := make([]byte, 1024)
			b[510], b[511] = 0x55, 0xAA
			copy(b[512:], []byte("EFI PART"))
			return b
		}, "GPT"},
	}

	for _, tc := range cases {
		got := DetectFileSignature(tc.make())
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want substring %q", tc.name, got, tc.want)
		}
	}
}
