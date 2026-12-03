package ioc

import (
	"testing"
	"time"
)

func FuzzScanIOC(f *testing.F) {
	f.Add([]byte("https://example.com/a\x0010.0.0.1\x00HKCU\\Run\x00C:\\a\\b.pdb\x00user@test.io"))
	f.Add([]byte("h\x00t\x00t\x00p\x00:\x00/\x00/\x00t\x00e\x00s\x00t\x00.\x00o\x00r\x00g\x00\x00\x00"))
	f.Add([]byte("-----BEGIN CERTIFICATE----- AKIA1234567890ABCDEF \\\\srv\\share\\file.bin"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024*1024 {
			return
		}
		start := time.Now()
		rep := Scan(data, Options{MaxScanBytes: 1024 * 1024, MaxFindings: 128})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("IOC scan took too long: %v", elapsed)
		}
		for _, item := range rep.Findings {
			if item.Offset < 0 || int(item.Offset)+item.Length > len(data) {
				t.Fatalf("out-of-bounds IOC finding: %+v (len=%d)", item, len(data))
			}
		}
	})
}
