package ioc

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestScanIOCAllCategoriesAndUTF16(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(make([]byte, 32))
	buf.WriteString("https://c2.attacker-panel.xyz/gate.php\x00")
	buf.WriteString("Connect 8.8.8.8 and 192.168.1.25 and ignore 0.0.0.0 or 1.02.3.4\x00")
	buf.WriteString("operator@darkops.org\x00")
	buf.WriteString("beacon.telemetry.kr\x00")
	buf.WriteString(`HKLM\Software\Microsoft\Windows\CurrentVersion\Run` + "\x00")
	buf.WriteString(`C:\Windows\System32\svchost.exe` + "\x00")
	buf.WriteString(`C:\build\agent\Release\implant_x64.pdb` + "\x00")
	buf.WriteString("-----BEGIN RSA PRIVATE KEY-----\x00")
	buf.WriteString("AWS_KEY=AKIAIOSFODNN7EXAMPLE\x00")

	// Add UTF-16LE URL at known offset
	u16Off := buf.Len()
	u16URL := "http://wide-beacon.net/ping"
	for i := 0; i < len(u16URL); i++ {
		buf.WriteByte(u16URL[i])
		buf.WriteByte(0)
	}
	buf.Write([]byte{0, 0})

	rep := Scan(buf.Bytes(), DefaultOptions())
	for _, cat := range AllCategories {
		if rep.Counts[cat] == 0 {
			t.Errorf("expected at least 1 finding in category %s, got 0 (findings=%+v)", cat, rep.Findings)
		}
	}

	foundWide := false
	for _, f := range rep.Findings {
		if f.Category == CatURL && f.Encoding == "UTF-16LE" && f.Offset == int64(u16Off) && f.Length == len(u16URL)*2 {
			foundWide = true
		}
		if f.Category == CatIPv4 && (f.Value == "0.0.0.0" || f.Value == "1.02.3.4") {
			t.Errorf("invalid/placeholder IPv4 should have been filtered: %+v", f)
		}
	}
	if !foundWide {
		t.Fatalf("expected UTF-16LE URL at 0x%X with byte length %d, got %+v", u16Off, len(u16URL)*2, rep.Findings)
	}

	rawJSON, err := rep.ToJSON()
	if err != nil || !strings.Contains(string(rawJSON), "implant_x64.pdb") {
		t.Fatalf("ToJSON failed: %v", err)
	}
	rows := rep.ToReportRows(5)
	if len(rows) != 5 {
		t.Fatalf("expected 5 report rows, got %d", len(rows))
	}
}

func TestPhase6IOCFixes(t *testing.T) {
	// 1. Long >4 KiB string crossing 256 KiB chunk boundary must still extract IOCs in the back half
	t.Run("LongStringAcross256KiBBoundary", func(t *testing.T) {
		const chunkSize = 256 * 1024
		buf := make([]byte, chunkSize+40*1024)
		// Continuous printable ASCII run from 240 KiB to 288 KiB (48 KiB single run!)
		runStart := 240 * 1024
		runEnd := chunkSize + 32*1024
		for i := runStart; i < runEnd; i++ {
			buf[i] = 'a'
		}
		// Place a URL right across the 256 KiB boundary
		boundaryURL := " https://cross-boundary.example.com/ok "
		copy(buf[chunkSize-6:], boundaryURL)
		// Place another IOC well past chunkSize + 4096 overlap (at chunkSize + 20 KiB)
		tailOff := chunkSize + 20*1024
		copy(buf[tailOff:], " https://tail-after-boundary.org/c2 ")

		rep := Scan(buf, DefaultOptions())
		foundCross := false
		foundTail := false
		for _, f := range rep.Findings {
			if f.Category == CatURL && f.Value == "https://cross-boundary.example.com/ok" {
				foundCross = true
			}
			if f.Category == CatURL && f.Value == "https://tail-after-boundary.org/c2" && f.Offset == int64(tailOff+1) {
				foundTail = true
			}
			if f.Category == CatDomain && f.Value == "cross-boundary.example.com" {
				t.Fatalf("spurious boundary tail DOMAIN emitted for URL crossing chunk boundary: %+v", f)
			}
		}
		if !foundCross || !foundTail {
			t.Fatalf("missing boundary IOCs (cross=%v tail=%v): %+v", foundCross, foundTail, rep.Findings)
		}
	})

	// 2. O(N^2) CPU DoS defense: repeated URL schemes and repeated C:\ / \\a\ paths stay linear
	t.Run("NoQuadraticCPUDoS", func(t *testing.T) {
		urlSpam := bytes.Repeat([]byte("http://x "), 15000)
		start := time.Now()
		_ = Scan(urlSpam, Options{MaxScanBytes: 1024 * 1024, MaxFindings: 100})
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("URL scheme scan took too long (possible O(N^2)): %v", elapsed)
		}

		pathSpam := bytes.Repeat([]byte(`C:\C:\C:\`), 15000)
		start = time.Now()
		_ = Scan(pathSpam, Options{MaxScanBytes: 1024 * 1024, MaxFindings: 100})
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("Win path scan took too long (possible O(N^2)): %v", elapsed)
		}
	})

	// 3. Windows path space/extension boundary must NOT swallow same-line Email/IP/Domain/PDB
	t.Run("WinPathBoundaryPreservesSameLineIOCs", func(t *testing.T) {
		line := `Launch C:\Windows\System32\cmd.exe connect 8.8.4.4 ops@corp.org c2.badhost.net agent.pdb` + "\x00" +
			`Run C:\Program Files (x86)\Vendor App\tool.exe --host relay.example.net`
		rep := Scan([]byte(line), DefaultOptions())
		got := map[string]map[string]bool{}
		for _, f := range rep.Findings {
			if got[f.Category] == nil {
				got[f.Category] = map[string]bool{}
			}
			got[f.Category][f.Value] = true
		}
		wants := [][2]string{
			{CatPath, `C:\Windows\System32\cmd.exe`},
			{CatIPv4, "8.8.4.4"},
			{CatEmail, "ops@corp.org"},
			{CatDomain, "c2.badhost.net"},
			{CatPDB, "agent.pdb"},
			{CatPath, `C:\Program Files (x86)\Vendor App\tool.exe`},
			{CatDomain, "relay.example.net"},
		}
		for _, w := range wants {
			if !got[w[0]][w[1]] {
				t.Errorf("missing %s=%q in findings: %+v", w[0], w[1], rep.Findings)
			}
		}
	})

	// 4. UTF-16LE 0x00 boundary classification (odd-aligned NUL-terminated + followed by ASCII)
	t.Run("UTF16LENullClassification", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("ab\x00") // length 3 -> odd offset!
		oddOff := buf.Len()
		u1 := "http://odd-wide.net/ok"
		for i := 0; i < len(u1); i++ {
			buf.WriteByte(u1[i])
			buf.WriteByte(0)
		}
		buf.Write([]byte{0, 0})

		// Even-aligned UTF-16LE preceded by 0x00 and followed immediately by ASCII text
		if buf.Len()%2 != 0 {
			buf.WriteByte(0)
		}
		evenOff := buf.Len()
		u2 := "http://even-wide.org/go"
		for i := 0; i < len(u2); i++ {
			buf.WriteByte(u2[i])
			buf.WriteByte(0)
		}
		buf.WriteString("NEXTASCII")

		rep := Scan(buf.Bytes(), DefaultOptions())
		gotOdd, gotEven := false, false
		for _, f := range rep.Findings {
			if f.Category == CatURL && f.Encoding == "UTF-16LE" && f.Offset == int64(oddOff) && f.Value == u1 {
				gotOdd = true
			}
			if f.Category == CatURL && f.Encoding == "UTF-16LE" && f.Offset == int64(evenOff) && f.Value == u2 {
				gotEven = true
			}
			if f.Encoding == "UTF-16BE" {
				t.Fatalf("unexpected UTF-16BE misclassification: %+v", f)
			}
		}
		if !gotOdd || !gotEven {
			t.Fatalf("expected both odd (%v) and even (%v) UTF-16LE URLs, got %+v", gotOdd, gotEven, rep.Findings)
		}
	})

	// 5. rep.Truncated accuracy (not dead code!)
	t.Run("TruncatedFlagAccuracy", func(t *testing.T) {
		data := []byte("8.8.8.8\x001.1.1.1\x009.9.9.9\x00")
		exact := Scan(data, Options{MaxFindings: 3})
		if exact.TotalFound != 3 || exact.Truncated {
			t.Fatalf("expected 3 findings with Truncated=false, got total=%d trunc=%v", exact.TotalFound, exact.Truncated)
		}
		capped := Scan(data, Options{MaxFindings: 2})
		if capped.TotalFound != 2 || !capped.Truncated {
			t.Fatalf("expected 2 findings with Truncated=true, got total=%d trunc=%v", capped.TotalFound, capped.Truncated)
		}
	})

	// 6. Domains (0.pool.ntp.org allowed, underscore boundaries blocked), multi PEM/SSH/PDB, URL host & '\'
	t.Run("DomainMultiLoopsAndURLHostValidation", func(t *testing.T) {
		payload := strings.Join([]string{
			"0.pool.ntp.org",
			"my_app.com",
			"config.io_handler",
			"-----BEGIN CERTIFICATE----- mid -----BEGIN PRIVATE KEY-----",
			"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ1111111111111111111111 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ2222222222222222222222",
			"first_mod.pdb second_mod.pdb",
			`http://foo?x=1.2 http://bar#a.b http://user.name@badhost/path https://valid.example.com:8443/ok\trail`,
		}, " ")

		rep := Scan([]byte(payload), DefaultOptions())
		var pems, sshs, pdbs int
		gotNTP := false
		gotValidURL := false
		for _, f := range rep.Findings {
			switch f.Category {
			case CatDomain:
				if f.Value == "0.pool.ntp.org" {
					gotNTP = true
				}
				if f.Value == "app.com" || f.Value == "config.io" {
					t.Errorf("underscore-bounded identifier falsely extracted as domain: %+v", f)
				}
			case CatCrypto:
				if strings.HasPrefix(f.Value, "-----BEGIN ") {
					pems++
				}
				if strings.HasPrefix(f.Value, "ssh-rsa AAAA") {
					sshs++
				}
			case CatPDB:
				pdbs++
			case CatURL:
				if f.Value == "https://valid.example.com:8443/ok" {
					gotValidURL = true
				} else {
					t.Errorf("invalid or backslash-polluted URL extracted: %+v", f)
				}
			}
		}
		if !gotNTP {
			t.Errorf("expected 0.pool.ntp.org domain to be extracted")
		}
		if pems != 2 || sshs != 2 || pdbs != 2 {
			t.Errorf("expected 2 PEMs, 2 SSH keys, 2 PDBs; got pem=%d ssh=%d pdb=%d (findings=%+v)", pems, sshs, pdbs, rep.Findings)
		}
		if !gotValidURL {
			t.Errorf("expected https://valid.example.com:8443/ok to be extracted without trailing backslash")
		}
	})
}
