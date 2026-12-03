package ioc

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Category constants for extracted forensic indicators and artifacts.
const (
	CatURL      = "URL"
	CatIPv4     = "IPv4"
	CatEmail    = "EMAIL"
	CatDomain   = "DOMAIN"
	CatRegistry = "REGISTRY"
	CatPath     = "FILEPATH"
	CatPDB      = "PDB"
	CatCrypto   = "CRYPTO"
)

// AllCategories lists all supported IOC categories in display order.
var AllCategories = []string{
	CatURL,
	CatIPv4,
	CatEmail,
	CatDomain,
	CatRegistry,
	CatPath,
	CatPDB,
	CatCrypto,
}

// Options configures streaming IOC extraction bounds.
type Options struct {
	MaxScanBytes int64
	MaxFindings  int
}

// DefaultOptions returns safe bounded defaults for large binaries and memory dumps.
func DefaultOptions() Options {
	return Options{
		MaxScanBytes: 256 * 1024 * 1024, // 256 MiB
		MaxFindings:  1000,
	}
}

// Finding represents a single extracted indicator or forensic artifact mapped to a byte offset.
type Finding struct {
	Category string `json:"category"`
	Value    string `json:"value"`
	Detail   string `json:"detail,omitempty"`
	Encoding string `json:"encoding"` // "ASCII", "UTF-16LE", "UTF-16BE"
	Offset   int64  `json:"offset"`
	Length   int    `json:"length"`
}

// Report aggregates all extracted IOC findings and summary statistics.
type Report struct {
	TotalScanned int64          `json:"total_scanned"`
	TotalFound   int            `json:"total_found"`
	Truncated    bool           `json:"truncated,omitempty"`
	Counts       map[string]int `json:"counts"`
	Findings     []Finding      `json:"findings"`
}

// ToJSON serializes the IOC report into indented JSON.
func (r Report) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// ToReportRows formats up to limit IOC findings into 5-column rows for Notion Markdown reports.
func (r Report) ToReportRows(limit int) [][5]string {
	if limit <= 0 || limit > len(r.Findings) {
		limit = len(r.Findings)
	}
	out := make([][5]string, 0, limit)
	for i := 0; i < limit; i++ {
		f := r.Findings[i]
		detail := f.Detail
		if detail == "" {
			detail = "-"
		}
		out = append(out, [5]string{
			f.Category,
			fmt.Sprintf("0x%08X", f.Offset),
			f.Encoding,
			f.Value,
			detail,
		})
	}
	return out
}

// Scan extracts IOCs and forensic artifacts from an in-memory byte slice.
func Scan(data []byte, opts Options) Report {
	return ScanReader(sliceReaderAt(data), int64(len(data)), opts)
}

type sliceReaderAt []byte

func (s sliceReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(s)) {
		return 0, io.EOF
	}
	n := copy(p, s[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

type dedupKey struct {
	cat string
	off int64
}

// ScanReader streams through r in 256 KB overlapping chunks to extract ASCII, UTF-16LE,
// and UTF-16BE IOCs with exact byte offsets and zero full-file allocation.
func ScanReader(r io.ReaderAt, size int64, opts Options) Report {
	def := DefaultOptions()
	if opts.MaxScanBytes <= 0 {
		opts.MaxScanBytes = def.MaxScanBytes
	}
	if opts.MaxFindings <= 0 {
		opts.MaxFindings = def.MaxFindings
	}
	rep := Report{
		Counts: make(map[string]int, len(AllCategories)),
	}
	if r == nil || size <= 0 {
		return rep
	}

	limit := size
	if limit > opts.MaxScanBytes {
		limit = opts.MaxScanBytes
		rep.Truncated = true
	}
	rep.TotalScanned = limit

	const (
		chunkSize = 256 * 1024
		overlap   = 4096
	)
	allocLen := int64(chunkSize + overlap)
	if limit < allocLen {
		allocLen = limit
	}
	buf := make([]byte, allocLen)
	seen := make(map[dedupKey]bool, 128)
	var prevTail [2]byte

	addFinding := func(f Finding) bool {
		if len(rep.Findings) >= opts.MaxFindings {
			rep.Truncated = true
			return false
		}
		k := dedupKey{cat: f.Category, off: f.Offset}
		if seen[k] {
			return true
		}
		seen[k] = true
		rep.Findings = append(rep.Findings, f)
		rep.Counts[f.Category]++
		return len(rep.Findings) < opts.MaxFindings
	}

	for base := int64(0); base < limit && len(rep.Findings) < opts.MaxFindings; base += chunkSize {
		toRead := int64(chunkSize + overlap)
		if base+toRead > limit {
			toRead = limit - base
		}
		n, _ := r.ReadAt(buf[:toRead], base)
		if n <= 0 {
			break
		}
		var tail []byte
		if base >= 2 {
			if tn, _ := r.ReadAt(prevTail[:], base-2); tn == 2 {
				tail = prevTail[:]
			}
		} else if base == 1 {
			if tn, _ := r.ReadAt(prevTail[:1], 0); tn == 1 {
				tail = prevTail[:1]
			}
		}
		acceptBefore := chunkSize
		reachedEnd := false
		if base+int64(n) >= limit || n < acceptBefore {
			acceptBefore = n
			reachedEnd = true
		}
		scanChunkStrings(buf[:n], base, acceptBefore, tail, addFinding)
		if reachedEnd {
			break
		}
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].Offset != rep.Findings[j].Offset {
			return rep.Findings[i].Offset < rep.Findings[j].Offset
		}
		return rep.Findings[i].Category < rep.Findings[j].Category
	})
	rep.TotalFound = len(rep.Findings)
	return rep
}

func isPrintable(b byte) bool {
	return b >= 32 && b <= 126
}

func scanChunkStrings(chunk []byte, base int64, acceptBefore int, prevTail []byte, emit func(Finding) bool) {
	n := len(chunk)
	byteBefore := func(idx int) (byte, bool) {
		if idx > 0 {
			return chunk[idx-1], true
		}
		rel := len(prevTail) + idx - 1
		if rel >= 0 && rel < len(prevTail) {
			return prevTail[rel], true
		}
		return 0, false
	}

	// 1. ASCII candidate runs
	start := -1
	for i := 0; i <= n; i++ {
		var b byte
		if i < n {
			b = chunk[i]
		}
		if i < n && isPrintable(b) {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 && start < acceptBefore && (i-start) >= 6 {
				if pb, ok := byteBefore(start); !ok || !isPrintable(pb) {
					if !extractFromText(string(chunk[start:i]), base+int64(start), 1, "ASCII", emit) {
						return
					}
				}
			}
			start = -1
		}
	}

	// 2. UTF-16LE candidate runs
	for i := 0; i < n-1; {
		if isPrintable(chunk[i]) && chunk[i+1] == 0 {
			uStart := i
			var sb strings.Builder
			for i < n-1 && isPrintable(chunk[i]) && chunk[i+1] == 0 {
				sb.WriteByte(chunk[i])
				i += 2
			}
			if uStart < acceptBefore && sb.Len() >= 6 {
				p2, ok2 := byteBefore(uStart - 1)
				p1, ok1 := byteBefore(uStart)
				if ok1 && ok2 && isPrintable(p2) && p1 == 0 {
					continue
				}
				if ok1 && p1 == 0 && i < n && isPrintable(chunk[i]) {
					continue
				}
				// Skip odd-offset UTF-16LE shadow of an even-aligned UTF-16BE string
				if (base+int64(uStart))%2 != 0 && ok1 && p1 == 0 {
					continue
				}
				if !extractFromText(sb.String(), base+int64(uStart), 2, "UTF-16LE", emit) {
					return
				}
			}
		} else {
			i++
		}
	}

	// 3. UTF-16BE candidate runs
	for i := 0; i < n-1; {
		if chunk[i] == 0 && isPrintable(chunk[i+1]) {
			uStart := i
			var sb strings.Builder
			for i < n-1 && chunk[i] == 0 && isPrintable(chunk[i+1]) {
				sb.WriteByte(chunk[i+1])
				i += 2
			}
			if uStart < acceptBefore && sb.Len() >= 6 {
				if p1, ok1 := byteBefore(uStart); ok1 && isPrintable(p1) {
					continue
				}
				p2, ok2 := byteBefore(uStart - 1)
				p1, ok1 := byteBefore(uStart)
				if ok1 && ok2 && p2 == 0 && isPrintable(p1) {
					continue
				}
				// Skip odd-offset UTF-16BE shadow of an even-aligned UTF-16LE string
				if (base+int64(uStart))%2 != 0 && i < n && chunk[i] == 0 {
					continue
				}
				if !extractFromText(sb.String(), base+int64(uStart), 2, "UTF-16BE", emit) {
					return
				}
			}
		} else {
			i++
		}
	}
}

type spanRange struct {
	lo, hi int
}

func overlapsAny(spans []spanRange, lo, hi int) bool {
	for _, sp := range spans {
		if lo < sp.hi && hi > sp.lo {
			return true
		}
	}
	return false
}

// extractFromText scans a single decoded printable string run and maps every sub-match back to
// its exact byte offset: strBaseOffset + charStart*charStride.
func extractFromText(s string, strBase int64, stride int, enc string, emit func(Finding) bool) bool {
	var claimed []spanRange
	record := func(cat, val, detail string, cLo, cHi int) bool {
		claimed = append(claimed, spanRange{cLo, cHi})
		return emit(Finding{
			Category: cat,
			Value:    val,
			Detail:   detail,
			Encoding: enc,
			Offset:   strBase + int64(cLo*stride),
			Length:   (cHi - cLo) * stride,
		})
	}

	// 1. Crypto / Auth material (PEM headers, SSH public keys, AWS Access Key IDs)
	if idx := strings.Index(s, "-----BEGIN "); idx >= 0 {
		rest := s[idx+11:]
		if end := strings.Index(rest, "-----"); end > 0 && end <= 48 {
			label := rest[:end]
			fullEnd := idx + 11 + end + 5
			if !record(CatCrypto, s[idx:fullEnd], "PEM Header ("+label+")", idx, fullEnd) {
				return false
			}
		}
	}
	for _, sshPre := range []string{"ssh-rsa AAAA", "ssh-ed25519 AAAA", "ecdsa-sha2-nistp256 AAAA", "ecdsa-sha2-nistp384 AAAA", "ecdsa-sha2-nistp521 AAAA"} {
		if idx := strings.Index(s, sshPre); idx >= 0 {
			end := idx + len(sshPre)
			for end < len(s) && isURLTokenChar(s[end]) {
				end++
			}
			if end-(idx+len(sshPre)) >= 16 {
				if !record(CatCrypto, s[idx:end], "OpenSSH Public Key", idx, end) {
					return false
				}
			}
		}
	}
	for i := 0; i+20 <= len(s); i++ {
		if (strings.HasPrefix(s[i:], "AKIA") || strings.HasPrefix(s[i:], "ASIA")) &&
			(i == 0 || !isAlphaNum(s[i-1])) &&
			(i+20 == len(s) || !isAlphaNum(s[i+20])) {
			ok := true
			for k := i + 4; k < i+20; k++ {
				c := s[k]
				if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
					ok = false
					break
				}
			}
			if ok {
				if !record(CatCrypto, s[i:i+20], "AWS Access Key ID", i, i+20) {
					return false
				}
				i += 19
			}
		}
	}

	// 2. URLs (http://, https://, ftp://, ws://, wss://)
	lower := strings.ToLower(s)
	for pos := 0; pos < len(s); {
		bestIdx := -1
		bestScheme := ""
		for _, sc := range []string{"https://", "http://", "ftp://", "wss://", "ws://"} {
			if j := strings.Index(lower[pos:], sc); j >= 0 {
				cand := pos + j
				if bestIdx < 0 || cand < bestIdx {
					bestIdx = cand
					bestScheme = sc
				}
			}
		}
		if bestIdx < 0 {
			break
		}
		end := bestIdx + len(bestScheme)
		for end < len(s) && isURLChar(s[end]) {
			end++
		}
		end = trimTrailingPunct(s, bestIdx+len(bestScheme), end)
		hostPart := s[bestIdx+len(bestScheme) : end]
		if slash := strings.IndexByte(hostPart, '/'); slash >= 0 {
			hostPart = hostPart[:slash]
		}
		if len(hostPart) >= 3 && (strings.ContainsRune(hostPart, '.') || strings.HasPrefix(strings.ToLower(hostPart), "localhost")) {
			if !record(CatURL, s[bestIdx:end], strings.ToUpper(strings.TrimSuffix(bestScheme, "://")), bestIdx, end) {
				return false
			}
		}
		pos = end
		if pos <= bestIdx {
			pos = bestIdx + len(bestScheme)
		}
	}

	// 3. Windows Registry Keys
	regPrefixes := []string{
		`HKEY_LOCAL_MACHINE\`, `HKEY_CURRENT_USER\`, `HKEY_CLASSES_ROOT\`, `HKEY_USERS\`, `HKEY_CURRENT_CONFIG\`,
		`HKLM\`, `HKCU\`, `HKCR\`, `HKU\`, `\Registry\Machine\`, `\Registry\User\`,
	}
	for _, rp := range regPrefixes {
		searchFrom := 0
		rpLow := strings.ToLower(rp)
		for searchFrom < len(s) {
			j := strings.Index(lower[searchFrom:], rpLow)
			if j < 0 {
				break
			}
			idx := searchFrom + j
			if idx > 0 && isAlphaNum(s[idx-1]) {
				searchFrom = idx + len(rp)
				continue
			}
			end := idx + len(rp)
			maxEnd := idx + 180
			if maxEnd > len(s) {
				maxEnd = len(s)
			}
			for end < maxEnd && isRegistryPathChar(s[end]) {
				if s[end] == '\\' && end > idx+len(rp) && s[end-1] == '\\' {
					break
				}
				end++
			}
			end = trimTrailingSpaceOrPunct(s, idx+len(rp), end)
			subKey := s[idx+len(rp) : end]
			if len(subKey) >= 3 && !strings.HasPrefix(subKey, `\`) && !overlapsAny(claimed, idx, end) {
				if !record(CatRegistry, s[idx:end], "Windows Registry Key", idx, end) {
					return false
				}
			}
			searchFrom = end
		}
	}

	// 4. PDB Paths & Windows / UNC / Unix File Paths
	// 4a. Windows Drive Paths: [A-Za-z]:\...
	for i := 0; i+4 <= len(s); i++ {
		if ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) && s[i+1] == ':' && s[i+2] == '\\' {
			if i > 0 && (isAlphaNum(s[i-1]) || s[i-1] == '_' || s[i-1] == '/') {
				continue
			}
			end := i + 3
			for end < len(s) && isWinPathChar(s[end]) {
				end++
			}
			end = trimTrailingSpaceOrPunct(s, i+3, end)
			if end-i >= 6 && !overlapsAny(claimed, i, end) {
				val := s[i:end]
				if strings.HasSuffix(strings.ToLower(val), ".pdb") {
					if !record(CatPDB, val, "Debug Symbol PDB Path", i, end) {
						return false
					}
				} else {
					if !record(CatPath, val, "Windows Drive Path", i, end) {
						return false
					}
				}
				i = end - 1
			}
		}
	}
	// 4b. UNC Paths: \\server\share...
	for i := 0; i+5 <= len(s); i++ {
		if s[i] == '\\' && s[i+1] == '\\' && (i == 0 || s[i-1] != '\\') && isHostStart(s[i+2]) {
			end := i + 2
			for end < len(s) && isWinPathChar(s[end]) {
				end++
			}
			end = trimTrailingSpaceOrPunct(s, i+2, end)
			val := s[i:end]
			if strings.Count(val[2:], `\`) >= 1 && len(val) >= 6 && !overlapsAny(claimed, i, end) {
				cat := CatPath
				det := "UNC Network Share / Pipe"
				if strings.HasSuffix(strings.ToLower(val), ".pdb") {
					cat = CatPDB
					det = "Debug Symbol PDB Path"
				}
				if !record(cat, val, det, i, end) {
					return false
				}
				i = end - 1
			}
		}
	}
	// 4c. Unix System Paths
	for _, up := range []string{"/etc/", "/tmp/", "/var/", "/usr/", "/bin/", "/sbin/", "/proc/", "/dev/shm/", "/home/", "/root/"} {
		searchFrom := 0
		for searchFrom < len(s) {
			j := strings.Index(s[searchFrom:], up)
			if j < 0 {
				break
			}
			idx := searchFrom + j
			if idx > 0 && (isAlphaNum(s[idx-1]) || s[idx-1] == ':' || s[idx-1] == '/' || s[idx-1] == '.') {
				searchFrom = idx + len(up)
				continue
			}
			end := idx + len(up)
			for end < len(s) && isUnixPathChar(s[end]) {
				end++
			}
			end = trimTrailingPunct(s, idx+len(up), end)
			if end > idx+len(up) && !overlapsAny(claimed, idx, end) {
				if !record(CatPath, s[idx:end], "POSIX System Path", idx, end) {
					return false
				}
			}
			searchFrom = end
		}
	}
	// 4d. Standalone relative *.pdb names not already captured
	if pdbIdx := strings.Index(lower, ".pdb"); pdbIdx > 2 {
		end := pdbIdx + 4
		if end == len(s) || !isAlphaNum(s[end]) {
			st := pdbIdx - 1
			for st >= 0 && (isAlphaNum(s[st]) || s[st] == '_' || s[st] == '-' || s[st] == '.' || s[st] == '/' || s[st] == '\\') {
				st--
			}
			st++
			if pdbIdx-st >= 2 && !overlapsAny(claimed, st, end) {
				if !record(CatPDB, s[st:end], "PDB Filename", st, end) {
					return false
				}
			}
		}
	}

	// 5. Email addresses
	for i := 1; i < len(s)-4; i++ {
		if s[i] != '@' {
			continue
		}
		lo := i - 1
		for lo >= 0 && isEmailUserChar(s[lo]) {
			lo--
		}
		lo++
		hi := i + 1
		for hi < len(s) && isDomainChar(s[hi]) {
			hi++
		}
		for hi > i+1 && (s[hi-1] == '.' || s[hi-1] == '-') {
			hi--
		}
		user := s[lo:i]
		dom := s[i+1 : hi]
		if len(user) >= 2 && isValidDomainCandidate(dom) && !overlapsAny(claimed, lo, hi) {
			if !record(CatEmail, s[lo:hi], "Email ("+dom+")", lo, hi) {
				return false
			}
			i = hi - 1
		}
	}

	// 6. IPv4 addresses (also scans inside URLs if desired? No, standalone or host IPv4s; let's scan standalone + non-version IPv4s)
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		if i > 0 && (isAlphaNum(s[i-1]) || s[i-1] == '.') {
			continue
		}
		end, ipDetail, ok := parseStrictIPv4At(s, i)
		if ok {
			if end < len(s) && (isAlphaNum(s[end]) || s[end] == '.') {
				i = end
				continue
			}
			if !overlapsAny(claimed, i, end) {
				if !record(CatIPv4, s[i:end], ipDetail, i, end) {
					return false
				}
			}
			i = end - 1
		}
	}

	// 7. Standalone Domain names
	for i := 0; i < len(s); i++ {
		if !isHostStart(s[i]) {
			continue
		}
		if i > 0 && (isDomainChar(s[i-1]) || s[i-1] == '@' || s[i-1] == '/' || s[i-1] == '\\') {
			continue
		}
		end := i
		for end < len(s) && isDomainChar(s[end]) {
			end++
		}
		for end > i && (s[end-1] == '.' || s[end-1] == '-') {
			end--
		}
		cand := s[i:end]
		if len(cand) >= 5 && isValidDomainCandidate(cand) && !overlapsAny(claimed, i, end) {
			if !record(CatDomain, cand, "FQDN / Hostname", i, end) {
				return false
			}
			i = end - 1
		}
	}

	return true
}

func parseStrictIPv4At(s string, start int) (int, string, bool) {
	pos := start
	var octets [4]int
	for part := 0; part < 4; part++ {
		if pos >= len(s) || s[pos] < '0' || s[pos] > '9' {
			return 0, "", false
		}
		dStart := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		digits := s[dStart:pos]
		if len(digits) > 3 || (len(digits) > 1 && digits[0] == '0') {
			return 0, "", false
		}
		v, err := strconv.Atoi(digits)
		if err != nil || v < 0 || v > 255 {
			return 0, "", false
		}
		octets[part] = v
		if part < 3 {
			if pos >= len(s) || s[pos] != '.' {
				return 0, "", false
			}
			pos++
		}
	}
	// Filter trivial non-routable placeholders (0.0.0.0, 255.255.255.255) and likely version numbers (e.g. 1.0.0.0)
	if (octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0) ||
		(octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255) ||
		octets[0] == 0 {
		return 0, "", false
	}
	ip := net.IPv4(byte(octets[0]), byte(octets[1]), byte(octets[2]), byte(octets[3]))
	detail := "Public IPv4"
	switch {
	case ip.IsLoopback():
		detail = "Loopback (127.0.0.0/8)"
	case ip.IsPrivate():
		detail = "Private (RFC1918)"
	case ip.IsLinkLocalUnicast():
		detail = "Link-Local (169.254.0.0/16)"
	case ip.IsMulticast():
		detail = "Multicast"
	}
	return pos, detail, true
}

var recognizedTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "gov": true, "edu": true, "mil": true,
	"int": true, "co": true, "me": true, "ai": true, "app": true, "dev": true, "cloud": true,
	"info": true, "biz": true, "xyz": true, "top": true, "online": true, "site": true,
	"tech": true, "pro": true, "onion": true, "local": true, "lan": true, "internal": true,
	"kr": true, "us": true, "uk": true, "de": true, "jp": true, "cn": true, "ru": true,
	"fr": true, "nl": true, "ca": true, "au": true, "br": true, "in": true, "sg": true,
	"hk": true, "tw": true, "ch": true, "se": true, "pl": true, "es": true, "it": true,
}

func isValidDomainCandidate(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.ContainsRune(d, '.') {
		return false
	}
	parts := strings.Split(strings.ToLower(d), ".")
	if len(parts) < 2 {
		return false
	}
	tld := parts[len(parts)-1]
	if !recognizedTLDs[tld] {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		allDigits := true
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
			if c < '0' || c > '9' {
				allDigits = false
			}
		}
		if allDigits && len(parts) == 4 {
			return false
		}
	}
	return len(parts[len(parts)-2]) >= 2
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isHostStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isDomainChar(b byte) bool {
	return isAlphaNum(b) || b == '.' || b == '-'
}

func isEmailUserChar(b byte) bool {
	return isAlphaNum(b) || b == '.' || b == '_' || b == '-' || b == '+'
}

func isURLChar(b byte) bool {
	return b > 32 && b < 127 && b != '"' && b != '\'' && b != '<' && b != '>' && b != '`' && b != ')' && b != ']' && b != '}'
}

func isURLTokenChar(b byte) bool {
	return isAlphaNum(b) || b == '+' || b == '/' || b == '=' || b == '-' || b == '_'
}

func isRegistryPathChar(b byte) bool {
	return isAlphaNum(b) || b == '\\' || b == '_' || b == '-' || b == '.' || b == ' ' || b == '{' || b == '}'
}

func isWinPathChar(b byte) bool {
	if b < 32 || b >= 127 {
		return false
	}
	switch b {
	case '"', '<', '>', '|', '*', '?', ';', ',', '/', '%', '$', '`':
		return false
	}
	return true
}

func isUnixPathChar(b byte) bool {
	return isAlphaNum(b) || b == '/' || b == '.' || b == '_' || b == '-' || b == '+' || b == '~'
}

func trimTrailingPunct(s string, minEnd, end int) int {
	for end > minEnd {
		switch s[end-1] {
		case '.', ',', ';', ':', '!', '?', ')', ']', '}':
			end--
		default:
			return end
		}
	}
	return end
}

func trimTrailingSpaceOrPunct(s string, minEnd, end int) int {
	for end > minEnd {
		switch s[end-1] {
		case ' ', '\t', '.', ',', ';', ')', ']', '}', '\'':
			end--
		default:
			return end
		}
	}
	return end
}
