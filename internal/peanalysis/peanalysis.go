package peanalysis

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/templates"
)

// Severity levels ordered from highest to lowest.
const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityInfo     = "INFO"
)

// APIMatchCondition defines AND (All) and/or OR (Any) API name match clauses.
// Wildcard suffix "*" (e.g., "WinHttp*", "RegSetValueEx*") is supported.
type APIMatchCondition struct {
	All []string `json:"all,omitempty"`
	Any []string `json:"any,omitempty"`
}

// StringMatchCondition defines optional case-insensitive binary string conditions.
type StringMatchCondition struct {
	All []string `json:"all,omitempty"`
	Any []string `json:"any,omitempty"`
}

// CapabilityRule describes a single JSON-configured PE capability & MITRE ATT&CK mapping rule.
type CapabilityRule struct {
	ID          string               `json:"id"`
	Category    string               `json:"category"`
	AttackID    string               `json:"attack_id"`
	AttackName  string               `json:"attack_name,omitempty"`
	Severity    string               `json:"severity"`
	APIs        APIMatchCondition    `json:"apis"`
	Strings     StringMatchCondition `json:"strings,omitempty"`
	Description string               `json:"description"`
}

type rulesFileSchema struct {
	Version string           `json:"version"`
	Rules   []CapabilityRule `json:"rules"`
}

// Evidence records one concrete API import or string match with its exact file offset for jumping.
type Evidence struct {
	Kind   string `json:"kind"` // "API", "STRING", "SECTION", "HEADER"
	Label  string `json:"label"`
	Offset int64  `json:"offset"`
	Length int    `json:"length"`
}

// Finding represents a matched capability rule mapped to MITRE ATT&CK.
type Finding struct {
	RuleID      string     `json:"rule_id"`
	Category    string     `json:"category"`
	AttackID    string     `json:"attack_id"`
	AttackName  string     `json:"attack_name"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	Evidences   []Evidence `json:"evidences"`
}

// HeuristicAlert records a packer, section entropy, RWX, or timestamp anomaly finding.
type HeuristicAlert struct {
	Kind     string `json:"kind"` // "PACKER", "ENTROPY", "RWX", "IMPORT_COUNT", "ENTRYPOINT", "TIMESTAMP"
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Offset   int64  `json:"offset"`
	Length   int    `json:"length"`
}

// SectionMetric summarizes one PE section's entropy and permission flags.
type SectionMetric struct {
	Name            string  `json:"name"`
	HeaderOffset    int64   `json:"header_offset"`
	RawOffset       uint32  `json:"raw_offset"`
	RawSize         uint32  `json:"raw_size"`
	Characteristics uint32  `json:"characteristics"`
	Entropy         float64 `json:"entropy"`
	IsExecutable    bool    `json:"is_executable"`
	IsWritable      bool    `json:"is_writable"`
}

// Report aggregates all static PE analysis results (JSON-serializable for future --cli reuse).
type Report struct {
	IsPE             bool                     `json:"is_pe"`
	Is64             bool                     `json:"is_64"`
	Machine          uint16                   `json:"machine"`
	TimeDateStamp    uint32                   `json:"time_date_stamp"`
	TimestampUTC     string                   `json:"timestamp_utc"`
	EntryPointRVA    uint32                   `json:"entry_point_rva"`
	TotalDLLs        int                      `json:"total_dlls"`
	TotalImports     int                      `json:"total_imports"`
	TotalExports     int                      `json:"total_exports"`
	RichHeader       *templates.PERichHeader  `json:"rich_header,omitempty"`
	Sections         []SectionMetric          `json:"sections"`
	DLLs             []templates.PEImportDLL  `json:"dlls,omitempty"`
	Findings         []Finding                `json:"findings"`
	Heuristics       []HeuristicAlert         `json:"heuristics"`
	Warnings         []string                 `json:"warnings,omitempty"`
}

// DefaultRules returns the built-in baseline MITRE ATT&CK capability ruleset so standalone portable
// executables and --cli mode work even when external configs/pe_capabilities.json is absent.
func DefaultRules() []CapabilityRule {
	return []CapabilityRule{
		{
			ID: "proc_injection_remote_thread", Category: "프로세스 인젝션", AttackID: "T1055", AttackName: "Process Injection", Severity: SeverityHigh,
			APIs:        APIMatchCondition{All: []string{"VirtualAllocEx", "WriteProcessMemory"}, Any: []string{"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "ResumeThread"}},
			Description: "원격 프로세스 메모리 할당·기록 후 실행 흐름 주입(스레드 생성/APC/컨텍스트 변경) API 조합이 탐지되었습니다.",
		},
		{
			ID: "proc_hollowing_unmap", Category: "프로세스 할로잉", AttackID: "T1055.012", AttackName: "Process Hollowing", Severity: SeverityCritical,
			APIs:        APIMatchCondition{All: []string{"WriteProcessMemory"}, Any: []string{"NtUnmapViewOfSection", "ZwUnmapViewOfSection"}},
			Description: "대상 프로세스 이미지 섹션을 언매핑한 뒤 페이로드를 덮어쓰는 Process Hollowing 패턴이 탐지되었습니다.",
		},
		{
			ID: "anti_debugging", Category: "안티디버깅", AttackID: "T1622", AttackName: "Debugger Evasion", Severity: SeverityMedium,
			APIs:        APIMatchCondition{Any: []string{"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread", "OutputDebugString*"}},
			Description: "디버거 연결 여부를 탐지하거나 분석을 방해하는 안티디버깅 API가 탐지되었습니다.",
		},
		{
			ID: "persistence_registry_run", Category: "지속성 (레지스트리 Run 키)", AttackID: "T1547.001", AttackName: "Registry Run Keys / Startup Folder", Severity: SeverityHigh,
			APIs:        APIMatchCondition{Any: []string{"RegSetValueEx*", "RegCreateKeyEx*", "NtSetValueKey"}},
			Strings:     StringMatchCondition{Any: []string{`CurrentVersion\Run`, `CurrentVersion\RunOnce`, "Winlogon"}},
			Description: "레지스트리 기록 API와 Windows 자동 실행(Run/RunOnce) 경로 문자열이 함께 발견되었습니다.",
		},
		{
			ID: "persistence_service", Category: "지속성 (Windows 서비스 등록)", AttackID: "T1543.003", AttackName: "Windows Service", Severity: SeverityHigh,
			APIs:        APIMatchCondition{Any: []string{"CreateService*", "ChangeServiceConfig*", "StartService*"}},
			Description: "Windows 서비스 생성·변경 API가 포함되어 영속성 확보 시도가 의심됩니다.",
		},
		{
			ID: "network_http_inet", Category: "네트워크 통신 (HTTP/WinInet)", AttackID: "T1071.001", AttackName: "Application Layer Protocol: Web Protocols", Severity: SeverityMedium,
			APIs:        APIMatchCondition{Any: []string{"WinHttp*", "InternetOpen*", "InternetConnect*", "HttpSendRequest*", "URLDownloadToFile*"}},
			Description: "WinHTTP/WinInet 기반 외부 HTTP 통신 또는 파일 다운로드 API가 탐지되었습니다.",
		},
		{
			ID: "network_raw_socket", Category: "네트워크 통신 (Winsock)", AttackID: "T1071", AttackName: "Application Layer Protocol", Severity: SeverityLow,
			APIs:        APIMatchCondition{All: []string{"WSAStartup"}, Any: []string{"connect", "WSAConnect", "send", "recv", "WSASocket*"}},
			Description: "Winsock 기반 직접 소켓 네트워크 통신 API 조합이 탐지되었습니다.",
		},
		{
			ID: "crypto_api_usage", Category: "암호화 API 사용", AttackID: "T1027", AttackName: "Obfuscated Files or Information", Severity: SeverityMedium,
			APIs:        APIMatchCondition{Any: []string{"CryptEncrypt", "CryptDecrypt", "CryptAcquireContext*", "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey"}},
			Description: "Windows CryptoAPI/CNG 암호화·복호화 API가 탐지되었습니다 (페이로드 난독화 또는 데이터 암호화 가능).",
		},
		{
			ID: "keylogging_input_capture", Category: "키로깅 / 입력 감시", AttackID: "T1056.001", AttackName: "Input Capture: Keylogging", Severity: SeverityHigh,
			APIs:        APIMatchCondition{Any: []string{"SetWindowsHookEx*", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState"}},
			Description: "전역 키보드 훅 또는 키 입력 상태 폴링(키로깅 의심) API가 탐지되었습니다.",
		},
		{
			ID: "dynamic_api_resolution", Category: "동적 API 로딩", AttackID: "T1106", AttackName: "Native API / Dynamic Resolution", Severity: SeverityLow,
			APIs:        APIMatchCondition{All: []string{"GetProcAddress"}, Any: []string{"LoadLibrary*", "LdrLoadDll", "GetModuleHandle*"}},
			Description: "런타임에 DLL과 함수 주소를 동적으로 해석하는 API 조합이 탐지되었습니다 (정적 Import 은닉에 활용 가능).",
		},
		{
			ID: "privilege_token_manipulation", Category: "토큰·권한 조작", AttackID: "T1134", AttackName: "Access Token Manipulation", Severity: SeverityMedium,
			APIs:        APIMatchCondition{All: []string{"OpenProcessToken"}, Any: []string{"AdjustTokenPrivileges", "DuplicateTokenEx", "ImpersonateLoggedOnUser"}},
			Description: "프로세스 보안 토큰 열기 및 권한 상승/복제 API 조합이 탐지되었습니다.",
		},
	}
}

// LoadRulesOrDefault loads PE capability rules from path if present, falling back to DefaultRules()
// only when path does not exist (malformed JSON still returns an explicit error).
func LoadRulesOrDefault(path string) ([]CapabilityRule, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultRules(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultRules(), nil
		}
		return nil, fmt.Errorf("PE 규칙 파일 읽기 실패 (%s): %w", path, err)
	}
	return ParseRulesJSON(raw)
}

// LoadRules reads and validates PE capability rules from a JSON file (e.g., configs/pe_capabilities.json).
func LoadRules(path string) ([]CapabilityRule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("PE 규칙 파일 읽기 실패 (%s): %w", path, err)
	}
	return ParseRulesJSON(raw)
}

// ParseRulesJSON parses and validates PE capability rules from JSON bytes.
func ParseRulesJSON(raw []byte) ([]CapabilityRule, error) {
	var doc rulesFileSchema
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("PE 규칙 JSON 파싱 실패: %w", err)
	}
	if len(doc.Rules) == 0 {
		return nil, errors.New("PE 규칙 파일에 정의된 rules가 없습니다")
	}
	out := make([]CapabilityRule, 0, len(doc.Rules))
	for i, r := range doc.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return nil, fmt.Errorf("규칙[%d]: id가 비어 있습니다", i)
		}
		if len(r.APIs.All) == 0 && len(r.APIs.Any) == 0 && len(r.Strings.All) == 0 && len(r.Strings.Any) == 0 {
			return nil, fmt.Errorf("규칙 '%s': apis 또는 strings 조건이 비어 있습니다", r.ID)
		}
		for _, p := range append(append([]string(nil), r.APIs.All...), r.APIs.Any...) {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" || strings.TrimSuffix(trimmed, "*") == "" {
				return nil, fmt.Errorf("규칙 '%s': 유효하지 않은 API 패턴(%q)입니다", r.ID, p)
			}
		}
		for _, q := range append(append([]string(nil), r.Strings.All...), r.Strings.Any...) {
			if strings.TrimSpace(q) == "" {
				return nil, fmt.Errorf("규칙 '%s': 비어 있거나 공백뿐인 문자열 패턴입니다", r.ID)
			}
		}
		r.Severity = normalizeSeverity(r.Severity)
		out = append(out, r)
	}
	return out, nil
}

func normalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityHigh:
		return SeverityHigh
	case SeverityMedium:
		return SeverityMedium
	case SeverityLow:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Analyze performs purely static PE analysis (Import/Delay-Load/Export parsing, Rich Header decoding,
// capability rule matching with MITRE ATT&CK mapping, packer & timestamp heuristics) using streaming io.ReaderAt.
func Analyze(r io.ReaderAt, size int64, rules []CapabilityRule) (*Report, error) {
	return analyzeAtTime(r, size, rules, time.Now().UTC())
}

func analyzeAtTime(r io.ReaderAt, size int64, rules []CapabilityRule, now time.Time) (*Report, error) {
	tbl, err := templates.ParsePEImports(r, size)
	if err != nil {
		return nil, err
	}

	tsUTC := "1970-01-01 00:00:00 UTC (0)"
	if tbl.TimeDateStamp != 0 {
		tsUTC = time.Unix(int64(tbl.TimeDateStamp), 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}

	rep := &Report{
		IsPE:          true,
		Is64:          tbl.Is64,
		Machine:       tbl.Machine,
		TimeDateStamp: tbl.TimeDateStamp,
		TimestampUTC:  tsUTC,
		EntryPointRVA: tbl.EntryPointRVA,
		TotalDLLs:     len(tbl.DLLs),
		TotalImports:  tbl.TotalImports,
		TotalExports:  len(tbl.Exports),
		DLLs:          tbl.DLLs,
		Warnings:      append([]string(nil), tbl.Warnings...),
	}

	// 1. Rich Header decoding
	if rh, rerr := templates.ParsePERichHeader(r, size); rerr == nil && rh != nil && rh.Found {
		rep.RichHeader = rh
	}

	// 2. Build flat import list for rule matching
	allFuncs := make([]templates.PEImportFunc, 0, tbl.TotalImports)
	for _, dll := range tbl.DLLs {
		allFuncs = append(allFuncs, dll.Functions...)
	}

	// 3. Evaluate JSON capability rules (API AND/OR + optional streaming ASCII/UTF-16LE string conditions)
	strCache := make(map[string][]search.Match)
	findStr := func(query string) []search.Match {
		key := strings.ToLower(query)
		if cached, ok := strCache[key]; ok {
			return cached
		}
		// Bound string scan to 16 MiB to stay responsive on huge PE overlays
		scanLimit := size
		const maxStrScan = 16 * 1024 * 1024
		if scanLimit > maxStrScan {
			scanLimit = maxStrScan
		}
		matches := search.SearchTextReader(r, int(scanLimit), query, false, 4)
		if len(matches) < 4 {
			wMatches := searchUTF16LEReader(r, scanLimit, query, 4-len(matches))
			matches = append(matches, wMatches...)
			if len(matches) > 1 {
				sort.Slice(matches, func(i, j int) bool {
					return matches[i].Offset < matches[j].Offset
				})
			}
		}
		strCache[key] = matches
		return matches
	}

	for _, rule := range rules {
		evidences, matched := evaluateCapabilityRule(rule, allFuncs, findStr)
		if matched {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      rule.ID,
				Category:    rule.Category,
				AttackID:    rule.AttackID,
				AttackName:  rule.AttackName,
				Severity:    normalizeSeverity(rule.Severity),
				Description: rule.Description,
				Evidences:   evidences,
			})
		}
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return severityRank(rep.Findings[i].Severity) > severityRank(rep.Findings[j].Severity)
	})

	// 4. Section metrics + Packer / RWX / Entropy / EntryPoint / Import-count / Timestamp heuristics
	evaluateHeuristics(r, size, tbl, rep, now)
	return rep, nil
}

func evaluateCapabilityRule(rule CapabilityRule, funcs []templates.PEImportFunc, findStr func(string) []search.Match) ([]Evidence, bool) {
	var evs []Evidence
	seenEv := make(map[string]bool)
	addEv := func(ev Evidence) {
		k := fmt.Sprintf("%s:%s:%d", ev.Kind, ev.Label, ev.Offset)
		if !seenEv[k] {
			seenEv[k] = true
			evs = append(evs, ev)
		}
	}

	// API All (AND)
	for _, pat := range rule.APIs.All {
		fn, ok := matchImportedAPI(funcs, pat)
		if !ok {
			return nil, false
		}
		addEv(Evidence{
			Kind:   "API",
			Label:  fmt.Sprintf("%s!%s", fn.DLL, fn.Name),
			Offset: fn.NameOffset,
			Length: maxInt(len(fn.Name), 4),
		})
	}

	// API Any (OR)
	if len(rule.APIs.Any) > 0 {
		anyHit := false
		for _, pat := range rule.APIs.Any {
			if fn, ok := matchImportedAPI(funcs, pat); ok {
				anyHit = true
				addEv(Evidence{
					Kind:   "API",
					Label:  fmt.Sprintf("%s!%s", fn.DLL, fn.Name),
					Offset: fn.NameOffset,
					Length: maxInt(len(fn.Name), 4),
				})
			}
		}
		if !anyHit {
			return nil, false
		}
	}

	// Optional String All (AND)
	for _, q := range rule.Strings.All {
		if strings.TrimSpace(q) == "" {
			continue
		}
		ms := findStr(q)
		if len(ms) == 0 {
			return nil, false
		}
		addEv(Evidence{
			Kind:   "STRING",
			Label:  fmt.Sprintf("%q", q),
			Offset: int64(ms[0].Offset),
			Length: ms[0].Length,
		})
	}

	// Optional String Any (OR)
	if len(rule.Strings.Any) > 0 {
		anyStr := false
		for _, q := range rule.Strings.Any {
			if strings.TrimSpace(q) == "" {
				continue
			}
			ms := findStr(q)
			if len(ms) > 0 {
				anyStr = true
				addEv(Evidence{
					Kind:   "STRING",
					Label:  fmt.Sprintf("%q", q),
					Offset: int64(ms[0].Offset),
					Length: ms[0].Length,
				})
			}
		}
		if !anyStr {
			return nil, false
		}
	}

	return evs, len(evs) > 0
}

func matchImportedAPI(funcs []templates.PEImportFunc, pattern string) (templates.PEImportFunc, bool) {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return templates.PEImportFunc{}, false
	}
	isPrefix := strings.HasSuffix(pat, "*")
	core := strings.TrimSuffix(pat, "*")
	if core == "" {
		return templates.PEImportFunc{}, false
	}
	for _, fn := range funcs {
		if fn.IsOrdinal {
			continue
		}
		if isPrefix {
			if len(fn.Name) >= len(core) && strings.EqualFold(fn.Name[:len(core)], core) {
				return fn, true
			}
		} else if strings.EqualFold(fn.Name, core) {
			return fn, true
		}
	}
	return templates.PEImportFunc{}, false
}

// searchUTF16LEReader performs a case-insensitive streaming UTF-16LE search over r up to limit bytes.
func searchUTF16LEReader(r io.ReaderAt, limit int64, query string, maxResults int) []search.Match {
	if r == nil || limit < 2 || query == "" || maxResults <= 0 {
		return nil
	}
	lowerRunes := make([]rune, 0, len(query))
	for _, ch := range query {
		lowerRunes = append(lowerRunes, unicode.ToLower(ch))
	}
	u16 := utf16.Encode(lowerRunes)
	if len(u16) == 0 {
		return nil
	}
	patBytes := len(u16) * 2
	if int64(patBytes) > limit {
		return nil
	}

	const chunkSize = 256 * 1024
	overlap := patBytes - 1
	buf := make([]byte, chunkSize+overlap)
	var matches []search.Match

	for base := int64(0); base < limit && len(matches) < maxResults; base += chunkSize {
		toRead := int64(chunkSize + overlap)
		if base+toRead > limit {
			toRead = limit - base
		}
		n, err := r.ReadAt(buf[:toRead], base)
		if n < patBytes {
			break
		}
		scanEnd := n - patBytes
		if scanEnd >= chunkSize {
			scanEnd = chunkSize - 1
		}
		for i := 0; i <= scanEnd && len(matches) < maxResults; i++ {
			ok := true
			for k, want := range u16 {
				got := uint16(buf[i+k*2]) | (uint16(buf[i+k*2+1]) << 8)
				if got != want {
					if got >= 'A' && got <= 'Z' {
						got += 32
					} else if got >= 0x80 {
						got = uint16(unicode.ToLower(rune(got)))
					}
					if got != want {
						ok = false
						break
					}
				}
			}
			if ok {
				matches = append(matches, search.Match{
					Offset: int(base) + i,
					Length: patBytes,
				})
				i += patBytes - 1
			}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
	}
	return matches
}

func evaluateHeuristics(r io.ReaderAt, size int64, tbl *templates.PEImportTable, rep *Report, now time.Time) {
	const (
		scnMemExecute uint32 = 0x20000000
		scnMemWrite   uint32 = 0x80000000
	)

	hasExecSection := false
	upxDetected := false
	const maxTotalEntropyBytes int64 = 16 * 1024 * 1024
	const maxPerSectionEntropyBytes int64 = 4 * 1024 * 1024
	var totalEntropyRead int64

	// Count readable sections upfront to distribute entropy sampling budget fairly (water-filling)
	// so large early sections cannot starve later sections of entropy inspection.
	remReadable := 0
	for _, s := range tbl.Sections {
		if s.RawSize > 0 && int64(s.RawOffset) < size {
			remReadable++
		}
	}

	for idx, s := range tbl.Sections {
		isExec := (s.Characteristics & scnMemExecute) != 0
		isWrite := (s.Characteristics & scnMemWrite) != 0
		if isExec {
			hasExecSection = true
		}

		ent := 0.0
		var readLen int64
		if s.RawSize > 0 && int64(s.RawOffset) < size {
			avail := size - int64(s.RawOffset)
			readLen = int64(s.RawSize)
			if readLen > avail {
				readLen = avail
			}
			remain := maxTotalEntropyBytes - totalEntropyRead
			if remain > 0 && remReadable > 0 {
				fairShare := remain / int64(remReadable)
				if fairShare < 512 && remain >= 512 {
					fairShare = 512
				}
				if readLen > fairShare {
					readLen = fairShare
				}
				if readLen > maxPerSectionEntropyBytes {
					readLen = maxPerSectionEntropyBytes
				}
				if readLen > remain {
					readLen = remain
				}
				ent = streamSectionEntropy(r, int64(s.RawOffset), readLen)
				totalEntropyRead += readLen
			} else {
				readLen = 0
			}
			remReadable--
		}

		rep.Sections = append(rep.Sections, SectionMetric{
			Name:            s.Name,
			HeaderOffset:    s.HeaderOffset,
			RawOffset:       s.RawOffset,
			RawSize:         s.RawSize,
			Characteristics: s.Characteristics,
			Entropy:         ent,
			IsExecutable:    isExec,
			IsWritable:      isWrite,
		})

		// 1. UPX section name detection (UPX0/UPX1/UPX2/.UPX0/.UPX1...)
		upName := strings.ToUpper(strings.TrimSpace(s.Name))
		if strings.HasPrefix(upName, "UPX") || strings.HasPrefix(upName, ".UPX") {
			upxDetected = true
			rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
				Kind:     "PACKER",
				Severity: SeverityHigh,
				Title:    fmt.Sprintf("UPX 패커 섹션 탐지 (%s)", s.Name),
				Detail:   "UPX 패킹 바이너리에서 흔히 발견되는 섹션명입니다.",
				Offset:   s.HeaderOffset,
				Length:   40,
			})
		}

		// 2. High section entropy (> 7.2) based on actually sampled bytes (>= 512 B)
		if readLen >= 512 && ent > 7.2 {
			rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
				Kind:     "ENTROPY",
				Severity: SeverityMedium,
				Title:    fmt.Sprintf("고엔트로피 섹션 '%s' (%.2f bits/byte)", s.Name, ent),
				Detail:   "엔트로피가 7.2를 초과하여 압축 또는 암호화(패킹)된 섹션일 가능성이 높습니다.",
				Offset:   int64(s.RawOffset),
				Length:   int(minInt64PE(readLen, 4096)),
			})
		}

		// 3. Writable + Executable (RWX) section
		if isWrite && isExec {
			rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
				Kind:     "RWX",
				Severity: SeverityHigh,
				Title:    fmt.Sprintf("쓰기+실행 가능(RWX) 섹션 '%s'", s.Name),
				Detail:   fmt.Sprintf("Characteristics=0x%08X (MEM_WRITE|MEM_EXECUTE) — 자가 수정 코드 또는 패커 스텁 의심", s.Characteristics),
				Offset:   s.HeaderOffset,
				Length:   40,
			})
		}

		// 4. EntryPoint located in the last section (when >= 2 sections exist)
		if idx == len(tbl.Sections)-1 && len(tbl.Sections) >= 2 && tbl.EntryPointRVA != 0 {
			span := s.VirtualSize
			if s.RawSize > span {
				span = s.RawSize
			}
			if span > 0 && tbl.EntryPointRVA >= s.VirtualAddress && tbl.EntryPointRVA-s.VirtualAddress < span {
				rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
					Kind:     "ENTRYPOINT",
					Severity: SeverityMedium,
					Title:    fmt.Sprintf("엔트리포인트가 마지막 섹션 '%s'에 위치 (RVA 0x%X)", s.Name, tbl.EntryPointRVA),
					Detail:   "정상 컴파일러 출력과 달리 패커/프로텍터 스텁이 마지막 섹션에서 시작하는 패턴입니다.",
					Offset:   tbl.EntryPointOffset,
					Length:   4,
				})
			}
		}
	}

	// 1b. UPX! signature check inside PE header/stub and file tail (if not already detected by section name)
	if !upxDetected {
		hdrLim := size
		if hdrLim > 8192 {
			hdrLim = 8192
		}
		var upxOff int64 = -1
		if ms := search.SearchTextReader(r, int(hdrLim), "UPX!", true, 1); len(ms) > 0 {
			upxOff = int64(ms[0].Offset)
		} else if size > hdrLim {
			tailStart := size - 8192
			if tailStart < hdrLim-3 {
				tailStart = hdrLim - 3
			}
			if tailStart < 0 {
				tailStart = 0
			}
			tailLen := size - tailStart
			sr := io.NewSectionReader(r, tailStart, tailLen)
			if ms := search.SearchTextReader(sr, int(tailLen), "UPX!", true, 1); len(ms) > 0 {
				upxOff = tailStart + int64(ms[0].Offset)
			}
		}
		if upxOff >= 0 {
			rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
				Kind:     "PACKER",
				Severity: SeverityHigh,
				Title:    "UPX! 시그니처 탐지",
				Detail:   fmt.Sprintf("오프셋 0x%X에서 UPX 패커 시그니처('UPX!')가 발견되었습니다.", upxOff),
				Offset:   upxOff,
				Length:   4,
			})
		}
	}

	// 5. Extremely low import count (exempt normal .NET CLR stubs importing mscoree.dll!_CorExeMain/_CorDllMain)
	isDotNetStub := false
	for _, dll := range tbl.DLLs {
		if strings.EqualFold(dll.Name, "mscoree.dll") {
			for _, fn := range dll.Functions {
				if strings.EqualFold(fn.Name, "_CorExeMain") || strings.EqualFold(fn.Name, "_CorDllMain") {
					isDotNetStub = true
					break
				}
			}
		}
		if isDotNetStub {
			break
		}
	}
	if hasExecSection && len(tbl.Sections) > 0 && tbl.TotalImports <= 3 && !isDotNetStub {
		rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
			Kind:     "IMPORT_COUNT",
			Severity: SeverityMedium,
			Title:    fmt.Sprintf("극단적으로 적은 Import 수 (%d개)", tbl.TotalImports),
			Detail:   "실행 섹션이 존재하지만 정적 Import API가 3개 이하입니다 (패킹 또는 동적 API 해석 의심).",
			Offset:   tbl.LFANew,
			Length:   24,
		})
	}

	// 6. Timestamp anomalies (0 or future date > now + 24h)
	if tbl.TimeDateStamp == 0 {
		rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
			Kind:     "TIMESTAMP",
			Severity: SeverityLow,
			Title:    "PE 타임스탬프가 0으로 설정됨",
			Detail:   "TimeDateStamp=0x00000000 (재현성 빌드이거나 빌드 시각이 의도적으로 제거됨).",
			Offset:   tbl.TimestampOffset,
			Length:   4,
		})
	} else {
		tsTime := time.Unix(int64(tbl.TimeDateStamp), 0).UTC()
		if tsTime.After(now.Add(24 * time.Hour)) {
			rep.Heuristics = append(rep.Heuristics, HeuristicAlert{
				Kind:     "TIMESTAMP",
				Severity: SeverityMedium,
				Title:    fmt.Sprintf("미래 날짜 타임스탬프 (%s)", tsTime.Format("2006-01-02")),
				Detail:   "PE 헤더 컴파일 타임스탬프가 현재 시각보다 미래로 조작되었을 가능성이 있습니다.",
				Offset:   tbl.TimestampOffset,
				Length:   4,
			})
		}
	}

	sort.SliceStable(rep.Heuristics, func(i, j int) bool {
		return severityRank(rep.Heuristics[i].Severity) > severityRank(rep.Heuristics[j].Severity)
	})
}

func streamSectionEntropy(r io.ReaderAt, offset, length int64) float64 {
	if length <= 0 {
		return 0
	}
	// Cap entropy sample per section at 4 MiB for instant responsiveness on huge sections
	if length > 4*1024*1024 {
		length = 4 * 1024 * 1024
	}
	sr := io.NewSectionReader(r, offset, length)
	rep := analyzer.AnalyzeDistributionReader(sr, int(length), 4096)
	return rep.OverallEntropy
}

// ToJSON serializes the PE analysis report to indented JSON (reusable for future --cli mode).
func (r *Report) ToJSON() ([]byte, error) {
	if r == nil {
		return nil, errors.New("직렬화할 PE 분석 리포트가 nil입니다")
	}
	return json.MarshalIndent(r, "", "  ")
}

// ToReportRows converts ATT&CK capability findings into 5-column rows for Notion Markdown reports.
func (r *Report) ToReportRows() [][5]string {
	if r == nil || len(r.Findings) == 0 {
		return nil
	}
	out := make([][5]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		evParts := make([]string, 0, len(f.Evidences))
		for i, ev := range f.Evidences {
			if i >= 4 {
				evParts = append(evParts, fmt.Sprintf("외 %d건", len(f.Evidences)-4))
				break
			}
			evParts = append(evParts, fmt.Sprintf("%s@0x%X", ev.Label, ev.Offset))
		}
		attackCol := f.AttackID
		if f.AttackName != "" {
			attackCol += " (" + f.AttackName + ")"
		}
		out = append(out, [5]string{
			f.Severity,
			attackCol,
			f.Category,
			strings.Join(evParts, ", "),
			f.Description,
		})
	}
	return out
}

// ToHeuristicReportRows converts packer/timestamp/Rich-header heuristics into 3-column rows for Markdown reports.
func (r *Report) ToHeuristicReportRows() [][3]string {
	if r == nil {
		return nil
	}
	out := make([][3]string, 0, len(r.Heuristics)+1)
	if r.RichHeader != nil && r.RichHeader.Found {
		out = append(out, [3]string{
			"INFO / RICH_HEADER",
			fmt.Sprintf("0x%08X", r.RichHeader.DanSOffset),
			fmt.Sprintf("XOR Key=0x%08X, CompID %d건", r.RichHeader.XORKey, len(r.RichHeader.Entries)),
		})
	}
	for _, h := range r.Heuristics {
		out = append(out, [3]string{
			fmt.Sprintf("%s / %s", h.Severity, h.Kind),
			fmt.Sprintf("0x%08X", h.Offset),
			fmt.Sprintf("%s — %s", h.Title, h.Detail),
		})
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt64PE(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
