# AGY-HEX v3.5 — 임베디드 파일 카빙 & PE 정적 의심 행위 분석 스키마/설정 가이드

본 문서는 AGY-HEX v3.5에 추가된 **PE 정적 의심 행위 분석 규칙 파일(`configs/pe_capabilities.json`)의 JSON 스키마**와 **임베디드 파일 카빙(`internal/carve`)·PE 분석(`internal/peanalysis`)의 안전 제한 설정값**을 정리합니다.

> [!IMPORTANT]
> AGY-HEX의 PE 분석 엔진(`internal/peanalysis`)은 **순수 정적 분석 전용**입니다. 분석 대상 바이너리를 실행하거나, 동적 언패킹을 수행하거나, 외부 네트워크(예: VirusTotal)로 조회하지 않습니다.

---

## 1. `configs/pe_capabilities.json` 스키마

규칙은 코드에 하드코딩하지 않고 `configs/pe_capabilities.json`에서 런타임에 로드합니다(`peanalysis.LoadRules`).

### 최상위 구조

```json
{
  "version": "1.0",
  "rules": [
    {
      "id": "pe_process_injection_classic",
      "category": "프로세스 인젝션",
      "attack_id": "T1055",
      "attack_name": "Process Injection",
      "severity": "CRITICAL",
      "apis": {
        "all": ["VirtualAllocEx", "WriteProcessMemory"],
        "any": ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx"]
      },
      "strings": {
        "all": [],
        "any": []
      },
      "description": "원격 프로세스 메모리 할당·쓰기 및 원격 스레드 생성 조합 (전형적인 DLL/셸코드 인젝션)"
    }
  ]
}
```

### 필드 명세

| 필드 | 타입 | 필수 | 설명 |
| :--- | :--- | :---: | :--- |
| `version` | `string` | 권장 | 스키마 버전 문자열 (현재 `"1.0"`) |
| `rules` | `[]CapabilityRule` | **필수** | 1개 이상의 탐지 규칙 배열 |
| `rules[].id` | `string` | **필수** | 규칙의 고유 식별자 (공백 불가) |
| `rules[].category` | `string` | 권장 | 한국어 행위 범주명 (예: `프로세스 인젝션`, `안티디버깅`, `지속성`) |
| `rules[].attack_id` | `string` | 권장 | MITRE ATT&CK 기법 ID (예: `T1055`, `T1547.001`, `T1622`) |
| `rules[].attack_name` | `string` | 선택 | MITRE ATT&CK 영문 기법명 (예: `Process Injection`) |
| `rules[].severity` | `string` | **필수** | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` (대소문자 무관, 미지정 시 `INFO`) |
| `rules[].apis` | `APIMatchCondition` | 조건부 | Import/Delay-Load 함수명 매칭 조건 (`apis` 또는 `strings` 중 최소 1개 필수) |
| `rules[].apis.all` | `[]string` | 선택 | **AND 조건** — 나열된 모든 API 패턴이 Import 테이블에 존재해야 매칭 |
| `rules[].apis.any` | `[]string` | 선택 | **OR 조건** — 나열된 API 패턴 중 1개 이상이 존재해야 매칭 |
| `rules[].strings` | `StringMatchCondition` | 선택 | 바이너리 내 대소문자 무시 스트리밍 문자열 조건 (최대 16 MiB 스캔) |
| `rules[].strings.all` | `[]string` | 선택 | **AND 조건** — 나열된 모든 부분 문자열이 존재해야 매칭 |
| `rules[].strings.any` | `[]string` | 선택 | **OR 조건** — 나열된 부분 문자열 중 1개 이상이 존재해야 매칭 |
| `rules[].description` | `string` | 권장 | UI 및 Notion 마크다운 리포트에 표시할 한국어 설명 |

### 매칭 규약
- **API 이름 매칭**: 대소문자를 구분하지 않습니다(`strings.EqualFold`). 접미사 와일드카드 `*`를 지원합니다(예: `"WinHttp*"` → `WinHttpOpen`, `WinHttpConnect`, `WinHttpSendRequest` 모두 매칭; `"RegSetValueEx*"` → `RegSetValueExA`/`RegSetValueExW`).
- **Ordinal Import**: 이름이 없는 Ordinal-only Import는 API 이름 규칙과 매칭되지 않지만 `Report.DLLs` 및 `TotalImports`에 정상 기록됩니다.
- **AND + OR 조합**: `apis.all`, `apis.any`, `strings.all`, `strings.any`가 동시에 지정되면 모든 비어있지 않은 절이 **AND**로 결합됩니다.
- **근거 오프셋 기록**: 매칭된 모든 API(`IMAGE_IMPORT_BY_NAME` 파일 오프셋)와 문자열(파일 내 정확한 바이트 오프셋)은 `Finding.Evidences`에 기록되어 UI 클릭 시 Hex Canvas에서 즉시 강조·점프할 수 있습니다.

### JSON 출력 직렬화 (`Report.ToJSON()`)
`peanalysis.Report`는 향후 `--cli` 헤드리스 모드에서 재사용할 수 있도록 구조화된 JSON 직렬화를 지원합니다.
- 주요 최상위 키: `is_pe`, `is_64`, `machine`, `time_date_stamp`, `timestamp_utc`, `entry_point_rva`, `total_dlls`, `total_imports`, `total_exports`, `rich_header`, `sections`, `dlls`, `findings`, `heuristics`, `warnings`.

---

## 2. 카빙 및 PE 분석 안전 제한 설정값

### `WorkstationSettings` 연동 (ZIP Deflate / 압축 해제 안전 제한)

`configs/user_settings.json`에 저장되는 기존 체크섬 안전 제한 설정이 `internal/carve` 재귀 추출(`carve.OptionsFromChecksum`)에도 동일하게 재사용됩니다.

| 설정 키 (`user_settings.json`) | 기본값 | 허용 범위 | 적용 대상 |
| :--- | :---: | :---: | :--- |
| `zip_max_decomp_mib` | `32` (32 MiB) | `1` ~ `512` MiB | ZIP 체크섬 검증, 카빙 ZIP/GZIP/ZLIB 단일 엔트리 해제 상한 |
| `zip_max_comp_ratio` | `100` (100:1) | `2` ~ `1000` | Zip-Bomb / 압축 폭탄 탐지 및 해제 차단 |

### `carve.Options` 기본값 (`internal/carve/carve.go`)

| 옵션 필드 | 기본값 | 설명 |
| :--- | :---: | :--- |
| `MaxDepth` | `4` | 중첩 컨테이너(예: zip-in-gzip) 재귀 스캔 최대 깊이 |
| `MaxTotalBytes` | `256 MiB` | 단일 카빙 스캔 전체에서 재귀 추출할 수 있는 누적 바이트 상한 |
| `MaxSingleExtract` | `32 MiB` | 단일 항목 추출/압축 해제 상한 (`zip_max_decomp_mib`와 연동) |
| `MaxCompressionRatio` | `100` | 최대 허용 압축비 (`zip_max_comp_ratio`와 연동) |
| `MaxResults` | `512` | 단일 스캔에서 수집할 최대 카빙 항목 수 |
| `HighEntropyThreshold` | `7.5` | 압축/암호화 의심 구간으로 보고할 최소 섀넌 엔트로피 (bits/byte) |
| `HighEntropyMinBytes` | `4096` (4 KiB) | 고엔트로피 의심 구간으로 병합·보고할 최소 연속 크기 |

### PE 파서 & 휴리스틱 방어 상한 (`internal/templates/pe_imports.go`, `internal/peanalysis/peanalysis.go`)

| 상수/임계치 | 값 | 목적 |
| :--- | :---: | :--- |
| `maxPESections` | `128` | 손상된 PE의 과다 섹션 헤더 방어 |
| `maxPEImportDLLs` / `maxPEDelayDLLs` | `256` / `128` | Import / Delay-Load DLL 디스크립터 수 상한 |
| `maxPEImportsPerDLL` / `maxPETotalImports` | `1024` / `8192` | Import Table 중복/순환 증폭(DoS) 방어 |
| `maxPEExports` / `maxPERichEntries` | `2048` / `128` | Export 심볼 및 Rich Header CompID 상한 |
| 섹션 엔트로피 경보 임계치 | `> 7.2` (섹션 크기 `>= 512 B`) | 패킹/암호화 의심 섹션 탐지 (전체 섹션 엔트로피 누적 읽기 상한 `16 MiB`) |
| 비동기 백그라운드 전환 임계치 | `> 256 KiB` | 카빙 및 PE 분석 시 UI 프리징 방지 (`[분석 중...]` 표시 + `Revision` 검증) |
