# AGY-HEX (`HeX_Editor_agy`) 전체 아키텍처 · 파일 · 함수 연관 관계 및 AI 핸드오프 가이드

> **문서 목적 (For AI Agents & Engineers)**
> 이 문서는 디지털 포렌식 및 바이너리 역공학 워크스테이션 **`HeX_Editor_agy` (`v3.6.0`)**의 전체 폴더 구조, 파일별 역할, 모든 프로덕션 함수의 위치·기능·호출 연관 관계, 코어 불변식(Invariants), 그리고 차기 고도화 확장 지점을 집대성한 **단일 기술 명세서(Single Source of Truth)**입니다.
> 다른 AI 에이전트나 신규 개발자는 이 문서만 읽고도 전체 코드베이스의 동작 원리를 정확히 파악하고 즉시 수정·기능 추가 작업을 수행할 수 있습니다.

---

## 1. 프로젝트 개요 및 빌드·검증 명령어

### 1.1 핵심 스펙
- **Go 모듈명**: `hex_editor_agy` (`go 1.24.0`)
- **핵심 의존성**:
  - `gioui.org v0.10.3` — 순수 Go 즉시 모드(Immediate-Mode) GPU 가속 GUI 엔진
  - `golang.org/x/sys v0.39.0` — Windows 네이티브 시스템 콜 래퍼
- **빌드 철학**: **Pure Go / No-CGO** (`CGO_ENABLED=0`에서도 완전 빌드 가능; 단 `go test -race` 실행 시에만 Go 런타임 요구사항에 따라 `CGO_ENABLED=1` 사용). 모든 Win32 OS 연동(`mmap`, 프로세스 RAM 조회·패치, 원시 디스크 섹터 읽기, 파일/폴더 다이얼로그, 클립보드, 드래그 앤 드롭)은 `kernel32.dll`, `user32.dll`, `comdlg32.dll`, `shell32.dll`, `gdi32.dll` 직접 호출로 동작합니다.

### 1.2 표준 개발·검증 명령어 (작업 전후 필수 실행)
```powershell
# 1. 정적 분석 (BinaryBuffer.WriteByte가 기존 공개 API 시그니처 (int, byte, string) bool을 유지하므로 -stdmethods=false 필수)
go vet -stdmethods=false ./...

# 2. 전체 단위 테스트 및 퍼즈 시드 회귀 검증 (17개 테스트 패키지)
go test -count=1 ./...

# 3. 실행 파일 빌드 (콘솔/CLI 겸용 기본 빌드)
go build -o HeX_Editor_agy.exe ./cmd/hex-editor-agy

# 4. 배포용 순수 GUI 빌드 (콘솔 창 숨김 — build_release.bat 참고)
go build -ldflags="-s -w -H=windowsgui" -o HeX_Editor_agy.exe ./cmd/hex-editor-agy

# 5. GPU 창 초기화·프레임 렌더링 무결성 스모크 테스트 (자동 종료)
./HeX_Editor_agy.exe --self-test

# 6. 헤드리스 CLI 배치 포렌식 분석 실행
./HeX_Editor_agy.exe --cli --format json <대상파일>
./HeX_Editor_agy.exe --cli --format md --yara configs/sample_rules.yar --carve-dir ./carved_out --out report.md <대상파일>

# 7. 특정 패키지 Go Fuzzing 실행 예시
go test -run=^$ -fuzz=^FuzzScanIOC$ -fuzztime=30s ./internal/ioc
```

---

## 2. 전체 폴더 및 파일 구조 (Directory Tree)

```text
HeX_Editor_agy/
├── .github/workflows/
│   └── ci.yml                              # Windows 빌드, go vet, go test -race, 14개 퍼즈 타깃 자동 실행 CI
├── assets/
│   ├── icons/
│   │   ├── app_icon.ico                    # Windows 실행 파일 및 타이틀바 아이콘
│   │   └── app_icon.svg                    # 벡터 원본 아이콘
│   └── samples/
│       └── demo_firmware.bin               # 1024B 다중 섹션 데모 펌웨어 샘플 바이너리
├── cmd/hex-editor-agy/
│   ├── main.go                             # 엔트리포인트 (--cli 분기, --self-test, GUI 창 루프 기동)
│   └── rsrc_windows_amd64.syso             # PE 리소스(아이콘/매니페스트) 임베딩 오브젝트
├── configs/
│   ├── pe_capabilities.json                # PE 정적 행위 분석 & MITRE ATT&CK 매핑 외부 규칙
│   ├── sample_rules.yar                    # 내장 YARA 스캐너 샘플 룰셋
│   ├── sample_template.json                # 정적 JSON 구조체 템플릿 예제
│   ├── sample_script.hexpat                # 동적 스크립트(.hexpat/.bt 스타일) 템플릿 예제
│   ├── sample_checksum_template.json       # JSON 템플릿 내 체크섬 선언 예제
│   ├── sample_checksum_script.hexpat       # 스크립트 내 checksum(...) 선언 예제
│   ├── sample_checksum_invalid.json        # 순환/오류 체크섬 검증 테스트용 샘플
│   ├── user_settings.json                  # [런타임 생성] 사용자 환경 설정 영구 저장본
│   └── recent_files.json                   # [런타임 생성] 최근 열람 파일 경로 목록 (최대 4개)
├── docs/
│   ├── PE_CAPABILITIES.md                  # PE 정적 분석 규칙 스키마 및 휴리스틱 명세
│   └── TEMPLATE_CHECKSUMS.md               # 템플릿 체크섬 선언 문법 및 안전 정책 명세
├── internal/
│   ├── analyzer/                           # 시그니처(35+종), 8종 스트리밍 해시, 섀넌 엔트로피·분포 분석
│   │   ├── analyzer.go
│   │   ├── analyzer_test.go
│   │   └── analyzer_v36_test.go
│   ├── buffer/                             # 트랜잭션 바이너리 버퍼, Win32 mmap, Piece Table, Undo/Redo, 원자적 저장
│   │   ├── buffer.go
│   │   ├── mmap_windows.go
│   │   ├── piece_table.go
│   │   ├── buffer_test.go
│   │   └── buffer_v36_test.go
│   ├── carve/                              # 스트리밍 파일 카빙(18종), 재귀 컨테이너 추출, 고엔트로피 탐지
│   │   ├── carve.go
│   │   ├── carve_test.go
│   │   ├── carve_v36_test.go
│   │   ├── carve_fuzz_test.go
│   │   └── testdata/fuzz/FuzzCarve/...
│   ├── checksum/                           # PNG/PE/ZIP/ZIP64/커스텀 템플릿 체크섬 스트리밍 검증 및 원자적 복구
│   │   ├── checksum.go
│   │   ├── zip_checksum.go
│   │   ├── checksum_test.go
│   │   ├── zip_checksum_test.go
│   │   ├── checksum_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── cli/                                # 헤드리스 배치 포렌식 분석 엔진 (--cli, JSON/Markdown 출력)
│   │   ├── cli.go
│   │   └── cli_test.go
│   ├── crypto/                             # AES(CBC/CTR/ECB/GCM), RC4, ChaCha20, 압축, Base64, 1B XOR 브루트포스
│   │   ├── crypto.go
│   │   └── crypto_test.go
│   ├── diff/                               # 바이트 Diff + 플러그인형 구조 인식 Diff (PE/PNG/ZIP/ELF/Sym/Reloc)
│   │   ├── diff.go
│   │   ├── struct_diff.go
│   │   ├── zip_elf_diff.go
│   │   ├── elf_sym_rel_diff.go
│   │   ├── struct_diff_test.go
│   │   ├── zip_elf_diff_test.go
│   │   ├── elf_sym_rel_diff_test.go
│   │   ├── diff_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── disasm/                             # 5대 아키텍처(x86-64/x86-32/ARM64/RISC-V/MIPS32) 자체 디코더
│   │   ├── disasm.go
│   │   ├── arch_ext.go
│   │   ├── disasm_test.go
│   │   ├── disasm_v36_test.go
│   │   ├── disasm_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── inspector/                          # 커서 오프셋 다중 자료형(정수/실수/FILETIME/Unix64/GUID/IPv4) 양방향 변환
│   │   ├── inspector.go
│   │   ├── inspector_test.go
│   │   └── inspector_v36_test.go
│   ├── ioc/                                # 스트리밍 침해지표(URL/IPv4/Email/Domain/Registry/Path/PDB/Crypto) 스캐너
│   │   ├── ioc.go
│   │   ├── ioc_test.go
│   │   └── ioc_fuzz_test.go
│   ├── patch/                              # IPS / BPS / BSDiff 패치 생성·적용, C99/Python 패처 생성, WriteFileAtomic
│   │   ├── patch.go
│   │   ├── patch_test.go
│   │   ├── patch_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── peanalysis/                         # PE Import/Delay/Rich 기반 MITRE ATT&CK 매핑 및 패커·엔트로피 휴리스틱
│   │   ├── peanalysis.go
│   │   ├── peanalysis_test.go
│   │   ├── peanalysis_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── platform/                           # Win32 프로세스 RAM 조회·충돌검증 패치, 디스크 섹터 리더, 네이티브 다이얼로그
│   │   ├── sys_windows.go
│   │   ├── win32_dialog_windows.go
│   │   └── sys_windows_test.go
│   ├── search/                             # 와일드카드 Hex/텍스트 슬라이딩 검색, 전체 파일 스트리밍 문자열 추출(ASCII/UTF-16LE/BE)
│   │   ├── search.go
│   │   ├── search_test.go
│   │   └── search_v36_test.go
│   ├── templates/                          # 내장 자동 구조체 파서(11종), PE Import/Rich 파서, JSON/스크립트 VM, 체크섬 선언
│   │   ├── templates.go
│   │   ├── script_engine.go
│   │   ├── checksum_decl.go
│   │   ├── pe_imports.go
│   │   ├── templates_test.go
│   │   ├── templates_v36_test.go
│   │   ├── checksum_decl_test.go
│   │   ├── pe_imports_test.go
│   │   ├── templates_fuzz_test.go
│   │   └── testdata/fuzz/...
│   ├── ui/                                 # Gio GPU 워크스테이션 UI 계층 (탭 데크, 가상 캔버스, 3면 독, 12개 하단 탭, 모달, 설정)
│   │   ├── app_window.go
│   │   ├── hex_canvas.go
│   │   ├── panels.go
│   │   ├── v31_tabs.go
│   │   ├── v35_tabs.go
│   │   ├── ioc_tab.go
│   │   ├── checksum_modal.go
│   │   ├── system_modal.go
│   │   ├── settings.go
│   │   ├── primitives.go
│   │   ├── theme.go
│   │   ├── icon_brand.png
│   │   ├── panels_test.go
│   │   ├── settings_test.go
│   │   └── v36_ui_test.go
│   └── yara/                               # 순수 Go 스트리밍 YARA 파서·스캐너 (wide/fullword/xor, uint8~32 조건 함수)
│       ├── yara.go
│       ├── yara_test.go
│       ├── yara_v36_test.go
│       ├── yara_fuzz_test.go
│       └── testdata/fuzz/...
├── pkg/exporter/                           # 외부 재사용 가능한 코드 배열 익스포터(Go/C/Rust/Py/Hex) & 노션 마크다운 리포트 생성기
│   ├── exporter.go
│   ├── report.go
│   └── exporter_test.go
├── scripts/
│   └── build_icon.py                       # 아이콘 에셋 변환 보조 스크립트
├── ARCHITECTURE_GUIDE.md                   # 본 전체 아키텍처·함수 핸드오프 문서
├── README.md                               # 프로젝트 소개 및 사용 요약서
├── ROADMAP.md                              # 버전별 완료 마일스톤(v1.0~v3.6) 및 향후 계획(v3.7+)
├── CHANGELOG.md                            # 릴리즈별 상세 변경 이력
├── Makefile / build_release.bat / run_hex_editor.bat
└── go.mod / go.sum / LICENSE
```

---

## 3. 아키텍처 계층 및 데이터 흐름 다이어그램

### 3.1 패키지 의존성 계층 구조
하위 코어 패키지들은 UI(`internal/ui`)에 전혀 의존하지 않는 순수 도메인 패키지로 분리되어 있어, GUI(`internal/ui`)와 헤드리스 CLI(`internal/cli`) 양쪽에서 100% 동일하게 재사용됩니다.

```mermaid
flowchart TD
    Main["cmd/hex-editor-agy\n(main.go)"] --> UI["internal/ui\n(WorkstationApp, HexCanvas, PanelsState)"]
    Main --> CLI["internal/cli\n(Headless Batch Runner)"]

    UI --> Buffer["internal/buffer\n(BinaryBuffer, PieceTable, Win32 mmap)"]
    UI --> Platform["internal/platform\n(Win32 RAM, Disk LBA, Dialogs, Clipboard)"]
    UI --> Inspector["internal/inspector\n(DecodeAt / EncodeValue)"]
    UI --> Disasm["internal/disasm\n(x86-64/32, ARM64, RISC-V, MIPS32)"]
    UI --> Analyzer["internal/analyzer\n(Signatures, Streaming Hashes & Entropy)"]
    UI --> Search["internal/search\n(Sliding Hex/Text Search & UTF-16 Strings)"]
    UI --> Templates["internal/templates\n(Built-in Parsers, .hexpat VM, PE Imports)"]
    UI --> Diff["internal/diff\n(Byte Diff & Struct Diff Adapters)"]
    UI --> Patch["internal/patch\n(IPS/BPS/BSDiff, WriteFileAtomic)"]
    UI --> YARA["internal/yara\n(ParseRules & Streaming ScanReader)"]
    UI --> Crypto["internal/crypto\n(AES/ChaCha20/RC4/XOR BruteForce)"]
    UI --> Checksum["internal/checksum\n(PNG/PE/ZIP/ZIP64/Template Checksums)"]
    UI --> Carve["internal/carve\n(18-Format Streaming Carver & Entropy)"]
    UI --> PE["internal/peanalysis\n(MITRE ATT&CK Rules & Heuristics)"]
    UI --> IOC["internal/ioc\n(Streaming IOC & Artifact Extractor)"]
    UI --> Exporter["pkg/exporter\n(Code Arrays & Notion Markdown Report)"]

    CLI --> Analyzer
    CLI --> Checksum
    CLI --> Search
    CLI --> IOC
    CLI --> Carve
    CLI --> PE
    CLI --> YARA
    CLI --> Patch
    CLI --> Exporter

    PE --> Templates
    PE --> Search
    PE --> Analyzer
    Carve --> Analyzer
    Carve --> Checksum
    Carve --> Patch
    Templates --> Checksum
    Checksum --> Buffer
```

### 3.2 실시간 렌더링 · 비동기 워커 · 스레드 안전 흐름
```mermaid
sequenceDiagram
    participant Win as Win32 / Gio Window Loop
    participant WS as WorkstationApp.Layout
    participant PS as PanelsState.SyncWithNotify
    participant Worker as Background Goroutine (>256KB)
    participant Buf as BinaryBuffer (RWMutex + Revision)
    participant HC as HexCanvas.Layout

    Win->>WS: app.FrameEvent (60fps)
    WS->>WS: handleGlobalActions (단축키, 툴바, 모달 확인)
    WS->>PS: SyncWithNotify(hc, w.Invalidate)
    PS->>PS: syncCarveMinimapOnUI(hc) (UI 스레드 안전 반영)
    alt 커서 이동 또는 버퍼 변경
        PS->>Buf: GetSlice(cursor, 64) / GetSlice(cursor, maxInsts*8)
        PS->>PS: inspector.DecodeAt + disasm.Disassemble (즉시 동기 갱신)
    end
    alt 버퍼 변경 & 파일 크기 > 256KB
        PS->>Worker: go analyze(gen, startRev, io.ReaderAt)
        Worker->>Buf: ReadAt(청크 스트리밍, 전체 복사 없음)
        Worker->>Buf: GetRevision() == startRev 검증
        Worker->>PS: ps.mu.Lock() 결과 커밋
        Worker->>Win: w.Invalidate() 프레임 재요청
    end
    WS->>HC: Layout(gtx, theme)
    HC->>Buf: GetSlice(topRowOffset, visibleBytes) (가시 영역만 읽기)
    HC-->>Win: GPU Draw Ops 제출
```

---

## 4. 폴더 및 파일별 역할 상세 명세

| 패키지 / 파일 | 핵심 역할 및 내부 메커니즘 | 주요 공개 타입 |
| :--- | :--- | :--- |
| **`cmd/hex-editor-agy/main.go`** | 실행 파일 루트 탐색(`go.mod` 또는 `configs/` 폴더), `--cli` 플래그 시 GUI 없이 `cli.Run` 실행 후 종료, 일반 실행 시 `WorkstationApp` 및 Gio 창(`1480x900dp`) 기동 | - |
| **`internal/buffer/buffer.go`** | 멀티스레드 안전(`sync.RWMutex`) 바이너리 버퍼. 소형 파일은 `[]byte`, 8MB 이상은 `mmap`+`pieceTable`로 관리. 수정 오프셋을 정렬 병합 구간(`[]dirtySpan`)으로 압축 추적하며, 최대 500단계 트랜잭션 Undo/Redo(`WriteByte`, `WriteBytes`, `WriteBatch`, `InsertBytes`, `DeleteRange`), 삽입/삭제 시 북마크 자동 시프트, 임시 파일 `Flush+Sync+Close+Rename` 원자적 저장 수행 | `BinaryBuffer`, `PatchOp`, `ModifiedSpan`, `Bookmark`, `EditCommand` |
| **`internal/buffer/mmap_windows.go`** | Win32 `CreateFile` + `CreateFileMapping` + `MapViewOfFile`로 대용량 파일을 읽기 전용 제로카피 슬라이스로 매핑 및 핸들 해제(`UnmapViewOfFile`) | `mmapBacking` |
| **`internal/buffer/piece_table.go`** | 불변 원본(`orig`)과 추가 버퍼(`add`) 조각 배열(`[]piece`)로 복사 없이 삽입·삭제·덮어쓰기·청크 순회(`ForEachChunk`)·스트리밍 저장(`WriteTo`)을 수행하고 인접 조각을 자동 병합(`coalescePieces`) | `pieceTable`, `piece` |
| **`internal/analyzer/analyzer.go`** | 35종 이상의 매직 바이트 및 섹터 오프셋 시그니처(`EVTX`, `regf`, `SCCA`, `EFI PART`, `0x55AA` 등) 판별, 64KB 스트리밍 8종 해시(`Sum8/16/32`, `CRC32`, `Adler32`, `MD5`, `SHA-1`, `SHA-256`), 블록별 섀넌 엔트로피 및 256-Bin 분포 계산 | `HashEntry`, `BlockEntropy`, `EntropyReport` |
| **`internal/inspector/inspector.go`** | 커서 위치 16바이트 윈도우를 21개 자료형(`binary8`, `int8~64`, `uint8~64`, `uint24`, `float32/64`, `utf8/16`, `unix32/64`, `filetime64`, `dos32`, `ipv4`, `guid`, `rgba8`)으로 디코딩하고 사용자 텍스트를 바이트로 역인코딩 | `Row` |
| **`internal/disasm/disasm.go`** | `x86-64`/`x86-32`(REX, ModRM, 전체 SIB+`disp32`, 2/3바이트 VEX AVX/AVX2, SSE) 및 `ARM64` 명령어 디코더. 미인식 바이트는 `Category: "DATA"`(`db`)로 반환해 잘못된 NOP 패치 차단 | `Instruction` |
| **`internal/disasm/arch_ext.go`** | `RISC-V (RV32I/RV64I/M)` 및 `MIPS32` 고정폭 32비트 디코더 (`funct7`/`funct6`/`shamt` 예약 비트 엄격 검증 및 후미 잔여 바이트 `db` 처리) | - |
| **`internal/search/search.go`** | 와일드카드 Hex(`41 47 ??`) 및 대소문자 무시 ASCII 1:1 폴딩 슬라이딩 윈도우 검색(`256KB` 청크), 최대 `256MiB` 전체 파일 스트리밍 문자열 추출(`ASCII`, `UTF-16LE`, `UTF-16BE` 및 `±1` 정렬 그림자 중복 제거) | `Match`, `ExtractedString`, `PatternToken` |
| **`internal/templates/templates.go`** | 정적 JSON 구조체 템플릿 파서 및 11종 내장 바이너리 자동 구조체 파서(`AGY`, `PE/MZ`, `ELF`, `PNG`, `ZIP`, `BMP`, `SQLite3`, `EVTX`, `Registry regf`, `GPT`, `MBR+GPT`) | `Field`, `CustomTemplateSpec`, `CustomFieldSchema`, `CustomChecksumSchema` |
| **`internal/templates/script_engine.go`** | `.hexpat`/`.bt` 스타일 동적 바이너리 템플릿 토크나이저(`\"` 이스케이프 지원) 및 스택/스텝 제한(`maxStep=8192`, `depth<=64`) 인터프리터 VM(`if/else`, `for`, `while`, `repeat`, `seek/skip`, 산술/비교식, `checksum(...)`) | - |
| **`internal/templates/checksum_decl.go`** | JSON 템플릿의 `"checksums"` 배열 및 스크립트의 `checksum(...)` 선언을 런타임 필드 오프셋·변수와 결합해 `[]checksum.ChecksumSpec`으로 변환하고 오버플로 검증 수행 | - |
| **`internal/templates/pe_imports.go`** | `io.ReaderAt` 기반 PE32/PE32+ 섹션 테이블, RVA→파일 오프셋 변환기, 표준 Import(ILT/IAT/Ordinal), Delay-Load Import, Export Directory, Microsoft Rich Header(XOR 키 복호화) 파서 | `PEImportTable`, `PEImportDLL`, `PEImportFunc`, `PEExportFunc`, `PERichHeader` |
| **`internal/checksum/checksum.go`** | PNG 청크 CRC-32, PE `OptionalHeader.CheckSum` 스트리밍 재계산, 템플릿 선언 체크섬 평가(순환 의존 및 중첩 차단), 다중 필드를 단일 Undo로 복구하는 `ApplyRepairs` 제공 | `InspectOptions`, `Algorithm`, `ChecksumSpec`, `Entry`, `Report` |
| **`internal/checksum/zip_checksum.go`** | ZIP/ZIP64 EOCD·Central Directory·Local File Header·Bit 3 Data Descriptor 일관성 검증 및 Zip-Bomb 제한(`MaxDecompBytes`, `MaxCompRatio`) 하의 스트리밍 CRC-32 다중 위치 동시 복구 | - |
| **`internal/diff/diff.go`** | 두 바이트 슬라이스 간 오프셋별 원시 바이트 차이 비교 | `Entry` |
| **`internal/diff/struct_diff.go`** | 플러그인 레지스트리(`RegisterAdapter`) 기반 스트리밍 구조 인식 Diff 엔진 및 PE/PNG 기본 어댑터, 오프셋→구조 경로 역조회(`FindPathAtOffset`) | `FormatAdapter`, `StructNode`, `StructDiffEntry`, `StructDiffResult` |
| **`internal/diff/zip_elf_diff.go`** | `init()`에서 자동 등록되는 ZIP/ZIP64 어댑터 및 ELF32/64(LE/BE, Header·PH·`.shstrtab` 이름 매칭 SH) 어댑터 | - |
| **`internal/diff/elf_sym_rel_diff.go`** | ELF `SHT_SYMTAB`, `SHT_DYNSYM`, `SHT_REL`, `SHT_RELA` 심볼·재배치 엔트리 단위 정밀 비교 (테이블당 2048개 상한, 24B 스택 버퍼로 거대 `sh_entsize` OOM 방어) | - |
| **`internal/patch/patch.go`** | `.ips`(RLE/트렁케이션), `.bps`(CRC32 검증), `.bsdiff`(`BSDIFF40`/`BSDIFFZ1`) 생성·적용, 독립 실행형 C99/Python3 패처 코드 생성, 프로젝트 전역 원자적 파일 저장 함수 `WriteFileAtomic` 제공 | `Format`, `Hunk` |
| **`internal/yara/yara.go`** | 순수 Go YARA 파서(단줄/다줄 룰, `nocase`/`wide`/`ascii`/`fullword`/`xor`, Hex 와일드카드·가변 점프, 정규식) 및 `1MiB` 슬라이딩 윈도우 `ScanReader`, `uint8/16/32(be)` 오프셋 읽기 조건식 평가기 | `Rule`, `StringDef`, `HexToken`, `RuleMatch`, `StringHit` |
| **`internal/crypto/crypto.go`** | `AES-CBC/CTR/ECB/GCM`, `RC4`, `ChaCha20`, `Zlib/Gzip/Deflate`(32MB 상한), `Base64`, 반복 키 `XOR` 변환 및 1바이트 XOR 키(`0x00..0xFF`) 평문 적합도 자동 스코어링 | `Algorithm`, `XORCandidate` |
| **`internal/carve/carve.go`** | `ZIP`, `GZIP`, `ZLIB`, `PNG`, `JPEG`, `GIF`, `PDF`, `SQLITE3`, `EVTX`, `PE`, `ELF`, `BMP`, `SQUASHFS`, `7Z`, `RAR`, `XZ`, `LZMA` 스트리밍 카빙·포맷별 정밀 길이 산출, 최대 깊이 4 재귀 압축 해제 스캔, 고엔트로피 구간 탐지 및 폴더 일괄 추출 | `Options`, `Result`, `HighEntropySpan`, `Report` |
| **`internal/peanalysis/peanalysis.go`** | 외부 JSON 규칙(`pe_capabilities.json`) 또는 내장 `DefaultRules()`로 PE API/문자열 조건을 평가하여 MITRE ATT&CK 기법에 매핑하고, UPX·고엔트로피(`>7.2`)·RWX·타임스탬프 정적 휴리스틱 진단 수행 | `CapabilityRule`, `Finding`, `HeuristicAlert`, `Report` |
| **`internal/ioc/ioc.go`** | `256KB` 슬라이딩 윈도우로 ASCII/UTF-16LE/UTF-16BE 문자열에서 `URL`, `IPv4`, `EMAIL`, `DOMAIN`, `REGISTRY`, `FILEPATH`, `PDB`, `CRYPTO` 침해지표를 정확한 바이트 오프셋·길이와 함께 추출 | `Options`, `Finding`, `Report` |
| **`internal/cli/cli.go`** | GUI 의존성 없이 단일/다중 파일을 스트리밍 분석하여 JSON 또는 노션 마크다운 리포트를 표준 출력/파일로 기록하고 선택적으로 YARA 스캔 및 카빙 추출 수행 | `Config`, `FileReport` |
| **`internal/platform/sys_windows.go`** | 실행 프로세스 목록(`CreateToolhelp32Snapshot`), 커밋 메모리 영역(`VirtualQueryEx`), 프로세스 메모리 읽기 및 원본 대조 충돌 검증 패치(`VerifyAndPatchProcessMemory`), 물리/논리 디스크 탐색(`PhysicalDrive0..15`) 및 읽기 전용 섹터 리더(`ReadDiskSectorsEx`) | `ProcessInfo`, `MemoryRegion`, `MemoryPatchSpan`, `DiskVolumeInfo` |
| **`internal/platform/win32_dialog_windows.go`** | Win32 탐색기 파일 드래그 앤 드롭(`WM_DROPFILES` 서브클래싱), 열기/저장/폴더 선택 네이티브 모달(독립 OS 스레드 고정), 클립보드 읽기/쓰기, 창 아이콘 적용 및 PNG 캡처 | - |
| **`pkg/exporter/exporter.go`** | 선택 바이트 슬라이스를 Go, C99, Rust, Python 배열, Base64, Canonical Hex Dump 문자열로 포맷팅 | - |
| **`pkg/exporter/report.go`** | 모든 포렌식 텔레메트리(해시, 체크섬, 북마크, 문자열, 카빙, 고엔트로피, PE ATT&CK, IOC, Hex 덤프)를 노션 호환 마크다운 문서로 직렬화 | `ForensicReportInput` |
| **`internal/ui/*` (11개 파일)** | `app_window.go`(최상위 상태·단축키·탭·분할바·리포트·컨텍스트 메뉴), `hex_canvas.go`(가상 스크롤 Hex/ASCII·캐시 미니맵·드래그/키 입력), `panels.go`(좌/우/하단 독 및 탭 0~5), `v31_tabs.go`(탭 6 패치·탭 7 YARA·탭 8 복호화), `v35_tabs.go`(탭 9 카빙·탭 10 PE 분석), `ioc_tab.go`(탭 11 IOC 추출), `checksum_modal.go`, `system_modal.go`, `settings.go`, `primitives.go`, `theme.go` | `WorkstationApp`, `HexCanvas`, `PanelsState`, `WorkstationSettings` |

---

## 5. 전 파일 함수 위치 · 기능 · 연관 관계 마스터 레퍼런스

> 아래 표는 모든 프로덕션 파일의 주요 함수 위치(`L라인번호`), 기능, 그리고 **어디서 호출되며(`Callers`) 무엇을 호출하는지(`Callees`)**를 정리한 인덱스입니다.

### 5.1 엔트리포인트 & CLI 계층 (`cmd/hex-editor-agy`, `internal/cli`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `cmd/hex-editor-agy/main.go:16` | `resolveRootDir() string` | 실행 파일 옆 `go.mod` 또는 `configs/` 디렉터리를 우선 탐색하고 없으면 현재 작업 디렉터리 반환 | `main` → `os.Executable`, `os.Stat` |
| `cmd/hex-editor-agy/main.go:32` | `main()` | CLI 플래그 파싱 후 `--cli`면 `cli.Run` 실행·종료, 아니면 `ui.NewWorkstationApp` + `ws.RunWindowLoop` 기동 | OS 시작점 → `cli.Run` 또는 `ui.NewWorkstationApp`, `ws.RunWindowLoop` |
| `internal/cli/cli.go:96` | `Run(cfg Config, stdout io.Writer) error` | 헤드리스 배치 분석 총괄: YARA/PE 규칙 로드 → 파일별 `analyzeSingleFile` 실행 → JSON/MD 직렬화 → `WriteFileAtomic` 또는 `stdout` 출력 | `main.main` → `yara.ParseRules`, `peanalysis.LoadRulesOrDefault`, `analyzeSingleFile`, `renderMarkdownReport`, `patch.WriteFileAtomic` |
| `internal/cli/cli.go:181` | `analyzeSingleFile(...) (FileReport, error)` | `*os.File`(`io.ReaderAt`) 스트리밍으로 시그니처·해시·엔트로피·체크섬·문자열·IOC·카빙·PE·YARA 일괄 수행 | `cli.Run` → `analyzer.*`, `checksum.Inspect`, `search.ExtractStringsReader`, `ioc.ScanReader`, `carve.Scan`, `carve.ExtractAllToDir`, `peanalysis.Analyze`, `yara.ScanReader` |
| `internal/cli/cli.go:334` | `renderMarkdownReport(r FileReport) string` | `FileReport`를 노션 마크다운 리포트(+ 6절 YARA 표)로 변환 | `cli.Run` → `exporter.ToNotionMarkdownReport` |

### 5.2 바이너리 버퍼 & 대용량 엔진 (`internal/buffer`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `buffer.go:99` | `FromMemorySnapshot(title, data, sourceKind, pid, baseAddr) *BinaryBuffer` | 프로세스 RAM 덤프(`SourceOrig` 보존) 또는 디스크 섹터 읽기 전용 버퍼 생성 | `ui.layoutSystemRAMTab`, `ui.layoutSystemDiskTab` → `New` |
| `buffer.go:114` | `New(data []byte, filePath string) *BinaryBuffer` | 인메모리 바이트 슬라이스 기반 기본 버퍼 생성 | 전역 생성자 |
| `buffer.go:126` | `NewPieceTableBuffer(orig []byte, filePath string) *BinaryBuffer` | 원본 복사 없는 Piece Table 기반 버퍼 생성 | 테스트 및 대용량 버퍼 초기화 → `newPieceTable` |
| `buffer.go:137` | `FromFile(path string) (*BinaryBuffer, error)` | `8MB` 이상이면 `openMmapReadOnly` + `newPieceTable`로 제로카피 매핑, 미만이면 `os.ReadFile` 로드 | `ui.NewWorkstationApp`, `ui.openFileAction`, 드래그앤드롭 → `openMmapReadOnly`, `newPieceTable`, `New` |
| `buffer.go:162` | `(b *BinaryBuffer) Close()` | 보유 중인 Win32 `mmap` 파일 매핑 핸들 즉시 해제 | `ui.forceCloseTab`, `ui.forceCloseAllTabs` → `mmapBacking.Close` |
| `buffer.go:185` | `CreateDemoFirmware(savePath string) *BinaryBuffer` | 헤더·섹션·float32 보정표·문자열·x86-64 코드·암호화 블록·북마크를 갖춘 1024B 데모 펌웨어 생성 | 시작 화면 `[데모 펌웨어 로드]`, 테스트 |
| `buffer.go:338` | `(b *BinaryBuffer) Bytes() []byte` | 연속 슬라이스 반환 (**주의**: 편집된 Piece Table에서 호출 시 전체 메모리를 구체화하므로 대용량 경로에서는 `ReadAt`/`GetSlice` 사용 필수) | 소형 패치 익스포트(`v31_tabs.go`) → `pieceTable.Materialize` |
| `buffer.go:351` | `(b *BinaryBuffer) ReadAt(p []byte, off int64) (int, error)` | `io.ReaderAt` 구현. `RLock` 하에 Piece Table을 조각 단위로 읽어 전체 메모리 복사 없이 스트리밍 제공 | `analyzer`, `search`, `checksum`, `carve`, `peanalysis`, `ioc`, `yara`, `diff` → `pieceTable.ForEachChunk` |
| `buffer.go:383` | `(b *BinaryBuffer) NewSectionReader(offset, length int) *io.SectionReader` | 부분 구간 스트리밍 `io.SectionReader` 반환 | `ui.computeHashEntries` → `io.NewSectionReader` |
| `buffer.go:405` | `(b *BinaryBuffer) SectorSize() uint32` | 디스크 스냅샷의 논리 섹터 크기 반환(미설정 시 512) | `ui.layoutStatusBar` |
| `buffer.go:415` | `(b *BinaryBuffer) ModifiedSpans() []ModifiedSpan` | 병합된 `dirtySpans` 구간별로 원본(`SourceOrig`)과 새 바이트를 추출 | `ui.handleGlobalActions`(RAM 쓰기), `ui.layoutRAMConfirmModal` |
| `buffer.go:452` | `(b *BinaryBuffer) CommitRAMSpans(spans []ModifiedSpan)` | `VerifyAndPatchProcessMemory` 성공 후 `SourceOrig` 갱신 및 Dirty 초기화 | `ui.layoutRAMConfirmModal` |
| `buffer.go:481, 502` | `ModifiedCount() int` / `IsOffsetModified(offset int) bool` | `dirtySpans` 합산 바이트 수(`O(S)`) 및 이진 탐색 기반 수정 여부(`O(log S)`) 조회 | `HexCanvas.Layout`, `layoutStatusBar` |
| `buffer.go:529, 542` | `GetByte(offset)` / `GetSlice(offset, length)` | 범위 클램핑 및 오버플로 방어가 적용된 부분 읽기 | `HexCanvas`, `PanelsState.SyncWithNotify` → `pieceTable.GetByte/ReadAt` |
| `buffer.go:582~670` | `addDirtyRange`, `shiftDirtyOnInsert/Delete`, `shiftBookmarksOnInsert/Delete` | 인접·중첩 Dirty 구간 자동 병합 및 삽입/삭제 시 오프셋·북마크 시프트 | `writeBytesLocked`, `WriteBatch`, `insertBytesLocked`, `DeleteRange` |
| `buffer.go:727, 732` | `WriteByte(...)` / `WriteBytes(...)` | 덮어쓰기 편집(EOF 이후 오프셋이면 자동 `insertBytesLocked` 전환) + Undo 스택 기록 + `Revision++` | `HexCanvas`, `PanelsState`(인스펙터 패치, NOP 패치, 복호화 패치) |
| `buffer.go:782` | `WriteBatch(ops []PatchOp, desc string) bool` | 다중 오프셋 패치를 사전 범위 검증 후 **단일 Undo 트랜잭션**으로 원자적 반영 | `checksum.ApplyRepairs`, `panels.go`(`btnReplaceAll`) |
| `buffer.go:846, 893` | `InsertBytes(...)` / `DeleteRange(...)` | 버퍼 확장 삽입 / 구간 삭제 및 Dirty·북마크 시프트 | `HexCanvas`(INSERT 모드, EOF 자동 확장, Delete/Backspace), `pasteFromClipboard` |
| `buffer.go:933, 952` | `FillRange(...)` / `ApplyBitwise(...)` | 패턴 반복 채우기 및 `XOR/AND/OR/NOT/SHL/SHR/ADD/SUB/REV` 비트 연산 | 상단 보조 드로어, 우클릭 컨텍스트 메뉴 |
| `buffer.go:1012, 1077` | `Undo()` / `Redo()` | 마지막 `EditCommand` 역실행/재실행, `dirtySpans`·`Bookmarks` 스왑 복원, `savedUndoDepth` 대조로 정확한 `unsaved` 판정 | `Ctrl+Z` / `Ctrl+Y` / 상단 툴바 |
| `buffer.go:1194` | `Save(targetPath string) (string, error)` | 1MB 버퍼 임시 파일 기록·`Flush`·`Sync`·`Close` → 선택적 `.bak` 백업(`createSafeBackup`) → Windows `mmap` 핸들 임시 분리 → `os.Rename` 원자적 교체(실패 시 기존 `mmap` 자동 복구) → 재매핑 | `Ctrl+S`, `saveAsAction`, 닫기 확인 모달 |
| `mmap_windows.go:22` | `openMmapReadOnly(path, size)` | Win32 읽기 전용 파일 매핑 생성 (`unsafe.Slice` 뷰 반환) | `FromFile`, `Save` |
| `piece_table.go:106~257` | `Insert`, `Delete`, `Overwrite`, `ForEachChunk`, `WriteTo`, `Materialize` | 조각 분할·삽입·병합(`coalescePieces`) 및 스트리밍 출력 | `BinaryBuffer` 내부 전용 |

### 5.3 포렌식 분석 · 검색 · 인스펙터 · 디스어셈블러 (`analyzer`, `search`, `inspector`, `disasm`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `analyzer/analyzer.go:95` | `DetectFileSignature(data []byte) string` | 매직 바이트·섹터 오프셋(`+3`, `+4`, `+257`, `+510`, `+512`, `+0x8001`)·출력 가능 비율로 포맷 판별 | `PanelsState.SyncWithNotify`, `carve`, `cli` |
| `analyzer/analyzer.go:177` | `ComputeHashesReader(r io.Reader) ([]HashEntry, error)` | 64KB 청크 스트리밍으로 8종 체크섬·암호화 해시 동시 산출 | `ui.computeHashEntries`, `cli.analyzeSingleFile` |
| `analyzer/analyzer.go:227` | `ShannonEntropy(data []byte) float64` | `0.0 ~ 8.0 bits/byte` 섀넌 엔트로피 계산 | `AnalyzeDistributionReader`, `carve.DetectHighEntropySpans`, `crypto.scorePlaintext` |
| `analyzer/analyzer.go:333` | `AnalyzeDistributionReader(r, total, blockSize)` | `io.ReaderAt` 부분 샘플링으로 256-Bin 히스토그램과 최대 256개 블록 엔트로피 계산 | `PanelsState.SyncWithNotify`, `peanalysis.streamSectionEntropy`, `cli` |
| `inspector/inspector.go:28` | `DecodeAt(data []byte, offset int, littleEndian bool) []Row` | 16바이트 슬라이스에서 정수·실수·문자·Unix32/64·FILETIME·DOS·IPv4·GUID·RGBA 21행 생성 | `PanelsState.SyncWithNotify`, `LayoutRightDock` |
| `inspector/inspector.go:310` | `EncodeValue(typeID, textValue string, littleEndian bool) ([]byte, error)` | 우측 독 인스펙터 입력값을 대상 자료형·엔디안 바이트 배열로 인코딩 | `PanelsState.LayoutRightDock` → `BinaryBuffer.WriteBytes` |
| `disasm/disasm.go:55` | `Disassemble(arch, data, baseOffset, maxInstructions)` | 아키텍처 문자열(`x86-64`, `x86-32`, `ARM64`, `RISC-V`, `MIPS32`)에 따라 해당 디코더로 분기 | `PanelsState.SyncWithNotify`, `layoutDisasmTab` → `disassembleX86`, `DisassembleARM64`, `DisassembleRISCV`, `DisassembleMIPS32` |
| `disasm/disasm.go:99, 604, 956` | `decodeOneX86`, `decodeModRM`, `decodeVEX` | x86 명령어 프리픽스, 오프코드, ModRM/SIB(`mod=0, base=5` `disp32` 포함), AVX VEX 디코딩 | `disassembleX86` 내부 |
| `search/search.go:36` | `ParseHexPattern(patternStr string)` | `"41 47 ??"` 형태 와일드카드 Hex 문자열을 토큰 슬라이스로 파싱 | `SearchHexPatternReader`, `panels.go`(`parseReplacePayload`), `app_window.go` |
| `search/search.go:412, 461` | `SearchHexPatternReader` / `SearchTextReader` | 256KB 오버랩 윈도우로 전체 버퍼에서 Hex 패턴 또는 대소문자 무시 텍스트 검색 | 상단 검색바(`executeSearch`), 하단 검색 탭(`layoutSearchReplaceTab`), `peanalysis` |
| `search/search.go:504` | `ExtractStringsReader(r, total, minLength, maxCount)` | 최대 256MiB 범위를 256KB+4KB 오버랩으로 순회하며 `ASCII`, `UTF-16LE`, `UTF-16BE` 문자열 추출 | `PanelsState.SyncWithNotify`, `cli.analyzeSingleFile` → `extractStringsWindow` |

### 5.4 템플릿 · 체크섬 · 구조 Diff (`templates`, `checksum`, `diff`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `templates/templates.go:168` | `ParseBuffer(data []byte) []Field` | 파일 매직/부트 시그니처를 자동 감지해 11종 내장 구조체 파서(`parsePEMZ`, `parseELF`, `parsePNG`, `parseZIP`, `parseSQLite3`, `parseEVTX`, `parseRegistryHive`, `parseGPTHeaderAt`, `parseMBRAndOptionalGPT` 등) 실행 | `PanelsState.SyncWithNotify`, `ClearCustomTemplate` |
| `templates/checksum_decl.go:16` | `ParseTemplateAutoWithChecksums(raw, data, totalFileSize)` | 첫 문자가 `'{'`이면 JSON 템플릿, 아니면 `.hexpat` 스크립트 엔진을 실행하여 구조체 필드와 `[]ChecksumSpec`을 동시 반환 | `PanelsState.SetCustomTemplate`, `EvaluateCustomTemplateChecksums` → `ParseCustomJSONTemplateWithChecksums`, `ParseScriptTemplateWithChecksums` |
| `templates/script_engine.go:210` | `ParseScriptTemplateWithChecksums(...)` | `tokenizeScript` 후 `scriptVM.execBlock`으로 동적 제어문·필드·`checksum(...)` 해석 | `ParseTemplateAutoWithChecksums` |
| `templates/pe_imports.go:135, 549` | `ParsePEImports(r, size)` / `ParsePERichHeader(r, size)` | 스트리밍으로 PE 섹션·Import/Delay-Load/Export 및 XOR 암호화된 Rich Header 파싱 | `peanalysis.analyzeAtTime` |
| `checksum/checksum.go:212` | `InspectWithOptions(r, size, opts)` | PNG, PE, ZIP/ZIP64 포맷을 자동 판별하여 모든 내장 체크섬 필드를 스트리밍 검증 | `ui.rescanChecksumModal`, `generateAndCopyForensicReport`, `cli` → `inspectPNG`, `inspectPE`, `inspectZIP` |
| `checksum/checksum.go:347` | `EvaluateTemplateSpecs(r, size, specs)` | 커스텀 템플릿 체크섬 목록의 순환 참조·중첩을 검사하고 스트리밍 해시 계산 | `PanelsState.EvaluateCustomTemplateChecksums` → `EvaluateSpec`, `detectCycles` |
| `checksum/checksum.go:461` | `ApplyRepairs(buf, entries, selected)` | 사용자가 체크한 `MISMATCH` 항목들을 `BuildPatchOps`로 묶어 `buf.WriteBatch` 단일 Undo로 복구 | `ui.layoutChecksumModal` → `BuildPatchOps`, `BinaryBuffer.WriteBatch` |
| `diff/struct_diff.go:87, 99` | `RegisterAdapter(a)` / `CompareStructures(left, lSz, right, rSz)` | 등록된 포맷 어댑터(PE, PNG, ZIP, ELF+Sym/Reloc) 중 매칭되는 어댑터로 양쪽 구조 트리를 추출하고 의미 단위 변경(`ADDED`, `REMOVED`, `MODIFIED`, `RESIZED`, `MOVED`) 산출 | `layoutDiffTabInner` → `peAdapter`, `pngAdapter`, `zipAdapter`, `elfAdapter`(`extractELFSymbolsAndRelocs`) |

### 5.5 패치 · YARA · 암호 · 카빙 · PE 분석 · IOC (`patch`, `yara`, `crypto`, `carve`, `peanalysis`, `ioc`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `patch/patch.go:68~555` | `CreateIPS/BPS/BSDiff`, `ApplyIPS/BPS/BSDiff`, `ApplyAuto` | 원본 대비 수정본 차이를 이진 패치 포맷으로 생성하거나 포맷을 자동 감지해 새 바이트 슬라이스 생성 | `ui.handlePatchExport`, `ui.handlePatchApply` |
| `patch/patch.go:698` | `WriteFileAtomic(path string, data []byte) error` | 같은 폴더 내 임시 파일 생성 → 전체 쓰기 → `Sync()` → `Close()` → `os.Rename` 원자적 교체 | 프로젝트 전역 저장 헬퍼(`settings`, `app_window`, `carve`, `v31_tabs`, `v35_tabs`, `cli`) |
| `yara/yara.go:120, 467` | `ParseRules(src)` / `ScanReader(rules, r, size, maxHits)` | YARA 룰 텍스트를 파싱하고 `1MiB+8KiB` 슬라이딩 윈도우로 텍스트(`wide`/`fullword`/`xor`)/Hex/정규식 매칭 후 `evalConditionReader`(`uint8~32` 지원)로 조건 평가 | `ui.layoutYARATab`, `cli.Run` |
| `crypto/crypto.go:86, 231` | `Transform(...)` / `BruteForceXOR(data, topN)` | 대칭키 암호화/복호화/압축/인코딩 변환 및 256개 단일 바이트 XOR 키 스코어링 랭킹 반환 | `ui.layoutCryptoTab` |
| `carve/carve.go:225` | `Scan(r io.ReaderAt, size int64, opts Options) Report` | 18종 임베디드 파일 후보 탐색(`findCandidatesStreaming`) → 포맷별 길이 확정(`determine*Length`) → GZIP/ZLIB/ZIP 재귀 언패킹(`recurse*`) → 고엔트로피 구간 산출(`DetectHighEntropySpans`) | `ui.startCarveScan`, `cli.analyzeSingleFile` |
| `carve/carve.go:1512, 1605` | `ExtractItem(...)` / `ExtractAllToDir(...)` | 다단계 `extractStep`(`SLICE`→`GZIP/ZLIB`→`ZIP_ENTRY`)을 재실행하여 단일 항목 바이트 추출 또는 폴더 내 일괄 원자적 저장 | `ui.layoutCarveTab`, `cli.analyzeSingleFile` |
| `peanalysis/peanalysis.go:182, 260` | `LoadRulesOrDefault(path)` / `Analyze(r, size, rules)` | 외부 규칙(부재 시 내장 `DefaultRules()`)으로 PE Import·문자열 매칭 → MITRE ATT&CK 매핑(`evaluateCapabilityRule`) + 패커/엔트로피/타임스탬프 휴리스틱(`evaluateHeuristics`) | `ui.startPEAnalysis`, `cli.Run` |
| `ioc/ioc.go:123` | `ScanReader(r io.ReaderAt, size int64, opts Options) Report` | 256KB 오버랩 스트리밍으로 ASCII/UTF-16LE/UTF-16BE 문자열에서 8대 범주 침해지표 추출 및 중복 제거 | `ui.startIOCScan`, `ui.generateAndCopyForensicReport`, `cli.analyzeSingleFile` |

### 5.6 Win32 플랫폼 & 익스포터 & UI 계층 (`platform`, `exporter`, `ui`)

| 파일 및 라인 | 함수 시그니처 | 기능 설명 | 연관 관계 (Callers → Callees) |
| :--- | :--- | :--- | :--- |
| `platform/sys_windows.go:49, 89, 155` | `ListProcesses`, `ListProcessMemoryRegions`, `ReadProcessMemoryRegion` | 프로세스 및 커밋 가상 메모리 목록 조회, 선택 영역 스냅샷 읽기 | `ui.SystemModalState` |
| `platform/sys_windows.go:210` | `VerifyAndPatchProcessMemory(pid, baseAddr, spans)` | 쓰기 직전 대상 프로세스 메모리를 다시 읽어 `OrigData`와 1바이트라도 다르면 즉시 중단하고, 일치할 때만 `WriteProcessMemory` 수행 | `ui.layoutRAMConfirmModal` |
| `platform/sys_windows.go:292, 410` | `ListDiskTargets()` / `ReadDiskSectorsEx(dev, lba, cnt)` | `PhysicalDrive0..15` 장착 프로빙 + `A:..Z:` 볼륨 열거, `IOCTL_DISK_GET_DRIVE_GEOMETRY` 섹터 크기 조회 및 읽기 전용 섹터 덤프 | `ui.layoutSystemDiskTab` |
| `platform/win32_dialog_windows.go:164~344` | `EnableFileDragDrop`, `OpenFileDialog`, `SaveFileDialog`, `BrowseFolderDialog`, `Set/GetClipboardText` | Win32 네이티브 다이얼로그(`runtime.LockOSThread` 적용), 탐색기 드롭 이벤트, 유니코드 클립보드 제어 | `WorkstationApp` 전역 액션 및 훅 |
| `pkg/exporter/report.go:42` | `ToNotionMarkdownReport(in ForensicReportInput) string` | 백틱·파이프·개행 이스케이프(`sanitizeMDCell`)가 적용된 노션용 마크다운 포렌식 리포트 생성 | `ui.generateAndCopyForensicReport`, `cli.renderMarkdownReport` |
| `ui/app_window.go:388, 3238` | `Layout(gtx, w)` / `RunWindowLoop(w, selfTest)` | 최상위 Gio 이벤트 루프, Win32 HWND 핸들 확보(드래그앤드롭·아이콘 바인딩), 상단 탭 데크·좌/중앙/우/하단 독·스플리터·5종 모달 합성 렌더링 | `main.main` → 모든 `ui` 하위 레이아웃 메서드 |
| `ui/app_window.go:1648` | `handleGlobalActions(gtx, w)` | 모든 툴바 버튼, 드로어 액션, 텍스트 에디터 포커스 감지(`editorFocused`), 모달 열림 중 키 차단, 글로벌 단축키(`Ctrl+N/O/S/W/F/Z/Y/C/V/A/R`, `Esc`, `Tab`, `Insert`, 방향키) 처리 | `WorkstationApp.Layout` |
| `ui/hex_canvas.go:268, 644` | `HexCanvas.Layout` / `processEvents` | 가시 행(`TopRow .. TopRow+visRows`)만 읽어 주소·Hex·ASCII·선택·하이라이트·Diff·캐시 미니맵을 렌더링하고 마우스 드래그(`dragSelect`/`dragScroll`)·우클릭 메뉴 처리 | `layoutCenterHexArea` |
| `ui/panels.go:274` | `PanelsState.SyncWithNotify(hc, onUpdate)` | 커서 변경 시 동기 인스펙터·디스어셈블 갱신, 버퍼 변경 시 `<=256KB` 동기 / `>256KB` 비동기 고루틴으로 시그니처·템플릿·엔트로피·문자열·해시 갱신 | `WorkstationApp.Layout`, `PanelsState.Sync` |
| `ui/panels.go:500, 714, 939` | `LayoutLeftDock`, `LayoutRightDock`, `LayoutBottomDock` | 좌측(구조체 트리·북마크), 우측(21행 Data Inspector·라이브 패치), 하단(12탭 포렌식 콘솔) 렌더링 | `WorkstationApp.Layout` → `layoutHashesTab`..`layoutIOCTab` |

---

## 6. 핵심 시나리오별 End-to-End 호출 체인

1. **파일 열기 → 대용량 편집 → 원자적 저장**:
   - `openFileAction` (별도 고루틴 + `platform.OpenFileDialog`) → `buffer.FromFile(path)` (`>=8MB` 시 `openMmapReadOnly` + `newPieceTable`) → `ws.AddBufferTab(buf)` → `NewHexCanvas(buf)` → 사용자 타이핑 시 `HexCanvas.HandleTextInput` → `buf.WriteByte` / `buf.InsertBytes` (`dirtySpans` 병합 + `undoStack` 푸시 + `Revision++`) → `Ctrl+S` 시 `buf.Save("")` (`writeTempAndSync` → `createSafeBackup` → `mmap.Close` → `os.Rename` → `openMmapReadOnly` 재바인딩).
2. **하단 독 비동기 스캔 (카빙 / PE / IOC 공통 패턴)**:
   - 버튼 클릭(`startCarveScan` / `startPEAnalysis` / `startIOCScan`) → `gen := st.gen.Add(1)` 및 `startRev := buf.GetRevision()` 캡처 → `>256KB` 시 고루틴 기동 → `io.ReaderAt` 스트리밍 스캔 → `st.mu.Lock()` 내부에서 `st.gen.Load() == myGen && buf.GetRevision() == startRev` 검증 후 상태 커밋 → `ps.Hooks.Invalidate()`(`w.Invalidate()`) 호출 → 다음 UI 프레임에서 안전하게 화면 및 미니맵 반영.
3. **노션 마크다운 포렌식 리포트 원클릭 생성 (`Ctrl+R`)**:
   - `generateAndCopyForensicReport(hc)` → `PanelsState` 캐시(시그니처·엔트로피·해시·문자열) 스냅샷 획득 + `checksum.InspectWithOptions` + `EvaluateCustomTemplateChecksums` + 카빙/PE/IOC 스냅샷(미실행 시 `<=16MB` 버퍼는 즉시 `ioc.ScanReader` 자동 수행) → `exporter.ToNotionMarkdownReport` → 클립보드 복사(`SetClipboardText`) 및 `patch.WriteFileAtomic("forensic_report.md")`.

---

## 7. 다른 AI / 개발자가 반드시 지켜야 할 8대 코딩 가드레일 (Invariants)

> **중요**: 향후 이 프로젝트에서 버그를 수정하거나 신규 기능을 추가할 때 아래 8가지 원칙을 어기면 데이터 손실, 메모리 폭발(OOM), 레이스 컨디션, 또는 키보드 먹통이 발생합니다.

1. **`BinaryBuffer.Bytes()` 대용량 호출 금지**:
   - 편집된 8MB 이상 `mmap+PieceTable` 버퍼에서 `buf.Bytes()`를 호출하면 수 GB 전체 파일이 RAM에 단일 슬라이스로 복제됩니다. 모든 분석·검색·해시·카빙·YARA·Diff 코드는 반드시 **`buf`를 `io.ReaderAt`으로 전달**하거나 작은 창만 `buf.GetSlice(off, len)`으로 읽으세요 (`panels_test.go`의 `MaterializeCount() == 0` 테스트가 이를 감시합니다).
2. **모든 파일 쓰기는 반드시 원자적 교체(`patch.WriteFileAtomic`) 사용**:
   - `os.WriteFile`로 기존 파일을 직접 덮어쓰거나 `os.Rename` 전에 원본을 미리 `os.Remove`하지 마세요. 반드시 `patch.WriteFileAtomic` 또는 `buffer.Save`의 임시 파일 `Flush → Sync → Close → Rename` 절차를 사용해야 합니다.
3. **비동기 고루틴에서 UI 상태·`HexCanvas` 직접 변이 금지**:
   - 백그라운드 고루틴은 오직 뮤텍스(`sync.Mutex`)로 보호되는 데이터 구조체에만 결과를 기록하고(`gen` 세대 번호 + `buf.GetRevision()` 일치 확인 필수), `HexCanvas` 필드 변경은 다음 프레임의 UI 스레드에서 수행해야 합니다(`go test -race ./...` 통과 필수).
4. **신규 텍스트 입력창(`widget.Editor`) 추가 시 포커스 가드 등록 필수**:
   - Gio 프레임워크 특성상 입력창에 포커스가 있을 때 전역 Hex 입력/단축키가 가로채지 않도록 `internal/ui/app_window.go`의 `handleGlobalActions` 내 **`editorFocused` 조건식(`L1928` 부근)**에 새 `widget.Editor`의 `Focused` 여부를 반드시 추가하세요.
5. **신규 모달(Modal) 추가 시 2곳 동시 등록 필수**:
   - `app_window.go`의 `handleGlobalActions` 내 (1) `key.NameEscape` 닫기 분기(`L1954` 부근)와 (2) 모달 열림 중 배경 키 차단 조건식(`L1990` 부근: `if ws.SystemModal.Visible || ws.ChecksumModal.Visible || ...`) 두 곳에 모두 추가하고, `WorkstationApp.Layout` 최상단 `layout.Stacked` 레이어에 모달 렌더링을 배치하세요.
6. **하단 독(Bottom Dock) 탭 추가 시 배열 크기 동기화**:
   - `internal/ui/panels.go`의 `PanelsState.bottomTabBtns [N]widget.Clickable` 배열 크기와 `bottomDockTabTitles = [N]string{...}` 배열 크기, 그리고 `LayoutBottomDock`의 `switch ps.ActiveBottomTab` 분기를 동시에 일치시켜야 합니다.
7. **외부 무거운 서드파티 패키지 도입 지양 & Pure Go 유지**:
   - CGO 의존 패키지(`capstone`, `libyara`, `sqlite3` C 바인딩 등)를 추가하면 단일 실행 파일 포터블 배포와 크로스/샌드박스 빌드가 깨집니다. 표준 라이브러리 + `gioui.org` + `golang.org/x/sys` 조합을 유지하세요.
8. **정수 오버플로 및 악성 입력(Zip-Bomb / 무한 루프) 방어**:
   - 바이너리 헤더에서 읽은 오프셋·길이(`uint32`/`uint64`)를 더하거나 슬라이스를 할당하기 전 반드시 `length > size - offset` 형태로 뺄셈 비교 검증을 수행하고, 압축 해제 시 `io.LimitReader`와 압축비 상한을 강제하세요. 신규 파서는 `*_fuzz_test.go` 퍼즈 타깃과 `.github/workflows/ci.yml` 매트릭스에 함께 등록하세요.

---

## 8. 공식 확장 지점 및 차기 고도화(`v3.7+`) 즉시 구현 설계서

다른 AI 에이전트에게 아래 항목 중 하나를 지시하면, 명시된 파일과 훅만 수정하여 안전하게 기능을 완성할 수 있습니다.

### 8.1 소규모 포맷 확장 레시피 (Quick Extension Recipes)
- **새 내장 구조체 파서 추가**: `internal/templates/templates.go`의 `ParseBuffer(data []byte)` `switch`문에 매직 바이트 조건을 추가하고 `[]Field` 슬라이스를 반환하는 `parse<Format>(data)` 함수를 작성합니다. 매직 시그니처 라벨은 `internal/analyzer/analyzer.go`의 `DetectFileSignature`에 함께 추가합니다.
- **새 구조 인식 Diff 포맷 어댑터 추가**: `internal/diff/` 아래 새 파일을 만들고 `FormatAdapter` 인터페이스(`FormatName()`, `Match(head []byte) bool`, `Extract(r io.ReaderAt, size int64) ([]StructNode, bool, []string, error)`)를 구현한 뒤 `func init() { RegisterAdapter(myAdapter{}) }`로 등록하면 기존 코드 수정 없이 하단 독 구조 비교 탭에 자동 반영됩니다.
- **새 체크섬 알고리즘 추가**: `internal/checksum/checksum.go`에서 `Algorithm` 인터페이스를 구현하고 `LookupAlgorithm(name string)` `switch`문에 별칭을 등록하면 JSON 템플릿과 `.hexpat` 스크립트의 `checksum(...)` 문법에서 즉시 사용할 수 있습니다.
- **새 파일 카빙 포맷 추가**: `internal/carve/carve.go`의 `findCandidatesStreaming`에 헤더 바이트 분기를 추가하고, `evaluateCandidate` 및 `determine<Format>Length` 함수를 추가한 뒤 확정 길이 컨테이너라면 `scanStream`의 `skipUntil` 조건에 포맷명을 포함합니다.

### 8.2 차기 핵심 피처 구현 명세 (`v3.7+` Backlog for AI Agents)

1. **[P1] 인라인 어셈블러 패치 & `CALL`/`JMP`/문자열 상호 참조(XREF) 탐색기**
   - **신규 패키지**: `internal/asm` (x86-64/ARM64/RISC-V 핵심 명령어 `nop`, `ret`, `jmp rel`, `je/jne rel`, `mov reg, imm`, `xor reg, reg` 인코더) 및 `internal/xref` (`io.ReaderAt` 스트리밍으로 상대 분기 `E8/E9/0F 8x`, RIP-relative `LEA/MOV` 타깃 오프셋 역인덱싱).
   - **연동 위치**: `internal/ui/panels.go`의 `layoutDisasmTab`에 인라인 어셈블 입력창(`asmPatchEd` — `editorFocused` 등록 필수!) 및 선택 오프셋/문자열을 참조하는 코드 위치 목록 드롭다운 추가, 패치 시 `hc.Buf.WriteBytes` 호출(명령어 길이가 다를 경우 남는 바이트 자동 NOP 패딩 옵션 제공).

2. **[P1] 좌측 독 구조체 트리 필드 인라인 값 직접 편집**
   - **연동 위치**: `internal/templates/templates.go`의 `Field` 구조체에 `RawType string`, `BigEndian bool`, `Editable bool` 메타데이터 필드를 추가합니다.
   - **동작**: `internal/ui/panels.go`의 `LayoutLeftDock`에서 사용자가 리프 `Field`를 더블클릭/선택 후 값을 수정하면 `inspector.EncodeValue(field.RawType, newText, !field.BigEndian)`을 재사용해 바이트로 변환하고 `hc.Buf.WriteBytes(field.Offset, encoded, "Struct Field Edit")`로 단일 Undo 패치 후 `ps.Sync(hc)`를 호출합니다.

3. **[P1] 커스텀 CRC 파라미터 및 비순환 다중 의존 체크섬 순차 복구**
   - **연동 위치**: `internal/checksum/checksum.go`에 범용 테이블 생성기 `NewCustomCRC(width int, poly, initVal, xorOut uint64, refIn, refOut bool)`를 추가하고, `EvaluateTemplateSpecs` 및 `ApplyRepairs`에서 한 체크섬 범위가 다른 체크섬 필드를 포함하는 비순환(DAG) 관계일 때 위상 정렬(Topological Sort: 내부 체크섬 먼저 계산·패치 버퍼 반영 → 외부 체크섬 재계산) 후 `WriteBatch`로 한 번에 복구하도록 확장합니다.

4. **[P2] 포렌식 분석 세션 프로젝트 파일 (`.agyproj`) 저장·복원**
   - **신규 패키지**: `internal/project` (`ProjectFile` JSON 스키마: 대상 파일 경로 및 SHA-256 검증값, 북마크 배열, 오프셋 주석, 로드된 커스텀 템플릿 텍스트, YARA 룰 텍스트, 분할 비교 탭 인덱스, 뷰포트 오프셋).
   - **연동 위치**: `internal/ui/app_window.go` 상단 툴바 또는 단축키(`Ctrl+Shift+S` / `Ctrl+Shift+O`)에 연결하고 저장 시 `patch.WriteFileAtomic`을 사용합니다.

5. **[P2] CLI `--format sarif` 정적 분석 표준 포맷 출력**
   - **연동 위치**: `internal/cli/cli.go`의 `Run` 포맷 분기에 `"sarif"`(SARIF v2.1.0 JSON 스키마)를 추가하여 `PEAnalysis.Findings`(MITRE ATT&CK Rule ID), `YARAMatches`, `Checksums(MISMATCH)` 결과를 GitHub Code Scanning 및 SIEM/SOAR 도구에 바로 업로드할 수 있도록 직렬화합니다.
