# AGY-HEX (`HeX_Editor_agy` v4.2.0 — Go Native Forensics & Reverse-Engineering Workstation)

**Precision Binary Inspection, Digital Forensics, Disassembly & Patching Workstation (Written in Go)**

`HeX_Editor_agy`는 **Go 언어(Golang)**와 순수 Go GPU 가속 데스크톱 엔진(`gioui.org`), 그리고 Win32 네이티브 시스템 콜(`kernel32.dll` / `comdlg32.dll` / `user32.dll`, **No-CGO**)로 제작된 디지털 포렌식 및 바이너리 분석·패치 워크스테이션입니다.

---

## 1. 주요 기능 (v4.2.0 기준)

1. **대용량 파일 Win32 `mmap` + Piece Table 제로카피 편집 & 안전한 원자적 저장**:
   - 8MB 이상 파일은 Win32 `CreateFileMapping`/`MapViewOfFile`과 **Piece Table(조각 테이블)**로 열어 원본 복사 없이 편집·Undo/Redo합니다.
   - 병합 구간(`dirtySpan`) 기반 초경량 수정 오프셋 추적과 삽입/삭제 시 북마크 자동 시프트·복원을 지원합니다.
   - 바이너리 저장은 물론 설정(`user_settings.json`), 최근 파일(`recent_files.json`), 포렌식 리포트(`forensic_report.md`) 모두 임시 파일 `Flush`·`Sync`·`Close` 후 원자적 교체(Atomic Rename)로 기록합니다.
2. **가상 스크롤 Hex/다중 인코딩 듀얼 뷰포트 + 플로팅 호버 툴팁 + 스마트 드래그 앤 드롭 + 재동기화(Resync) Split Diff**:
   - 행 단위 부분 읽기 렌더링, **`ASCII`/`UTF-8`/`UTF-16LE`/`EBCDIC(CP037)`/`LATIN-1`** 우측 텍스트 열 순환 전환, 마우스 위치 자동 반전 **플로팅 호버 인스펙션 툴팁**(오프셋·`u16`/`u32` 미리보기·북마크·최심부 구조체 필드), 스마트 파일 드래그 앤 드롭(`.agyproj`/`.hexpat`/`.yar`/바이너리), 256행 제한 없는 `VirtualClickPool` 가상 리스트, 4개 카테고리 그룹화 하단 콘솔, **슬라이딩 앵커 재동기화(Resync) Binary Diff**(`INSERTED`/`DELETED`/`MODIFIED`·`F7`/`Shift+F7` 점프·단일 Undo 좌↔우 병합)를 지원합니다.
3. **상용 수준 Data Inspector, `.hexpat` 실전 호환(`@ offset`·`union`·`using`·`struct`·`enum`·`bitfield`) & 구조체 인라인 편집 (`internal/inspector`, `internal/analyzer`, `internal/templates`)**:
   - 26종 자료형(`float16`, `bfloat16`, `ULEB128/SLEB128`, `IPv6`, `OLE Date`, `Mac HFS+ Time`, `Bit Flags b7..b0`, `FILETIME`, `Unix64`, `MS-DOS`, `IPv4`, `GUID`) 양방향 디코딩·패치 및 **Undo/Redo 편집 이력 타임라인 롤백**과 **북마크 주석 편집·CSV/JSON 입출력**을 지원합니다.
   - PCAP/PCAPNG, LNK, Prefetch, Mach-O, PE Authenticode, ELF `.dynamic`/`.got`/`.plt`, SQLite 3, EVTX, Registry(`regf`), MBR/GPT 내장 파서와 `#pragma endian`·`@ offset`·`union`·`using`/`typedef`·`$`/`sizeof($)`·비트 연산을 지원하는 `.hexpat` 스크립트 엔진, 좌측 독 필드 직접 수정(+ DAG 중첩 체크섬 자동 복구)을 제공합니다.
4. **5대 아키텍처 실전 디스어셈블러·인라인 패처, C++·Rust 디맹글러 & XREF 엔진 (`internal/disasm`, `internal/demangle`, `internal/xref`)**:
   - `x86-64`(`fs:`/`gs:`/`lock`/`movsxd`/8비트 연산/SSE FP/AVX2/AES-NI), `x86-32`, `ARM64 (AArch64 FP/NEON)`, `RISC-V`, `MIPS32` 디코딩, 분기 반전(`JE↔JNE` 등)·강제 점프·인라인 어셈블리 패치, 분기 라벨(`loc_XXXX`) 및 오퍼랜드 신택스 하이라이팅을 제공합니다.
   - Itanium ABI 치환 테이블·MSVC 구체 시그니처·Rust Legacy/v0을 지원하는 순수 Go 디맹글러가 통합된 **심볼·XREF** 탐색 탭과 **바이트 시각화 스튜디오(Raw Pixel + 2D Digram)** 및 포터블 세션 프로젝트(`.agyproj`)를 지원합니다.
5. **스트리밍 침해지표(IOC) 추출기, 임베디드 파일 카빙 & PE ATT&CK 정적 분석 (`internal/ioc`, `internal/carve`, `internal/peanalysis`)**:
   - **IOC 추출 탭**: 대용량 바이너리 전체(ASCII·UTF-16LE·UTF-16BE)에서 **URL, IPv4(공인/사설/루프백 분류), 이메일, 도메인, Windows 레지스트리 키, 파일/UNC 경로, PDB 심볼 경로, PEM/SSH/AWS 키 아티팩트**를 정확한 오프셋과 함께 추출합니다.
   - **파일 카빙 탭**: `ZIP/GZIP/ZLIB/PNG/JPEG/GIF/PDF/SQLite3/EVTX/ELF/PE/BMP/SquashFS/7z/RAR/XZ/LZMA` 스트리밍 카빙, 최대 깊이 4 재귀 컨테이너 추출, 고엔트로피 의심 구간 탐지를 지원합니다.
   - **PE 정적 분석 탭**: Import/Delay-Load/Export, Rich Header 복호화, 패커/섹션 엔트로피/RWX/타임스탬프 휴리스틱 및 MITRE ATT&CK 기법 매핑(외부 JSON 규칙 + 내장 폴백 규칙)을 제공합니다.
6. **스트리밍 YARA (`pe` 모듈), 수치·UTF-16·정규식 검색(`F3`), 다단계 복호화 파이프라인 (`internal/yara`, `internal/search`, `internal/patch`, `internal/crypto`)**:
   - `import "pe"`, hex alternation, `xor(range)`, `at`/`in` 조건을 지원하는 스트리밍 YARA 스캐너와 `int/uint/float` LE/BE·`UTF-16LE/BE`·정규식 스트리밍 검색(`F3`/`Shift+F3` 연속 탐색 + 캔버스 동시 하이라이트)을 탑재했습니다.
   - 최대 8단계 직렬 **복호화/인코딩 파이프라인**(`Base64 → Zlib → XOR → AES` 등), 스트리밍 `.ips`/`.bps`/`.bsdiff`/C99/Python 패치 내보내기, Rocksoft 커스텀 CRC/CRC-64/SHA-256 및 DAG 중첩 체크섬 자동 복구를 지원합니다.
7. **CLI 헤드리스 배치 포렌식 분석 모드 (`--cli`, SARIF 2.1.0, `--template`, `--diff`, `internal/cli`)**:
   - GUI 창 없이 커맨드라인에서 JSON, 노션 마크다운, **OASIS SARIF 2.1.0**, 커스텀 템플릿 검증, 스트리밍 바이너리/구조 Diff 및 디렉터리 재귀(`--recursive`) 스캔을 수행할 수 있습니다.
   - 사용 예:
     ```powershell
     HeX_Editor_agy.exe --cli --format sarif sample.exe
     HeX_Editor_agy.exe --cli --format md --yara configs/sample_rules.yar --carve-dir ./carved_out --out report.md firmware.bin
     HeX_Editor_agy.exe --cli --diff --format md old.bin new.bin
     ```

---

## 2. 위험 기능 한계 및 주의사항

- **실행 중인 프로세스 RAM 패치 (`[RAM에 쓰기]`)**:
  - 명시적으로 연 RAM 스냅샷 탭에서만 사용할 수 있으며, 기록 전 PID·주소·수정 바이트 수와 함께 되돌릴 수 없다는 확인 모달을 표시합니다.
  - 수정된 오프셋만 기록하며, 최초 읽기 이후 대상 프로세스 메모리가 변경된 것이 감지되면 쓰기를 자동 취소합니다.
  - **한계**: 삽입/삭제로 길이가 달라진 스냅샷은 직접 기록할 수 없으며, 쓰기 도중 대상 프로세스 상태 변화나 보호 속성으로 인해 대상 프로세스가 비정상 종료될 수 있습니다. 보호된 시스템 프로세스는 관리자 권한이 필요합니다.
- **원시 디스크 섹터 읽기 (`물리·논리 디스크 섹터`)**:
  - **읽기 전용(`GENERIC_READ`)**으로만 동작하며 디스크 쓰기 기능은 제공하지 않습니다.
  - 장착된 물리 디스크(`PhysicalDrive0..15`)와 논리 볼륨의 실제 논리 섹터 크기(512B/4096B 등)를 자동 조회하고 상태바 LBA 계산 및 오버플로 방어(1회 최대 16MB)에 반영합니다.
  - **한계**: Windows 보안 정책상 물리 디스크(`\\.\PhysicalDrive*`) 및 시스템 볼륨(`\\.\C:`) 원시 섹터 읽기는 관리자 권한 실행이 필요합니다.
- **디스어셈블 기반 NOP 패치**:
  - **한계**: 내장 디스어셈블러는 경량 자체 디코더이므로 모든 x86/ARM/RISC-V/MIPS 확장 명령어 셋을 100% 커버하지 않습니다. 미확인 바이트는 `DATA`로 표시해 NOP 패치를 차단하지만, 실제 바이너리 패치 전 Hex 바이트와 명령어 길이를 반드시 직접 확인하세요.

---

## 3. 프로젝트 구조 & 설정

- 사용자 설정은 `configs/user_settings.json`에 원자적으로 자동 저장되며, 최근 파일 기록은 `configs/recent_files.json`에 저장됩니다.
- 예제 템플릿 및 규칙: `configs/sample_template.json`, `configs/sample_script.hexpat`, `configs/sample_rules.yar`, `configs/pe_capabilities.json` (외부 파일 부재 시 내장 규칙 자동 폴백)
- 전체 폴더·파일·함수 위치·연관 관계 및 AI 핸드오프 문서: [`ARCHITECTURE_GUIDE.md`](./ARCHITECTURE_GUIDE.md)
- 상세 마일스톤 및 계획: [`ROADMAP.md`](./ROADMAP.md), [`CHANGELOG.md`](./CHANGELOG.md)

---

## 4. 주요 단축키

| 단축키 | 동작 |
| :--- | :--- |
| `Tab` | Hex 뷰포트 ↔ ASCII 뷰포트 전환 |
| `Insert` | `OVERWRITE` ↔ `INSERT` 모드 전환 |
| `Ctrl + N` / `Ctrl + O` / `Ctrl + S` / `Ctrl + W` | 새 탭 / 파일 열기 / 저장 / 현재 탭 닫기 |
| `Ctrl + Z` / `Ctrl + Y` | 실행 취소 (Undo) / 다시 실행 (Redo) |
| `Ctrl + C` / `Ctrl + V` | 선택 영역 Hex 복사 / 클립보드 붙여넣기 |
| `Ctrl + F` / `Ctrl + R` | 패턴 검색 탭 열기 / 노션 포렌식 리포트 복사 및 저장 |
| `Ctrl + A` / `Esc` | 전체 선택 / 모달·메뉴·드로어 닫기 |
