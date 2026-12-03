# AGY-HEX (`HeX_Editor_agy` v3.6.0 — Go Native Forensics & Reverse-Engineering Workstation)

**Precision Binary Inspection, Digital Forensics, Disassembly & Patching Workstation (Written in Go)**

`HeX_Editor_agy`는 **Go 언어(Golang)**와 순수 Go GPU 가속 데스크톱 엔진(`gioui.org`), 그리고 Win32 네이티브 시스템 콜(`kernel32.dll` / `comdlg32.dll` / `user32.dll`, **No-CGO**)로 제작된 디지털 포렌식 및 바이너리 분석·패치 워크스테이션입니다.

---

## 1. 주요 기능 (v3.6.0 기준)

1. **대용량 파일 Win32 `mmap` + Piece Table 제로카피 편집 & 안전한 원자적 저장**:
   - 8MB 이상 파일은 Win32 `CreateFileMapping`/`MapViewOfFile`과 **Piece Table(조각 테이블)**로 열어 원본 복사 없이 편집·Undo/Redo합니다.
   - 병합 구간(`dirtySpan`) 기반 초경량 수정 오프셋 추적과 삽입/삭제 시 북마크 자동 시프트·복원을 지원합니다.
   - 바이너리 저장은 물론 설정(`user_settings.json`), 최근 파일(`recent_files.json`), 포렌식 리포트(`forensic_report.md`) 모두 임시 파일 `Flush`·`Sync`·`Close` 후 원자적 교체(Atomic Rename)로 기록합니다.
2. **가상 스크롤 Hex/ASCII 듀얼 뷰포트 + 캐시 미니맵 + 히트맵 + 좌우 Split Diff**:
   - 행 단위 부분 읽기 렌더링, Revision 캐싱 기반 18px 바이너리 구조·고엔트로피 미니맵, 바이트 히트맵, 우클릭 컨텍스트 메뉴, 탭 이동·닫기 추적 좌우 분할 비교를 지원합니다.
3. **포렌식 전용 Data Inspector, 35+ 매직 시그니처 & 디스크/아티팩트 구조체 파서 (`internal/inspector`, `internal/analyzer`, `internal/templates`)**:
   - 기본 정수/부동소수점/UTF-8/16 외에 **`Windows FILETIME (UTC)`**, **`Unix Time 64-bit (초/밀리초)`**, **`MS-DOS Date/Time`**, **`IPv4 Address`**, **`GUID / UUID (16B Mixed-Endian)`** 양방향 디코딩·편집을 지원합니다.
   - EVTX, Registry Hive(`regf`), Prefetch(`SCCA`/`MAM`), LNK, OLE2, PCAP/PCAPNG, E01/VHDX/VMDK/QCOW2, BitLocker/LUKS, MBR/GPT 등 35종 이상의 포렌식 시그니처 탐지와 **SQLite 3, Windows EVTX, Registry Hive(`regf`), MBR 파티션 테이블, GPT 헤더** 내장 자동 파서 및 `.json`/`.hexpat` 동적 스크립트를 제공합니다.
4. **5대 아키텍처 실시간 디스어셈블러 & 방어적 NOP 패치 (`internal/disasm`)**:
   - `x86-64`(AVX/AVX2 VEX, SIB `disp32` 완전 지원), `x86-32`, `ARM64 (AArch64)`, `RISC-V (RV32I/RV64I/M)`, `MIPS32` 디코딩 및 아키텍처별 NOP 패치를 제공합니다.
   - 미확인 예약 명령어 및 후미 바이트는 `DATA`(`db`/`.word`)로 엄격히 분류해 오탐 NOP 패치를 자동 차단합니다.
5. **스트리밍 침해지표(IOC) 추출기, 임베디드 파일 카빙 & PE ATT&CK 정적 분석 (`internal/ioc`, `internal/carve`, `internal/peanalysis`)**:
   - **IOC 추출 탭**: 대용량 바이너리 전체(ASCII·UTF-16LE·UTF-16BE)에서 **URL, IPv4(공인/사설/루프백 분류), 이메일, 도메인, Windows 레지스트리 키, 파일/UNC 경로, PDB 심볼 경로, PEM/SSH/AWS 키 아티팩트**를 정확한 오프셋과 함께 추출합니다.
   - **파일 카빙 탭**: `ZIP/GZIP/ZLIB/PNG/JPEG/GIF/PDF/SQLite3/EVTX/ELF/PE/BMP/SquashFS/7z/RAR/XZ/LZMA` 스트리밍 카빙, 최대 깊이 4 재귀 컨테이너 추출, 고엔트로피 의심 구간 탐지를 지원합니다.
   - **PE 정적 분석 탭**: Import/Delay-Load/Export, Rich Header 복호화, 패커/섹션 엔트로피/RWX/타임스탬프 휴리스틱 및 MITRE ATT&CK 기법 매핑(외부 JSON 규칙 + 내장 폴백 규칙)을 제공합니다.
6. **스트리밍 YARA 스캐너, 전체 파일 문자열 추출기, 패치 내보내기 & 복호화 파이프라인 (`internal/yara`, `internal/search`, `internal/patch`, `internal/crypto`)**:
   - `io.ReaderAt` 슬라이딩 윈도우 기반 **대용량 스트리밍 YARA 스캐너**(`wide fullword`, 1바이트 `xor` 수정자, `uint8/16/32`, `uint16be/32be` 오프셋 함수 지원) 및 4MB 제한 없는 전체 파일 스트리밍 문자열 추출기(ASCII/UTF-16LE/UTF-16BE)를 탑재했습니다.
   - `.ips`/`.bps`/`.bsdiff`/C99/Python 패치 내보내기·적용, `AES-CBC/CTR/ECB/GCM`/`RC4`/`ChaCha20`/압축/1바이트 XOR 브루트포스, PNG/PE/ZIP/ZIP64/템플릿 체크섬 자동 복구 및 구조 인식 Diff를 지원합니다.
7. **CLI 헤드리스 배치 포렌식 분석 모드 (`--cli`, `internal/cli`)**:
   - GUI 창 없이 커맨드라인에서 시그니처·8종 해시·엔트로피·체크섬·IOC·카빙·PE ATT&CK·YARA 결과를 JSON 또는 노션 호환 마크다운으로 즉시 추출하여 DFIR 자동화 스크립트 및 CI 파이프라인과 연동할 수 있습니다.
   - 사용 예:
     ```powershell
     HeX_Editor_agy.exe --cli --format json sample.exe
     HeX_Editor_agy.exe --cli --format md --yara configs/sample_rules.yar --carve-dir ./carved_out --out report.md firmware.bin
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
