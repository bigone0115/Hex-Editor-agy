# AGY-HEX (`HeX_Editor_agy`) 프로젝트 로드맵 (ROADMAP)

본 문서는 Go 네이티브 바이너리 분석 및 패치 워크스테이션 **AGY-HEX (`HeX_Editor_agy`)**의 완료된 마일스톤과 향후 고도화 로드맵을 정리한 개발 계획서입니다.

---

## 1. 완료된 마일스톤 (Completed)

### ✅ v1.0 — 코어 Hex 에디터 & 포렌식 엔진 구축
- 순수 Go GPU 가속(`gioui.org`) 가상 스크롤 Hex/ASCII 듀얼 뷰포트 구현
- 트랜잭션 바이너리 버퍼 (`internal/buffer`): 덮어쓰기/삽입/삭제, Undo/Redo, Dirty 오프셋 추적, 북마크
- 실시간 Data Inspector (`internal/inspector`): `int8~64`, `uint8~64`, `float32/64`, UTF-8/16, Unix Time, RGBA 양방향 디코딩·패치 (LE/BE)
- 자동 구조체 템플릿 파서 (`internal/templates`): AGY Firmware, PE/MZ, ELF, PNG, ZIP, BMP
- 포렌식 분석기 (`internal/analyzer`, `internal/search`, `internal/diff`): 시그니처 탐지, 섀넌 엔트로피 & 256-Bin 히스토그램, 8종 해시/체크섬, 와일드카드 Hex 검색, 문자열 추출, 바이너리 Diff
- 다국어 코드 익스포터 (`pkg/exporter`): Go, C/C++, Rust, Python, Base64, Canonical Hex Dump

### ✅ v2.0 — 리버스 엔지니어링 워크스테이션 확장
- x86-64 실시간 디스어셈블러 (`internal/disasm`) 및 원클릭 `NOP (0x90)` 패치
- 전체 파일 바이너리 구조 미니맵 거터 & 바이트 크기 히트맵 오버레이
- 패턴 검색 & 일괄 치환 콘솔 (`Search/Patch`)
- 노션(Notion) 호환 마크다운 포렌식 리포트 자동 생성기 (`Ctrl+R`)
- Win32 클립보드 양방향 연동 (`Ctrl+C` / `Ctrl+V`) 및 PE 실행 파일 아이콘 임베딩(`.syso`)

### ✅ v2.1 — 안정성(응답 없음 해결), 상용 UI/UX 개편 & 설정 스튜디오
- **Win32 스레드 교착 상태(응답 없음) 완전 해결**: 비동기 `PostMessageW`, 창 스레드(`w.Run`) 실행, 독립 OS 스레드 파일 다이얼로그
- **상용 IDE 스타일 UI 전면 재작성**: 최상단 통합 탭 데크(드래그 재배치), Windows 탐색기 파일 드래그 앤 드롭(`WM_DROPFILES`), 중앙 시작 화면(최근 파일 최대 4개), 2단 환경 설정 스튜디오(5종 프리셋 + 6대 색상 커스텀)
- **엔진 품질 보강**: Windows 마우스 휠 정규화, 미니맵 히트 영역 보정, 대용량 샘플링 최적화, Undo 상한(500건), `Ctrl+W`/`Ctrl+F`/`Esc` 단축키

### ✅ v2.2 — 대용량 `mmap` + Piece Table & 상용 워크플로우 완성
- **Win32 `mmap` + Piece Table 초대용량 제로카피 편집 엔진** (`internal/buffer/mmap_windows.go`, `piece_table.go`):
  - 8MB 이상 파일을 Win32 `CreateFileMapping`/`MapViewOfFile`로 즉시 제로카피 매핑
  - **Piece Table(조각 테이블)**로 원본 복사 없이 수 GB 파일의 덮어쓰기·삽입·삭제·Undo/Redo 지원
  - 저장 시 1MB 스트리밍 버퍼로 임시 파일에 순차 기록 후 원자적 교체(Atomic Rename) 및 재매핑 (`[MMAP+PT]` 상태 배지)
  - `HexCanvas` 행 단위 부분 읽기로 초대용량 편집 중에도 최소 RAM 사용
- **비동기 백그라운드 포렌식 워커**: 256KB 초과 파일의 해시·엔트로피·문자열 추출·구조체 파싱을 백그라운드 고루틴에서 비동기 처리 (`[분석 중...]` 표시)
- **패널 크기 드래그 조절 및 접기/펼치기**: 좌측·우측·하단 독 분할바 드래그 리사이징 및 `[좌측]/[하단]/[우측]` 토글 (`configs/user_settings.json` 자동 저장)
- **미저장 변경사항 닫기 확인 모달**: 수정된 탭 닫기(`x`, `Ctrl+W`, `모두 닫기`) 시 `[저장 후 닫기 / 저장 안 함 / 취소]` 확인
- **Hex 캔버스 우클릭 플로팅 컨텍스트 메뉴**: `Hex 복사`, `붙여넣기`, `0x00 채우기`, `0x90 (NOP) 패치`, `북마크 추가`, `코드 변환 열기`

### ✅ v2.5 — 5대 아키텍처 디스어셈블러, 동적 템플릿 스크립트 & 좌우 분할 비교
- **5대 아키텍처 멀티 디스어셈블러** (`internal/disasm/disasm.go`, `arch_ext.go`):
  - **x86-64 / x86-32**: VEX 2/3바이트 **AVX/AVX2**(`vmovdqu`, `vpxor`, `vaddps`, `vzeroupper` 등), 전체 SIB, `movzx`/`movsx`, `cmovcc`, `setcc`, `endbr64`, `rep`, `bswap`, `bsf`/`bsr`, `cmpxchg`, `xadd`, `rdmsr`/`wrmsr`
  - **ARM64 (AArch64)**: `adr`/`adrp`, `mov`/`and`/`orr`/`eor`, `mul`/`sdiv`/`udiv`, `cbz`/`cbnz`, `tbz`/`tbnz`, `ldp`/`stp`, `ldr`/`str`, `svc`/`brk`
  - **RISC-V (RV32I/RV64I/M)** & **MIPS32** 32-bit 디코더 및 5대 아키텍처별 정확한 NOP 패치 지원
- **동적 바이너리 템플릿 스크립트 엔진** (`internal/templates/script_engine.go`, `configs/sample_script.hexpat`, `configs/sample_template.json`):
  - 내장 PE Optional/Section Headers 및 PNG 전체 청크 파서 확장
  - JSON 정적 템플릿과 더불어 `if`/`else`, `for`, `while`, `repeat`, 변수·산술식, `seek`/`skip`, 동적 길이(`bytes[chunk_len]`, `char[n]`)를 지원하는 `.hexpat`/`.bt` 스타일 스크립트 인터프리터 탑재
- **좌우 동기화 분할 비교 (Side-by-Side Split Diff)**: 두 탭을 좌우로 나란히 배치해 스크롤을 동기화하고 차이 바이트를 자동 하이라이트

### ✅ v3.0 — Win32 로우레벨 OS 인스펙터 & 안정성·데이터 보호 강화
- **안전한 원자적 파일 저장 및 백업**: 소형/Piece Table 버퍼 모두 임시 파일 기록·`Flush`·`Sync`·`Close` 후 원자적 교체, `.bak` 생성 실패 시 오류 반환 및 원본 보존
- **대용량 전체 메모리 복사 제거 및 동시성 보호**: `BinaryBuffer` `sync.RWMutex` + 스트리밍 해시·엔트로피·검색·인스펙터 64B 부분 읽기 + 백그라운드 분석 Revision 일치 검증
- **실행 중인 프로세스 메모리(RAM) 안전 뷰어 및 패처** (`internal/platform/sys_windows.go`, `internal/ui/system_modal.go`):
  - `CreateToolhelp32Snapshot` 프로세스 열거 및 `VirtualQueryEx` 커밋 영역 탐색
  - `ReadProcessMemory` 스냅샷 덤프 및 수정된 오프셋만 기록하는 확인 모달 + 최초 읽기 대비 변경 충돌 감지 + 부분 기록 검증
- **물리·논리 디스크 원시 섹터 리더 (읽기 전용)**:
  - `IOCTL_DISK_GET_DRIVE_GEOMETRY` 기반 논리 섹터 크기 자동 조회, LBA/섹터 수 엄격 검증 및 64비트 오버플로 방어

### ✅ v3.1 — 바이너리 패치 내보내기/적용, YARA 룰 스캐너 & 복호화/인코딩 파이프라인
- **바이너리 패치 파일 내보내기/적용 (`internal/patch`)**:
  - `.ips`(RLE/트렁케이션), `.bps`(Source/Target/Patch CRC32 검증), `.bsdiff`(`BSDIFF40` 읽기 + `BSDIFFZ1` 생성/적용), 독립 실행형 C99/Python 3 패처 스크립트 원자적 내보내기 및 새 탭 안전 적용
- **YARA 룰 스캐너 내장 (`internal/yara`, `configs/sample_rules.yar`)**:
  - 순수 Go(No-CGO) 경량 YARA 파서·스캐너(텍스트 `nocase`/`wide`/`ascii`/`fullword`, Hex 와일드카드·점프, 정규식, 조건식 평가) 및 탐지 오프셋 즉시 점프
- **내장 복호화/인코딩 파이프라인 & XOR 브루트포스 (`internal/crypto`)**:
  - `AES-CBC/CTR/ECB/GCM`, `RC4`, `ChaCha20`, `Zlib`/`Gzip`/`Deflate`(32MB 압축 해제 상한), `Base64`, `XOR` 즉시 변환·미리보기·패치/새 탭 열기 및 1바이트 XOR 키 브루트포스 자동 스코어링

### ✅ v3.2 — 체크섬 자동 복구, 구조 인식 Diff & 무제한 자동 확장 입력
- **체크섬 검사 및 선택 복구 (`internal/checksum`, `internal/ui/checksum_modal.go`)**:
  - 스트리밍(`io.ReaderAt`, 64KB 청크) 기반 PNG 청크 CRC-32, PE `OptionalHeader.CheckSum`, ZIP Local Header CRC-32(Store 및 검증 가능한 Deflate 한정) 검사·선택 복구
  - 범용 알고리즘 인터페이스(`CRC-32 IEEE/C`, `Adler-32`, `CRC-16 CCITT/MODBUS`) 및 동적 템플릿 확장 지점(`ChecksumSpec`), `BinaryBuffer.WriteBatch` 단일 Undo 트랜잭션 적용, Notion 마크다운 리포트 연동
- **구조 인식 Diff (`internal/diff/struct_diff.go`, 하단 독 `바이너리 비교` 탭)**:
  - 스트리밍 기반 PE/MZ(섹션명 매칭) 및 PNG(IHDR + 청크 타입·순번 매칭) 구조 Diff, 변경 유형(`추가`/`삭제`/`값 변경`/`크기 변경`/`이동 가능성`) 표시, 클릭 시 좌/우 Hex Canvas 동시 강조, 바이트 Diff 오프셋 구조 경로 역조회, 미지원/손상 포맷 시 원시 Diff 안전 폴백
- **새 파일/일반 버퍼 EOF 자동 확장 입력 (`internal/ui/hex_canvas.go`)**:
  - `OVERWRITE` 모드에서도 `EOF` 도달 시 HEX/ASCII 입력 및 클립보드 붙여넣기로 크기 제한 없이 자동 확장 (RAM 스냅샷·읽기 전용 버퍼는 고정 길이 유지)

### ✅ v3.3 — ZIP 체크섬 2차 고도화 & ZIP·ELF 구조 인식 Diff
- **ZIP/ZIP64 체크섬 검증·복구 고도화 (`internal/checksum/zip_checksum.go`)**:
  - EOCD + ZIP64 EOCD Locator / ZIP64 EOCD + Central Directory + Local File Header + Data Descriptor(Bit 3 서명/무서명, 일반/ZIP64 변형) 일관성 진단 및 단일 Undo 트랜잭션 다중 필드(`LFH`/`CD`/`DD`) 동시 복구
  - 암호화, 분할/멀티디스크 ZIP, 중복 파일명, Zip-Bomb(32MB·100:1 압축비), 손상된 EOCD/CD/LFH 불일치 시 정확한 사유 표기 및 적용 차단
- **구조 인식 Diff 2차 포맷 확장 (`internal/diff/zip_elf_diff.go`)**:
  - `diff.RegisterAdapter` 기반 **ZIP/ZIP64 어댑터**(EOCD, ZIP64 EOCD/Locator, CD, LFH, Data Descriptor, 정규화 경로+발생 순서 매칭) 및 **ELF 32/64-bit LE/BE 어댑터**(ELF Header, Program Header, `.shstrtab` 기반 Section Header 이름 매칭 + 손상 시 인덱스 안전 폴백)

### ✅ v3.4 — ZIP Deflate 안전 제한 설정화, ELF 심볼·Relocation Diff & 동적 템플릿 체크섬 선언
- **ZIP Deflate 해제 안전 제한 설정화 (`WorkstationSettings`, `internal/checksum`)**:
  - 최대 비압축 출력 크기(기본 `32 MiB`, `1~512 MiB`) 및 최대 압축비(기본 `100:1`, `2:1~1000:1`) 설정 스튜디오 노출, 구형 JSON 자동 마이그레이션, 불변 옵션 스냅샷(`InspectWithOptions`) 적용
- **ELF 심볼 테이블·Relocation 구조 Diff (`internal/diff/elf_sym_rel_diff.go`)**:
  - ELF32/ELF64 Little/Big-Endian `SHT_SYMTAB`, `SHT_DYNSYM`, `SHT_REL`, `SHT_RELA` 구조 비교, 이름+발생순서/인덱스 폴백 경로, 테이블당 2048개 상한 적용
- **동적 템플릿 체크섬 선언 문법 (`internal/templates/checksum_decl.go`, `docs/TEMPLATE_CHECKSUMS.md`)**:
  - `.json` `"checksums"` 및 `.hexpat` `checksum(...)` 명시적 선언, 동적 변수/표현식 범위·오버플로·순환 의존·`exclude_self`·`readonly` 검증, 체크섬 복구 모달 및 Notion 리포트 연동

### ✅ v3.4.1 — 코어 엔진 안정성·보안 하드닝 및 회귀 테스트 강화 (Non-UI)
- **버퍼·`mmap` 수명주기 및 저장 상태 무결성 (`internal/buffer`)**:
  - `Save As` 시 기존 `mmap` 핸들 누수 차단 및 재매핑 실패 시 `os.ReadFile` 안전 폴백으로 해제 후 참조(Use-After-Unmap) 방지
  - `savedUndoDepth` 기반 저장 지점 추적으로 저장 후 Undo/Redo 시 `IsDirty()` 상태 정확도 보장
  - `BinaryBuffer`·`pieceTable` 전역 정수 오버플로 방어, `FillRange`/`ApplyBitwise` 단일 락 원자화, `mmap_windows.go` `unsafe.Add` 전환(`go vet` 경고 해소)
- **Win32 클립보드·OS 인스펙터 안전성 (`internal/platform`)**:
  - `SetClipboardText` 실패 경로 `GlobalFree` 누수 차단, `GetClipboardText` `GlobalSize` 기반 동적 크기 읽기(최대 16MB 상한)로 대용량 붙여넣기 잘림·과다 읽기 방지
  - `CaptureWindowPNG` 해상도 상한·파일 오류 전파 및 `VerifyAndPatchProcessMemory` 끝 주소 64비트 오버플로 검사 추가
- **검색·패치·구조 Diff·체크섬·스크립트·YARA·디스어셈블러 방어력 고도화**:
  - `internal/search`: 대소문자 무시 검색을 길이 보존 1:1 ASCII 폴딩으로 교체(비UTF-8 바이너리 오프셋 밀림·패닉 차단) 및 청크 스트리밍 패턴 재파싱 제거
  - `internal/patch`: `WriteFileAtomic` 원본 사전 삭제 제거(완전 원자적 교체 준수), `ApplyBSDiff` zlib 리더 `Close()` 누수·오버플로·무진행 DoS 루프 차단, `ApplyBPS` VLQ/액션 길이 오버플로 방어, 빈 hunk C99 패처 문법 보정
  - `internal/diff`, `internal/checksum`: ELF 거대 `sh_entsize` OOM 할당 원천 차단(고정 24B 스택 버퍼), `RegisterAdapter` 동시성 보호(`sync.RWMutex`), ZIP64 Extra Field 전체 탐색 및 `spansOverlap`/오프셋 오버플로 방어
  - `internal/templates`: 스크립트 0 나눗셈·`MinInt64 / -1` 패닉·거대 배열 길이/`seek`/`skip`/`u*_at` 슬라이스 패닉·미종료 `/*` 주석·표현식 깊은 중첩(64단계) 차단 및 JSON 파싱 중복 제거
  - `internal/yara`: 조건식 단독 `!`/`=` 무한 루프 수정, Hex 점프 백트래킹 예산 제한(DoS 방어), `\\"` 이스케이프·정규식 내 `//` 주석 오인식·비ASCII `nocase` 패닉 수정
  - `internal/crypto`, `internal/disasm`, `internal/inspector`, `pkg/exporter`: 압축 해제 `Close()` 무결성 검증, ModRM `disp8(-128)`/`disp32(MinInt32)` 부호 반전 오류(`--`) 및 SSE/AVX 스토어 오퍼랜드 순서 교정, RISC-V 미지원 `funct3` `DATA` 분류(NOP 패치 차단), `float64` 15자리 정밀도 복원, 리포트 Markdown 셀 이스케이프 및 `v3.4.0` 버전 정렬

### ✅ v3.5 — Go Fuzzing·CI 회귀 검증, 임베디드 파일 카빙 & PE ATT&CK 정적 분석
- **Go Fuzzing 회귀 검증 체계 & GitHub Actions CI (`.github/workflows/ci.yml`)**:
  - 핵심 파서·스캐너·디코더 8개 패키지 13종 `Fuzz*` 타깃 구축 및 합성 시드 코퍼스(`testdata/fuzz/`) 추가:
    - `internal/templates/templates_fuzz_test.go` (`FuzzParseBuffer`, `FuzzScriptTemplate`)
    - `internal/yara/yara_fuzz_test.go` (`FuzzParseAndScanYARA`)
    - `internal/patch/patch_fuzz_test.go` (`FuzzApplyIPS`, `FuzzApplyBPS`, `FuzzApplyBSDiff`)
    - `internal/checksum/checksum_fuzz_test.go` (`FuzzInspectZIP`, `FuzzInspectPNG`, `FuzzInspectPE`)
    - `internal/diff/diff_fuzz_test.go` (`FuzzCompareStructures`)
    - `internal/disasm/disasm_fuzz_test.go` (`FuzzDisassembleAllArchs`)
    - `internal/carve/carve_fuzz_test.go` (`FuzzCarve`), `internal/peanalysis/peanalysis_fuzz_test.go` (`FuzzAnalyzePE`)
  - 각 퍼즈 타깃에 입력 1MB 기준 1초 실행 시간 상한 및 64MB 힙 할당 상한 검증 포함, PR 30초 / 주간 스케줄 10분 퍼징 및 크래시 아티팩트 자동 업로드 구성
  - 퍼징으로 발견된 JPEG 끝 `0xFF` 무한 루프 결함 수정·회귀 시드 보존(`internal/carve/testdata/fuzz/FuzzCarve/regress_jpeg_trailing_ff`) 및 PE Import 증폭·소형 파일 과다 버퍼 할당 최적화(`internal/templates/pe_imports.go`, `internal/search/search.go`, `internal/analyzer/analyzer.go`)
- **임베디드 파일 카빙 & 재귀 추출 (`internal/carve/carve.go`, `internal/ui/v35_tabs.go`, `internal/ui/hex_canvas.go`, `internal/platform/win32_dialog_windows.go`)**:
  - `io.ReaderAt` 스트리밍 시그니처 스캔 및 포맷별 길이 결정기 구현: ZIP(EOCD/ZIP64), GZIP/ZLIB(실제 디코딩 끝 오프셋 검증), PNG(`IEND`), JPEG(`EOI`), ELF/PE(헤더 최대 범위), BMP(헤더 크기), SquashFS(`bytes_used`), 7z/RAR/XZ/LZMA(서명 탐지 + 다음 후보까지 미확정 상한)
  - 재귀 컨테이너 추출(기본 최대 깊이 4, 총 추출 바이트 상한 256MiB, `WorkstationSettings` ZIP Deflate 해제 크기·압축비 제한 재사용) 및 고엔트로피 의심 구간(`>7.5`, `>=4KB`) 미니맵 거터 표시
  - 하단 독 `파일 카빙 (Carving)` 탭(256KB 초과 비동기 분석, 트리 뷰·점프·새 탭 열기·단일 원자적 내보내기·폴더 선택 전체 추출) 및 Notion 마크다운 리포트 4.5절 연동 (`pkg/exporter/report.go`)
- **PE 정적 의심 행위 분석 & MITRE ATT&CK 매핑 (`internal/templates/pe_imports.go`, `internal/peanalysis/peanalysis.go`, `configs/pe_capabilities.json`, `docs/PE_CAPABILITIES.md`)**:
  - 재사용 가능한 스트리밍 PE32/PE32+ Import Table(ILT/IAT, Ordinal, Delay-Load), Export Directory, Microsoft Rich Header(XOR 키 복원·CompID 목록) 파서 구현
  - 외부 JSON 규칙 파일(`configs/pe_capabilities.json`) 기반 AND/OR API 와일드카드 및 스트리밍 문자열 조건 평가, MITRE ATT&CK 기법 매핑(T1055/T1055.012/T1622/T1547.001/T1543.003/T1071/T1027/T1056.001/T1106/T1134)
  - 패커/이상 징후 휴리스틱(UPX 섹션명·`UPX!` 시그니처, 섹션 엔트로피 `>7.2`, RWX 섹션, 마지막 섹션 엔트리포인트, 극단적으로 적은 Import 수, 0/미래 타임스탬프) — 순수 정적 분석 전용
  - 하단 독 `PE 분석 (ATT&CK)` 탭(심각도별 컬러, API/문자열/Rich Header/휴리스틱 오프셋 즉시 점프, CLI 호환 `Report.ToJSON()` 복사) 및 Notion 마크다운 리포트 4.6절 ATT&CK 표 연동

### ✅ v3.6 — 포렌식 인스펙터·디스크/아티팩트 템플릿, 침해지표(IOC) 스캐너, 스트리밍 YARA & CLI 헤드리스 모드
- **코어 엔진 성능·동시성·정확도 고도화 (`internal/buffer`, `internal/disasm`, `internal/ui`)**:
  - 바이트 맵 복제 병목을 정렬 병합 구간(`[]dirtySpan` + 이진 탐색)으로 전면 교체하고 삽입/삭제 시 북마크 시프트·복원 및 일괄 치환 단일 트랜잭션(`WriteBatch`) 적용
  - x86/x86-64 SIB `mod=0, base=5` 4바이트 `disp32` 오프셋 밀림 결함 수정, RISC-V `funct7`/`funct6` 및 MIPS32 예약 필드 검증 강화, 카빙 비동기 고루틴 `EntropySpans` 데이터 레이스 제거, 미니맵 샘플링 캐싱 및 스크롤/선택 드래그 모드 분리
- **포렌식 Data Inspector, 35+ 시그니처 & 디스크/아티팩트 구조체 파서 (`internal/inspector`, `internal/analyzer`, `internal/templates`)**:
  - `Windows FILETIME (64-bit UTC)`, `Unix Time (64-bit 초/밀리초)`, `MS-DOS Date/Time`, `IPv4 Address`, `GUID / UUID (16B Mixed-Endian)` 양방향 디코딩·패치 추가
  - EVTX, Registry(`regf`), Prefetch, LNK, OLE2, PCAP/PCAPNG, E01/VHDX/VMDK/QCOW2, BitLocker/LUKS, MBR/GPT 시그니처 및 **SQLite 3, EVTX, Registry Hive, MBR 파티션 테이블, GPT 헤더** 내장 자동 파서 탑재
- **스트리밍 침해지표(IOC) 스캐너 탭, 카빙 2차 포맷 & 스트리밍 YARA (`internal/ioc`, `internal/carve`, `internal/yara`, `internal/search`)**:
  - `io.ReaderAt` 기반 ASCII/UTF-16LE/UTF-16BE 침해지표(`URL`, `IPv4`, `EMAIL`, `DOMAIN`, `REGISTRY`, `FILEPATH`, `PDB`, `CRYPTO`) 자동 추출 및 하단 독 `IOC 추출` 탭·노션 리포트 연동
  - **PDF(`%%EOF`), SQLite 3(`page_size * page_count`), GIF(`0x3B`), EVTX** 카빙 길이 결정기 추가, 4MB 제한 없는 전체 파일 스트리밍 문자열 추출기(UTF-16BE 포함), 스트리밍 YARA(`ScanReader`, `wide fullword`, `xor`, `uint8/16/32` 오프셋 함수) 구현
- **CLI 헤드리스 배치 포렌식 분석 모드 (`--cli`, `internal/cli`, `cmd/hex-editor-agy`)**:
  - `--cli --format json|md --yara <rule.yar> --carve-dir <dir> --out <path>` 지원으로 GUI 없이 시그니처·해시·엔트로피·체크섬·IOC·카빙·PE ATT&CK·YARA 결과를 일괄 출력 및 포터블 단독 실행 폴백(`DefaultRules`) 완성

### ✅ v3.7 — 상용 수준 역공학·템플릿·다중 인코딩·파이프라인·Diff 병합 & 세션 협업 (`v2_roadmap.md` + `v3_roadmap.md` 전 항목 완료)
- **템플릿 `struct`/`enum`/`bitfield` & 구조체 인라인 편집 (`internal/templates`, `internal/checksum`)**:
  - `.hexpat` 스크립트에 재사용 `struct`(중첩/배열)·`enum`·`bitfield` 선언 및 해석 추가, 좌측 독 원시 필드 직접 편집 + Kahn 위상 정렬 기반 DAG 중첩 체크섬 자동 복구, Rocksoft 파라미터 커스텀 CRC(`CRC-64/ECMA`, `CRC-64/ISO`, `SHA-256`) 지원
  - PCAP/PCAPNG, Windows LNK, Prefetch(`SCCA`/`MAM`), Mach-O(32/64/FAT), PE Authenticode(PKCS#7), ELF `.dynamic`/`.got`/`.plt` 내장 파서 추가
- **다중 인코딩 텍스트 뷰, 호버 인스펙션, Undo 타임라인 & 북마크 주석/CSV (`internal/ui`, `internal/buffer`)**:
  - Hex 캔버스 우측 텍스트 열 `ASCII`/`UTF-8`/`UTF-16LE`/`EBCDIC(CP037)`/`LATIN-1` 순환 전환, 마우스 호버 바이트·북마크·최심부 구조체 필드 실시간 인스펙션, 우측 독 Undo/Redo 편집 이력 타임라인 롤백, 북마크 주석 편집 및 원자적 CSV/JSON 입출력 구현
- **수치·UTF-16·정규식 검색(`F3`), 다단계 복호화 파이프라인 & 26종 Data Inspector (`internal/search`, `internal/crypto`, `internal/inspector`)**:
  - 256 KiB 스트리밍 수치(`int/uint/float` LE/BE)·`UTF-16LE/BE`·1 MiB 정규식 검색, 캔버스·미니맵 동시 하이라이트, 전역 `F3`/`Shift+F3` 연속 탐색
  - 최대 8단계 직렬 복호화/인코딩 파이프라인(`Base64→Zlib→XOR→AES` 등) 및 `float16`, `bfloat16`, `ULEB128/SLEB128`, `IPv6`, `OLE Date`, `Mac HFS+ Time`, 8비트 플래그(`b7..b0`) 인스펙터 추가
- **역공학 워크플로우, 스트리밍 Diff 병합 & 릴리즈 자동화 (`internal/disasm`, `internal/demangle`, `internal/xref`, `internal/diff`, `internal/project`, `internal/cli`, `.github/workflows/release.yml`)**:
  - 순수 Go Itanium C++/MSVC C++/Rust 심볼 디맹글러 + XREF 엔진, 5대 아키텍처 인라인 어셈블리 패처·분기 반전·라벨·오퍼랜드 컬러링, 바이트 시각화 스튜디오(Raw Pixel + 2D Digram), 포터블 세션 프로젝트(`.agyproj`)
  - 스트리밍 `diff.CompareReader`/`ComputeStatsReader` 유사도 통계, `F7`/`Shift+F7` 점프, 단일 Undo 좌↔우 헝크 병합, 스트리밍 `YARA pe` 모듈, CLI `--format sarif`/`--template`/`--diff`/`--recursive` 및 Windows 태그 릴리즈 CD 파이프라인 완성

### ✅ v4.0 — 내실화·UX 구조 정비·재동기화 Diff & 실전 엔진 깊이 고도화 (`v4_roadmap.md` D1~D8 완료)
- **무제한 가상 리스트 & UI 구조 다이어트 (`internal/ui/click_pool.go`, `panels*.go`)**:
  - `VirtualClickPool`(O(가시 행) 메모리) 도입으로 전 탭 256행 하드캡 완전 해제, ~3,500줄 `panels.go`를 4개 모듈로 분리, 하단 14개 탭을 4개 카테고리 그룹(**기본 분석 · 탐색·비교 · 역공학 · 포렌식·보안**)으로 재구성 및 최소 폭 `1100×680` 반응형 툴바 클리핑 4건 수정
- **재동기화(Resync) Binary Diff, 플로팅 호버 툴팁 & 스마트 드래그 앤 드롭 (`internal/diff/resync.go`, `internal/ui`)**:
  - 슬라이딩 앵커 재동기화 Diff(`INSERTED`/`DELETED`/`MODIFIED`, 좌/우 독립 오프셋, 단일 Undo 삽입/삭제/수정 병합) 구현, 경계 자동 반전 플로팅 호버 툴팁 카드(`u16`/`u32` 미리보기 + 북마크/구조체 필드) 및 `.agyproj`/`.hexpat`/`.yar` 스마트 드래그 앤 드롭 연동
- **실전 역공학·템플릿 깊이 보강 & 실전 도그푸딩 스위트 (`internal/templates`, `internal/demangle`, `internal/disasm`, `internal/cli`)**:
  - `.hexpat` `@ offset`, `union`, `using`/`typedef`, `#pragma endian`, `import`, C-스타일 후위 배열, `le`/`be` 한정자, `$`/`sizeof($)`, 비트 연산자 호환
  - Itanium ABI 5.1.8 치환 테이블·MSVC 구체 시그니처 디맹글러, `fs:`/`gs:`/`lock`/`movsxd`/8비트 연산/SSE FP x86-64 디코더 확장, 실제 `notepad.exe`/`icon_brand.png` 도그푸딩 및 다중 해상도 레이아웃 QA 스위트 추가

---

## 2. 향후 차세대 로드맵 (v4.1+ — 확장 협업·플러그인 & 멀티플랫폼)

| 우선순위 | 항목 | 상세 내용 |
| :---: | :--- | :--- |
| **P1** | **템플릿 라이브러리 프리셋 팩 & C 헤더(`.h`) 자동 임포트** | 표준 C struct/enum 헤더 파일을 `.hexpat`/JSON 템플릿으로 변환하는 내장 컨버터 및 포맷별 커뮤니티 템플릿 프리셋 팩 확장 |
| **P1** | **고급 CFG(제어 흐름 그래프) & 함수 경계 복원** | XREF·분기 타깃 데이터를 기반으로 한 경량 기본 블록(Basic Block) 분해 및 함수 요약 패널 |
| **P2** | **크로스 플랫폼 빌드(Linux/macOS)** | `internal/platform` 추상화 레이어를 확장해 Linux/macOS 네이티브 파일 대화상자·클립보드·`mmap` 백엔드 지원 |
