# AGY-HEX (`HeX_Editor_agy`) 작업 이어하기 핸드오프 (`SESSION_HANDOFF.md`)

> **마지막 갱신**: `2026-12-10`  
> **현재 버전**: **`v4.2.0`** (Pure Go 1.24 + `gioui.org` v0.10.3 + Win32 No-CGO + Unix `!windows` 코어 크로스 컴파일, 외부 의존성 추가 없음)  
> **Git 상태**: `main` 브랜치 `v4.2.0` 전체 변경사항 커밋 및 GitHub 푸시 완료

---

## 1. 완료된 전체 마일스톤 (100% 검증 완료)

1. **코어 안정화·보안 강화 (Phase 1 ~ 6)**:
   - `mmap` + Piece Table, `dirtySpan` 병합 구간, 원자적 저장(`Flush/Sync/Rename`), 오버플로/DoS/재귀 상한, 모달·포커스 격리 완료.
2. **[v2_roadmap.md](./v2_roadmap.md) — Track A (A1~A9) & Track B (B1~B7) 전체 완료**:
   - DAG 중첩 체크섬 위상 정렬 자동 복구, 스트리밍 Diff/패치(`CompareReader`/IPS/BPS/BSDiff), YARA `pe` 모듈·hex alternation·`xor(range)`, 디스어셈블러 분기 라벨/오퍼랜드 컬러링, 스트리밍 정규식·캔버스 다중 하이라이트·일괄 북마크, 비동기 취소/진행률, 외부 파일 변경 감지, `app_window.go` 4분할, Windows 릴리즈 CI(`.github/workflows/release.yml`).
   - 구조체 인라인 편집(+체크섬 자동 복구), 5대 아키텍처 인라인 어셈블리 패처/분기 반전, 심볼·XREF 엔진(`internal/xref`), 세션 프로젝트(`.agyproj`, `internal/project`), PCAP/PCAPNG/LNK/Prefetch/Mach-O/Authenticode/ELF `.dynamic` 파서 + Rocksoft 커스텀 CRC/CRC-64/SHA-256, 바이트 시각화 스튜디오(Raw Pixel + 2D Digram), CLI `--format sarif`/`--template`/`--diff`/`--recursive`.
3. **[v3_roadmap.md](./v3_roadmap.md) — 상용 도구 갭 해소 Track C (C1~C10) 전체 완료**:
   - `.hexpat` `struct`/`enum`/`bitfield`, 다중 인코딩 텍스트 뷰(`ASCII`/`UTF-8`/`UTF-16LE`/`EBCDIC`/`LATIN-1`), 수치·UTF-16 스트리밍 검색 + `F3`/`Shift+F3`, 순수 Go C++/Rust 디맹글러(`internal/demangle`), 최대 8단계 복호화 파이프라인(`internal/crypto/pipeline.go`), 26종 Data Inspector(`float16`, `bfloat16`, `ULEB128/SLEB128`, `IPv6`, `OLE Date`, `HFS+`, `Bit Flags`), Diff 유사도 통계·`F7`/`Shift+F7` 점프·단일 Undo 헝크 병합, Undo 타임라인 롤백·북마크 주석/CSV·JSON 입출력, Hex 캔버스 호버 인스펙션.
4. **[v4_roadmap.md](./v4_roadmap.md) — 내실화·UX 정비·엔진 깊이 고도화 Track D (D1~D8) 전체 완료**:
   - **D1**: `VirtualClickPool`([click_pool.go](./internal/ui/click_pool.go))로 전 UI 탭의 256행 하드캡 완전 해제 (O(가시 행) 메모리).
   - **D2**: `panels.go` 4분할(`panels.go`·`panels_docks.go`·`panels_bottom.go`·`panels_search_diff.go`) 및 하단 14개 탭 **4개 카테고리 그룹화**(`기본 분석` · `탐색·비교` · `역공학` · `포렌식·보안`).
   - **D3**: 슬라이딩 앵커 **재동기화(Resync) Binary Diff**([resync.go](./internal/diff/resync.go)) — `INSERTED`/`DELETED`/`MODIFIED` 분리, 좌/우 독립 오프셋, 단일 Undo 삽입/삭제/수정 병합.
   - **D4**: 경계 자동 반전 **플로팅 호버 툴팁 카드**(`u16`/`u32` 미리보기 + 북마크/최심부 구조체 필드) 및 스마트 드래그 앤 드롭(`.agyproj`/`.hexpat`/`.bt`/`.h`/`.yar`/바이너리/폴더 스킵).
   - **D5**: `.hexpat` 실전 호환(`@ offset`, `union`, `using`/`typedef`, `#pragma endian`, `import`, C-스타일 후위 배열 `u8 a[4]`, `le`/`be` 한정자, `$`/`sizeof($)`, 비트 연산자).
   - **D6**: Itanium C++ ABI 5.1.8 치환 테이블(`S_`, `S0_`..)·MSVC 구체 반환/인자 시그니처 디맹글러 + x86-64 `fs:`/`gs:`/`lock`/`movsxd`/`cdqe`/8비트 연산/SSE FP 디코더 확장.
   - **D7**: 실전 바이너리 도그푸딩 스위트([dogfood_test.go](./internal/cli/dogfood_test.go): `notepad.exe`, `icon_brand.png`, 시프트 펌웨어) + 다중 해상도(`1480×900`·`1100×680`) 레이아웃 테스트([ui_visual_qa_test.go](./internal/ui/ui_visual_qa_test.go)) + 최소 폭 클리핑 4건(북마크·Diff·디스어셈·검색 툴바) 수정.
   - **D8**: 전 코드·CLI·SARIF·리포트·문서 `v4.0.0` 공식 정렬 및 전체 품질 게이트 통과.
5. **UI 버튼·입력 전수 버그 수정 (1차 + 2차 심층 점검 완료)**:
   - 모달/드로어 포커스 격리, 백드롭/카드 클리핑 분리, 클릭 이벤트 라우팅, 텍스트 에디터 단축키 누수 방지 등 UI 17개 파일 수정 및 회귀 테스트([ui_input_bugs_test.go](./internal/ui/ui_input_bugs_test.go)) 12/12 PASS.
6. **v4.1 기능 고도화 (Phase 1 ~ 6 전체 완료)**:
   - **Phase 1 — 편집·탐색 생산성 & 단일 Undo 트랜잭션**: `BinaryBuffer.OverwriteExtend`([buffer.go](./internal/buffer/buffer.go), [overwrite_extend_test.go](./internal/buffer/overwrite_extend_test.go)), `JumpHistory`(`Alt+←`/`Alt+→` + 툴바 `◀`/`▶`), 캔버스 수평 스크롤(`Shift+휠`/`ScrollX` + 고정 오프셋 거터), `DrawerSelectBlock`(길이/끝 오프셋 선택·파일 추출·새 탭 분리), `Ctrl+G`/`Ctrl+D`/`Ctrl+Tab`/`Ctrl+Shift+Tab`, 우클릭 컨텍스트 메뉴 11항목 확장.
   - **Phase 2 — 커맨드 팔레트(`Ctrl+Shift+P`) & 단축키 도움말(`F1`)**: [command_palette.go](./internal/ui/command_palette.go) (39개 커맨드 + 20개 단축키 레퍼런스, 실시간 검색, `↑`/`↓`/`Enter`/`Esc`, 모달 직후 사각지대 없는 상시 단축키 필터).
   - **Phase 3 — 역공학 고도화**: 디스어셈블러 경량 기본 블록 CFG 요약([cfg.go](./internal/disasm/cfg.go), [cfg_test.go](./internal/disasm/cfg_test.go)), `[CFG 블록 (N)]` 토글 뷰 & 명령어 행 `[→ 0x...]` 분기 대상 클릭 점프, 호버 툴팁·상태바 심볼(디맹글 포함)+XREF 참조 건수 통합([xref_tab.go](./internal/ui/xref_tab.go)).
   - **Phase 4 — 바이트 시각화 인터랙션 & 문자열 추출기 고도화**: Raw 픽셀 프리뷰 클릭-점프(`PixelOffsetAt`, `drawInteractiveRawPreview`), 확대 배율(`1x/2x/4x`), `PNG 저장` 원자적 내보내기([visual_tab.go](./internal/ui/visual_tab.go)), 문자열 인코딩 필터(`전체/ASCII/UTF-16`) + `CSV/TXT 저장` 원자적 내보내기([panels_bottom.go](./internal/ui/panels_bottom.go)).
   - **Phase 5 — RAM 값 스캐너 & C 헤더/프리셋 팩**: OS 독립 RAM 값 스캔 엔진([memscan.go](./internal/platform/memscan.go), [memscan_test.go](./internal/platform/memscan_test.go) — 12종 타입, 1차 스캔/재검색 5종 조건, 64 MiB·1000건 상한) + 시스템 모달 3번째 탭 `[RAM 값 스캐너]`([system_modal.go](./internal/ui/system_modal.go)), C 헤더(`.h`) → `.hexpat` 자동 변환기([c_header.go](./internal/templates/c_header.go)) + PDF·MP4/ISOBMFF·Android DEX 내장 프리셋([parsers_ext.go](./internal/templates/parsers_ext.go), [c_header_presets_test.go](./internal/templates/c_header_presets_test.go)).
   - **Phase 6 — 크로스 플랫폼(`!windows`) 지원**: POSIX `mmap`([mmap_unix.go](./internal/buffer/mmap_unix.go)), 공통 타입 분리([sys_types.go](./internal/platform/sys_types.go)), Unix `/proc`/블록장치([sys_unix.go](./internal/platform/sys_unix.go)), Unix 파일 다이얼로그·클립보드([dialog_unix.go](./internal/platform/dialog_unix.go)), 플랫폼 윈도우 이벤트 분리([view_event_windows.go](./internal/ui/view_event_windows.go), [view_event_unix.go](./internal/ui/view_event_unix.go)).
7. **v4.2.0 10대 고도화 & Visual QA 전체 완료 (Phase 1 ~ 6)**:
   - **Phase 1**: RAM 스캐너 비동기 워커·실시간 진행률 바·중단(`FirstScanProcessMemoryCtx`) + 실시간 워치리스트(0.5s 자동 갱신 + 2단계 안전 `VerifyAndPatchProcessMemory` 패치).
   - **Phase 2**: 내장 구조체 템플릿 라이브 에디터 모달([template_editor_modal.go](./internal/ui/template_editor_modal.go) — `.hexpat`/C `.h`, 프리셋 3종, `Ctrl+Enter` 적용, 원자적 저장) + 수식·진법·비트 계산기 드로어([calc.go](./internal/analyzer/calc.go) — `cur`/`sel`/`size`/`u8..u64`, 오프셋 이동).
   - **Phase 3**: 커스텀 바이트 하이라이트 규칙([highlight_rules.go](./internal/ui/highlight_rules.go) — 단일 바이트/범위/패턴, `user_settings.json` 영속 저장) + 분할 비교(Split Diff) 동기화/독립 스크롤 토글 & 바이트 시프트 정렬(`-16/-1/0/+1/+16`).
   - **Phase 4**: 내장 **WASM · ASN.1/DER(X.509/OID) · Protobuf Raw Wire** 파서 팩([parsers_proto.go](./internal/templates/parsers_proto.go)) + 암호/압축 판별 통계 검정(Chi-Square · 산술 평균 · 직렬 상관계수 · Monte Carlo Pi, [analyzer.go](./internal/analyzer/analyzer.go)).
   - **Phase 5**: 자동 크래시 복구([recovery.go](./internal/project/recovery.go) — 4 MiB 상한 원자적 스냅샷 + 시작 시 복구 배너) + 단일 파일 HTML 포렌식 리포트([html_report.go](./internal/cli/html_report.go) — 인라인 SVG 엔트로피 차트, `--cli --format html` & GUI 저장).
   - **Phase 6**: Windows 탐색기 우클릭 메뉴(`HKCU` "AGY-HEX로 열기", [shell_menu_windows.go](./internal/platform/shell_menu_windows.go)) + 전 코드·CLI·SARIF·리포트·문서 **`v4.2.0`** 공식 정렬 및 Visual QA 스크린샷 검증 완료.

---

## 2. 최신 검증 상태 (2026-12-10 기준)

- **정적 검사**: `go vet -stdmethods=false ./...` → **경고 0건 (PASS)**
- **단위·도그푸딩·v4.1 테스트**: `go test -count=1 ./...` → **21개 전체 테스트 패키지 PASS** (신규 회귀/기능 테스트 포함: [v41_features_test.go](./internal/ui/v41_features_test.go), [overwrite_extend_test.go](./internal/buffer/overwrite_extend_test.go), [cfg_test.go](./internal/disasm/cfg_test.go), [memscan_test.go](./internal/platform/memscan_test.go), [c_header_presets_test.go](./internal/templates/c_header_presets_test.go))
- **크로스 컴파일 검증 (`CGO_ENABLED=0`)**:
  - `GOOS=linux GOARCH=amd64`: 비-UI 19개 패키지 전체 `go build` & `go vet` **PASS** (`gioui.org/app` Linux/macOS GUI는 OS 네이티브 C 바인딩을 위해 `CGO_ENABLED=1` 필요)
  - `GOOS=darwin GOARCH=arm64`: 비-UI 19개 패키지 전체 `go build` & `go vet` **PASS**
- **릴리즈 바이너리**: `HeX_Editor_agy.exe` (`CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -H=windowsgui"`) → 빌드 성공 & `--self-test` **`EXIT=0`**
- **외부 의존성**: `go.mod` / `go.sum` 변경 없음 (0개 추가)

### 재개 시 빠른 빌드·검증 명령어 (Windows PowerShell)
```powershell
go vet -stdmethods=false ./...
go test -count=1 ./...
$env:CGO_ENABLED='0'; go build -trimpath -ldflags "-s -w -H=windowsgui" -o HeX_Editor_agy.exe ./cmd/hex-editor-agy
Start-Process -FilePath '.\HeX_Editor_agy.exe' -ArgumentList '--self-test' -Wait -PassThru
```

---

## 3. 다음에 이어서 진행할 추천 작업

1. **실사용 데스크톱 점검 (직접 실행)**:
   - `HeX_Editor_agy.exe`를 데스크톱에서 직접 열어 커맨드 팔레트(`Ctrl+Shift+P`), 단축키 도움말(`F1`), 점프 히스토리(`Alt+←`/`Alt+→`), CFG 블록/분기 점프, Raw 픽셀 클릭-점프·PNG 저장, RAM 값 스캐너, `.h` 드래그앤드롭 사용감 확인.
2. **릴리즈 버전 정렬 및 Git 커밋/태그**:
   - 사용자 검토 후 필요 시 `v4.1.0` 버전 정렬·CHANGELOG 정리(`release-manager` 활용) 및 `git commit` / 태그 푸시 진행.
