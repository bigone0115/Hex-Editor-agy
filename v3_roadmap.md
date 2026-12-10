# AGY-HEX (`HeX_Editor_agy`) v3.7 상용 수준 고도화 로드맵 (`v3_roadmap.md`)

본 문서는 [v2_roadmap.md](v2_roadmap.md) (Track A·B 전 항목 완료) 이후, **010 Editor · ImHex · HxD · Beyond Compare · IDA/Binary Ninja** 등 상용·전문 바이너리 에디터와 비교해 AGY-HEX에 부족한 핵심 역량을 정밀 식별하고, 순수 Go(`CGO_ENABLED=0`) 아키텍처 안에서 상용 수준으로 끌어올리기 위한 **v3.7 실행 계획(C1~C10)**입니다.

---

## 상용 도구 비교 갭 분석 및 실행 항목 (C1~C10)

| ID | 상태 | 우선순위 | 비교 상용 툴 | 현재 부족한 점 (Gap) | v3.7 구현 결과 및 검증 |
| :---: | :---: | :---: | :--- | :--- | :--- |
| **C1** | **✅ 완료** | **P0** | **010 Editor / ImHex** | `.hexpat`/`.bt` 템플릿 스크립트가 평면 필드 선언과 제어문만 지원하며 재사용 가능한 `struct`·`enum`·`bitfield` 타입 선언 및 중첩 구조체 불가 | `internal/templates/script_engine.go`에 `struct Name { ... };`(중첩·`Type[N]` 배열·재귀 상한 16), `enum Name [: base] { ... };`, `bitfield Name [: u8/u16/u32/u64] { member : bits; };` 구현 및 `script_struct_test.go` 검증 완료. |
| **C2** | **✅ 완료** | **P0** | **010 Editor / HxD** | Hex 캔버스 우측 텍스트 열이 7-bit ASCII 전용이라 한글(UTF-8/UTF-16LE), 유럽어(Latin-1), 메인프레임 덤프(EBCDIC)를 즉시 판독할 수 없음 | `internal/ui/text_encoding.go`·`hex_canvas.go`·`app_toolbar.go`에 `ASCII` / `UTF-8` / `UTF-16LE` / `EBCDIC(CP037)` / `LATIN-1` 순환 전환·정렬 렌더링 추가 및 `TestTrackC2MultiEncodingRowDecoder` 검증 완료. |
| **C3** | **✅ 완료** | **P0** | **010 Editor / HxD** | 검색이 Hex·ASCII·정규식만 지원해 수치값(`float32`, `uint32` LE/BE)이나 `UTF-16LE/BE` 문자열 직접 검색 및 `F3`/`Shift+F3` 연속 탐색이 불가 | `internal/search/typed_search.go`에 256 KiB 스트리밍 `SearchValueReader`·`SearchUTF16Reader` 구현, 검색 탭 9모드 전환 및 전역 `F3`/`Shift+F3` 탐색 연동 + `typed_search_test.go` 검증 완료. |
| **C4** | **✅ 완료** | **P1** | **ImHex / IDA / Binary Ninja** | PE Export/Import, ELF 심볼, XREF 결과가 맹글링된 원시 이름(`_ZN...`, `?Func@@...`, `_RNv...`) 그대로 표시되어 가독성이 떨어짐 | 순수 Go `internal/demangle` 패키지(Itanium C++ / MSVC C++ / Rust Legacy / Rust v0 + `DLL!` 접두 보존) 구현 및 `internal/xref`·`xref_tab.go` 통합 + `demangle_test.go` 검증 완료. |
| **C5** | **✅ 완료** | **P1** | **ImHex Data Processor / CyberChef** | 복호화/인코딩 탭이 1단계 단일 연산만 가능해 실무 악성코드·펌웨어의 다단계 난독화(`Base64 → Zlib → XOR → AES`)를 한 번에 처리 불가 | `internal/crypto/pipeline.go`(최대 8단계 직렬 파이프라인, 32 MiB 중간 상한) 구현 및 `v31_tabs.go` `[+파이프]`·`[B64→Zlib]`·`[체인 실행]` UI 통합 + `pipeline_test.go` 검증 완료. |
| **C6** | **✅ 완료** | **P1** | **010 Editor / ImHex** | Data Inspector에 `float16 (IEEE-754 Half)`, `bfloat16`, `ULEB128/SLEB128`, `IPv6`, `OLE Date`, `Mac HFS+ Time`, 8비트 플래그 분해(`b7..b0`)가 없음 | `internal/inspector/inspector.go`에 8종 전문 자료형 행(총 26행) 및 `float16`/`bfloat16`/`ULEB128`/`SLEB128`/`IPv6` 양방향 패치 구현 + `inspector_ext_test.go` 검증 완료. |
| **C7** | **✅ 완료** | **P1** | **010 Editor / Beyond Compare** | Binary Diff가 차이 목록 열람만 지원하며 유사도 통계, `F7`/`Shift+F7` 차이 점프, 좌↔우 선택 헝크 병합(Copy Left/Right)이 없음 | `internal/diff/diff.go` 스트리밍 `ComputeStatsReader` 추가, `panels.go`·`app_toolbar.go`에 유사도 통계·`F7`/`Shift+F7` 점프·단일 Undo `[우→좌 병합]`/`[좌→우 병합]`(ReadOnly/4MiB 가드) 구현 및 테스트 완료. |
| **C8** | **✅ 완료** | **P1** | **010 Editor / HxD** | Undo/Redo 편집 이력을 눈으로 보고 특정 시점으로 되돌릴 수 없으며, 북마크 주석 편집 및 CSV/JSON 공유가 불가 | `internal/buffer/history_bookmarks.go`에 `HistorySnapshot`/`RollbackToUndoDepth`/`UpdateBookmark`/원자적 CSV·JSON 입출력 구현 및 우측 독 편집 이력 타임라인·좌측 독 주석 편집 UI 통합 + 테스트 완료. |
| **C9** | **✅ 완료** | **P2** | **010 Editor / ImHex** | Hex 캔버스 위 마우스 호버 시 해당 바이트의 오프셋·값·소속 북마크/구조체 필드를 즉각 확인하는 인터랙티브 피드백 부족 | `internal/ui/hex_canvas.go`·`app_window.go`에 경량 호버 추적(`hitTestHover`), Hex↔Text 페어 테두리 하이라이트, 상태바 호버 바이트·북마크·최심부 구조체 필드 요약 구현 + 테스트 완료. |
| **C10** | **✅ 완료** | **P2** | **상용 릴리즈 표준** | 코드·CLI·문서 버전이 `v3.6.0` 기준에 머물러 있음 | 전 코드베이스(`main.go`, `cli.go`, `sarif.go`, `patch.go`, `project.go`, `app_tabs.go`, `report.go`, 테스트) 및 문서(`README.md`, `ROADMAP.md`, `CHANGELOG.md`, `v3_roadmap.md`) **`v3.7.0`** 정렬 및 전체 품질 게이트 검증 완료. |

---

## 품질 게이트 (Quality Gate)

모든 C1~C10 항목은 아래 기준을 충족해야 완료 처리합니다.
1. 순수 Go(`CGO_ENABLED=0`) 유지, 외부 의존성 추가 금지, 대용량 파일 스트리밍·메모리/반복 상한 준수.
2. 기존 공개 API, CLI 플래그, 설정 파일(`configs/user_settings.json`), 키보드 단축키 100% 하위 호환.
3. 각 항목별 단위·경계값·회귀 테스트 작성 및 통과.
4. 최종 `go vet -stdmethods=false ./...` 경고 0건, 전체 패키지 `go test -count=1 ./...` 통과, No-CGO Windows GUI 릴리즈 빌드 및 `--self-test`·`--cli` 스모크 통과.
