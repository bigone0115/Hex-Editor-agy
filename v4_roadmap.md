# AGY-HEX (`HeX_Editor_agy`) v4.0 내실화·UX 완성도·엔진 깊이 로드맵 (`v4_roadmap.md`)

본 문서는 `v3.7.0` 완료 이후 냉철한 기술 진단에서 도출된 **실사용 UX 과밀·256행 하드캡·엔진 깊이 한계·모놀리스 부채·실전 검증 부족**을 정면 해결하기 위한 **v4.0 내실화 실행 계획(D1~D8)**입니다.  
새 기능 나열을 지양하고, **이미 구현된 핵심 기능의 완성도·실전 커버리지·유지보수성·체감 품질**을 상용 도구 수준으로 끌어올리는 데 집중합니다.

---

## v4.0 실행 항목 (D1 ~ D8)

| ID | 상태 | 우선순위 | 해결 대상 약점 | v4.0 구현 결과 및 검증 |
| :---: | :---: | :---: | :--- | :--- |
| **D1** | **✅ 완료** | **P0** | UI 리스트 `maxRowClicks = 256` 하드캡으로 256건 초과 검색·문자열·Diff·심볼·IOC·카빙 결과 클릭/열람 불가 | `internal/ui/click_pool.go`에 O(가시 행) `VirtualClickPool` 구현. `PanelsState`·`V31`·`V35`·`IOC`·`XRef` 전 탭 256행 하드캡 완전 해제 및 `TestTrackD1VirtualClickPoolUnboundedRows` 검증 완료. |
| **D2** | **✅ 완료** | **P0** | `panels.go` ~3,500줄 모놀리스 비대화 및 하단 독 14개 탭 과밀 배치로 좁은 화면에서 가독성 저하 | `panels.go`를 `panels.go`·`panels_docks.go`·`panels_bottom.go`·`panels_search_diff.go` 4개 모듈로 분리. 하단 14개 탭을 4개 카테고리(**기본 분석 · 탐색·비교 · 역공학 · 포렌식·보안**)로 그룹화 및 `TestTrackD2BottomDockCategoryMapping` 검증 완료. |
| **D3** | **✅ 완료** | **P0** | Binary Diff가 1:1 동일 오프셋 비교만 지원해 앞부분 1바이트 삽입/삭제 시 후속 전체가 오탐(`MODIFIED`)으로 붕괴 | `internal/diff/resync.go`에 슬라이딩 앵커 재동기화 Diff(`CompareResync`/`CompareResyncReader`) 구현, Diff 탭 `[재동기화:ON/OFF]`·Split Diff 양쪽 독립 점프·`F7` 탐색·단일 Undo 삽입/삭제/수정 병합 연동 및 `resync_test.go` 검증 완료. |
| **D4** | **✅ 완료** | **P1** | Hex 캔버스 호버 정보가 상태바에만 표시되고 마우스 위치 플로팅 툴팁·스마트 파일 드래그 앤 드롭 부재 | `HexCanvas` 뷰포트 경계 자동 반전 **플로팅 호버 툴팁 카드**(오프셋·바이트·`u16`/`u32` 미리보기·북마크/구조체 필드) 구현 + Win32 드래그 앤 드롭 스마트 라우팅(`.agyproj`/`.hexpat`/`.yar`/바이너리/폴더 건너뜀) 및 `TestTrackD4FloatingTooltipGeometryAndContent` 검증 완료. |
| **D5** | **✅ 완료** | **P1** | `.hexpat` 템플릿 엔진이 실전 커뮤니티 패턴(`@ offset`, `while`, `union`, `using`, `#pragma`) 미지원 | `internal/templates/script_engine.go`에 `@ offset`, `union`, `using`/`typedef`, `#pragma endian`, `import`, C-스타일 후위 배열(`u8 a[4]`), `le`/`be` 한정자, `$`/`sizeof($)`·비트 연산자 추가 및 `script_compat_test.go` 검증 완료. |
| **D6** | **✅ 완료** | **P1** | C++ 디맹글러 치환 테이블(`S0_`) 및 x86-64 실전 컴파일러 명령어 커버리지 부족 | `internal/demangle` Itanium ABI 5.1.8 치환 테이블·`std::` 템플릿·MSVC 반환/인자 시그니처 디코딩 보강 + `internal/disasm` `fs:`/`gs:`/`lock`/`movsxd`/`cdqe`/8비트 연산/SSE FP 확장 및 테스트 검증 완료. |
| **D7** | **✅ 완료** | **P1** | 합성 소형 테스트 편중 및 실제 렌더링 화면·최소 폭 반응형 UI QA 미실시 | 실전 바이너리(`HeX_Editor_agy.exe` 12.8MB, `notepad.exe`, `icon_brand.png`) 도그푸딩 스위트(`dogfood_test.go`) + 다중 해상도(`1480×900`/`1100×680`) QA 테스트(`ui_visual_qa_test.go`) 구축 및 북마크·Diff·디스어셈·검색 툴바 클리핑 4건 수정 완료. |
| **D8** | **✅ 완료** | **P2** | `v4.0.0` 공식 버전 정렬 및 최종 품질 게이트 | 전 코드·CLI·SARIF·리포트·문서(`README.md`, `ROADMAP.md`, `CHANGELOG.md`, `ARCHITECTURE_GUIDE.md`, `v4_roadmap.md`) **`v4.0.0`** 정렬, `go vet`, 전체 `go test`, No-CGO 릴리즈 빌드 및 `--self-test`/`--cli` 스모크 검증 완료. |

---

## 품질 게이트 (Quality Gate)
1. 순수 Go(`CGO_ENABLED=0`) 유지, 외부 의존성 0개 추가, 대용량 스트리밍 및 DoS/오버플로 방어 상한 준수.
2. 기존 공개 API, CLI 플래그, `.agyproj`·`user_settings.json` 스키마, 키보드 단축키 100% 하위 호환.
3. 각 항목별 단위·경계값·성능 회귀 테스트 작성 및 통과.
4. D7 실화면 스크린샷 시각 QA 결함 0건 + 최종 `go vet -stdmethods=false ./...` 경고 0건 + 전체 패키지 `go test -count=1 ./...` PASS + No-CGO Windows GUI 빌드 및 스모크 통과.
