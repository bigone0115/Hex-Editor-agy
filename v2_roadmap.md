# AGY-HEX (`HeX_Editor_agy`) v2 고도화 로드맵 (`v2_roadmap.md`)

본 문서는 `HeX_Editor_agy` v3.6.0 및 Phase 1~6 코어 안정화 완료 이후, **기존 기능 고도화(Track A — 우선 진행)**와 **신규 기능 확장(Track B — 후속 진행)** 계획을 정리한 실행 로드맵입니다.

---

## Track A: 기존 기능 개선 (우선 진행 — Stability, Performance & UX) — ✅ 전체 완료

| ID | 상태 | 우선순위 | 항목 | 대상 패키지 / 파일 | 상세 목표 및 완료 내역 |
| :---: | :---: | :---: | :--- | :--- | :--- |
| **A1** | **✅ 완료** | **P0** | **DAG 중첩 체크섬 자동 위상 정렬 일괄 복구** | `internal/checksum` | Kahn 위상 정렬(내측 → 외측) + 제로카피 `overlayReaderAt` 연쇄 재계산 + 단일 `WriteBatch`(단일 Undo) 적용. 순환·겹침·`readonly`·`exclude_self=false` 차단 유지 (`TestTrackA1DAGTopologicalCascadeRepair`). |
| **A2** | **✅ 완료** | **P0** | **대용량 스트리밍 Diff / 패치 생성** | `internal/diff`, `internal/patch`, `internal/ui` | 64 KiB 스트리밍 `diff.CompareReader` 및 `patch.ExtractHunksReader` / `CreateIPSReader` / `CreateBPSReader` / `CreateBSDiffReader` 추가 및 UI Diff·Split Diff·Patch Export 전면 연동 (`MaterializeCount() == 0` 검증). |
| **A3** | **✅ 완료** | **P1** | **YARA 엔진 문법 확장** | `internal/yara` | `import "pe"`, `at`/`in (lo..hi)` 범위 조건식, Hex 선택지 `( AA \| BB CC )`, 커스텀 `xor(key)`/`xor(min-max)`, 문자열 `==`/`!=`, 지연 캐시 `pe.*` 속성·메서드(`imports`/`exports`/`sections[i].*`) 구현 (`TestTrackA3YARAExtensions`). |
| **A4** | **✅ 완료** | **P1** | **디스어셈블러 커버리지 & 가독성 보강** | `internal/disasm`, `internal/ui/panels.go` | x86-64(`0F 1F` multi-byte `nop`, `popcnt`, `tzcnt`, `lzcnt`, `crc32`, `movbe`, `pshufb`, `aes*`) 및 ARM64 FP/SIMD(`ldr`/`str` `b`/`h`/`s`/`d`/`q`, `fmov`/`fadd`/`fsub`/`fmul`/`fdiv`, NEON `eor`/`movi`) 추가. 내부 분기 `loc_XXXX` 라벨 주석 및 `TokenizeOperands` 구문 컬러링 적용 (`TestTrackA4DisasmCoverageAndLabels`). |
| **A5** | **✅ 완료** | **P1** | **검색·하이라이트 경험 개선** | `internal/search`, `internal/ui` | 1 MiB 슬라이딩 스트리밍 정규식 `SearchRegexReader`, Hex Canvas·미니맵 동시 다중 하이라이트(`SetSearchSpans`, 리비전 변경 시 자동 해제), 검색·IOC·카빙 결과 중복 제거/상한 보호 `[일괄 북마크]` 구현 (`TestTrackA5SearchRegexReader`, `TestTrackA5SearchSpansAndBatchBookmarks`). |
| **A6** | **✅ 완료** | **P1** | **비동기 작업 취소(`context.Context`) & 진행률(%) 표시** | `internal/ui` | `progressReaderAt` 협력적 취소 + 120ms 스로틀 `%` 진행률 표시, 백그라운드 분석·해시·IOC·카빙·PE·YARA 전역 `[취소]` 버튼 및 탭 닫기·리로드 시 `CancelForBuffer` 즉시 중단 구현 (`TestTrackA6CooperativeCancelAndProgressReader`). |
| **A7** | **✅ 완료** | **P1** | **외부 파일 변경 감지 & 리로드 알림** | `internal/ui` | 2초 스로틀 `os.Stat` 기반 `ModTime`/`Size` 추적(`CheckExternalChange`), 상단 비차단 경고 배너(`[다시 불러오기]` / `[변경 버리고 다시 불러오기]` / `[현재 내용 유지]`) 및 안전한 `reloadTabFromDisk` 구현 (`TestTrackA7ExternalFileChangeDetectDismissReload`). |
| **A8** | **✅ 완료** | **P2** | **`app_window.go` 모놀리식 구조 분할** | `internal/ui` | ~4,000줄 `app_window.go`를 기존 공개 API·단축키·워크플로우 100% 보존 상태로 `app_window.go`, `app_tabs.go`, `app_toolbar.go`, `app_modals.go` 4개 역할별 모듈로 무손실 분할 완료. |
| **A9** | **✅ 완료** | **P2** | **릴리즈 파이프라인 & CHANGELOG·문서 정렬** | `.github/workflows/release.yml`, `CHANGELOG.md`, `v2_roadmap.md` | 태그(`v*`) 기반 Windows amd64 릴리즈 패키징 워크플로우(`go vet` → `-race` 테스트 → No-CGO GUI 빌드 → CLI 스모크 → `.zip` + `SHA256SUMS.txt` 릴리즈) 작성 및 `CHANGELOG.md`·`v2_roadmap.md` 동기화 완료. |

---

## Track B: 신규 기능 추가 (v3.7+ 역공학·세션·시각화) — ✅ 전체 완료

| ID | 상태 | 우선순위 | 항목 | 상세 내용 및 완료 내역 |
| :---: | :---: | :---: | :--- | :--- |
| **B1** | **✅ 완료** | **P1** | **템플릿 트리 내 구조체 필드 인라인 편집** | `internal/templates/inline_edit.go` + `checksum.ApplyEditWithCascade` + 좌측 독 인라인 편집 바 구현. PNG `IHDR`, PE 헤더, `.hexpat`/JSON LE·BE 원시 필드 직접 수정 시 엔디안 자동 인코딩 + 영향 체크섬 DAG 자동 재계산 + 단일 Undo 트랜잭션 적용 (`TestTrackB1InlineEdit*`). |
| **B2** | **✅ 완료** | **P1** | **인라인 어셈블리 패치 & 분기 반전 도우미** | `internal/disasm/patcher.go` 및 디스어셈블러 탭 UI 구현. 5대 아키텍처(x86-64/x86-32/ARM64/RISC-V/MIPS32) 조건 분기 반전(`JE↔JNE`, `B.EQ↔B.NE`, `CBZ↔CBNZ`, `BEQ↔BNE`), 무조건 JMP 변환(오프셋 보정), `RET 0/1` 프리셋 및 슬롯 정렬 검증·자동 NOP 패딩 인라인 어셈블리 패치 지원 (`TestTrackB2*`). |
| **B3** | **✅ 완료** | **P1** | **XREF(상호 참조) & 함수/심볼 네비게이션** | `internal/xref` 및 하단 독 `심볼·XREF` 탭(Tab 12) 구현. PE Entry/Export/Import(IAT), ELF `SHT_SYMTAB`/`SHT_DYNSYM` 함수, 추출 문자열 대상 `CALL`/`JMP`/`LEA_RIP`/`CALL_IAT`/`PUSH_IMM`/`BL`/`ADRP+ADD` 역추적 및 커서 기준 XREF 즉시 탐색·점프 지원 (`TestTrackB3*`). |
| **B4** | **✅ 완료** | **P1** | **분석 세션 프로젝트 파일 (`.agyproj`)** | `internal/project` 및 추가 도구 `[세션 저장]`/`[세션 열기]` 연동. 열린 탭·커서/선택·북마크·주석·커스텀 템플릿·YARA 룰·디스어셈블러 아키텍처·Split Diff 페어링을 원자적 JSON으로 저장·복원하고 스트리밍 SHA-256으로 파일 변조 경고 제공 (`TestTrackB4*`). |
| **B5** | **✅ 완료** | **P2** | **추가 포맷 파서 & 커스텀 체크섬 파라미터** | `internal/templates/parsers_ext.go`에 PCAP/PCAPNG, Windows LNK, Prefetch(`SCCA`/`MAM`), Mach-O(32/64/FAT), PE Authenticode(PKCS#7), ELF `.dynamic`/`.got`/`.plt` 파서 추가. `internal/checksum/custom_crc.go`에 Rocksoft 파라미터 커스텀 CRC(8/16/32/64비트 `poly`/`init`/`xorout`/`refin`/`refout`), CRC-64/ECMA·ISO, SHA-256 지원 (`TestTrackB5*`). |
| **B6** | **✅ 완료** | **P2** | **바이트 시각화 (Raw 이미지 프리뷰 & 2D 분포)** | `internal/analyzer/visual.go` 및 하단 독 `시각화 (Visual)` 탭(Tab 13) 구현. Gray8/RGB565/RGB888/RGBA8888/Byte Heatmap Raw 픽셀 프리뷰와 256×256 2D 바이트 전이 분포(Digram) GPU 텍스처 캐싱 렌더링·밀도 자동 분류 제공 (`TestTrackB6*`). |
| **B7** | **✅ 완료** | **P2** | **CLI 확장 (`--format sarif`, `--template`, `--diff`, 배치 스캔)** | `internal/cli/sarif.go`, `internal/cli/cli.go`, `cmd/hex-editor-agy/main.go` 확장. GitHub Code Scanning 호환 SARIF 2.1.0 출력, `--template` 커스텀 템플릿·체크섬 평가, `--diff` 스트리밍 바이트+구조 Diff, 디렉터리 및 `--recursive` 배치 스캔(500파일 상한·심볼릭 링크 안전 건너뛰기) 지원 (`TestTrackB7*`). |

---

## 검증 원칙 (Quality Gate)

모든 Track A / Track B 항목은 구현 직후 아래 기준을 충족해야 합니다.
1. 변경된 패키지별 타깃 단위·회귀·경계값 테스트 추가 및 통과.
2. `go vet -stdmethods=false ./...` 경고 0건 및 `go test -count=1 ./...` 전체 패키지 통과.
3. No-CGO(`CGO_ENABLED=0`) Windows GUI 릴리즈 빌드(`-ldflags "-s -w -H=windowsgui"`) 및 `--self-test`, `--cli --format json|md` 스모크 통과.
4. 기존 공개 API, CLI 플래그, 설정 스키마(`configs/user_settings.json`), 키보드 단축키 호환성 100% 유지.
