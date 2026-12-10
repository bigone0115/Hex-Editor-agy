# Changelog

All notable changes to **HeX_Editor_agy (AGY-HEX Go Native Workstation)** are documented in this file.

## [4.2.0] - 2026-12-10

### Added & Improved
- **Productivity, Navigation & Command Palette (`internal/buffer`, `internal/ui`)**:
  - Added single-Undo `BinaryBuffer.OverwriteExtend`, Jump History (`Alt+←`/`Alt+→` + toolbar `◀`/`▶`), horizontal Hex canvas scrolling (`Shift+Wheel`, pinned offset gutter), Select Block drawer (length/end-offset, file extract, slice to new tab), expanded 11-item context menu, and searchable Command Palette (`Ctrl+Shift+P`) + Shortcut Help (`F1`).
  - Added Expression & Bitwise Calculator drawer (`internal/analyzer/calc.go`: `cur`/`sel`/`size`/`u8..u64`, `+ - * / % << >> & | ^ ~`, HEX/DEC/BIN/BE32, jump to offset).
- **Live RAM Value Scanner, Async Progress & Watchlist (`internal/platform/memscan.go`, `internal/ui/system_modal.go`)**:
  - Added First Scan / Next Scan (12 encodings, 5 filter ops, 64 MiB / 1000 hit safety caps), async worker with live progress bar and Cancel (`FirstScanProcessMemoryCtx`), plus Live Watchlist (0.5s auto-refresh + 2-step safe `VerifyAndPatchProcessMemory` patching).
- **Templates, Protocol Decoders & Live Editor (`internal/templates`, `internal/ui/template_editor_modal.go`)**:
  - Added built-in Live Structure Template Editor modal (`.hexpat` / C `.h` auto-transpiler with presets, Ctrl+Enter apply, atomic save).
  - Added built-in parsers for **PDF, MP4/ISOBMFF, Android DEX, WebAssembly (WASM), ASN.1/DER (X.509/OID)**, and schema-less **Protobuf Raw Wire Decoder**.
- **Reverse Engineering, Visualization & Crypto Statistics (`internal/disasm`, `internal/analyzer`, `internal/ui`)**:
  - Added lightweight Basic Block CFG summary view (`[CFG 블록]`), inline branch jump buttons (`→ 0x...`), hover tooltip XREF/symbol integration, interactive Raw Pixel preview click-to-jump + `1x/2x/4x` zoom + atomic PNG export, and Strings encoding filter (`전체/ASCII/UTF-16`) + atomic CSV/TXT export.
  - Added Custom Byte Highlight Rules (`Auto-Colorizer` persisted in `user_settings.json`) and Split Diff Sync/Independent Scroll toggle + byte-shift alignment (`-16 / -1 / 0 / +1 / +16`).
  - Added Chi-Square (χ²), Arithmetic Mean, Serial Correlation, Monte Carlo Pi estimation, and randomness verdict to Entropy analysis (`AnalyzeDistribution` / `AnalyzeDistributionReader`).
- **Crash Recovery, Single-File HTML Report & Cross-Platform (`internal/project/recovery.go`, `internal/cli/html_report.go`, `internal/platform`)**:
  - Added atomic Crash Recovery autosave (`configs/recovery/autosave.json`, 4 MiB patch cap) with startup restore/discard banner.
  - Added self-contained single-file HTML Forensic Report with inline SVG entropy profile (`--cli --format html` & GUI export).
  - Added `!windows` POSIX `mmap`, Linux `/proc` & Unix dialog/clipboard backends, and Windows Explorer context menu (`HKCU` "AGY-HEX로 열기") toggle in Settings.

## [4.0.0] - 2026-12-10

### Added & Improved
- **Unbounded Virtualized UI Click Pool (`internal/ui/click_pool.go`)**:
  - Eliminated the fixed `256`-row UI click truncation across all scrollable docks and console tabs (Structures, Bookmarks, History Timeline, Strings, Disassembler, Search, Diff, Struct Diff, YARA, Carving, High-Entropy Spans, PE Findings/Heuristics, IOC, Symbols, and XREFs) with O(visible rows) bounded memory pooling.
- **Modularized `panels.go` & 4-Category Grouped Bottom Dock (`internal/ui/panels*.go`)**:
  - Split the ~3,500-line `panels.go` monolith into `panels.go`, `panels_docks.go`, `panels_bottom.go`, and `panels_search_diff.go`.
  - Grouped the 14 bottom console tabs into 4 clean category pills (**기본 분석 · 탐색·비교 · 역공학 · 포렌식·보안**) with per-category last-tab memory and 100% tab-index (`0..13`) backwards compatibility.
- **Sliding-Window Resync Binary Diff (`internal/diff/resync.go`, `internal/ui/panels_search_diff.go`)**:
  - Added anchor-based resynchronization diff (`CompareResync` / `CompareResyncReader`) detecting true `INSERTED`, `DELETED`, and `MODIFIED` blocks with independent Left/Right offsets and post-resync similarity percentage, wired into Diff tab (`재동기화:ON/OFF`), Split Diff dual-offset jump, `F7`/`Shift+F7` navigation, and single-Undo hunk merge (`InsertBytes`/`DeleteRange`/`WriteBytes`).
- **Floating Hover Inspection Tooltip Card & Smart Drag-and-Drop (`internal/ui/hex_canvas.go`, `app_window.go`)**:
  - Added an auto-flipping dark-instrument floating tooltip card near the hovered byte showing offset, hex/dec/ASCII, live `u16`/`u32` LE peek, and matching bookmark/leaf template field annotations.
  - Upgraded Win32 Drag & Drop to auto-route `.agyproj` sessions, `.hexpat` templates, `.yar`/`.yara` rules, and binary files while cleanly skipping dropped directories.
- **Real-World `.hexpat` Template Compatibility (`internal/templates/script_engine.go`)**:
  - Added explicit `@ offset` placement, `union Name { ... };`, `using Alias = Type;` / `typedef`, `#pragma endian big|little`, `import` headers, C-style suffix arrays (`u8 magic[4];`), per-field `le`/`be` qualifiers, `$` current-offset / `sizeof($)` / `sizeof(field)`, signed `s8..s64`/`float`/`double` aliases, and bitwise operators (`&`, `|`, `^`, `<<`, `>>`).
- **Itanium ABI Substitution Demangler & Real Compiler x86-64 Disassembler Coverage (`internal/demangle`, `internal/disasm`)**:
  - Fixed Itanium C++ ABI 5.1.8 substitution table indexing (`S_`, `S0_`, `S1_`...) and added `std::` template parameter & MSVC concrete return/parameter signature decoding.
  - Added `fs:`/`gs:` segment override prefixes, `lock` atomic prefix, `movsxd`, `cdqe`/`cwde`/`cbw`, `xchg`, `rep movsq`/`stosq`, 8-bit `mov`/`alu`/`cmp`/`test`/`shift`/`inc`/`dec`/`mul`/`div`, and SSE scalar/packed FP (`xorps`/`xorpd`, `ucomiss`/`ucomisd`, `add/mul/sub/div ss/sd/ps/pd`, `movd`/`movq`).
- **Real-World Binary Dogfooding & Responsive 1100×680 UI QA (`internal/cli/dogfood_test.go`, `internal/ui/ui_visual_qa_test.go`)**:
  - Added automated dogfooding tests against real PE64 (`notepad.exe`), PNG (`icon_brand.png`), and shifted firmware binaries plus multi-resolution (`1480×900` & `1100×680`) layout verification.
  - Fixed 4 minimum-width toolbar clipping issues across Left Dock Bookmarks, Diff, Disassembler, and Search/Replace panels, and hardened Win32 async screenshot capture fallback.

## [3.7.0] - 2026-12-10

### Added
- **Template Script `struct` / `enum` / `bitfield` Support (`internal/templates/script_engine.go`)**:
  - Added reusable `struct Name { ... };` (including nested structs and `TypeName[N]` arrays with recursion depth cap `16`), `enum Name [: base] { ... };` symbol decoding + inline editability, and LSB-first `bitfield Name [: u8|u16|u32|u64] { member : bits; };` unpacking.
- **Multi-Encoding Hex Canvas Text Column (`internal/ui/text_encoding.go`, `hex_canvas.go`, `app_toolbar.go`)**:
  - Added cycleable `ASCII`, `UTF-8` (Korean/Unicode multi-byte aligned cells), `UTF-16LE` (Hangul + surrogate pairs), `EBCDIC` (IBM CP037), and `LATIN-1` rendering in the right text column.
- **Typed Numeric & UTF-16 Streaming Search + `F3` Navigation (`internal/search/typed_search.go`, `internal/ui`)**:
  - Added 256 KiB streaming `SearchValueReader` (`int16/32/64`, `uint16/32/64`, `float32/64` LE/BE with tolerance) and `SearchUTF16Reader` (LE/BE, ASCII case-insensitive folding), 9-mode Search tab selector, and global `F3`/`Shift+F3` match jumping.
- **Pure Go C++ & Rust Symbol Demangler (`internal/demangle`, `internal/xref`, `internal/ui/xref_tab.go`)**:
  - Added zero-dependency demangling for Itanium C++ (`_Z...`), MSVC C++ (`?...`), Rust Legacy (`_ZN...17h...E`), and Rust v0 (`_R...`) symbols with `DLL!` prefix preservation, automatically wired into symbol extraction, XREF details, and UI filtering.
- **Multi-Stage Crypto/Decode Pipeline (`internal/crypto/pipeline.go`, `internal/ui/v31_tabs.go`)**:
  - Added sequential transform chaining (`ExecutePipeline`, up to 8 steps, 32 MiB intermediate cap, per-stage trace) with `[+파이프]`, `[B64→Zlib]` preset, `[체인 실행]`, `[마지막 제거]`, and direct patch/new-tab output.
- **Commercial-Grade Data Inspector Types (`internal/inspector`)**:
  - Added `float16 (IEEE Half)`, `bfloat16`, `ULEB128`, `SLEB128`, `IPv6 (16B)`, `OLE Date (double)`, `Mac HFS+ Time`, and `Bit Flags (b7..b0)` decoding with bidirectional encoding for `float16`, `bfloat16`, `ULEB128`, `SLEB128`, and `IPv6`.
- **Binary Diff Similarity Stats, `F7` Jump & Hunk Merge (`internal/diff`, `internal/ui`)**:
  - Added zero-materialization streaming `diff.ComputeStatsReader` (`SimilarityPct`, matching/different bytes, length delta), global `F7`/`Shift+F7` diff navigation, and atomic single-Undo `[우→좌 병합]`/`[좌→우 병합]` hunk copying with ReadOnly and 4 MiB caps.
- **Undo/Redo History Timeline & Bookmark Comments/CSV/JSON (`internal/buffer/history_bookmarks.go`, `internal/ui`)**:
  - Added `HistorySnapshot()` / `RollbackToUndoDepth(depth)` interactive Right Dock history timeline and Left Dock inline bookmark label/comment editing with atomic RFC 4180 CSV & JSON export/import (`SaveBookmarksFile`/`LoadBookmarksFile`/`MergeBookmarks`).
- **Hex Canvas Mouse Hover Inspection (`internal/ui/hex_canvas.go`, `app_window.go`)**:
  - Added live mouse-hover paired Hex↔Text cell highlighting and status-bar telemetry showing byte offset/hex/dec/ASCII along with matching Bookmark labels and deepest leaf template fields.
- **DAG Nested Checksum Topological Cascade Repair (`internal/checksum`)**:
  - Upgraded `ApplyRepairs` to sort acyclic nested checksums (inner → outer) via Kahn's topological sort and recompute outer fields over zero-copy `overlayReaderAt` snapshots in a single atomic `WriteBatch` (single Undo/Redo), while preserving cycle, overlap, `readonly`, and `exclude_self=false` safety blocks.
- **Large-File Streaming Diff & Patch Generation (`internal/diff`, `internal/patch`, `internal/ui`)**:
  - Added streaming 64 KiB `diff.CompareReader` and `patch.ExtractHunksReader` / `CreateIPSReader` / `CreateBPSReader` / `CreateBSDiffReader` and wired UI Diff, Split Diff, and Patch Export tabs directly to `BinaryBuffer` (`io.ReaderAt`) with zero full-file Piece Table materialization.
- **YARA Grammar Extensions & `pe` Module (`internal/yara`)**:
  - Added `import "pe"`, hex alternations `( AA | BB CC )` (nested up to depth 8), custom `xor(key)` / `xor(min-max)` ranges, `at <expr>` / `in (<lo>..<hi>)` condition modifiers, string equality operators, and lazy-cached `pe.*` attributes/methods (`is_pe`, `machine`, `number_of_sections`, `timestamp`, `entry_point`, `entry_point_rva`, `is_64bit()`, `is_32bit()`, `imports(...)`, `exports(...)`, `sections[i].*`).
- **Disassembler Coverage, Branch Labels & Operand Coloring (`internal/disasm`, `internal/ui`)**:
  - Extended x86/x86-64 decoding (`0F 1F` multi-byte `nop`, `popcnt`, `tzcnt`, `lzcnt`, `crc32`, `movbe`, `pshufb`, `aesimc`/`aesenc`/`aesenclast`/`aesdec`/`aesdeclast`) and ARM64 FP/SIMD decoding (`ldr`/`str` `b`/`h`/`s`/`d`/`q`, scalar `fmov`/`fadd`/`fsub`/`fmul`/`fdiv`, NEON `eor`/`movi`).
  - Added internal branch target label annotations (`loc_XXXX`) and per-token operand syntax highlighting (`TokenizeOperands`) in the Disassembler tab.
- **Streaming Regex Search, Canvas Multi-Match Highlight & Batch Bookmarks (`internal/search`, `internal/ui`)**:
  - Added 1 MiB sliding-window `search.SearchRegexReader` with zero-length match protection, simultaneous `HexCanvas` & minimap highlight overlays (`SetSearchSpans` / `ClearSearchSpans`, auto-cleared on buffer mutation), and deduplicated/capped `[일괄 북마크]` actions across Search, IOC, and Carving tabs.
- **Cooperative Async Cancellation, Progress Readouts & External File Change Detection (`internal/ui`)**:
  - Added cooperative `context.Context` cancellation, throttled `%` progress readouts (`progressReaderAt`), `[취소]` buttons, and buffer-close cancellation across background forensics, hashes, IOC, Carving, PE Analysis, and YARA workers.
  - Added throttled disk `ModTime`/`Size` monitoring (`CheckExternalChange`) with a non-intrusive reload/dismiss alert banner (`reloadTabFromDisk`) that safeguards unsaved edits.
- **Release Packaging Workflow (`.github/workflows/release.yml`)**:
  - Added tag-driven (`v*`) Windows amd64 release pipeline running `go vet`, `-race` tests, No-CGO stripped GUI build, CLI smoke verification, portable zip packaging, and `SHA256SUMS.txt` generation.
- **Inline Structure Field Editing with Auto-Checksum Cascade (`internal/templates/inline_edit.go`, `internal/checksum`, Left Dock)**:
  - Enabled editing parsed built-in (PNG/PE/ELF/AGY) and custom JSON/`.hexpat` primitive fields directly inside the Left Dock structure tree with automatic endian encoding, `ApplyEditWithCascade` DAG checksum recomputation, and single-step Undo/Redo.
- **Multi-Architecture Inline Assembly Patcher & Branch Inverter (`internal/disasm/patcher.go`, Disassembler Tab)**:
  - Added 1-click conditional branch inversion (`JE↔JNE`, `B.EQ↔B.NE`, `CBZ↔CBNZ`, `BEQ↔BNE`), unconditional JMP conversion with displacement compensation, `RET 0`/`RET 1` quick patches, and a compound inline assembler with slot-overflow guards and automatic architecture-native NOP padding.
- **Cross-Reference (XREF) Engine & Symbol Navigator (`internal/xref`, Bottom Dock Tab 12)**:
  - Added streaming symbol extraction (PE Entry/Export/Import IAT, ELF `SHT_SYMTAB`/`SHT_DYNSYM` functions, strings) and executable-section XREF indexing (`CALL`, `JMP`, `LEA_RIP`, `CALL_IAT`, `PUSH_IMM`, `BL`, `ADRP+ADD`) with click-to-jump navigation and cursor-offset XREF lookup.
- **Portable Analysis Session Projects (`.agyproj`, `internal/project`, Extra Toolbar)**:
  - Added atomic save/restore of open binary tabs, streaming SHA-256 drift warnings, cursor/selection/view settings, bookmarks, custom templates, YARA rules, disassembler architecture, and Split Diff pairings.
- **Extended Binary Format Parsers & Parameterized Custom Checksums (`internal/templates/parsers_ext.go`, `internal/checksum/custom_crc.go`)**:
  - Added built-in structure parsers for **PCAP**, **PCAPNG**, **Windows LNK**, **Windows Prefetch (`SCCA`/`MAM`)**, **Mach-O (32/64/FAT)**, **PE Authenticode (PKCS#7)**, and **ELF `.dynamic`/`.got`/`.plt`**.
  - Added Rocksoft parameterized custom CRC (`width` 8/16/32/64, `poly`, `init`, `xorout`, `refin`, `refout`), `CRC-64/ECMA`, `CRC-64/ISO`, and `SHA-256` support across JSON and `.hexpat` checksum declarations.
- **Byte Visualization Studio (`internal/analyzer/visual.go`, Bottom Dock Tab 13)**:
  - Added GPU-cached Raw Pixel Preview (`Gray8`, `RGB565`, `RGB888`, `RGBA8888`, `Byte Heatmap`) and 256×256 2D Byte Digram transition plots with automatic density classification.
- **CLI Forensics Extensions (`internal/cli`, `cmd/hex-editor-agy/main.go`)**:
  - Added `--format sarif` (OASIS SARIF 2.1.0 for GitHub Code Scanning), `--template <path>` (custom template + checksum evaluation), `--diff` (streaming byte + structure-aware diff), and directory/`--recursive` batch scanning.

### Changed & Fixed
- **Modularized `internal/ui/app_window.go`**: Split the ~4,000-line monolith cleanly within `package ui` into `app_window.go`, `app_tabs.go`, `app_toolbar.go`, and `app_modals.go` with full API/shortcut preservation.
- **Core Stability & Security Hardening (Phases 1–6)**: Hardened buffer bounds/error handling, template/script parser edge cases, YARA/search/disasm boundary safety, checksum/diff/patch/carve/PE/IOC overflow and resource caps, and UI modal/tab/state isolation across all 18 packages.

## [3.6.0] - 2026-12-03

### Added
- **Streaming IOC & Forensic Artifact Scanner (`internal/ioc`, `internal/ui/ioc_tab.go`, Bottom Dock Tab 11)**:
  - Zero-dependency streaming extractor over `io.ReaderAt` scanning ASCII, UTF-16LE, and UTF-16BE strings for `URL`, `IPv4` (Public/RFC1918/Loopback/Link-Local classification), `EMAIL`, `DOMAIN`, `REGISTRY` (`HKLM\...`, `HKCU\...`), `FILEPATH` (Drive/UNC/POSIX), `PDB` debug symbol paths, and `CRYPTO` (PEM headers, OpenSSH keys, AWS Key IDs) with click-to-jump offsets, category pills, JSON export, and Notion Markdown report Section 4.7 integration.
- **CLI Headless Batch Forensics Mode (`--cli`, `internal/cli`, `cmd/hex-editor-agy/main.go`)**:
  - Added `--cli`, `--format json|md`, `--out`, `--yara`, and `--carve-dir` flags to execute streaming signature/hash/entropy/checksum/IOC/carving/PE-ATT&CK/YARA analysis without launching a GUI window.
- **Forensic Data Inspector, Signatures & Built-in Disk/Artifact Structure Parsers (`internal/inspector`, `internal/analyzer`, `internal/templates`)**:
  - Added bidirectional `Windows FILETIME (64-bit UTC)`, `Unix Time (64-bit sec/ms)`, `IPv4 Address`, `GUID / UUID (16B Mixed-Endian)`, and `MS-DOS Date/Time` rows to the Data Inspector.
  - Added 20+ forensic magic & sector-offset signatures (EVTX, Registry `regf`, Prefetch `SCCA`/`MAM`, LNK, OLE2, PCAP/PCAPNG, E01, VHDX/VMDK/QCOW2, Mach-O, DEX, Zstandard, BitLocker, NTFS VBR, TAR, ISO9660, MBR, GPT) and built-in structure parsers for **SQLite 3**, **Windows EVTX**, **Windows Registry Hive (`regf`)**, **MBR Partition Table**, and **GPT Header**.
- **Extended File Carving & Streaming YARA / Strings Engine (`internal/carve`, `internal/yara`, `internal/search`)**:
  - Added format-specific carving length determiners for **PDF** (`%%EOF`), **SQLite 3** (`page_size * page_count`), **GIF** (sub-block walk to `0x3B`), and **Windows EVTX** (`4096 + chunks * 65536`).
  - Added `yara.ScanReader` (1 MiB sliding window), `xor` single-byte string modifier, `uint8/16/32` & `uint16be/32be` condition offset functions, and full-file streaming string extraction including `UTF-16BE`.

### Fixed & Improved
- Replaced `BinaryBuffer` per-byte `map[int]bool` dirty tracking with sorted merged intervals (`[]dirtySpan`) and bookmark offset shifting/restoration on `InsertBytes`/`DeleteRange` + `Undo`/`Redo`, eliminating multi-MB Undo map-clone stalls.
- Fixed x86/x86-64 `decodeModRM` SIB `mod=0, base=5` missing 4-byte `disp32` desync, added strict RISC-V `funct7`/`funct6` and MIPS32 `SPECIAL` field validation, and emitted trailing `1..3` bytes as `DATA` (`db`) in fixed-width disassemblers.
- Fixed background carving goroutine data race on `HexCanvas.EntropySpans`, unified `[전체 일괄 치환]` into atomic `WriteBatch`, fixed `wide fullword` YARA boundary checks, added `.hexpat` `\"` string escapes and Markdown backtick sanitization, blocked background key input while `ChecksumModal` is open, cached minimap sampling by `(Revision, trackH)`, separated `HexCanvas` scroll vs selection drag modes, auto-expanded multi-row Settings cards, tracked `SplitDiffTargetIdx` across tab drag/close, preserved 4K disk sector sizes in LBA status display, and added built-in `peanalysis.DefaultRules()` fallback for standalone portable deployments.

## [3.5.0] - 2026-11-29

### Added
- **Embedded File Carving & Recursive Container Extraction (`internal/carve`, Bottom Dock Tab 9)**:
  - Streaming magic scan and format length determiners for ZIP, GZIP, ZLIB, PNG, JPEG, ELF, PE, BMP, SquashFS, and 7z/RAR/XZ/LZMA with recursive unpacking (depth <= 4) and high-entropy span detection overlaid on the Hex minimap.
- **PE Static Suspicious Behavior Analysis & MITRE ATT&CK Mapping (`internal/peanalysis`, `internal/templates/pe_imports.go`, Bottom Dock Tab 10)**:
  - Streaming PE32/PE32+ Import/Delay-Load/Export & Rich Header parser, JSON capability rules mapped to MITRE ATT&CK, and packer/section-entropy/RWX/timestamp heuristics.
- **Go Fuzzing Harness Suite & GitHub Actions CI (`.github/workflows/ci.yml`)**:
  - Added 13 `Fuzz*` targets across 8 core packages with execution-time and memory-allocation safety assertions.

## [3.4.1] - 2026-11-28

### Fixed
- Hardened `mmap` handle lifecycle on `Save As`, `savedUndoDepth` dirty tracking after `Save` + `Undo`/`Redo`, integer overflow guards across `buffer`/`platform`/`patch`/`templates`/`yara`, Win32 clipboard `GlobalSize` dynamic reads, ASCII-preserving case-insensitive binary search, and ModRM negative displacement formatting.

## [3.4.0] - 2026-11-27

### Added
- **Configurable ZIP Deflate Safety Limits (`WorkstationSettings`, `internal/checksum`)**:
  - Exposed ZIP Deflate max uncompressed output size (default `32 MiB`, range `1~512 MiB`) and max compression ratio (default `100:1`, range `2:1~1000:1`) in Settings Studio with legacy JSON migration, strict validation (no unlimited option), and immutable per-inspection option snapshots (`InspectWithOptions`).
- **Dynamic Template Checksum Declarations (`internal/templates/checksum_decl.go`, `script_engine.go`, `docs/TEMPLATE_CHECKSUMS.md`)**:
  - Added optional `"checksums"` schema in `.json` templates and explicit `checksum(...)` statements in `.hexpat` scripts supporting runtime variable/expression ranges, overflow checks, cycle/conflict detection, `exclude_self` policy enforcement, and `readonly` repair guards.
  - Integrated template-declared checksums into Checksum Modal (highlighting both field & calculation range on Hex Canvas) and Notion Markdown reports (with applied/unapplied status).
- **ELF Symbol Table & Relocation Structure Diff (`internal/diff/elf_sym_rel_diff.go`)**:
  - Extended ELF32/ELF64 Little/Big-Endian structure diff to cover `SHT_SYMTAB`, `SHT_DYNSYM`, `SHT_REL`, and `SHT_RELA` with name+occurrence / index-fallback paths, exact dual-canvas byte ranges, and 2048-entry safety caps.

## [3.3.0] - 2026-11-27

### Added
- **ZIP/ZIP64 Checksum Consistency & Multi-Field Repair (`internal/checksum/zip_checksum.go`)**:
  - Full EOCD, ZIP64 EOCD Locator/EOCD, Central Directory, Local File Header, and Bit 3 Data Descriptor (signed/unsigned, 32-bit/ZIP64) CRC-32 inspection and synchronized single-Undo repair (`LFH` + `CD` + `DD`).
  - Strict safety blocks with explicit reasons for encrypted entries, split/multi-disk ZIPs, duplicate filenames, unsupported compression methods, Zip-Bomb ratios (>100:1 / >32MB), and truncated/mismatched directories.
- **Structure-Aware Diff ZIP & ELF Adapters (`internal/diff/zip_elf_diff.go`)**:
  - Registered via `diff.RegisterAdapter`: ZIP/ZIP64 adapter (normalized path + occurrence matching, EOCD/ZIP64/CD/LFH/DD/payload ranges) and ELF32/ELF64 Little/Big-Endian adapter (Header, Program Headers, `.shstrtab` section-name matching with index fallback).

## [3.2.0] - 2026-11-27

### Added
- **Checksum Inspection & Selective Auto-Repair (`internal/checksum`, `internal/ui/checksum_modal.go`)**:
  - Streaming (`io.ReaderAt`) inspection & selective repair for PNG chunk CRC-32, PE `OptionalHeader.CheckSum`, and ZIP Local Header CRC-32 (Store & verified Deflate only; unsafe/encrypted/unsupported entries blocked with explicit reasons).
  - Extensible `Algorithm` interface (`CRC-32 IEEE/C`, `Adler-32`, `CRC-16 CCITT/MODBUS`) + `ChecksumSpec` template hook, single-step atomic Undo via `BinaryBuffer.WriteBatch`, and Notion Markdown report integration.
- **Structure-Aware Diff (`internal/diff/struct_diff.go`, Bottom Dock Diff Tab)**:
  - Streaming PE/MZ (name-matched sections) and PNG (`IHDR` + type/occurrence-matched chunks) semantic diff with dual-canvas highlight jump, byte-diff structure path tagging, and safe raw-diff fallback.
- **Unlimited EOF Auto-Grow Editing (`internal/ui/hex_canvas.go`)**:
  - Seamless buffer expansion when typing or pasting past EOF in editable buffers (RAM snapshots and read-only buffers remain fixed-length).

## [3.1.0] - 2026-11-27

### Added
- **Binary Patch Export & Apply (`internal/patch`, Bottom Dock Tab 6)**:
  - Export differences (against disk original or another open tab) to `.ips` (RLE + truncation), `.bps` (Source/Target/Patch CRC32 validation), `.bsdiff` (`BSDIFFZ1` export + standard `BSDIFF40`/`BSDIFFZ1` apply), and standalone C99 / Python 3 patcher scripts with atomic file saving.
  - Apply `.ips` / `.bps` / `.bsdiff` patch files safely into a new tab without mutating the source buffer.
- **Built-in Pure-Go YARA Rule Scanner (`internal/yara`, `configs/sample_rules.yar`, Bottom Dock Tab 7)**:
  - Supports `meta`, `strings` (ASCII/wide/nocase/fullword text, hex wildcards/jumps `{ 4D 5A ?? [1-3] 50 45 }`, regex), and `condition` evaluation (`all/any/none/N of them`, `@id[1]`, `#id`, `filesize`, boolean/comparison ops) with click-to-jump offset results.
- **Built-in Decryption / Encoding Pipeline & XOR Brute-Force (`internal/crypto`, Bottom Dock Tab 8)**:
  - Supports `AES-CBC/CTR/ECB/GCM`, `RC4`, RFC 8439 `ChaCha20`, `Zlib`, `Gzip`, `Deflate` (with 32MB zip-bomb cap), `Base64`, and repeating-key `XOR` with live Hex/ASCII preview, safe selection patching, or open-in-new-tab.
  - 1-byte XOR brute-force (`0x00..0xFF`) ranked by ASCII/letter/entropy heuristics.
- **Horizontally Scrollable Bottom Dock Tab Strip**: Upgraded the Bottom Forensics Console to 9 scrollable tabs so labels never clip at narrow window widths.

## [3.0.0] - 2026-11-27

### Added
- **Win32 Low-Level OS Inspector (`internal/platform/sys_windows.go`, `internal/ui/system_modal.go`)**:
  - Live running process enumeration (`CreateToolhelp32Snapshot`), committed virtual memory region inspection (`VirtualQueryEx`), snapshot dump (`ReadProcessMemory`), and safe verified diff-only RAM patching (`VerifyAndPatchProcessMemory`) with confirmation modal, live-change conflict detection, and partial-write error checks.
  - Read-only physical/logical disk sector reader with logical sector size query (`IOCTL_DISK_GET_DRIVE_GEOMETRY`), strict LBA/count validation, and 64-bit byte-offset overflow protection.
- **Win32 `mmap` + Piece Table Zero-Copy Large-File Engine (`internal/buffer/piece_table.go`, `mmap_windows.go`)**:
  - Zero-copy memory-mapped opening for files >= 8 MB with Piece Table editing, streaming temp-file atomic save (`Flush`/`Sync`/`Close` + `.bak` error verification), and thread-safe `sync.RWMutex` access.
- **Streaming Forensics & Race-Free Background Worker**:
  - Streaming `ComputeHashesReader`, `AnalyzeDistributionReader`, `SearchHexPatternReader`, `SearchTextReader`, `ExtractStringsReader`, and 64-byte cursor window decoding in Data Inspector so large Piece Table buffers are never materialized in full.
  - Background forensic results are committed only when the buffer revision still matches the analysis start revision.

## [2.5.0] - 2026-11-27

### Added
- **5-Architecture Disassembler (`internal/disasm`)**: Expanded `x86-64` (VEX AVX/AVX2, SIB, `cmovcc`, `setcc`, `endbr64`, `bswap`, `cmpxchg`, etc.), `x86-32`, `ARM64 (AArch64)`, `RISC-V (RV32I/RV64I/M)`, and `MIPS32` with defensive NOP patch guards.
- **Dynamic Binary Template Script Engine (`internal/templates/script_engine.go`)**: `.hexpat`/`.bt`-style interpreter (`if`/`else`, `for`, `while`, `repeat`, variables, `seek`/`skip`, dynamic lengths) + JSON template loader + expanded PE/PNG parsers.
- **Side-by-Side Synchronized Split-View Binary Diff**, **Hex Right-Click Context Menu**, **Resizable & Collapsible Dock Panels**, and **Unsaved Changes Close Confirmation Modal**.

## [2.1.0] - 2026-11-26

### Fixed & Changed
- Resolved Win32 startup "Not Responding" deadlocks (`PostMessageW`, window-thread `w.Run`, background OS-locked file dialogs).
- Redesigned top tab deck, drag-and-drop welcome screen, and 2-column Settings Studio with 5 presets & 6 custom colors (`configs/user_settings.json`).
- Removed unused `configs/default_settings.json`.

## [2.0.0] - 2026-11-25

### Added
- x86-64 live disassembler, visual binary minimap gutter, byte intensity heatmap, batch pattern search/replace console, Notion Markdown forensic report generator, and Win32 clipboard integration.

## [1.0.0] - 2026-11-25

### Added
- Initial Go Native GPU-accelerated Hex/ASCII Dual-Viewport Workstation (`gioui.org`), Transactional Buffer, Live Data Inspector, Structure Templates, Forensics Console, and Code Exporters.
