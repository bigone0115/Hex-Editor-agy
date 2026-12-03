# Changelog

All notable changes to **HeX_Editor_agy (AGY-HEX Go Native Workstation)** are documented in this file.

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
