package ui

import (
	"fmt"
	"image"
	"math"
	"strings"
	"sync"
	"sync/atomic"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/disasm"
	"hex_editor_agy/internal/inspector"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/templates"
)

const (
	 maxRowClicks = 256
)

// PanelsState holds cached forensic data and interactive widget states for the 3 docks.
type PanelsState struct {
	// Cached buffer tracking
	mu           sync.Mutex
	analysisGen  atomic.Uint64
	IsAnalyzing  bool
	lastBuf      *buffer.BinaryBuffer
	lastRev      uint64
	lastOffset   int
	lastSelStart int
	lastSelLen   int
	lastArch     string

	// Cached analysis results
	Signature     string
	StructFields  []templates.Field
	InspectedRows []inspector.Row
	Hashes        []analyzer.HashEntry
	EntropyRep    analyzer.EntropyReport
	AllStrings    []search.ExtractedString
	FilteredStrs  []search.ExtractedString
	DiffEntries   []diff.Entry

	// Left Dock (Structures & Bookmarks)
	CustomTemplateName  string
	CustomTemplateRaw   []byte
	CustomTemplateSpecs []checksum.ChecksumSpec
	btnLoadTemplate    widget.Clickable
	btnClearTemplate   widget.Clickable
	structList         widget.List
	bookmarkList       widget.List
	structClicks       [maxRowClicks]widget.Clickable
	bookmarkClicks     [maxRowClicks]widget.Clickable
	btnAddBookmark     widget.Clickable
	btnDelBookmark     widget.Clickable
	selectedBookmark   int

	// Right Dock (Data Inspector & Live Patch)
	LittleEndian      bool
	btnToggleEndian   widget.Clickable
	inspectorList     widget.List
	inspectorClicks   [32]widget.Clickable
	selectedInspRow   int
	patchEditor       widget.Editor
	btnApplyPatch     widget.Clickable
	patchStatusMsg    string

	// Analysis parameters (synchronized with WorkstationSettings)
	StringsMinLen  int
	EntropyBlockSz int
	DisasmCount    int

	// Bottom Dock (Forensics Console Tabs: 0=Hashes..5=Diff, 6=Patch, 7=YARA, 8=Crypto, 9=Carve, 10=PE Analysis, 11=IOC)
	ActiveBottomTab int
	bottomTabList   widget.List
	bottomTabBtns   [12]widget.Clickable
	V31             V31TabsState
	V35             V35TabsState
	IOC             IOCTabState
	Hooks           BottomDockHooks

	// Tab 0: Hashes
	HashSelectionOnly bool
	btnToggleHashMode widget.Clickable
	hashList          widget.List
	hashCopyBtns      [16]widget.Clickable

	// Tab 1: Entropy & Histogram
	heatmapTag int

	// Tab 2: Strings Extractor
	strFilterEditor widget.Editor
	lastFilterText  string
	strList         widget.List
	strClicks       [maxRowClicks]widget.Clickable

	// Tab 3: Multi-Architecture Disassembler (x86-64 / x86-32 / ARM64 / RISC-V / MIPS32)
	DisasmArch      string
	btnDisasmArch   [5]widget.Clickable
	DisasmInsts     []disasm.Instruction
	disasmList      widget.List
	disasmClicks    [maxRowClicks]widget.Clickable
	selectedDisasm  int
	btnDisasmEntry  widget.Clickable
	btnPatchNOP     widget.Clickable
	btnCopyDisasm   widget.Clickable
	disasmStatusMsg string

	// Tab 4: Batch Pattern Search & Replace
	findQueryEd     widget.Editor
	replaceValEd    widget.Editor
	SearchMatches   []search.Match
	searchList      widget.List
	searchClicks    [maxRowClicks]widget.Clickable
	selectedMatch   int
	btnFindAll      widget.Clickable
	btnReplaceOne   widget.Clickable
	btnReplaceAll   widget.Clickable
	searchStatusMsg string

	// Tab 5: Binary Diff & Structure-Aware Diff
	diffList           widget.List
	diffClicks         [maxRowClicks]widget.Clickable
	structDiffList     widget.List
	structDiffClicks   [maxRowClicks]widget.Clickable
	btnRunDiff         widget.Clickable
	btnNextTarget      widget.Clickable
	btnToggleSplitDiff widget.Clickable
	btnDiffModeByte    widget.Clickable
	btnDiffModeStruct  widget.Clickable
	diffTargetIdx      int
	diffNoticeMsg      string
	StructDiff         diff.StructDiffResult
	StructDiffView     bool
}

var disasmArchOptions = [5]string{"x86-64", "x86-32", "ARM64", "RISC-V", "MIPS32"}

// NewPanelsState initializes all dock widget states.
func NewPanelsState() *PanelsState {
	ps := &PanelsState{
		LittleEndian:     true,
		selectedInspRow:  5, // default int32
		selectedBookmark: -1,
		StringsMinLen:    4,
		EntropyBlockSz:   64,
		DisasmCount:      48,
		DisasmArch:       "x86-64",
	}
	ps.structList.Axis = layout.Vertical
	ps.bookmarkList.Axis = layout.Vertical
	ps.inspectorList.Axis = layout.Vertical
	ps.hashList.Axis = layout.Vertical
	ps.strList.Axis = layout.Vertical
	ps.disasmList.Axis = layout.Vertical
	ps.searchList.Axis = layout.Vertical
	ps.diffList.Axis = layout.Vertical
	ps.structDiffList.Axis = layout.Vertical
	ps.bottomTabList.Axis = layout.Horizontal
	ps.V31 = initV31TabsState()
	ps.V35.init()
	ps.IOC.init()
	ps.patchEditor.SingleLine = true
	ps.patchEditor.Submit = true
	ps.strFilterEditor.SingleLine = true
	ps.findQueryEd.SingleLine = true
	ps.findQueryEd.Submit = true
	ps.findQueryEd.SetText("41 47 59 ??")
	ps.replaceValEd.SingleLine = true
	ps.replaceValEd.SetText("90 90 90 90")
	return ps
}

// SetCustomTemplate applies a user-loaded JSON or dynamic script (.hexpat/.bt) template to the active buffer.
func (ps *PanelsState) SetCustomTemplate(name string, rawTpl []byte, hc *HexCanvas) error {
	ps.mu.Lock()
	ps.CustomTemplateName = name
	ps.CustomTemplateRaw = rawTpl
	ps.CustomTemplateSpecs = nil
	ps.mu.Unlock()
	if hc != nil && hc.Buf != nil {
		head := hc.Buf.GetSlice(0, 256*1024)
		tplName, fields, specs, err := templates.ParseTemplateAutoWithChecksums(rawTpl, head, int64(hc.Buf.Len()))
		if err != nil {
			ps.mu.Lock()
			ps.CustomTemplateName = ""
			ps.CustomTemplateRaw = nil
			ps.CustomTemplateSpecs = nil
			ps.mu.Unlock()
			return err
		}
		ps.mu.Lock()
		if tplName != "" {
			ps.CustomTemplateName = tplName
		}
		ps.StructFields = fields
		ps.CustomTemplateSpecs = specs
		ps.mu.Unlock()
	}
	return nil
}

// EvaluateCustomTemplateChecksums re-evaluates any loaded custom template's checksum declarations
// against buf using streaming reads (never copying the whole buffer).
func (ps *PanelsState) EvaluateCustomTemplateChecksums(buf *buffer.BinaryBuffer) []checksum.Entry {
	if buf == nil {
		return nil
	}
	ps.mu.Lock()
	rawTpl := ps.CustomTemplateRaw
	ps.mu.Unlock()
	if len(rawTpl) == 0 {
		return nil
	}
	head := buf.GetSlice(0, 256*1024)
	_, _, specs, err := templates.ParseTemplateAutoWithChecksums(rawTpl, head, int64(buf.Len()))
	if err != nil {
		return []checksum.Entry{{
			ID:        "tpl_parse_err",
			Format:    "TEMPLATE",
			Path:      ps.CustomTemplateName,
			Status:    checksum.StatusError,
			CanRepair: false,
			Reason:    "템플릿 재평가 실패: " + err.Error(),
		}}
	}
	ps.mu.Lock()
	ps.CustomTemplateSpecs = specs
	ps.mu.Unlock()
	return checksum.EvaluateTemplateSpecs(buf, int64(buf.Len()), specs)
}

// ClearCustomTemplate reverts to automatic built-in format template detection.
func (ps *PanelsState) ClearCustomTemplate(hc *HexCanvas) {
	ps.mu.Lock()
	ps.CustomTemplateName = ""
	ps.CustomTemplateRaw = nil
	ps.CustomTemplateSpecs = nil
	if hc != nil && hc.Buf != nil {
		head := hc.Buf.GetSlice(0, 256*1024)
		ps.StructFields = templates.ParseBuffer(head)
	}
	ps.mu.Unlock()
}

// ForceResync invalidates cached analysis state so the next Sync re-runs with updated settings.
func (ps *PanelsState) ForceResync() {
	ps.lastBuf = nil
	ps.lastRev = 0
	ps.lastOffset = -1
}

// Sync refreshes cached decodings and forensic statistics only when buffer or cursor changes.
func (ps *PanelsState) Sync(hc *HexCanvas) {
	ps.SyncWithNotify(hc, nil)
}

// SyncWithNotify refreshes cached decodings synchronously for fast cursor views and runs heavy
// buffer-wide forensic analysis asynchronously in a background goroutine for files > 256 KB
// using streaming/bounded readers without materializing Piece Table buffers.
func (ps *PanelsState) SyncWithNotify(hc *HexCanvas, onUpdate func()) {
	if hc == nil || hc.Buf == nil {
		return
	}
	ps.syncCarveMinimapOnUI(hc)
	buf := hc.Buf
	curRev := buf.GetRevision()
	totalLen := buf.Len()
	selStart, selLen := hc.SelectionRange()

	if ps.DisasmArch == "" {
		ps.DisasmArch = "x86-64"
	}

	bufChanged := (buf != ps.lastBuf) || (curRev != ps.lastRev)
	cursorChanged := bufChanged || (hc.CursorOffset != ps.lastOffset) || (ps.DisasmArch != ps.lastArch)
	selChanged := bufChanged || (selStart != ps.lastSelStart) || (selLen != ps.lastSelLen)

	if cursorChanged {
		// Read only 64 bytes around the cursor for Data Inspector (zero full-file copy)
		inspWindow := buf.GetSlice(hc.CursorOffset, 64)
		ps.InspectedRows = inspector.DecodeAt(inspWindow, 0, ps.LittleEndian)
		if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
			r := ps.InspectedRows[ps.selectedInspRow]
			if r.Editable && r.ValueStr != "—" {
				ps.patchEditor.SetText(r.ValueStr)
			}
		}
		// Refresh live disassembly window starting at current cursor offset
		disStart := hc.CursorOffset
		if disStart < 0 {
			disStart = 0
		}
		maxInsts := ps.DisasmCount
		if maxInsts <= 0 {
			maxInsts = 48
		}
		slice := buf.GetSlice(disStart, maxInsts*8)
		ps.DisasmInsts = disasm.Disassemble(ps.DisasmArch, slice, disStart, maxInsts)
		ps.selectedDisasm = 0
	}

	needHash := bufChanged || (ps.HashSelectionOnly && selChanged)
	if bufChanged || needHash {
		blkSz := ps.EntropyBlockSz
		if blkSz <= 0 {
			blkSz = 64
		}
		minStrLen := ps.StringsMinLen
		if minStrLen < 3 {
			minStrLen = 4
		}
		ps.mu.Lock()
		customRaw := make([]byte, len(ps.CustomTemplateRaw))
		copy(customRaw, ps.CustomTemplateRaw)
		ps.mu.Unlock()
		filterQ := ps.strFilterEditor.Text()
		hashSelOnly := ps.HashSelectionOnly

		hashStart, hashLen := 0, totalLen
		if hashSelOnly && selLen > 0 {
			hashStart, hashLen = selStart, selLen
		}

		const asyncThreshold = 256 * 1024 // 256 KB
		if totalLen <= asyncThreshold {
			gen := ps.analysisGen.Add(1)
			headSnap := buf.GetSlice(0, totalLen)
			var sig string
			var fields []templates.Field
			var ent analyzer.EntropyReport
			var strs []search.ExtractedString
			var hashes []analyzer.HashEntry

			if bufChanged {
				sig = analyzer.DetectFileSignature(headSnap)
				if len(customRaw) > 0 {
					if _, f, err := templates.ParseTemplateAuto(customRaw, headSnap); err == nil {
						fields = f
					}
				} else {
					fields = templates.ParseBuffer(headSnap)
				}
				ent = analyzer.AnalyzeDistributionReader(buf, totalLen, blkSz)
				strs = search.ExtractStringsReader(buf, totalLen, minStrLen, 250)
			}
			if needHash {
				hashes = computeHashEntries(buf, hashStart, hashLen)
			}

			ps.mu.Lock()
			if ps.analysisGen.Load() == gen && buf.GetRevision() == curRev {
				if bufChanged {
					ps.Signature = sig
					ps.StructFields = fields
					ps.EntropyRep = ent
					ps.AllStrings = strs
					ps.applyStringFilterLocked(filterQ)
				}
				if needHash {
					ps.Hashes = hashes
				}
				ps.IsAnalyzing = false
			}
			ps.mu.Unlock()
		} else {
			// Run heavy forensic computation in a background goroutine using thread-safe streaming readers.
			// Results are only committed if buf.GetRevision() still equals startRev.
			gen := ps.analysisGen.Add(1)
			ps.mu.Lock()
			ps.IsAnalyzing = true
			ps.mu.Unlock()

			headSnap := buf.GetSlice(0, 256*1024)

			go func(myGen uint64, startRev uint64, targetBuf *buffer.BinaryBuffer, tLen int, head []byte, doBuf, doHash bool, hStart, hLen, bSz, minLen int, cTpl []byte, fQ string) {
				var sig string
				var fields []templates.Field
				var ent analyzer.EntropyReport
				var strs []search.ExtractedString
				var hashes []analyzer.HashEntry

				if doBuf {
					sig = analyzer.DetectFileSignature(head)
					if len(cTpl) > 0 {
						if _, f, err := templates.ParseTemplateAuto(cTpl, head); err == nil {
							fields = f
						}
					} else {
						fields = templates.ParseBuffer(head)
					}
					if targetBuf.GetRevision() != startRev {
						return
					}
					ent = analyzer.AnalyzeDistributionReader(targetBuf, tLen, bSz)
					if targetBuf.GetRevision() != startRev {
						return
					}
					strs = search.ExtractStringsReader(targetBuf, tLen, minLen, 250)
				}
				if doHash && hLen > 0 {
					if targetBuf.GetRevision() != startRev {
						return
					}
					hashes = computeHashEntries(targetBuf, hStart, hLen)
				}

				ps.mu.Lock()
				if ps.analysisGen.Load() == myGen && targetBuf.GetRevision() == startRev {
					if doBuf {
						ps.Signature = sig
						ps.StructFields = fields
						ps.EntropyRep = ent
						ps.AllStrings = strs
						ps.applyStringFilterLocked(fQ)
					}
					if doHash {
						ps.Hashes = hashes
					}
					ps.IsAnalyzing = false
				}
				ps.mu.Unlock()
				if onUpdate != nil {
					onUpdate()
				}
			}(gen, curRev, buf, totalLen, headSnap, bufChanged, needHash, hashStart, hashLen, blkSz, minStrLen, customRaw, filterQ)
		}
	}

	ps.lastBuf = buf
	ps.lastRev = curRev
	ps.lastOffset = hc.CursorOffset
	ps.lastSelStart = selStart
	ps.lastSelLen = selLen
	ps.lastArch = ps.DisasmArch
}

func computeHashEntries(buf *buffer.BinaryBuffer, start, length int) []analyzer.HashEntry {
	if buf == nil || length <= 0 {
		return nil
	}
	sr := buf.NewSectionReader(start, length)
	entries, err := analyzer.ComputeHashesReader(sr)
	if err != nil {
		return nil
	}
	return entries
}

func (ps *PanelsState) refreshHashes(buf *buffer.BinaryBuffer, selStart, selLen int) {
	if buf == nil {
		return
	}
	start, length := 0, buf.Len()
	if ps.HashSelectionOnly && selLen > 0 {
		start, length = selStart, selLen
	}
	entries := computeHashEntries(buf, start, length)
	ps.mu.Lock()
	ps.Hashes = entries
	ps.mu.Unlock()
}

func (ps *PanelsState) applyStringFilter(q string) {
	ps.mu.Lock()
	ps.applyStringFilterLocked(q)
	ps.mu.Unlock()
}

func (ps *PanelsState) applyStringFilterLocked(q string) {
	ps.lastFilterText = q
	trimmed := strings.ToLower(strings.TrimSpace(q))
	if trimmed == "" {
		ps.FilteredStrs = ps.AllStrings
		return
	}
	out := make([]search.ExtractedString, 0, 32)
	for _, s := range ps.AllStrings {
		if strings.Contains(strings.ToLower(s.Text), trimmed) {
			out = append(out, s)
		}
	}
	ps.FilteredStrs = out
}

// LayoutLeftDock renders the Structure Templates Tree (top) and Bookmark Manager (bottom).
func (ps *PanelsState) LayoutLeftDock(gtx C, th *WorkstationTheme, hc *HexCanvas, onAddBookmark func(), onLoadTemplate func()) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	ps.mu.Lock()
	sig := ps.Signature
	structFields := ps.StructFields
	customTplName := ps.CustomTemplateName
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	// Process clicks
	if ps.btnLoadTemplate.Clicked(gtx) && onLoadTemplate != nil {
		onLoadTemplate()
	}
	if ps.btnClearTemplate.Clicked(gtx) {
		ps.ClearCustomTemplate(hc)
	}
	for i := 0; i < len(structFields) && i < maxRowClicks; i++ {
		if ps.structClicks[i].Clicked(gtx) && hc != nil {
			f := structFields[i]
			hc.SetHighlight(f.Offset, f.Size, f.Color, 18)
		}
	}
	if hc != nil && hc.Buf != nil {
		for i := 0; i < len(hc.Buf.Bookmarks) && i < maxRowClicks; i++ {
			if ps.bookmarkClicks[i].Clicked(gtx) {
				ps.selectedBookmark = i
				bm := hc.Buf.Bookmarks[i]
				hc.SetHighlight(bm.Offset, bm.Length, bm.Color, 18)
			}
		}
	}
	if ps.btnAddBookmark.Clicked(gtx) && onAddBookmark != nil {
		onAddBookmark()
	}
	if ps.btnDelBookmark.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedBookmark >= 0 && ps.selectedBookmark < len(hc.Buf.Bookmarks) {
			hc.Buf.Bookmarks = append(
				hc.Buf.Bookmarks[:ps.selectedBookmark],
				hc.Buf.Bookmarks[ps.selectedBookmark+1:]...,
			)
			ps.selectedBookmark = -1
			hc.HighlightLen = 0
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Detected Signature Banner
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						hdr := "파일 형식 (Format)"
						if isAnalyzing {
							hdr = "파일 형식 (Format)  [분석 중...]"
						}
						return DrawLabel(gtx, th, hdr, unit.Sp(10), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						if sig == "" {
							sig = "—"
						}
						return DrawLabel(gtx, th, sig, unit.Sp(11.5), p.StatusOK, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 2. Structure Templates Tree Header with Custom JSON Template Loader
		layout.Rigid(func(gtx C) D {
			h := gtx.Dp(unit.Dp(28))
			w := gtx.Constraints.Max.X
			FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
			FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
			layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						title := fmt.Sprintf("구조체 템플릿 (%d)", len(structFields))
						if customTplName != "" {
							title = fmt.Sprintf("TPL: %s", customTplName)
						}
						return DrawLabel(gtx, th, title, unit.Sp(10.5), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnLoadTemplate, "+ 템플릿", false, customTplName != "")
					}),
					layout.Rigid(func(gtx C) D {
						if customTplName == "" {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ps.btnClearTemplate, "해제", false, false)
						})
					}),
				)
			})
			return D{Size: image.Pt(w, h)}
		}),
		layout.Flexed(0.58, func(gtx C) D {
			count := len(structFields)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.structList.Layout(gtx, count, func(gtx C, i int) D {
				f := structFields[i]
				return ps.structClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.structClicks[i].Hovered() {
						bg = ARGB(0xFF232934)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					indent := unit.Dp(6 + f.Depth*12)
					layout.Inset{Top: unit.Dp(3), Left: indent, Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								prefix := "> "
								if f.Depth > 0 {
									prefix = "- "
								}
								return DrawLabel(gtx, th, prefix+f.Name, unit.Sp(11), ARGB(f.Color), f.Depth == 0)
							}),
							layout.Rigid(func(gtx C) D {
								meta := fmt.Sprintf("0x%04X (%dB) %s", f.Offset, f.Size, f.ValueStr)
								return DrawMonoLabel(gtx, th, meta, unit.Sp(10.5), p.TextAlabaster, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),

		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 3. Bookmarks Header with +Add / Delete Buttons
		layout.Rigid(func(gtx C) D {
			h := gtx.Dp(unit.Dp(28))
			w := gtx.Constraints.Max.X
			FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
			FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
			layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return DrawLabel(gtx, th, "북마크 (Bookmarks)", unit.Sp(11), p.TextSilver, true)
					}),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnAddBookmark, "+ 북마크", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDelBookmark, "삭제", false, false)
					}),
				)
			})
			return D{Size: image.Pt(w, h)}
		}),

		// 4. Bookmarks List
		layout.Flexed(0.42, func(gtx C) D {
			if hc == nil || hc.Buf == nil {
				return D{}
			}
			bms := hc.Buf.Bookmarks
			count := len(bms)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.bookmarkList.Layout(gtx, count, func(gtx C, i int) D {
				bm := bms[i]
				return ps.bookmarkClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(24))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedBookmark {
						bg = ARGB(0xFF243246)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.bookmarkClicks[i].Hovered() {
						bg = ARGB(0xFF27303E)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)
					// Color swatch bar on left edge
					FillBox(gtx, image.Rect(0, 2, 4, rowH-2), ARGB(bm.Color))

					layout.Inset{Top: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawLabel(gtx, th, bm.Label, unit.Sp(11), ARGB(bm.Color), true)
							}),
							layout.Rigid(func(gtx C) D {
								info := fmt.Sprintf("0x%06X [%d B]", bm.Offset, bm.Length)
								return DrawMonoLabel(gtx, th, info, unit.Sp(10.5), p.TextSilver, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

// LayoutRightDock renders the real-time Data Inspector table and Live Value Patcher.
func (ps *PanelsState) LayoutRightDock(gtx C, th *WorkstationTheme, hc *HexCanvas, onBufferPatched func()) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	if ps.btnToggleEndian.Clicked(gtx) {
		ps.LittleEndian = !ps.LittleEndian
		if hc != nil && hc.Buf != nil {
			inspWindow := hc.Buf.GetSlice(hc.CursorOffset, 64)
			ps.InspectedRows = inspector.DecodeAt(inspWindow, 0, ps.LittleEndian)
			if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
				r := ps.InspectedRows[ps.selectedInspRow]
				if r.Editable && r.ValueStr != "—" {
					ps.patchEditor.SetText(r.ValueStr)
				}
			}
		}
	}

	for i := 0; i < len(ps.InspectedRows) && i < len(ps.inspectorClicks); i++ {
		if ps.inspectorClicks[i].Clicked(gtx) {
			ps.selectedInspRow = i
			r := ps.InspectedRows[i]
			if r.Editable && r.ValueStr != "—" {
				ps.patchEditor.SetText(r.ValueStr)
				ps.patchStatusMsg = fmt.Sprintf("%s 편집 준비됨", r.Label)
			}
			if hc != nil {
				hc.SetHighlight(hc.CursorOffset, r.ByteSize, 0xFF56B6C2, 18)
			}
		}
	}

	// Check Enter key submit or Apply button click on Live Patch Editor
	submitPatch := ps.btnApplyPatch.Clicked(gtx)
	for {
		ev, ok := ps.patchEditor.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submitPatch = true
		}
	}
	if submitPatch && hc != nil && hc.Buf != nil {
		if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
			r := ps.InspectedRows[ps.selectedInspRow]
			if r.Editable {
				encoded, err := inspector.EncodeValue(r.TypeID, ps.patchEditor.Text(), ps.LittleEndian)
				if err != nil {
					ps.patchStatusMsg = "오류: " + err.Error()
				} else if hc.Buf.WriteBytes(hc.CursorOffset, encoded, "Inspector Patch "+r.Label) {
					ps.patchStatusMsg = fmt.Sprintf("0x%X에 %s (%dB) 패치 완료", hc.CursorOffset, r.Label, len(encoded))
					ps.Sync(hc)
					if onBufferPatched != nil {
						onBufferPatched()
					}
				}
			}
		}
	}

	offStr := "0x00000000"
	if hc != nil {
		offStr = fmt.Sprintf("0x%08X", hc.CursorOffset)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Header Strip
		layout.Rigid(func(gtx C) D {
			return DrawSectionHeader(gtx, th, "데이터 인스펙터 (Data Inspector)", offStr)
		}),

		// 2. Endianness Toggle Bar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "바이트 순서 (Endianness):", unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(func(gtx C) D {
						lbl := "Little Endian (LE)"
						if !ps.LittleEndian {
							lbl = "Big Endian (BE)"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleEndian, lbl, false, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 3. Decoded Data Table
		layout.Flexed(1, func(gtx C) D {
			return ps.inspectorList.Layout(gtx, len(ps.InspectedRows), func(gtx C, i int) D {
				r := ps.InspectedRows[i]
				return ps.inspectorClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(24))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedInspRow {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.inspectorClicks[i].Hovered() && i != ps.selectedInspRow {
						bg = ARGB(0xFF212630)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(120))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(120))
								col := p.TextSilver
								if i == ps.selectedInspRow {
									col = p.SignalAmber
								}
								return DrawLabel(gtx, th, r.Label, unit.Sp(11), col, i == ps.selectedInspRow)
							}),
							layout.Flexed(1, func(gtx C) D {
								valCol := p.TextAlabaster
								if !r.Editable {
									valCol = p.DiagTeal
								}
								return DrawMonoLabel(gtx, th, r.ValueStr, unit.Sp(11.5), valCol, i == ps.selectedInspRow)
							}),
							layout.Rigid(func(gtx C) D {
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%dB", r.ByteSize), unit.Sp(10), p.TextMuted, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),

		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 4. Live Value Patcher Box at Bottom of Data Inspector
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				selectedType := "int32"
				if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
					selectedType = ps.InspectedRows[ps.selectedInspRow].Label
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						title := fmt.Sprintf("선택 자료형 직접 패치 (%s):", selectedType)
						return DrawLabel(gtx, th, title, unit.Sp(10.5), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return DrawEditorBox(gtx, th, &ps.patchEditor, "새 값 입력 (Dec/0xHex)", unit.Dp(260), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ps.btnApplyPatch, "패치 적용", true, false)
							}),
						)
					}),
					layout.Rigid(func(gtx C) D {
						if ps.patchStatusMsg == "" {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, ps.patchStatusMsg, unit.Sp(10), p.DiagTeal, false)
						})
					}),
				)
			})
		}),
	)
}

var bottomDockTabTitles = [12]string{
	"해시 (Hashes)",
	"엔트로피 (Entropy)",
	"문자열 (Strings)",
	"디스어셈블러 (Disasm)",
	"패턴 검색·치환 (Search)",
	"바이너리 비교 (Diff)",
	"패치 (Patch)",
	"YARA 스캐너",
	"복호화/인코딩 (Crypto)",
	"파일 카빙 (Carving)",
	"PE 분석 (ATT&CK)",
	"IOC 추출 (Artifacts)",
}

// LayoutBottomTabStrip renders the compact 28dp tab strip when the bottom console is collapsed.
// Clicking any tab triggers onExpand(tabIdx) so the user can open any forensic view in one click.
func (ps *PanelsState) LayoutBottomTabStrip(gtx C, th *WorkstationTheme, onExpand func(tabIdx int)) D {
	p := InstrumentColors
	for i := range ps.bottomTabBtns {
		if ps.bottomTabBtns[i].Clicked(gtx) {
			ps.ActiveBottomTab = i
			if onExpand != nil {
				onExpand(i)
			}
		}
	}

	h := gtx.Dp(unit.Dp(28))
	w := gtx.Constraints.Max.X
	FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
	FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
	return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
		layout.Flexed(1, func(gtx C) D {
			return ps.bottomTabList.Layout(gtx, len(bottomDockTabTitles), func(gtx C, i int) D {
				return DrawTabButton(gtx, th, &ps.bottomTabBtns[i], bottomDockTabTitles[i], false)
			})
		}),
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Left: unit.Dp(8), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return DrawLabel(gtx, th, "탭 클릭 시 패널 열기", unit.Sp(10.5), p.TextSilver, false)
			})
		}),
	)
}

// LayoutBottomDock renders the 9-Tab Forensics, Disassembly, Patch, YARA & Crypto Console.
func (ps *PanelsState) LayoutBottomDock(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	p := InstrumentColors
	FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

	for i := range ps.bottomTabBtns {
		if ps.bottomTabBtns[i].Clicked(gtx) {
			ps.ActiveBottomTab = i
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Scrollable Tab Strip Header
		layout.Rigid(func(gtx C) D {
			h := gtx.Dp(unit.Dp(28))
			w := gtx.Constraints.Max.X
			FillRect(gtx, image.Pt(w, h), p.HeaderStrip)
			FillBox(gtx, image.Rect(0, h-1, w, h), p.HairlineRule)
			return ps.bottomTabList.Layout(gtx, len(bottomDockTabTitles), func(gtx C, i int) D {
				return DrawTabButton(gtx, th, &ps.bottomTabBtns[i], bottomDockTabTitles[i], ps.ActiveBottomTab == i)
			})
		}),

		// 2. Active Tab Content
		layout.Flexed(1, func(gtx C) D {
			switch ps.ActiveBottomTab {
			case 0:
				return ps.layoutHashesTab(gtx, th, hc)
			case 1:
				return ps.layoutEntropyTab(gtx, th, hc)
			case 2:
				return ps.layoutStringsTab(gtx, th, hc)
			case 3:
				return ps.layoutDisasmTab(gtx, th, hc)
			case 4:
				return ps.layoutSearchReplaceTab(gtx, th, hc)
			case 5:
				return ps.layoutDiffTab(gtx, th, hc, allBuffers, splitDiffActive, onToggleSplitDiff)
			case 6:
				return ps.layoutPatchTab(gtx, th, hc, allBuffers)
			case 7:
				return ps.layoutYARATab(gtx, th, hc)
			case 8:
				return ps.layoutCryptoTab(gtx, th, hc)
			case 9:
				return ps.layoutCarveTab(gtx, th, hc)
			case 10:
				return ps.layoutPEAnalysisTab(gtx, th, hc)
			default:
				return ps.layoutIOCTab(gtx, th, hc)
			}
		}),
	)
}

func (ps *PanelsState) layoutHashesTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	if ps.btnToggleHashMode.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.HashSelectionOnly = !ps.HashSelectionOnly
		s, l := hc.SelectionRange()
		ps.refreshHashes(hc.Buf, s, l)
	}
	ps.mu.Lock()
	hashes := ps.Hashes
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	for i := 0; i < len(hashes) && i < len(ps.hashCopyBtns); i++ {
		if ps.hashCopyBtns[i].Clicked(gtx) {
			platform.SetClipboardText(hashes[i].Digest)
		}
	}

	scopeText := "범위: 전체 버퍼"
	if hc != nil && hc.Buf != nil {
		if ps.HashSelectionOnly {
			s, l := hc.SelectionRange()
			scopeText = fmt.Sprintf("범위: 선택 영역 0x%08X (%d bytes)", s, l)
		} else {
			scopeText = fmt.Sprintf("범위: 전체 버퍼 (%d bytes)", hc.Buf.Len())
		}
	}
	if isAnalyzing {
		scopeText += "  [백그라운드 분석 중...]"
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						btnLbl := "모드: 전체 파일 해시"
						if ps.HashSelectionOnly {
							btnLbl = "모드: 선택 영역만 해시"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleHashMode, btnLbl, false, ps.HashSelectionOnly)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, scopeText, unit.Sp(11), p.SignalAmber, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return ps.hashList.Layout(gtx, len(hashes), func(gtx C, i int) D {
				h := hashes[i]
				rowH := gtx.Dp(unit.Dp(25))
				w := gtx.Constraints.Max.X
				bg := p.BilletPanel
				if i%2 == 1 {
					bg = ARGB(0xFF171A1F)
				}
				FillRect(gtx, image.Pt(w, rowH), bg)

				layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							gtx.Constraints.Min.X = gtx.Dp(unit.Dp(180))
							gtx.Constraints.Max.X = gtx.Dp(unit.Dp(180))
							return DrawLabel(gtx, th, h.Algorithm, unit.Sp(11), p.TextSilver, true)
						}),
						layout.Flexed(1, func(gtx C) D {
							return DrawMonoLabel(gtx, th, h.Digest, unit.Sp(11.5), p.TextAlabaster, false)
						}),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ps.hashCopyBtns[i], "복사", false, false)
						}),
					)
				})
				return D{Size: image.Pt(w, rowH)}
			})
		}),
	)
}

func (ps *PanelsState) layoutEntropyTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	ps.mu.Lock()
	rep := ps.EntropyRep
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// 1. Statistical Readout Bar
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						txt := fmt.Sprintf("Shannon Entropy: %.4f / 8.0000 bits", rep.OverallEntropy)
						if isAnalyzing {
							txt += "  [분석 중...]"
						}
						return DrawMonoLabel(gtx, th, txt, unit.Sp(11.5), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "분류: "+rep.Classification, unit.Sp(11), p.DiagTeal, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Rigid(func(gtx C) D {
						stats := fmt.Sprintf(
							"0x00 비율: %.1f%%  |  ASCII 비율: %.1f%%  |  최빈 바이트: 0x%02X (%d회)",
							rep.NullByteRatio*100, rep.PrintableRatio*100, rep.MostFrequentByte, rep.MostFrequentCount,
						)
						return DrawMonoLabel(gtx, th, stats, unit.Sp(11), p.TextSilver, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),

		// 2. GPU Custom-Painted Block Entropy Heatmap & 256-Bin Byte Histogram
		layout.Flexed(1, func(gtx C) D {
			sz := gtx.Constraints.Max
			if sz.X <= 24 || sz.Y <= 40 {
				return D{Size: sz}
			}
			FillRect(gtx, sz, p.ChassisSlate)

			heatLeft := 14
			heatW := sz.X - 28
			heatTop := 6
			heatH := 18

			// Handle click on Block Entropy Heatmap strip
			defer clip.Rect{Max: sz}.Push(gtx.Ops).Pop()
			event.Op(gtx.Ops, &ps.heatmapTag)
			for {
				ev, ok := gtx.Event(pointer.Filter{
					Target: &ps.heatmapTag,
					Kinds:  pointer.Press,
				})
				if !ok {
					break
				}
				if pe, isP := ev.(pointer.Event); isP && pe.Kind == pointer.Press {
					px, py := int(pe.Position.X), int(pe.Position.Y)
					if py >= heatTop && py <= heatTop+heatH && px >= heatLeft && px <= heatLeft+heatW && len(rep.BlockEntropies) > 0 && hc != nil {
						idx := (px - heatLeft) * len(rep.BlockEntropies) / heatW
						if idx >= 0 && idx < len(rep.BlockEntropies) {
							hc.SelectRange(rep.BlockEntropies[idx].Offset, 16, 18)
						}
					}
				}
			}

			// Draw Block Entropy Heatmap Strip
			FillBox(gtx, image.Rect(heatLeft, heatTop, heatLeft+heatW, heatTop+heatH), p.InputWell)
			nBlocks := len(rep.BlockEntropies)
			if nBlocks > 0 {
				for i, blk := range rep.BlockEntropies {
					x0 := heatLeft + (i*heatW)/nBlocks
					x1 := heatLeft + ((i+1)*heatW)/nBlocks
					if x1 <= x0 {
						x1 = x0 + 1
					}
					ratio := blk.Entropy / 8.0
					col := ARGB(0xFF385A7C)
					if ratio >= 0.85 {
						col = p.AlertRust
					} else if ratio >= 0.72 {
						col = p.SignalAmber
					} else if ratio >= 0.45 {
						col = p.DiagTeal
					}
					FillBox(gtx, image.Rect(x0, heatTop+1, x1, heatTop+heatH-1), col)
				}
			}
			StrokeBox1px(gtx, image.Rect(heatLeft, heatTop, heatLeft+heatW, heatTop+heatH), p.HairlineRule)

			// Draw 256-Bin Byte Distribution Histogram
			histTop := heatTop + heatH + 8
			histBottom := sz.Y - 18
			histH := histBottom - histTop
			if histH > 12 && rep.MaxCount > 0 {
				FillBox(gtx, image.Rect(heatLeft, histTop+histH/2, heatLeft+heatW, histTop+histH/2+1), ARGB(0xFF1D2129))
				FillBox(gtx, image.Rect(heatLeft, histBottom, heatLeft+heatW, histBottom+1), p.HairlineRule)

				for bVal := 0; bVal < 256; bVal++ {
					cnt := rep.ByteCounts[bVal]
					if cnt == 0 {
						continue
					}
					x0 := heatLeft + (bVal*heatW)/256
					x1 := heatLeft + ((bVal+1)*heatW)/256
					if x1 <= x0 {
						x1 = x0 + 1
					}
					norm := math.Pow(float64(cnt)/float64(rep.MaxCount), 0.55)
					barH := int(norm * float64(histH))
					if barH < 2 {
						barH = 2
					}
					barCol := ClassifyByteColor(byte(bVal), false)
					if bVal == 0 {
						barCol = ARGB(0xFF4E5666)
					}
					FillBox(gtx, image.Rect(x0, histBottom-barH, x1, histBottom), barCol)
				}
			}

			// Draw X-Axis Ticks (0x00, 0x20, 0x40, 0x7F, 0x80, 0xC0, 0xFF)
			ticks := []int{0x00, 0x20, 0x40, 0x7F, 0x80, 0xC0, 0xFF}
			for _, tk := range ticks {
				tx := heatLeft + (tk*(heatW-28))/255
				lbl := fmt.Sprintf("0x%02X", tk)
				stack := op.Offset(image.Pt(tx, sz.Y-15)).Push(gtx.Ops)
				DrawMonoLabel(gtx, th, lbl, unit.Sp(9.5), p.TextMuted, false)
				stack.Pop()
			}

			return D{Size: sz}
		}),
	)
}

func (ps *PanelsState) layoutStringsTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	if curFilter := ps.strFilterEditor.Text(); curFilter != ps.lastFilterText {
		ps.applyStringFilter(curFilter)
	}

	ps.mu.Lock()
	filtered := ps.FilteredStrs
	allCount := len(ps.AllStrings)
	isAnalyzing := ps.IsAnalyzing
	ps.mu.Unlock()

	for i := 0; i < len(filtered) && i < maxRowClicks; i++ {
		if ps.strClicks[i].Clicked(gtx) && hc != nil {
			s := filtered[i]
			hc.SelectRange(s.Offset, s.Length, 18)
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "실시간 문자열 필터:", unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ps.strFilterEditor, "ASCII / UTF-16LE 문자열 검색...", unit.Dp(260), false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx C) D {
						info := fmt.Sprintf("%d개 표시 (전체 %d개 추출)", len(filtered), allCount)
						if isAnalyzing {
							info += "  [분석 중...]"
						}
						return DrawLabel(gtx, th, info, unit.Sp(11), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			count := len(filtered)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.strList.Layout(gtx, count, func(gtx C, i int) D {
				s := filtered[i]
				return ps.strClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.strClicks[i].Hovered() {
						bg = ARGB(0xFF232A36)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(95))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(95))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", s.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(60))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(60))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", s.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(75))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(75))
								return DrawMonoLabel(gtx, th, s.Encoding, unit.Sp(10.5), p.DiagTeal, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, s.Text, unit.Sp(11.5), p.TextAlabaster, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

func (ps *PanelsState) layoutDiffTab(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	return ps.layoutDiffTabInner(gtx, th, hc, allBuffers, splitDiffActive, onToggleSplitDiff)
}

func (ps *PanelsState) layoutDisasmTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors

	for i, arch := range disasmArchOptions {
		if ps.btnDisasmArch[i].Clicked(gtx) && ps.DisasmArch != arch {
			ps.DisasmArch = arch
			ps.Sync(hc)
		}
	}

	if ps.btnDisasmEntry.Clicked(gtx) && hc != nil && hc.Buf != nil {
		target := 0x0200
		if target >= hc.Buf.Len() {
			target = 0
		}
		hc.SelectRange(target, 1, 18)
		ps.Sync(hc)
	}

	if ps.btnPatchNOP.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedDisasm >= 0 && ps.selectedDisasm < len(ps.DisasmInsts) {
			inst := ps.DisasmInsts[ps.selectedDisasm]
			if inst.Category == "DATA" {
				ps.disasmStatusMsg = "차단: 미확인 데이터(db/.word)는 NOP 패치할 수 없습니다"
			} else if inst.Length <= 0 || inst.Length > 15 || inst.Offset < 0 || inst.Offset+inst.Length > hc.Buf.Len() {
				ps.disasmStatusMsg = "차단: 잘못된 명령어 길이로 NOP 패치가 취소되었습니다"
			} else if (ps.DisasmArch == "ARM64" || ps.DisasmArch == "RISC-V" || ps.DisasmArch == "MIPS32") && inst.Length != 4 {
				ps.disasmStatusMsg = "차단: 32-bit 고정폭 아키텍처는 4바이트 명령어만 NOP 패치 가능합니다"
			} else {
				nopPattern := []byte{0x90}
				switch ps.DisasmArch {
				case "ARM64":
					nopPattern = []byte{0x1F, 0x20, 0x03, 0xD5} // AArch64 NOP
				case "RISC-V":
					nopPattern = []byte{0x13, 0x00, 0x00, 0x00} // addi x0, x0, 0
				case "MIPS32":
					nopPattern = []byte{0x00, 0x00, 0x00, 0x00} // sll $zero, $zero, 0
				}
				if hc.Buf.FillRange(inst.Offset, inst.Length, nopPattern) {
					ps.disasmStatusMsg = fmt.Sprintf("0x%08X (%d B) NOP 패치 완료", inst.Offset, inst.Length)
					ps.Sync(hc)
				}
			}
		}
	}

	if ps.btnCopyDisasm.Clicked(gtx) {
		var sb strings.Builder
		for _, inst := range ps.DisasmInsts {
			sb.WriteString(fmt.Sprintf("0x%08X  %-22s  %-8s %s\n", inst.Offset, inst.HexStr, inst.Mnemonic, inst.Operands))
		}
		platform.SetClipboardText(sb.String())
	}

	for i := 0; i < len(ps.DisasmInsts) && i < maxRowClicks; i++ {
		if ps.disasmClicks[i].Clicked(gtx) && hc != nil {
			ps.selectedDisasm = i
			inst := ps.DisasmInsts[i]
			hc.SetHighlight(inst.Offset, inst.Length, 0xFFE5A93C, 18)
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[0], "x86-64", false, ps.DisasmArch == "x86-64")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[1], "x86-32", false, ps.DisasmArch == "x86-32")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[2], "ARM64", false, ps.DisasmArch == "ARM64")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[3], "RISC-V", false, ps.DisasmArch == "RISC-V")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmArch[4], "MIPS32", false, ps.DisasmArch == "MIPS32")
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDisasmEntry, "스텁(0x0200)", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnPatchNOP, "선택 NOP 패치", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnCopyDisasm, "목록 복사", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						msg := fmt.Sprintf("%s 실시간 디코딩 (%d insts)", ps.DisasmArch, len(ps.DisasmInsts))
						if ps.disasmStatusMsg != "" {
							msg = ps.disasmStatusMsg
						}
						return DrawLabel(gtx, th, msg, unit.Sp(11), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			count := len(ps.DisasmInsts)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.disasmList.Layout(gtx, count, func(gtx C, i int) D {
				inst := ps.DisasmInsts[i]
				return ps.disasmClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedDisasm {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.disasmClicks[i].Hovered() && i != ps.selectedDisasm {
						bg = ARGB(0xFF222832)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					mnCol := p.TextAlabaster
					switch inst.Category {
					case "FLOW":
						mnCol = p.SignalAmber
					case "STACK":
						mnCol = p.LogicBlue
					case "ALU":
						mnCol = p.DiagTeal
					case "NOP":
						mnCol = p.TextMuted
					case "SYS":
						mnCol = p.AlertRust
					}

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(95))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(95))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", inst.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(185))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(185))
								return DrawMonoLabel(gtx, th, inst.HexStr, unit.Sp(11), p.TextSilver, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(75))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(75))
								return DrawMonoLabel(gtx, th, inst.Mnemonic, unit.Sp(11.5), mnCol, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(240))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(240))
								return DrawMonoLabel(gtx, th, inst.Operands, unit.Sp(11.5), p.TextAlabaster, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(65))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(65))
								return DrawMonoLabel(gtx, th, "["+inst.Category+"]", unit.Sp(10), mnCol, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								if inst.Comment == "" {
									return D{}
								}
								return DrawMonoLabel(gtx, th, "; "+inst.Comment, unit.Sp(10.5), p.TextMuted, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

func (ps *PanelsState) layoutSearchReplaceTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors

	runFind := ps.btnFindAll.Clicked(gtx)
	for {
		ev, ok := ps.findQueryEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			runFind = true
		}
	}

	if runFind && hc != nil && hc.Buf != nil {
		q := strings.TrimSpace(ps.findQueryEd.Text())
		total := hc.Buf.Len()
		matches, err := search.SearchHexPatternReader(hc.Buf, total, q, 250)
		if err != nil || len(matches) == 0 {
			matches = search.SearchTextReader(hc.Buf, total, q, false, 250)
		}
		ps.SearchMatches = matches
		ps.selectedMatch = 0
		ps.searchStatusMsg = fmt.Sprintf("검색 완료: %d건 일치", len(matches))
		if len(matches) > 0 {
			hc.SelectRange(matches[0].Offset, matches[0].Length, 18)
		}
	}

	parseReplacePayload := func() ([]byte, error) {
		rawRep := strings.TrimSpace(ps.replaceValEd.Text())
		tokens, err := search.ParseHexPattern(rawRep)
		if err == nil && len(tokens) > 0 {
			out := make([]byte, 0, len(tokens))
			for _, t := range tokens {
				if !t.IsWildcard {
					out = append(out, t.Value)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		}
		return []byte(rawRep), nil
	}

	if ps.btnReplaceOne.Clicked(gtx) && hc != nil && hc.Buf != nil {
		if ps.selectedMatch >= 0 && ps.selectedMatch < len(ps.SearchMatches) {
			rep, err := parseReplacePayload()
			if err == nil && len(rep) > 0 {
				m := ps.SearchMatches[ps.selectedMatch]
				if hc.Buf.WriteBytes(m.Offset, rep, "Pattern Replace") {
					ps.Sync(hc)
					ps.searchStatusMsg = fmt.Sprintf("0x%08X 위치 %d 바이트 치환 완료", m.Offset, len(rep))
				}
			}
		}
	}

	if ps.btnReplaceAll.Clicked(gtx) && hc != nil && hc.Buf != nil && len(ps.SearchMatches) > 0 {
		rep, err := parseReplacePayload()
		if err == nil && len(rep) > 0 {
			curLen := hc.Buf.Len()
			ops := make([]buffer.PatchOp, 0, len(ps.SearchMatches))
			lastEnd := 0
			for _, m := range ps.SearchMatches {
				if m.Offset < lastEnd || m.Offset >= curLen {
					continue
				}
				end := m.Offset + len(rep)
				if end > curLen {
					end = curLen
				}
				if end > m.Offset {
					ops = append(ops, buffer.PatchOp{
						Offset: m.Offset,
						Data:   rep[:end-m.Offset],
					})
					lastEnd = end
				}
			}
			if hc.Buf.WriteBatch(ops, "Batch Replace All") {
				ps.Sync(hc)
				ps.searchStatusMsg = fmt.Sprintf("일괄 치환 완료: 총 %d건 원자적 패치됨 (단일 Undo 지원)", len(ops))
			} else {
				ps.searchStatusMsg = "일괄 치환: 변경된 바이트가 없습니다"
			}
		}
	}

	for i := 0; i < len(ps.SearchMatches) && i < maxRowClicks; i++ {
		if ps.searchClicks[i].Clicked(gtx) && hc != nil {
			ps.selectedMatch = i
			m := ps.SearchMatches[i]
			hc.SelectRange(m.Offset, m.Length, 18)
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "검색 패턴:", unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ps.findQueryEd, "Hex (41 47 ??) / Text", unit.Dp(165), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnFindAll, "전체 검색 (Find All)", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "치환 값:", unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawEditorBox(gtx, th, &ps.replaceValEd, "치환 Hex / Text", unit.Dp(150), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnReplaceOne, "선택 치환", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnReplaceAll, "전체 일괄 치환", false, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, ps.searchStatusMsg, unit.Sp(11), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			count := len(ps.SearchMatches)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.searchList.Layout(gtx, count, func(gtx C, i int) D {
				m := ps.SearchMatches[i]
				return ps.searchClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i == ps.selectedMatch {
						bg = ARGB(0xFF24334A)
					} else if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.searchClicks[i].Hovered() && i != ps.selectedMatch {
						bg = ARGB(0xFF222832)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(105))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(105))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", m.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(70))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(70))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", m.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(320))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(320))
								return DrawMonoLabel(gtx, th, m.PreviewHex, unit.Sp(11), p.TextAlabaster, false)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "|"+m.PreviewASCII+"|", unit.Sp(11), p.DiagTeal, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}

func (ps *PanelsState) layoutDiffTabInner(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, splitDiffActive bool, onToggleSplitDiff func(targetIdx int)) D {
	p := InstrumentColors
	if ps.btnNextTarget.Clicked(gtx) && len(allBuffers) > 0 {
		ps.diffTargetIdx = (ps.diffTargetIdx + 1) % len(allBuffers)
	}
	if ps.btnDiffModeByte.Clicked(gtx) {
		ps.StructDiffView = false
	}
	if ps.btnDiffModeStruct.Clicked(gtx) {
		ps.StructDiffView = true
	}
	if ps.btnRunDiff.Clicked(gtx) && hc != nil && hc.Buf != nil && len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		target := allBuffers[ps.diffTargetIdx]
		const maxDiffWindow = 16 * 1024 * 1024 // 16 MB memory safety cap
		leftLen := hc.Buf.Len()
		rightLen := target.Len()
		ps.diffNoticeMsg = ""
		if leftLen > maxDiffWindow || rightLen > maxDiffWindow {
			ps.diffNoticeMsg = " (대용량 보호: 원시 비교는 앞 16MB)"
		}
		leftSlice := hc.Buf.GetSlice(0, minInt(leftLen, maxDiffWindow))
		rightSlice := target.GetSlice(0, minInt(rightLen, maxDiffWindow))
		ps.DiffEntries = diff.Compare(leftSlice, rightSlice, 200)
		// Run streaming Structure-Aware Diff (zero full-file copy)
		ps.StructDiff = diff.CompareStructures(hc.Buf, int64(leftLen), target, int64(rightLen))
		if ps.StructDiff.Fallback && ps.StructDiffView {
			ps.StructDiffView = false
		}
	}
	if ps.btnToggleSplitDiff.Clicked(gtx) && onToggleSplitDiff != nil && len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		onToggleSplitDiff(ps.diffTargetIdx)
	}

	for i := 0; i < len(ps.DiffEntries) && i < maxRowClicks; i++ {
		if ps.diffClicks[i].Clicked(gtx) && hc != nil {
			d := ps.DiffEntries[i]
			hc.SelectRange(d.Offset, d.Length, 18)
			if ps.Hooks.JumpStructDiff != nil {
				ps.Hooks.JumpStructDiff(ps.diffTargetIdx, d.Offset, d.Length, d.Offset, d.Length)
			}
		}
	}
	for i := 0; i < len(ps.StructDiff.Entries) && i < maxRowClicks; i++ {
		if ps.structDiffClicks[i].Clicked(gtx) && hc != nil {
			se := ps.StructDiff.Entries[i]
			lOff, lLen := int(se.LeftOffset), int(se.LeftLength)
			rOff, rLen := int(se.RightOffset), int(se.RightLength)
			if lOff >= 0 {
				if lLen <= 0 {
					lLen = 1
				}
				hc.SetHighlight(lOff, lLen, 0xFFE5A93C, 18)
			}
			if ps.Hooks.JumpStructDiff != nil {
				ps.Hooks.JumpStructDiff(ps.diffTargetIdx, lOff, lLen, rOff, rLen)
			}
		}
	}

	targetName := "열린 탭 없음"
	if len(allBuffers) > 0 {
		if ps.diffTargetIdx >= len(allBuffers) {
			ps.diffTargetIdx = 0
		}
		targetName = fmt.Sprintf("대상 탭 [%d]: %s (%d B)", ps.diffTargetIdx+1, allBuffers[ps.diffTargetIdx].DisplayName(), allBuffers[ps.diffTargetIdx].Len())
	}

	structTabLbl := "구조 Diff"
	if ps.StructDiff.Supported {
		structTabLbl = fmt.Sprintf("구조 Diff (%s: %d건)", ps.StructDiff.Format, len(ps.StructDiff.Entries))
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnNextTarget, targetName, false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnRunDiff, "비교 실행 (Compare)", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						lbl := "좌우 분할 비교 (Split)"
						if splitDiffActive {
							lbl = "분할 비교 종료"
						}
						return DrawInstrumentButton(gtx, th, &ps.btnToggleSplitDiff, lbl, false, splitDiffActive)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDiffModeByte, fmt.Sprintf("바이트 Diff (%d)", len(ps.DiffEntries)), false, !ps.StructDiffView)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ps.btnDiffModeStruct, structTabLbl, false, ps.StructDiffView)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						msg := ""
						if ps.StructDiff.Fallback && ps.StructDiff.FallbackNote != "" {
							msg = ps.StructDiff.FallbackNote
						} else if ps.StructDiff.Supported && len(ps.StructDiff.Entries) == 0 && len(ps.DiffEntries) > 0 {
							msg = fmt.Sprintf("%s 구조 차이 0건 (원시 바이트/패딩 차이 %d건)%s", ps.StructDiff.Format, len(ps.DiffEntries), ps.diffNoticeMsg)
						} else if ps.StructDiff.Partial {
							msg = fmt.Sprintf("%s 부분 구조 분석 완료 (%d건)%s", ps.StructDiff.Format, len(ps.StructDiff.Entries), ps.diffNoticeMsg)
						} else {
							msg = fmt.Sprintf("바이트 차이 %d건%s", len(ps.DiffEntries), ps.diffNoticeMsg)
						}
						return DrawLabel(gtx, th, msg, unit.Sp(10.5), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			if ps.StructDiffView {
				if ps.StructDiff.Fallback {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, ps.StructDiff.FallbackNote, unit.Sp(11), p.TextSilver, false)
					})
				}
				if len(ps.StructDiff.Entries) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, "구조적 차이가 없습니다 (비교 실행을 누르거나 바이트 Diff에서 원시 패딩 차이를 확인하세요).", unit.Sp(11), p.TextMuted, false)
					})
				}
				cnt := len(ps.StructDiff.Entries)
				if cnt > maxRowClicks {
					cnt = maxRowClicks
				}
				return ps.structDiffList.Layout(gtx, cnt, func(gtx C, i int) D {
					se := ps.StructDiff.Entries[i]
					return ps.structDiffClicks[i].Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						rowH := gtx.Dp(unit.Dp(24))
						w := gtx.Constraints.Max.X
						bg := p.BilletPanel
						if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						if ps.structDiffClicks[i].Hovered() {
							bg = ARGB(0xFF243040)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)

						kindCol := p.SignalAmber
						switch se.Kind {
						case diff.ChangeAdded:
							kindCol = p.StatusOK
						case diff.ChangeRemoved:
							kindCol = p.AlertRust
						case diff.ChangeMoved:
							kindCol = p.DiagTeal
						}
						offInfo := fmt.Sprintf("L:0x%X(%dB) R:0x%X(%dB)", max(0, int(se.LeftOffset)), se.LeftLength, max(0, int(se.RightOffset)), se.RightLength)
						if se.LeftOffset < 0 {
							offInfo = fmt.Sprintf("L:-  R:0x%X(%dB)", se.RightOffset, se.RightLength)
						} else if se.RightOffset < 0 {
							offInfo = fmt.Sprintf("L:0x%X(%dB)  R:-", se.LeftOffset, se.LeftLength)
						}

						layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(78))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(78))
									return DrawLabel(gtx, th, string(se.Kind), unit.Sp(10.5), kindCol, true)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(245))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(245))
									return DrawMonoLabel(gtx, th, se.Path, unit.Sp(10.5), p.TextAlabaster, true)
								}),
								layout.Flexed(1, func(gtx C) D {
									return DrawMonoLabel(gtx, th, fmt.Sprintf("%s  ->  %s", se.LeftValue, se.RightValue), unit.Sp(10.5), p.DiagTeal, false)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(195))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(195))
									return DrawMonoLabel(gtx, th, offInfo, unit.Sp(10), p.TextMuted, false)
								}),
							)
						})
						return D{Size: image.Pt(w, rowH)}
					})
				})
			}

			count := len(ps.DiffEntries)
			if count > maxRowClicks {
				count = maxRowClicks
			}
			return ps.diffList.Layout(gtx, count, func(gtx C, i int) D {
				d := ps.DiffEntries[i]
				structPath := ""
				if ps.StructDiff.Supported {
					structPath = diff.FindPathAtOffset(ps.StructDiff.LeftNodes, int64(d.Offset))
				}
				return ps.diffClicks[i].Layout(gtx, func(gtx C) D {
					pointer.CursorPointer.Add(gtx.Ops)
					rowH := gtx.Dp(unit.Dp(23))
					w := gtx.Constraints.Max.X
					bg := p.BilletPanel
					if i%2 == 1 {
						bg = ARGB(0xFF171A1F)
					}
					if ps.diffClicks[i].Hovered() {
						bg = ARGB(0xFF282226)
					}
					FillRect(gtx, image.Pt(w, rowH), bg)

					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(90))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(90))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", d.Offset), unit.Sp(11), p.SignalAmber, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(52))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(52))
								return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", d.Length), unit.Sp(10.5), p.TextMuted, false)
							}),
							layout.Rigid(func(gtx C) D {
								if structPath == "" {
									return D{}
								}
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(185))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(185))
								return DrawMonoLabel(gtx, th, "["+structPath+"]", unit.Sp(10), p.StatusOK, false)
							}),
							layout.Flexed(0.5, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "현재: "+d.LeftHex, unit.Sp(10.5), p.TextAlabaster, false)
							}),
							layout.Flexed(0.5, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "대상: "+d.RightHex, unit.Sp(10.5), p.DiagTeal, false)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				})
			})
		}),
	)
}
