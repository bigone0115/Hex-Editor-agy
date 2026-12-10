package ui

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gioui.org/layout"
	"gioui.org/widget"

	"hex_editor_agy/internal/analyzer"
	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/diff"
	"hex_editor_agy/internal/disasm"
	"hex_editor_agy/internal/inspector"
	"hex_editor_agy/internal/search"
	"hex_editor_agy/internal/templates"
)

// PanelsState holds cached forensic data and interactive widget states for the 3 docks.
type PanelsState struct {
	// Cached buffer tracking
	mu                sync.Mutex
	analysisGen       atomic.Uint64
	hashGen           atomic.Uint64
	tplGen            atomic.Uint64
	analysisCancel    context.CancelFunc
	hashCancel        context.CancelFunc
	analysisTarget    *buffer.BinaryBuffer
	hashTarget        *buffer.BinaryBuffer
	analysisProgress  int
	analysisStage     string
	btnCancelAnalysis widget.Clickable
	bufAnalyzing      bool
	hashAnalyzing     bool
	IsAnalyzing       bool
	lastBuf           *buffer.BinaryBuffer
	lastRev       uint64
	lastOffset    int
	lastSelStart  int
	lastSelLen    int
	lastArch      string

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
	btnLoadTemplate     widget.Clickable
	btnEditTemplate     widget.Clickable
	btnClearTemplate    widget.Clickable
	structList          widget.List
	bookmarkList        widget.List
	structClicks        VirtualClickPool
	bookmarkClicks      VirtualClickPool
	selectedStruct      int
	structEditEd        widget.Editor
	btnApplyStructEdit  widget.Clickable
	structAutoChecksum  bool
	btnToggleAutoCS     widget.Clickable
	structEditMsg       string
	btnAddBookmark      widget.Clickable
	btnDelBookmark      widget.Clickable
	btnExportBM         widget.Clickable
	btnImportBM         widget.Clickable
	selectedBookmark    int
	bmEditLabelEd       widget.Editor
	bmEditCommentEd     widget.Editor
	btnSaveBMComment    widget.Clickable
	bmStatusMsg         string

	// Right Dock (Data Inspector & Live Patch / Undo History Timeline)
	LittleEndian      bool
	btnToggleEndian   widget.Clickable
	showHistoryView   bool
	btnToggleHistory  widget.Clickable
	historyList       widget.List
	historyClicks     VirtualClickPool
	btnHistoryReset0  widget.Clickable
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

	// Bottom Dock (Forensics Console Tabs: 0=Hashes..5=Diff, 6=Patch, 7=YARA, 8=Crypto, 9=Carve, 10=PE Analysis, 11=IOC, 12=XREF, 13=Visual)
	ActiveBottomTab  int
	bottomTabList    widget.List
	bottomTabBtns    [14]widget.Clickable
	bottomCatBtns    [4]widget.Clickable
	bottomCatLastTab [4]int
	V31             V31TabsState
	V35             V35TabsState
	IOC             IOCTabState
	XRef            XRefTabState
	Visual          VisualTabState
	Hooks           BottomDockHooks

	// Tab 0: Hashes
	HashSelectionOnly bool
	btnToggleHashMode widget.Clickable
	hashList          widget.List
	hashCopyBtns      [16]widget.Clickable

	// Tab 1: Entropy & Histogram
	heatmapTag int

	// Tab 2: Strings Extractor
	strFilterEditor  widget.Editor
	lastFilterText   string
	strEncFilter     int // 0=ALL, 1=ASCII, 2=UTF-16LE
	btnStrEnc        [3]widget.Clickable
	btnExportStrings widget.Clickable
	strStatusMsg     string
	strList          widget.List
	strClicks        VirtualClickPool

	// Tab 3: Multi-Architecture Disassembler (x86-64 / x86-32 / ARM64 / RISC-V / MIPS32)
	DisasmArch         string
	btnDisasmArch      [5]widget.Clickable
	DisasmInsts        []disasm.Instruction
	DisasmBlocks       []disasm.BasicBlock
	disasmList         widget.List
	disasmClicks       VirtualClickPool
	disasmBranchClicks VirtualClickPool
	disasmShowCFG      bool
	btnToggleDisasmCFG widget.Clickable
	disasmCFGList      widget.List
	disasmCFGClicks    VirtualClickPool
	selectedDisasm     int
	btnDisasmEntry   widget.Clickable
	btnPatchNOP      widget.Clickable
	btnInvertBranch  widget.Clickable
	btnForceJump     widget.Clickable
	btnPatchRet0     widget.Clickable
	btnPatchRet1     widget.Clickable
	disasmAsmEd      widget.Editor
	btnApplyAsmPatch widget.Clickable
	btnCopyDisasm    widget.Clickable
	disasmStatusMsg  string

	// Tab 4: Batch Pattern Search & Replace
	findQueryEd       widget.Editor
	replaceValEd      widget.Editor
	SearchMatches     []search.Match
	searchBuf         *buffer.BinaryBuffer
	searchRev         uint64
	searchList        widget.List
	searchClicks      VirtualClickPool
	selectedMatch     int
	searchUseRegex    bool
	searchModeIdx     int // 0=Auto(Hex/Text), 1=Regex, 2=UTF-16LE, 3=UTF-16BE, 4=int32(LE), 5=uint32(LE), 6=uint32(BE), 7=float32(LE), 8=float64(LE)
	btnSearchRegex    widget.Clickable
	btnFindAll        widget.Clickable
	btnFindPrev       widget.Clickable
	btnFindNext       widget.Clickable
	btnBookmarkSearch widget.Clickable
	btnReplaceOne     widget.Clickable
	btnReplaceAll     widget.Clickable
	searchStatusMsg   string

	// Tab 5: Binary Diff & Structure-Aware Diff
	diffList           widget.List
	diffClicks         VirtualClickPool
	structDiffList     widget.List
	structDiffClicks   VirtualClickPool
	btnRunDiff         widget.Clickable
	btnNextTarget      widget.Clickable
	btnToggleSplitDiff widget.Clickable
	btnDiffModeByte    widget.Clickable
	btnDiffModeStruct  widget.Clickable
	btnToggleResync    widget.Clickable
	btnDiffPrev        widget.Clickable
	btnDiffNext        widget.Clickable
	btnMergeR2L        widget.Clickable
	btnMergeL2R        widget.Clickable
	diffTargetIdx      int
	selectedDiff       int
	diffLeftBuf        *buffer.BinaryBuffer
	diffLeftRev        uint64
	diffRightBuf       *buffer.BinaryBuffer
	diffRightRev       uint64
	diffNoticeMsg      string
	DiffStats          diff.DiffStats
	ResyncDiffMode     bool
	ResyncDiff         diff.ResyncResult
	StructDiff         diff.StructDiffResult
	StructDiffView     bool
}

var disasmArchOptions = [5]string{"x86-64", "x86-32", "ARM64", "RISC-V", "MIPS32"}

// NewPanelsState initializes all dock widget states.
func NewPanelsState() *PanelsState {
	ps := &PanelsState{
		LittleEndian:       true,
		selectedInspRow:    5, // default int32
		selectedStruct:     -1,
		structAutoChecksum: true,
		selectedBookmark:   -1,
		selectedDiff:       -1,
		StringsMinLen:      4,
		EntropyBlockSz:     64,
		DisasmCount:        48,
		DisasmArch:         "x86-64",
		bottomCatLastTab:   [4]int{0, 4, 3, 7},
	}
	ps.structList.Axis = layout.Vertical
	ps.bookmarkList.Axis = layout.Vertical
	ps.inspectorList.Axis = layout.Vertical
	ps.historyList.Axis = layout.Vertical
	ps.bmEditLabelEd.SingleLine = true
	ps.bmEditLabelEd.Submit = true
	ps.bmEditCommentEd.SingleLine = true
	ps.bmEditCommentEd.Submit = true
	ps.hashList.Axis = layout.Vertical
	ps.strList.Axis = layout.Vertical
	ps.disasmList.Axis = layout.Vertical
	ps.disasmCFGList.Axis = layout.Vertical
	ps.searchList.Axis = layout.Vertical
	ps.diffList.Axis = layout.Vertical
	ps.structDiffList.Axis = layout.Vertical
	ps.bottomTabList.Axis = layout.Horizontal
	ps.bottomTabList.ScrollAnyAxis = true
	ps.V31.init()
	ps.V35.init()
	ps.IOC.init()
	ps.XRef.init()
	ps.Visual.init()
	ps.patchEditor.SingleLine = true
	ps.patchEditor.Submit = true
	ps.structEditEd.SingleLine = true
	ps.structEditEd.Submit = true
	ps.disasmAsmEd.SingleLine = true
	ps.disasmAsmEd.Submit = true
	ps.strFilterEditor.SingleLine = true
	ps.findQueryEd.SingleLine = true
	ps.findQueryEd.Submit = true
	ps.findQueryEd.SetText("41 47 59 ??")
	ps.replaceValEd.SingleLine = true
	ps.replaceValEd.Submit = true
	ps.replaceValEd.SetText("90 90 90 90")
	return ps
}

// SetCustomTemplate applies a user-loaded JSON or dynamic script (.hexpat/.bt) template to the active buffer.
func (ps *PanelsState) SetCustomTemplate(name string, rawTpl []byte, hc *HexCanvas) error {
	ps.tplGen.Add(1)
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
	ps.tplGen.Add(1)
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

const defaultProgressNotifyInterval = 120 * time.Millisecond

// progressReaderAt wraps an io.ReaderAt with cooperative context cancellation
// and throttled percentage progress callbacks (in >=5% steps and >=minInterval apart).
type progressReaderAt struct {
	ctx          context.Context
	r            io.ReaderAt
	totalSize    int64
	minPct       int
	maxPct       int
	minInterval  time.Duration
	lastPct      atomic.Int32
	lastEmitNano atomic.Int64
	onPct        func(pct int)
}

func newProgressReaderAt(ctx context.Context, r io.ReaderAt, totalSize int64, minPct, maxPct int, onPct func(int)) *progressReaderAt {
	if maxPct < minPct {
		maxPct = minPct
	}
	pr := &progressReaderAt{
		ctx:         ctx,
		r:           r,
		totalSize:   totalSize,
		minPct:      minPct,
		maxPct:      maxPct,
		minInterval: defaultProgressNotifyInterval,
		onPct:       onPct,
	}
	pr.lastPct.Store(-1)
	pr.lastEmitNano.Store(time.Now().UnixNano())
	return pr
}

func (p *progressReaderAt) ReadAt(b []byte, off int64) (int, error) {
	if p.ctx != nil {
		if err := p.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := p.r.ReadAt(b, off)
	if n > 0 && p.totalSize > 0 && p.onPct != nil {
		end := off + int64(n)
		if end > p.totalSize {
			end = p.totalSize
		}
		span := p.maxPct - p.minPct
		pct := p.minPct + int((end*int64(span))/p.totalSize)
		if pct > p.maxPct {
			pct = p.maxPct
		}
		prev := int(p.lastPct.Load())
		if prev < 0 || pct >= prev+5 || pct == p.maxPct {
			now := time.Now().UnixNano()
			prevEmit := p.lastEmitNano.Load()
			if p.minInterval <= 0 || now-prevEmit >= p.minInterval.Nanoseconds() {
				if p.lastPct.CompareAndSwap(int32(prev), int32(pct)) {
					p.lastEmitNano.Store(now)
					p.onPct(pct)
				}
			}
		}
	}
	return n, err
}

// AnalysisProgress returns a thread-safe snapshot of background forensic analysis status.
func (ps *PanelsState) AnalysisProgress() (analyzing bool, pct int, stage string) {
	if ps == nil {
		return false, 0, ""
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.IsAnalyzing, ps.analysisProgress, ps.analysisStage
}

// CancelBackgroundAnalysis cooperatively cancels running buffer-wide forensics and hash workers.
func (ps *PanelsState) CancelBackgroundAnalysis() {
	if ps == nil {
		return
	}
	ps.analysisGen.Add(1)
	ps.hashGen.Add(1)
	ps.mu.Lock()
	aCancel := ps.analysisCancel
	hCancel := ps.hashCancel
	ps.analysisCancel = nil
	ps.hashCancel = nil
	ps.analysisTarget = nil
	ps.hashTarget = nil
	wasBusy := ps.bufAnalyzing || ps.hashAnalyzing || ps.IsAnalyzing
	ps.bufAnalyzing = false
	ps.hashAnalyzing = false
	ps.IsAnalyzing = false
	ps.analysisProgress = 0
	if wasBusy {
		ps.analysisStage = "분석 취소됨"
	}
	ps.mu.Unlock()
	if aCancel != nil {
		aCancel()
	}
	if hCancel != nil {
		hCancel()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// CancelForBuffer cancels any in-flight async scans targeting buf (e.g., on tab close or disk reload).
func (ps *PanelsState) CancelForBuffer(buf *buffer.BinaryBuffer) {
	if ps == nil || buf == nil {
		return
	}
	ps.mu.Lock()
	var aCancel, hCancel context.CancelFunc
	if ps.analysisTarget == buf {
		ps.analysisGen.Add(1)
		aCancel = ps.analysisCancel
		ps.analysisCancel = nil
		ps.analysisTarget = nil
		ps.bufAnalyzing = false
	}
	if ps.hashTarget == buf {
		ps.hashGen.Add(1)
		hCancel = ps.hashCancel
		ps.hashCancel = nil
		ps.hashTarget = nil
		ps.hashAnalyzing = false
	}
	ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
	if !ps.IsAnalyzing {
		ps.analysisProgress = 0
		ps.analysisStage = ""
	}
	ps.mu.Unlock()
	if aCancel != nil {
		aCancel()
	}
	if hCancel != nil {
		hCancel()
	}

	ps.IOC.cancelIfBuffer(buf)
	ps.XRef.cancelIfBuffer(buf)
	ps.V35.cancelIfBuffer(buf)
	ps.V31.cancelYARAIfBuffer(buf)
}

// Reset clears all cached buffer references and transient panel results (called when all tabs close).
func (ps *PanelsState) Reset() {
	ps.analysisGen.Add(1)
	ps.hashGen.Add(1)
	ps.tplGen.Add(1)
	ps.mu.Lock()
	aCancel := ps.analysisCancel
	hCancel := ps.hashCancel
	ps.analysisCancel = nil
	ps.hashCancel = nil
	ps.analysisTarget = nil
	ps.hashTarget = nil
	ps.bufAnalyzing = false
	ps.hashAnalyzing = false
	ps.IsAnalyzing = false
	ps.analysisProgress = 0
	ps.analysisStage = ""
	ps.Signature = ""
	ps.StructFields = nil
	ps.Hashes = nil
	ps.EntropyRep = analyzer.EntropyReport{}
	ps.AllStrings = nil
	ps.FilteredStrs = nil
	ps.mu.Unlock()
	if aCancel != nil {
		aCancel()
	}
	if hCancel != nil {
		hCancel()
	}

	ps.lastBuf = nil
	ps.lastRev = 0
	ps.lastOffset = -1
	ps.lastSelStart = 0
	ps.lastSelLen = 0
	ps.InspectedRows = nil
	ps.DisasmInsts = nil
	ps.DisasmBlocks = nil
	ps.disasmShowCFG = false
	ps.selectedBookmark = -1
	ps.selectedStruct = -1
	ps.structEditMsg = ""
	ps.patchStatusMsg = ""
	ps.disasmStatusMsg = ""
	ps.strStatusMsg = ""
	ps.SearchMatches = nil
	ps.searchBuf = nil
	ps.searchRev = 0
	ps.selectedMatch = 0
	ps.searchStatusMsg = ""
	ps.DiffEntries = nil
	ps.StructDiff = diff.StructDiffResult{}
	ps.diffLeftBuf = nil
	ps.diffLeftRev = 0
	ps.diffRightBuf = nil
	ps.diffRightRev = 0
	ps.diffTargetIdx = 0
	ps.diffNoticeMsg = ""
	ps.V31.reset()
	ps.V35.reset()
	ps.IOC.reset()
	ps.XRef.reset()
	ps.Visual.reset()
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
	if onUpdate == nil && ps.Hooks.Invalidate != nil {
		onUpdate = ps.Hooks.Invalidate
	}
	ps.syncCarveMinimapOnUI(hc)
	buf := hc.Buf
	curRev := buf.GetRevision()
	totalLen := buf.Len()
	selStart, selLen := hc.SelectionRange()

	if ps.DisasmArch == "" {
		ps.DisasmArch = "x86-64"
	}

	tabSwitched := buf != ps.lastBuf
	bufChanged := tabSwitched || (curRev != ps.lastRev)
	cursorChanged := bufChanged || (hc.CursorOffset != ps.lastOffset) || (ps.DisasmArch != ps.lastArch)
	selChanged := bufChanged || (selStart != ps.lastSelStart) || (selLen != ps.lastSelLen)

	if tabSwitched {
		ps.selectedBookmark = -1
		ps.selectedStruct = -1
		ps.structEditMsg = ""
		ps.patchStatusMsg = ""
		ps.disasmStatusMsg = ""
	}

	if cursorChanged {
		// Check whether the cursor simply jumped to an instruction already in the current disassembly window.
		keepDisasmWindow := false
		disasmHitIdx := -1
		if !bufChanged && ps.DisasmArch == ps.lastArch && len(ps.DisasmInsts) > 0 {
			for i, inst := range ps.DisasmInsts {
				if inst.Offset == hc.CursorOffset {
					keepDisasmWindow = true
					disasmHitIdx = i
					break
				}
			}
		}
		if !keepDisasmWindow && (hc.CursorOffset != ps.lastOffset || ps.DisasmArch != ps.lastArch) {
			ps.disasmStatusMsg = ""
		}
		// Read only 64 bytes around the cursor for Data Inspector (zero full-file copy)
		inspWindow := buf.GetSlice(hc.CursorOffset, 64)
		ps.InspectedRows = inspector.DecodeAt(inspWindow, 0, ps.LittleEndian)
		if ps.selectedInspRow >= 0 && ps.selectedInspRow < len(ps.InspectedRows) {
			r := ps.InspectedRows[ps.selectedInspRow]
			if r.Editable && r.ValueStr != "—" {
				ps.patchEditor.SetText(r.ValueStr)
			} else if !r.Editable {
				ps.patchEditor.SetText("")
			}
		}
		if keepDisasmWindow {
			ps.selectedDisasm = disasmHitIdx
		} else {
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
			ps.DisasmBlocks = disasm.BuildBasicBlocks(ps.DisasmInsts)
			ps.selectedDisasm = 0
			ps.disasmList.Position = layout.Position{}
		}
	}

	needHash := bufChanged || (ps.HashSelectionOnly && selChanged)
	const asyncThreshold = 256 * 1024 // 256 KB

	if bufChanged {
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
		tplVersion := ps.tplGen.Load()
		filterQ := ps.strFilterEditor.Text()
		gen := ps.analysisGen.Add(1)

		if totalLen <= asyncThreshold {
			ps.mu.Lock()
			prevCancel := ps.analysisCancel
			ps.analysisCancel = nil
			ps.analysisTarget = nil
			ps.mu.Unlock()
			if prevCancel != nil {
				prevCancel()
			}

			headSnap := buf.GetSlice(0, totalLen)
			sig := analyzer.DetectFileSignature(headSnap)
			var fields []templates.Field
			if len(customRaw) > 0 {
				if _, f, err := templates.ParseTemplateAuto(customRaw, headSnap); err == nil {
					fields = f
				}
			} else {
				fields = templates.ParseBuffer(headSnap)
			}
			ent := analyzer.AnalyzeDistributionReader(buf, totalLen, blkSz)
			strs := search.ExtractStringsReader(buf, totalLen, minStrLen, 2000)

			ps.mu.Lock()
			if ps.analysisGen.Load() == gen {
				ps.bufAnalyzing = false
				if buf.GetRevision() == curRev {
					ps.Signature = sig
					if ps.tplGen.Load() == tplVersion {
						ps.StructFields = fields
					}
					ps.EntropyRep = ent
					ps.AllStrings = strs
					ps.applyStringFilterLocked(filterQ)
				}
				ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
				if !ps.IsAnalyzing {
					ps.analysisProgress = 100
					ps.analysisStage = ""
				}
			}
			ps.mu.Unlock()
		} else {
			ctx, cancel := context.WithCancel(context.Background())
			ps.mu.Lock()
			prevCancel := ps.analysisCancel
			ps.analysisCancel = cancel
			ps.analysisTarget = buf
			ps.bufAnalyzing = true
			ps.IsAnalyzing = true
			ps.analysisProgress = 5
			ps.analysisStage = "시그니처·템플릿"
			ps.mu.Unlock()
			if prevCancel != nil {
				prevCancel()
			}

			headSnap := buf.GetSlice(0, 256*1024)
			notify := onUpdate
			go func(myGen, startRev, tplVer uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, tLen int, head []byte, bSz, minLen int, cTpl []byte, fQ string) {
				defer runCancel()
				lastNotify := time.Now()
				updateStage := func(pct int, stage string) {
					if ps.analysisGen.Load() != myGen {
						return
					}
					ps.mu.Lock()
					if ps.analysisGen.Load() == myGen {
						ps.analysisProgress = pct
						if stage != "" {
							ps.analysisStage = stage
						}
					}
					ps.mu.Unlock()
					if notify != nil && time.Since(lastNotify) >= defaultProgressNotifyInterval {
						lastNotify = time.Now()
						notify()
					}
				}
				finishCancelled := func() {
					ps.mu.Lock()
					if ps.analysisGen.Load() == myGen {
						ps.bufAnalyzing = false
						ps.analysisCancel = nil
						ps.analysisTarget = nil
						ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
						if !ps.IsAnalyzing {
							ps.analysisProgress = 0
						}
					}
					ps.mu.Unlock()
					if notify != nil {
						notify()
					}
				}

				sig := analyzer.DetectFileSignature(head)
				var fields []templates.Field
				if len(cTpl) > 0 {
					if _, f, err := templates.ParseTemplateAuto(cTpl, head); err == nil {
						fields = f
					}
				} else {
					fields = templates.ParseBuffer(head)
				}
				if runCtx.Err() != nil || targetBuf.GetRevision() != startRev || ps.analysisGen.Load() != myGen {
					finishCancelled()
					return
				}

				updateStage(15, "엔트로피 분석")
				entReader := newProgressReaderAt(runCtx, targetBuf, int64(tLen), 15, 55, func(pct int) {
					updateStage(pct, "엔트로피 분석")
				})
				ent := analyzer.AnalyzeDistributionReader(entReader, tLen, bSz)
				if runCtx.Err() != nil || targetBuf.GetRevision() != startRev || ps.analysisGen.Load() != myGen {
					finishCancelled()
					return
				}

				updateStage(55, "문자열 추출")
				strReader := newProgressReaderAt(runCtx, targetBuf, int64(tLen), 55, 95, func(pct int) {
					updateStage(pct, "문자열 추출")
				})
				strs := search.ExtractStringsReader(strReader, tLen, minLen, 2000)
				if runCtx.Err() != nil {
					finishCancelled()
					return
				}

				ps.mu.Lock()
				if ps.analysisGen.Load() == myGen {
					ps.bufAnalyzing = false
					ps.analysisCancel = nil
					ps.analysisTarget = nil
					if targetBuf.GetRevision() == startRev {
						ps.Signature = sig
						if ps.tplGen.Load() == tplVer {
							ps.StructFields = fields
						}
						ps.EntropyRep = ent
						ps.AllStrings = strs
						ps.applyStringFilterLocked(fQ)
					}
					ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
					if !ps.IsAnalyzing {
						ps.analysisProgress = 100
						ps.analysisStage = ""
					}
				}
				ps.mu.Unlock()
				if notify != nil {
					notify()
				}
			}(gen, curRev, tplVersion, ctx, cancel, buf, totalLen, headSnap, blkSz, minStrLen, customRaw, filterQ)
		}
	}

	if needHash {
		hashStart, hashLen := 0, totalLen
		if ps.HashSelectionOnly && selLen > 0 {
			hashStart, hashLen = selStart, selLen
		}
		ps.scheduleHashRefresh(buf, curRev, hashStart, hashLen, onUpdate)
	}

	ps.lastBuf = buf
	ps.lastRev = curRev
	ps.lastOffset = hc.CursorOffset
	ps.lastSelStart = selStart
	ps.lastSelLen = selLen
	ps.lastArch = ps.DisasmArch
}

func (ps *PanelsState) scheduleHashRefresh(buf *buffer.BinaryBuffer, startRev uint64, start, length int, onUpdate func()) {
	if buf == nil {
		return
	}
	if onUpdate == nil && ps.Hooks.Invalidate != nil {
		onUpdate = ps.Hooks.Invalidate
	}
	myHashGen := ps.hashGen.Add(1)
	const asyncThreshold = 256 * 1024
	if length <= asyncThreshold {
		ps.mu.Lock()
		prevCancel := ps.hashCancel
		ps.hashCancel = nil
		ps.hashTarget = nil
		ps.mu.Unlock()
		if prevCancel != nil {
			prevCancel()
		}
		entries := computeHashEntries(buf, start, length)
		ps.mu.Lock()
		if ps.hashGen.Load() == myHashGen {
			ps.hashAnalyzing = false
			if buf.GetRevision() == startRev {
				ps.Hashes = entries
			}
			ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
		}
		ps.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	ps.mu.Lock()
	prevCancel := ps.hashCancel
	ps.hashCancel = cancel
	ps.hashTarget = buf
	ps.hashAnalyzing = true
	ps.IsAnalyzing = true
	if !ps.bufAnalyzing {
		ps.analysisProgress = 5
		ps.analysisStage = "해시 계산"
	}
	ps.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	go func(g, rev uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, hStart, hLen int) {
		defer runCancel()
		var entries []analyzer.HashEntry
		if runCtx.Err() == nil && targetBuf.GetRevision() == rev {
			pr := newProgressReaderAt(runCtx, targetBuf, int64(hStart+hLen), 5, 99, func(pct int) {
				ps.mu.Lock()
				if ps.hashGen.Load() == g && !ps.bufAnalyzing {
					ps.analysisProgress = pct
					ps.analysisStage = "해시 계산"
				}
				ps.mu.Unlock()
				if onUpdate != nil {
					onUpdate()
				}
			})
			sr := io.NewSectionReader(pr, int64(hStart), int64(hLen))
			if res, err := analyzer.ComputeHashesReader(sr); err == nil {
				entries = res
			}
		}
		ps.mu.Lock()
		if ps.hashGen.Load() == g {
			ps.hashAnalyzing = false
			ps.hashCancel = nil
			ps.hashTarget = nil
			if runCtx.Err() == nil && targetBuf.GetRevision() == rev {
				ps.Hashes = entries
			}
			ps.IsAnalyzing = ps.bufAnalyzing || ps.hashAnalyzing
			if !ps.IsAnalyzing {
				ps.analysisProgress = 100
				ps.analysisStage = ""
			}
		}
		ps.mu.Unlock()
		if onUpdate != nil {
			onUpdate()
		}
	}(myHashGen, startRev, ctx, cancel, buf, start, length)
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
	ps.scheduleHashRefresh(buf, buf.GetRevision(), start, length, nil)
}

func (ps *PanelsState) applyStringFilter(q string) {
	ps.mu.Lock()
	ps.applyStringFilterLocked(q)
	ps.mu.Unlock()
}

func (ps *PanelsState) applyStringFilterLocked(q string) {
	ps.lastFilterText = q
	trimmed := strings.ToLower(strings.TrimSpace(q))
	if trimmed == "" && ps.strEncFilter == 0 {
		ps.FilteredStrs = ps.AllStrings
		return
	}
	out := make([]search.ExtractedString, 0, 32)
	for _, s := range ps.AllStrings {
		if ps.strEncFilter == 1 && !strings.EqualFold(s.Encoding, "ASCII") {
			continue
		}
		if ps.strEncFilter == 2 && !strings.Contains(strings.ToUpper(s.Encoding), "UTF-16") {
			continue
		}
		if trimmed != "" && !strings.Contains(strings.ToLower(s.Text), trimmed) {
			continue
		}
		out = append(out, s)
	}
	ps.FilteredStrs = out
}

// StructFieldsSnapshot returns a thread-safe snapshot of the currently parsed structure fields.
func (ps *PanelsState) StructFieldsSnapshot() []templates.Field {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.StructFields
}

// ApplyBuiltinPresetTemplate force-applies a named built-in decoder ("protobuf", "asn1", "wasm")
// to the current buffer (or selection if > 1 byte) and populates the left Structure Tree.
func (ps *PanelsState) ApplyBuiltinPresetTemplate(presetName string, hc *HexCanvas) (int, bool) {
	if hc == nil || hc.Buf == nil || hc.Buf.Len() == 0 {
		return 0, false
	}
	selStart, selLen := hc.SelectionRange()
	var payload []byte
	baseOff := 0
	if selLen > 1 && selLen <= 256*1024 {
		payload = hc.Buf.GetSlice(selStart, selLen)
		baseOff = selStart
	} else {
		n := hc.Buf.Len()
		if n > 128*1024 {
			n = 128 * 1024
		}
		payload = hc.Buf.GetSlice(0, n)
	}
	fields, ok := templates.ParseBuiltinNamedPreset(presetName, payload)
	if !ok {
		return 0, false
	}
	if baseOff > 0 {
		for i := range fields {
			fields[i].Offset += baseOff
		}
	}
	ps.tplGen.Add(1)
	ps.mu.Lock()
	ps.CustomTemplateName = "Preset:" + strings.ToUpper(presetName)
	ps.CustomTemplateRaw = nil
	ps.CustomTemplateSpecs = nil
	ps.StructFields = fields
	ps.mu.Unlock()
	return len(fields), true
}
