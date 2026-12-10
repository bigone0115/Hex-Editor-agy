package ui

import (
	"context"
	"encoding/hex"
	"fmt"
	"image"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/crypto"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/yara"
)

const (
	maxV31WorkWindow  = 16 * 1024 * 1024 // 16 MB memory safety cap for patch/crypto operations
	maxXORBruteWindow = 2 * 1024 * 1024  // 2 MB cap for 16-candidate XOR brute-force memory safety
	maxPatchFileBytes = 64 * 1024 * 1024 // 64 MB cap for loading external patch files
	maxYARAFileBytes  = 2 * 1024 * 1024  // 2 MB cap for loading external .yar files
	maxYARAResultRow  = 256
	maxXORCandRow     = 32
)

// BottomDockHooks wires OS file dialogs, new-tab creation, dual-canvas diff jump, and status banner updates.
type BottomDockHooks struct {
	OpenFileAsync     func(title string, onSelected func(path string))
	SaveFileAsync     func(title, defaultName string, onSelected func(path string))
	BrowseFolderAsync func(title string, onSelected func(dirPath string))
	OpenNewTab        func(title string, data []byte)
	SetStatus         func(msg string)
	Invalidate        func()
	ChecksumOptions   func() checksum.InspectOptions
	RootDir            func() string
	JumpStructDiff     func(targetIdx int, leftOff, leftLen, rightOff, rightLen int)
	OpenTemplateEditor func()
}

// yaraFlatRow flattens a RuleMatch + StringHit for fast virtual scrolling and click-to-jump.
type yaraFlatRow struct {
	RuleName string
	StringID string
	Offset   int
	Length   int
	Preview  string
	Desc     string
}

// V31TabsState holds widget states for the 3 v3.1 Bottom Dock tabs:
// Tab 6: Binary Patch Export/Apply, Tab 7: YARA Scanner, Tab 8: Crypto/Encoding & XOR Brute-Force.
type V31TabsState struct {
	// --- Tab 6: Binary Patch Export / Apply ---
	patchFormatIdx   int // 0=IPS, 1=BPS, 2=BSDIFF, 3=C, 4=Python
	patchUseTabBase  bool
	patchBaseTabIdx  int
	btnPatchFormat   widget.Clickable
	btnPatchBaseMode widget.Clickable
	btnPatchBaseNext widget.Clickable
	btnPatchExport   widget.Clickable
	btnPatchApply    widget.Clickable
	btnPatchCopyCode widget.Clickable
	patchStatusMsg   string
	patchLastScript  string
	patchSummaryText string

	// --- Tab 7: YARA Scanner ---
	yaraMu         sync.Mutex
	yaraGen        atomic.Uint64
	yaraCancel     context.CancelFunc
	yaraProgress   int
	yaraBusy       bool
	yaraBusyBuf    *buffer.BinaryBuffer
	yaraBuf        *buffer.BinaryBuffer
	yaraRev        uint64
	yaraRuleEd     widget.Editor
	btnYARAScan    widget.Clickable
	btnYARACancel  widget.Clickable
	btnYARALoad    widget.Clickable
	btnYARADefault widget.Clickable
	yaraRows       []yaraFlatRow
	yaraList       widget.List
	yaraClicks     VirtualClickPool
	yaraSelected   int
	yaraStatusMsg  string

	// --- Tab 8: Crypto / Encoding / XOR Brute-Force ---
	cryptoAlgIdx     int
	cryptoResultAlg  crypto.Algorithm
	cryptoBuf        *buffer.BinaryBuffer
	cryptoRev        uint64
	cryptoDecrypt    bool
	cryptoKeyEd      widget.Editor
	cryptoIVEd       widget.Editor
	btnCryptoAlg       widget.Clickable
	btnCryptoMode      widget.Clickable
	btnCryptoRun       widget.Clickable
	btnCryptoBrute     widget.Clickable
	btnCryptoAddPipe   widget.Clickable
	btnCryptoRunPipe   widget.Clickable
	btnCryptoPopPipe   widget.Clickable
	btnCryptoClearPipe widget.Clickable
	btnCryptoPresetB64 widget.Clickable
	btnCryptoPatch     widget.Clickable
	btnCryptoNewTab    widget.Clickable
	btnCryptoCopyHex   widget.Clickable
	pipelineSteps      []crypto.PipelineStep
	cryptoStatusMsg  string
	cryptoOutput     []byte
	cryptoOrigStart  int
	cryptoOrigLen    int
	cryptoPreviewHex string
	cryptoPreviewASC string
	xorMode          bool
	xorCands         []crypto.XORCandidate
	xorList           widget.List
	cryptoToolbarList widget.List
	xorClicks         [maxXORCandRow]widget.Clickable
	xorSelected      int
}

var patchFormatChoices = [5]struct {
	Format patch.Format
	Label  string
	Ext    string
}{
	{patch.FormatIPS, "IPS (.ips)", ".ips"},
	{patch.FormatBPS, "BPS (.bps)", ".bps"},
	{patch.FormatBSDiff, "BSDiff (.bsdiff)", ".bsdiff"},
	{patch.FormatC, "C 패처 (.c)", ".c"},
	{patch.FormatPython, "Python 패처 (.py)", ".py"},
}

func (st *V31TabsState) init() {
	st.cryptoDecrypt = true
	st.yaraSelected = -1
	st.xorSelected = -1
	st.patchStatusMsg = "원본 기준과 패치 포맷을 선택한 뒤 [패치 내보내기] 또는 [패치 파일 적용]을 실행하세요."
	st.yaraStatusMsg = "기본 YARA 룰이 로드되었습니다. [스캔 실행]을 눌러 현재 버퍼를 검사하세요."
	st.cryptoStatusMsg = "Hex 캔버스에서 영역을 선택한 뒤 [변환 미리보기] 또는 [XOR 브루트포스]를 실행하세요."

	st.yaraRuleEd.SingleLine = false
	st.yaraRuleEd.SetText(yara.DefaultSampleRules())
	st.yaraList.Axis = layout.Vertical

	st.cryptoKeyEd.SingleLine = true
	st.cryptoKeyEd.Submit = true
	st.cryptoKeyEd.SetText("0x5A")
	st.cryptoIVEd.SingleLine = true
	st.cryptoIVEd.Submit = true
	st.xorList.Axis = layout.Vertical
	st.cryptoToolbarList.Axis = layout.Horizontal
	st.cryptoToolbarList.ScrollAnyAxis = true
}

func (st *V31TabsState) reset() {
	st.yaraGen.Add(1)
	st.yaraMu.Lock()
	cancelFn := st.yaraCancel
	st.yaraCancel = nil
	st.yaraProgress = 0
	st.yaraBusy = false
	st.yaraBusyBuf = nil
	st.yaraBuf = nil
	st.yaraRev = 0
	st.yaraRows = nil
	st.yaraSelected = -1
	st.yaraStatusMsg = "기본 YARA 룰이 로드되었습니다. [스캔 실행]을 눌러 현재 버퍼를 검사하세요."
	st.yaraMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}

	st.patchBaseTabIdx = 0
	st.cryptoBuf = nil
	st.cryptoRev = 0
	st.cryptoOutput = nil
	st.xorCands = nil
	st.xorMode = false
	st.xorSelected = -1
	st.pipelineSteps = nil
}

func (st *V31TabsState) cancelYARAIfBuffer(target *buffer.BinaryBuffer) {
	st.yaraMu.Lock()
	var cancelFn context.CancelFunc
	if st.yaraBusyBuf == target {
		st.yaraGen.Add(1)
		cancelFn = st.yaraCancel
		st.yaraCancel = nil
		st.yaraBusy = false
		st.yaraBusyBuf = nil
		st.yaraProgress = 0
	}
	st.yaraMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

// CancelYARAScan cooperatively cancels any active streaming YARA scan.
func (ps *PanelsState) CancelYARAScan() {
	st := &ps.V31
	st.yaraGen.Add(1)
	st.yaraMu.Lock()
	cancelFn := st.yaraCancel
	st.yaraCancel = nil
	wasBusy := st.yaraBusy
	st.yaraBusy = false
	st.yaraBusyBuf = nil
	st.yaraProgress = 0
	if wasBusy {
		st.yaraStatusMsg = "사용자에 의해 YARA 스캔이 취소되었습니다."
	}
	st.yaraMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if wasBusy && ps.Hooks.Invalidate != nil {
		ps.Hooks.Invalidate()
	}
}

// IsV31EditorFocused returns true when any text input inside the v3.1 tabs holds keyboard focus.
func (ps *PanelsState) IsV31EditorFocused(gtx C) bool {
	return gtx.Source.Focused(&ps.V31.yaraRuleEd) ||
		gtx.Source.Focused(&ps.V31.cryptoKeyEd) ||
		gtx.Source.Focused(&ps.V31.cryptoIVEd)
}

// ===========================================================================
// Tab 6: Binary Patch Export / Apply (.ips, .bps, .bsdiff, .c, .py)
// ===========================================================================

func (ps *PanelsState) layoutPatchTab(gtx C, th *WorkstationTheme, hc *HexCanvas, allBuffers []*buffer.BinaryBuffer) D {
	p := InstrumentColors
	st := &ps.V31

	if st.btnPatchFormat.Clicked(gtx) {
		st.patchFormatIdx = (st.patchFormatIdx + 1) % len(patchFormatChoices)
	}
	if st.btnPatchBaseMode.Clicked(gtx) {
		st.patchUseTabBase = !st.patchUseTabBase
	}
	if st.btnPatchBaseNext.Clicked(gtx) && len(allBuffers) > 0 {
		st.patchBaseTabIdx = (st.patchBaseTabIdx + 1) % len(allBuffers)
	}
	if st.btnPatchCopyCode.Clicked(gtx) && st.patchLastScript != "" {
		if platform.SetClipboardText(st.patchLastScript) {
			st.patchStatusMsg = fmt.Sprintf("생성된 패처 스크립트(%d bytes)를 클립보드에 복사했습니다.", len(st.patchLastScript))
		} else {
			st.patchStatusMsg = "클립보드 복사 실패: 다른 프로그램이 클립보드를 사용 중일 수 있습니다."
		}
	}

	if st.btnPatchExport.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.handlePatchExport(hc, allBuffers)
	}
	if st.btnPatchApply.Clicked(gtx) && hc != nil && hc.Buf != nil {
		ps.handlePatchApply(hc)
	}

	fmtChoice := patchFormatChoices[st.patchFormatIdx%len(patchFormatChoices)]
	baseLbl := "기준: 디스크 원본 파일"
	if st.patchUseTabBase {
		baseLbl = "기준: 비교 대상 탭"
	}
	tabTargetLbl := "탭 없음"
	if len(allBuffers) > 0 {
		if st.patchBaseTabIdx >= len(allBuffers) {
			st.patchBaseTabIdx = 0
		}
		tabTargetLbl = fmt.Sprintf("원본 탭 [%d]: %s", st.patchBaseTabIdx+1, allBuffers[st.patchBaseTabIdx].DisplayName())
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnPatchBaseMode, baseLbl, false, st.patchUseTabBase)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if !st.patchUseTabBase {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnPatchBaseNext, tabTargetLbl, false, false)
					}),
					layout.Rigid(func(gtx C) D {
						if !st.patchUseTabBase {
							return D{}
						}
						return layout.Spacer{Width: unit.Dp(6)}.Layout(gtx)
					}),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnPatchFormat, "포맷: "+fmtChoice.Label, false, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnPatchExport, "패치 내보내기 (Export)", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnPatchApply, "패치 파일 적용 (Apply)", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if st.patchLastScript == "" {
							return D{}
						}
						return DrawInstrumentButton(gtx, th, &st.btnPatchCopyCode, "스크립트 복사", false, false)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, st.patchStatusMsg, unit.Sp(11.5), p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						summary := st.patchSummaryText
						if summary == "" {
							summary = "지원 포맷: IPS (<=16MB, RLE), BPS (CRC32 무결성 검증), BSDiff (BSDIFF40 읽기 + BSDIFFZ1 생성/적용), 독립 실행형 C99 / Python 3 패처 스크립트.\n패치 적용 결과는 원본 버퍼 보호를 위해 항상 새 탭으로 열립니다."
						}
						lbl := material.Label(th.Mat, unit.Sp(11), summary)
						lbl.Font = th.MonoFont
						lbl.Color = p.TextSilver
						return lbl.Layout(gtx)
					}),
				)
			})
		}),
	)
}

func (ps *PanelsState) resolvePatchOriginalReader(hc *HexCanvas, allBuffers []*buffer.BinaryBuffer, maxBytes int64) (io.ReaderAt, int64, string, func(), error) {
	st := &ps.V31
	if st.patchUseTabBase {
		if len(allBuffers) == 0 {
			return nil, 0, "", nil, fmt.Errorf("비교 기준 탭이 없습니다")
		}
		if st.patchBaseTabIdx >= len(allBuffers) {
			st.patchBaseTabIdx = 0
		}
		baseBuf := allBuffers[st.patchBaseTabIdx]
		if int64(baseBuf.Len()) > maxBytes {
			return nil, 0, "", nil, fmt.Errorf("원본 탭 크기가 안전 상한(%dMB)을 초과했습니다", maxBytes/(1024*1024))
		}
		return baseBuf, int64(baseBuf.Len()), baseBuf.DisplayName(), func() {}, nil
	}
	if hc.Buf.FilePath == "" {
		return nil, 0, "", nil, fmt.Errorf("디스크 원본 파일 경로가 없습니다. [기준: 비교 대상 탭]을 선택하거나 먼저 파일을 저장하세요")
	}
	f, err := os.Open(hc.Buf.FilePath)
	if err != nil {
		return nil, 0, "", nil, fmt.Errorf("디스크 원본 파일 열기 실패: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, "", nil, fmt.Errorf("원본 파일 확인 실패: %w", err)
	}
	if fi.Size() > maxBytes {
		_ = f.Close()
		return nil, 0, "", nil, fmt.Errorf("원본 파일 크기가 안전 상한(%dMB)을 초과했습니다", maxBytes/(1024*1024))
	}
	return f, fi.Size(), filepath.Base(hc.Buf.FilePath), func() { _ = f.Close() }, nil
}

func (ps *PanelsState) handlePatchExport(hc *HexCanvas, allBuffers []*buffer.BinaryBuffer) {
	st := &ps.V31
	choice := patchFormatChoices[st.patchFormatIdx%len(patchFormatChoices)]
	maxBytes := int64(patch.MaxPatchOutputSize)
	if choice.Format == patch.FormatC || choice.Format == patch.FormatPython {
		maxBytes = maxV31WorkWindow
	}
	targetSize := int64(hc.Buf.Len())
	if targetSize > maxBytes {
		st.patchStatusMsg = fmt.Sprintf("현재 버퍼 크기가 %s 패치 생성 안전 상한(%dMB)을 초과했습니다.", choice.Label, maxBytes/(1024*1024))
		return
	}
	origR, origSize, origName, closeOrig, err := ps.resolvePatchOriginalReader(hc, allBuffers, maxBytes)
	if err != nil {
		st.patchStatusMsg = "패치 내보내기 실패: " + err.Error()
		return
	}
	defer closeOrig()

	hunks, err := patch.ExtractHunksReader(origR, origSize, hc.Buf, targetSize, maxBytes)
	if err != nil {
		st.patchStatusMsg = "패치 변경 블록 추출 실패: " + err.Error()
		return
	}
	if len(hunks) == 0 && origSize == targetSize {
		st.patchStatusMsg = fmt.Sprintf("원본(%s)과 현재 버퍼 사이에 변경된 바이트가 없습니다.", origName)
		return
	}

	var outBytes []byte
	st.patchLastScript = ""

	switch choice.Format {
	case patch.FormatIPS:
		outBytes, err = patch.CreateIPSReader(origR, origSize, hc.Buf, targetSize)
	case patch.FormatBPS:
		outBytes, err = patch.CreateBPSReader(origR, origSize, hc.Buf, targetSize)
	case patch.FormatBSDiff:
		outBytes, err = patch.CreateBSDiffReader(origR, origSize, hc.Buf, targetSize)
	case patch.FormatC, patch.FormatPython:
		orig := make([]byte, origSize)
		if origSize > 0 {
			if _, rerr := origR.ReadAt(orig, 0); rerr != nil && rerr != io.EOF {
				st.patchStatusMsg = "원본 읽기 실패: " + rerr.Error()
				return
			}
		}
		target := hc.Buf.GetSlice(0, hc.Buf.Len())
		if choice.Format == patch.FormatC {
			script := patch.GenerateCPatcher(orig, target, origName)
			st.patchLastScript = script
			outBytes = []byte(script)
		} else {
			script := patch.GeneratePythonPatcher(orig, target, origName)
			st.patchLastScript = script
			outBytes = []byte(script)
		}
	}
	if err != nil {
		st.patchStatusMsg = "패치 생성 오류: " + err.Error()
		return
	}

	defaultFile := strings.TrimSuffix(hc.Buf.DisplayName(), filepath.Ext(hc.Buf.DisplayName())) + "_patch" + choice.Ext
	st.patchSummaryText = fmt.Sprintf(
		"원본: %s (%d B) -> 현재: %s (%d B)\n포맷: %s | 변경 블록(Hunks): %d건 | 패치 크기: %d B",
		origName, origSize, hc.Buf.DisplayName(), targetSize, choice.Label, len(hunks), len(outBytes),
	)

	if ps.Hooks.SaveFileAsync == nil {
		st.patchStatusMsg = "패치 생성 완료 (저장 대화상자 미연결)."
		return
	}
	ps.Hooks.SaveFileAsync("AGY-HEX — 패치 파일 저장 ("+choice.Label+")", defaultFile, func(savePath string) {
		if werr := patch.WriteFileAtomic(savePath, outBytes); werr != nil {
			st.patchStatusMsg = "패치 파일 저장 실패: " + werr.Error()
			return
		}
		st.patchStatusMsg = fmt.Sprintf("패치 저장 완료: %s (%d bytes, 원자적 저장)", filepath.Base(savePath), len(outBytes))
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(st.patchStatusMsg)
		}
	})
}

func (ps *PanelsState) handlePatchApply(hc *HexCanvas) {
	st := &ps.V31
	if hc.Buf.Len() > maxV31WorkWindow {
		st.patchStatusMsg = "현재 버퍼 크기가 패치 적용 안전 상한(16MB)을 초과했습니다."
		return
	}
	if ps.Hooks.OpenFileAsync == nil {
		return
	}
	orig := hc.Buf.GetSlice(0, hc.Buf.Len())
	origName := hc.Buf.DisplayName()

	ps.Hooks.OpenFileAsync("AGY-HEX — 적용할 패치 파일 선택 (.ips / .bps / .bsdiff)", func(patchPath string) {
		fi, serr := os.Stat(patchPath)
		if serr != nil {
			st.patchStatusMsg = "패치 파일 상태 확인 실패: " + serr.Error()
			return
		}
		if fi.IsDir() || fi.Size() > maxPatchFileBytes {
			st.patchStatusMsg = fmt.Sprintf("패치 파일 크기(%d B)가 안전 상한(64MB)을 초과했거나 디렉터리입니다.", fi.Size())
			return
		}
		rawPatch, err := os.ReadFile(patchPath)
		if err != nil {
			st.patchStatusMsg = "패치 파일 읽기 실패: " + err.Error()
			return
		}
		patched, detectedFmt, err := patch.ApplyAuto(orig, rawPatch)
		if err != nil {
			st.patchStatusMsg = "패치 적용 실패: " + err.Error()
			return
		}
		newTitle := fmt.Sprintf("[PATCHED-%s] %s", detectedFmt, origName)
		if ps.Hooks.OpenNewTab != nil {
			ps.Hooks.OpenNewTab(newTitle, patched)
		}
		st.patchStatusMsg = fmt.Sprintf("%s 패치 적용 완료 -> 새 탭 '%s' (%d bytes) 생성됨", detectedFmt, newTitle, len(patched))
		st.patchSummaryText = fmt.Sprintf("패치 파일: %s (%d B)\n적용 포맷: %s | 원본: %d B -> 결과: %d B", filepath.Base(patchPath), len(rawPatch), detectedFmt, len(orig), len(patched))
		if ps.Hooks.SetStatus != nil {
			ps.Hooks.SetStatus(st.patchStatusMsg)
		}
	})
}

// ===========================================================================
// Tab 7: Built-in YARA Rule Scanner
// ===========================================================================

func flattenYARAMatches(matches []yara.RuleMatch) []yaraFlatRow {
	rows := make([]yaraFlatRow, 0, 32)
	for _, m := range matches {
		if len(m.Hits) == 0 {
			rows = append(rows, yaraFlatRow{
				RuleName: m.RuleName,
				StringID: "(condition)",
				Offset:   0,
				Length:   1,
				Preview:  m.Description,
				Desc:     m.Description,
			})
			continue
		}
		for _, h := range m.Hits {
			rows = append(rows, yaraFlatRow{
				RuleName: m.RuleName,
				StringID: h.StringID,
				Offset:   h.Offset,
				Length:   h.Length,
				Preview:  h.Preview,
				Desc:     m.Description,
			})
		}
	}
	return rows
}

func (ps *PanelsState) layoutYARATab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.V31

	if st.btnYARADefault.Clicked(gtx) {
		st.yaraRuleEd.SetText(yara.DefaultSampleRules())
		st.yaraMu.Lock()
		st.yaraStatusMsg = "내장 기본 YARA 룰 프리셋을 불러왔습니다."
		st.yaraMu.Unlock()
	}
	if st.btnYARALoad.Clicked(gtx) && ps.Hooks.OpenFileAsync != nil {
		ps.Hooks.OpenFileAsync("AGY-HEX — YARA 룰 파일 열기 (.yar / .yara)", func(rulePath string) {
			fi, serr := os.Stat(rulePath)
			if serr != nil {
				st.yaraMu.Lock()
				st.yaraStatusMsg = "YARA 파일 확인 실패: " + serr.Error()
				st.yaraMu.Unlock()
				return
			}
			if fi.IsDir() || fi.Size() > maxYARAFileBytes {
				st.yaraMu.Lock()
				st.yaraStatusMsg = fmt.Sprintf("YARA 파일 크기(%d B)가 안전 상한(2MB)을 초과했습니다.", fi.Size())
				st.yaraMu.Unlock()
				return
			}
			raw, err := os.ReadFile(rulePath)
			if err != nil {
				st.yaraMu.Lock()
				st.yaraStatusMsg = "YARA 파일 열기 실패: " + err.Error()
				st.yaraMu.Unlock()
				return
			}
			st.yaraRuleEd.SetText(string(raw))
			st.yaraMu.Lock()
			st.yaraStatusMsg = fmt.Sprintf("YARA 룰 파일 로드 완료: %s (%d bytes)", filepath.Base(rulePath), len(raw))
			st.yaraMu.Unlock()
		})
	}
	if st.btnYARACancel.Clicked(gtx) {
		ps.CancelYARAScan()
	}
	if st.btnYARAScan.Clicked(gtx) && hc != nil && hc.Buf != nil {
		buf := hc.Buf
		st.yaraMu.Lock()
		alreadyBusy := st.yaraBusy && st.yaraBusyBuf == buf
		st.yaraMu.Unlock()
		if !alreadyBusy {
			rules, err := yara.ParseRules(st.yaraRuleEd.Text())
			if err != nil {
				st.yaraMu.Lock()
				st.yaraStatusMsg = "YARA 파싱 오류: " + err.Error()
				st.yaraMu.Unlock()
			} else {
				scanLen := int64(buf.Len())
				startRev := buf.GetRevision()
				notice := ""
				if scanLen > 256*1024*1024 {
					notice = " (대용량 스트리밍: 앞 256MiB 스캔)"
				}
				myGen := st.yaraGen.Add(1)
				if scanLen <= carveAsyncMinBytes {
					matches := yara.ScanReader(rules, buf, scanLen, 64)
					rows := flattenYARAMatches(matches)
					st.yaraMu.Lock()
					if st.yaraGen.Load() == myGen {
						st.yaraBusy = false
						st.yaraBusyBuf = nil
						if buf.GetRevision() == startRev {
							st.yaraBuf = buf
							st.yaraRev = startRev
							st.yaraRows = rows
							st.yaraSelected = -1
							st.yaraStatusMsg = fmt.Sprintf("스캔 완료: 룰 %d개 검사 -> %d개 매칭 (히트 %d건)%s", len(rules), len(matches), len(rows), notice)
						}
					}
					st.yaraMu.Unlock()
				} else {
					ctx, cancel := context.WithCancel(context.Background())
					st.yaraMu.Lock()
					prevCancel := st.yaraCancel
					st.yaraCancel = cancel
					st.yaraProgress = 0
					st.yaraBusy = true
					st.yaraBusyBuf = buf
					st.yaraStatusMsg = "[스캔 중 0%] 대용량 바이너리 스트리밍 YARA 룰 매칭 중..."
					st.yaraMu.Unlock()
					if prevCancel != nil {
						prevCancel()
					}
					go func(g uint64, runCtx context.Context, runCancel context.CancelFunc, targetBuf *buffer.BinaryBuffer, rev uint64, sz int64, rls []yara.Rule, ntc string) {
						defer runCancel()
						pr := newProgressReaderAt(runCtx, targetBuf, sz, 0, 99, func(pct int) {
							st.yaraMu.Lock()
							if st.yaraGen.Load() == g {
								st.yaraProgress = pct
								st.yaraStatusMsg = fmt.Sprintf("[스캔 중 %d%%] 대용량 바이너리 스트리밍 YARA 룰 매칭 중...", pct)
							}
							st.yaraMu.Unlock()
							if ps.Hooks.Invalidate != nil {
								ps.Hooks.Invalidate()
							}
						})
						matches := yara.ScanReader(rls, pr, sz, 64)
						rows := flattenYARAMatches(matches)
						st.yaraMu.Lock()
						if st.yaraGen.Load() == g {
							st.yaraBusy = false
							st.yaraBusyBuf = nil
							st.yaraCancel = nil
							if runCtx.Err() != nil {
								st.yaraProgress = 0
								st.yaraStatusMsg = "사용자에 의해 YARA 스캔이 취소되었습니다."
							} else if targetBuf.GetRevision() == rev {
								st.yaraProgress = 100
								st.yaraBuf = targetBuf
								st.yaraRev = rev
								st.yaraRows = rows
								st.yaraSelected = -1
								st.yaraStatusMsg = fmt.Sprintf("스캔 완료: 룰 %d개 검사 -> %d개 매칭 (히트 %d건)%s", len(rls), len(matches), len(rows), ntc)
							} else {
								st.yaraProgress = 0
								st.yaraStatusMsg = "버퍼가 변경되어 진행 중이던 YARA 스캔이 취소되었습니다. 다시 실행해 주세요."
							}
						}
						st.yaraMu.Unlock()
						if ps.Hooks.Invalidate != nil {
							ps.Hooks.Invalidate()
						}
					}(myGen, ctx, cancel, buf, startRev, scanLen, rules, notice)
				}
			}
		}
	}

	st.yaraMu.Lock()
	yaraMatched := hc != nil && hc.Buf != nil && st.yaraBuf == hc.Buf && st.yaraRev == hc.Buf.GetRevision()
	yaraBusyForTab := st.yaraBusy && hc != nil && st.yaraBusyBuf == hc.Buf
	yaraPct := st.yaraProgress
	yaraRows := st.yaraRows
	yaraSelected := st.yaraSelected
	yaraStatus := st.yaraStatusMsg
	st.yaraMu.Unlock()

	if !yaraMatched {
		yaraRows = nil
		yaraSelected = -1
	}

	st.yaraClicks.BeginFrame()
	if i, ok := st.yaraClicks.Clicked(gtx, len(yaraRows)); ok && hc != nil {
		yaraSelected = i
		st.yaraMu.Lock()
		st.yaraSelected = i
		st.yaraMu.Unlock()
		r := yaraRows[i]
		selLen := r.Length
		if selLen <= 0 {
			selLen = 1
		}
		hc.SelectRange(r.Offset, selLen, hc.VisRows())
	}

	scanBtnLbl := "YARA 스캔 실행 (Scan)"
	if yaraBusyForTab {
		scanBtnLbl = fmt.Sprintf("[스캔 %d%%]", yaraPct)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnYARAScan, scanBtnLbl, true, yaraBusyForTab)
					}),
					layout.Rigid(func(gtx C) D {
						if !yaraBusyForTab {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnYARACancel, "취소", false, false)
						})
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnYARALoad, ".yar 파일 열기", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnYARADefault, "기본 룰 프리셋", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return DrawLabel(gtx, th, yaraStatus, unit.Sp(11), p.SignalAmber, true)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				// Left: Multi-line YARA Rule Editor
				layout.Flexed(0.48, func(gtx C) D {
					return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
						borderCol := p.HairlineRule
						if gtx.Source.Focused(&st.yaraRuleEd) {
							borderCol = p.SignalAmber
						}
						return layout.Stack{}.Layout(gtx,
							layout.Expanded(func(gtx C) D {
								sz := gtx.Constraints.Max
								FillCardRRect(gtx, image.Rectangle{Max: sz}, gtx.Dp(unit.Dp(4)), p.InputWell, borderCol)
								return D{Size: sz}
							}),
							layout.Stacked(func(gtx C) D {
								gtx.Constraints.Min = gtx.Constraints.Max
								return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(7), Right: unit.Dp(7)}.Layout(gtx, func(gtx C) D {
									gtx.Constraints.Min = gtx.Constraints.Max
									ed := material.Editor(th.Mat, &st.yaraRuleEd, "rule MyRule { strings: $a = \"MZ\" condition: $a }")
									ed.Font = th.MonoFont
									ed.TextSize = unit.Sp(11)
									ed.Color = p.TextAlabaster
									ed.HintColor = p.TextMuted
									ed.SelectionColor = WithAlpha(p.LogicBlue, 120)
									return ed.Layout(gtx)
								})
							}),
						)
					})
				}),
				layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
				// Right: Matched Hits List (click to jump)
				layout.Flexed(0.52, func(gtx C) D {
					if len(yaraRows) == 0 {
						return layout.Center.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, "탐지된 히트가 없습니다. [YARA 스캔 실행]을 눌러 검사하세요.", unit.Sp(11), p.TextMuted, false)
						})
					}
					return st.yaraList.Layout(gtx, len(yaraRows), func(gtx C, i int) D {
						row := yaraRows[i]
						clk := st.yaraClicks.Get(i)
						return clk.Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(23))
							w := gtx.Constraints.Max.X
							bg := p.BilletPanel
							if i == yaraSelected {
								bg = ARGB(0xFF24334A)
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							if clk.Hovered() && i != yaraSelected {
								bg = ARGB(0xFF222832)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)

							layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(145))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(145))
										return DrawMonoLabel(gtx, th, row.RuleName, unit.Sp(10.5), p.StatusOK, true)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(62))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(62))
										return DrawMonoLabel(gtx, th, row.StringID, unit.Sp(10.5), p.DiagTeal, false)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(88))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(88))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%08X", row.Offset), unit.Sp(10.5), p.SignalAmber, true)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(48))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(48))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("%d B", row.Length), unit.Sp(10), p.TextMuted, false)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawMonoLabel(gtx, th, row.Preview, unit.Sp(10.5), p.TextAlabaster, false)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
			)
		}),
	)
}

// ===========================================================================
// Tab 8: Built-in Decryption / Encoding Pipeline & XOR Brute-Force
// ===========================================================================

func (ps *PanelsState) layoutCryptoTab(gtx C, th *WorkstationTheme, hc *HexCanvas) D {
	p := InstrumentColors
	st := &ps.V31

	if st.btnCryptoAlg.Clicked(gtx) {
		st.cryptoAlgIdx = (st.cryptoAlgIdx + 1) % len(crypto.AllAlgorithms)
	}
	if st.btnCryptoMode.Clicked(gtx) {
		st.cryptoDecrypt = !st.cryptoDecrypt
	}

	runTransform := st.btnCryptoRun.Clicked(gtx)
	for {
		ev, ok := st.cryptoKeyEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			runTransform = true
		}
	}
	for {
		ev, ok := st.cryptoIVEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			runTransform = true
		}
	}

	alg := crypto.AllAlgorithms[st.cryptoAlgIdx%len(crypto.AllAlgorithms)]

	if st.btnCryptoAddPipe.Clicked(gtx) {
		if len(st.pipelineSteps) >= crypto.MaxPipelineSteps {
			st.cryptoStatusMsg = fmt.Sprintf("파이프라인은 최대 %d단계까지 추가할 수 있습니다.", crypto.MaxPipelineSteps)
		} else {
			st.pipelineSteps = append(st.pipelineSteps, crypto.PipelineStep{
				Alg:     alg,
				Decrypt: st.cryptoDecrypt,
				KeyRaw:  strings.TrimSpace(st.cryptoKeyEd.Text()),
				IVRaw:   strings.TrimSpace(st.cryptoIVEd.Text()),
			})
			st.cryptoStatusMsg = fmt.Sprintf("파이프라인 %d단계: %s", len(st.pipelineSteps), crypto.FormatPipelineChain(st.pipelineSteps))
		}
	}
	if st.btnCryptoPopPipe.Clicked(gtx) && len(st.pipelineSteps) > 0 {
		st.pipelineSteps = st.pipelineSteps[:len(st.pipelineSteps)-1]
	}
	if st.btnCryptoClearPipe.Clicked(gtx) {
		st.pipelineSteps = nil
	}
	if st.btnCryptoPresetB64.Clicked(gtx) {
		st.pipelineSteps = []crypto.PipelineStep{
			{Alg: crypto.AlgBase64, Decrypt: true},
			{Alg: crypto.AlgZlib, Decrypt: true},
		}
		st.cryptoStatusMsg = "프리셋 로드: " + crypto.FormatPipelineChain(st.pipelineSteps) + " — [체인 실행]을 누르세요."
	}
	if st.btnCryptoRunPipe.Clicked(gtx) && hc != nil && hc.Buf != nil && len(st.pipelineSteps) > 0 {
		st.xorMode = false
		selStart, selLen := hc.SelectionRange()
		if selLen <= 1 {
			selLen = minInt(4096, hc.Buf.Len()-selStart)
		}
		if selLen > maxV31WorkWindow || selLen <= 0 {
			st.cryptoOutput = nil
			st.cryptoBuf = nil
			st.cryptoStatusMsg = "파이프라인 실행 불가: 선택 영역 크기를 확인하세요 (1 B ~ 16 MB)."
		} else {
			inSlice := hc.Buf.GetSlice(selStart, selLen)
			out, traces, perr := crypto.ExecutePipeline(inSlice, st.pipelineSteps)
			if perr != nil {
				st.cryptoOutput = nil
				st.cryptoBuf = nil
				st.cryptoStatusMsg = "파이프라인 실패: " + perr.Error()
			} else {
				st.setCryptoResult(out, selStart, selLen)
				st.cryptoBuf = hc.Buf
				st.cryptoRev = hc.Buf.GetRevision()
				st.cryptoResultAlg = crypto.Algorithm(fmt.Sprintf("PIPE-%d", len(traces)))
				st.cryptoStatusMsg = fmt.Sprintf("파이프라인 %d단계 완료: %d B -> %d B (%s)",
					len(traces), selLen, len(out), crypto.FormatPipelineChain(st.pipelineSteps))
			}
		}
	}

	if runTransform && hc != nil && hc.Buf != nil {
		st.xorMode = false
		selStart, selLen := hc.SelectionRange()
		if selLen <= 1 {
			selLen = minInt(256, hc.Buf.Len()-selStart)
		}
		if selLen > maxV31WorkWindow {
			st.cryptoOutput = nil
			st.cryptoBuf = nil
			st.cryptoStatusMsg = "선택 영역이 안전 상한(16MB)을 초과했습니다."
		} else if selLen <= 0 {
			st.cryptoOutput = nil
			st.cryptoBuf = nil
			st.cryptoStatusMsg = "변환할 데이터가 없습니다."
		} else {
			keyBytes, kerr := crypto.ParseKeyOrIV(st.cryptoKeyEd.Text())
			ivBytes, iverr := crypto.ParseKeyOrIV(st.cryptoIVEd.Text())
			if kerr != nil {
				st.cryptoOutput = nil
				st.cryptoBuf = nil
				st.cryptoStatusMsg = "Key 파싱 오류: " + kerr.Error()
			} else if iverr != nil {
				st.cryptoOutput = nil
				st.cryptoBuf = nil
				st.cryptoStatusMsg = "IV/Nonce 파싱 오류: " + iverr.Error()
			} else {
				inSlice := hc.Buf.GetSlice(selStart, selLen)
				out, err := crypto.Transform(alg, st.cryptoDecrypt, inSlice, keyBytes, ivBytes)
				if err != nil {
					st.cryptoStatusMsg = fmt.Sprintf("%s 실패: %v", alg, err)
					st.cryptoOutput = nil
					st.cryptoBuf = nil
				} else {
					st.setCryptoResult(out, selStart, selLen)
					st.cryptoBuf = hc.Buf
					st.cryptoRev = hc.Buf.GetRevision()
					st.cryptoResultAlg = alg
					modeStr := "복호화/디코딩"
					if !st.cryptoDecrypt {
						modeStr = "암호화/인코딩"
					}
					st.cryptoStatusMsg = fmt.Sprintf("%s %s 완료: 입력 %d B -> 결과 %d B (0x%08X)", alg, modeStr, selLen, len(out), selStart)
				}
			}
		}
	}

	if st.btnCryptoBrute.Clicked(gtx) && hc != nil && hc.Buf != nil {
		selStart, selLen := hc.SelectionRange()
		if selLen <= 1 {
			selLen = minInt(512, hc.Buf.Len()-selStart)
		}
		cappedNotice := ""
		if selLen > maxXORBruteWindow {
			selLen = maxXORBruteWindow
			cappedNotice = " (2MB 안전 상한 적용)"
		}
		if selLen <= 0 {
			st.cryptoOutput = nil
			st.cryptoBuf = nil
			st.cryptoStatusMsg = "XOR 브루트포스할 데이터가 없습니다."
		} else {
			inSlice := hc.Buf.GetSlice(selStart, selLen)
			st.xorCands = crypto.BruteForceXOR(inSlice, 16)
			st.xorMode = true
			st.xorSelected = 0
			if len(st.xorCands) > 0 {
				st.setCryptoResult(st.xorCands[0].Decoded, selStart, selLen)
				st.cryptoBuf = hc.Buf
				st.cryptoRev = hc.Buf.GetRevision()
				st.cryptoResultAlg = crypto.AlgXOR
				st.cryptoStatusMsg = fmt.Sprintf("XOR 1바이트 브루트포스 완료 (0x%08X, %d B)%s — 최유력 키: 0x%02X (점수 %.1f)", selStart, selLen, cappedNotice, st.xorCands[0].Key, st.xorCands[0].Score)
			}
		}
	}

	cryptoMatched := hc != nil && hc.Buf != nil && st.cryptoBuf == hc.Buf && st.cryptoRev == hc.Buf.GetRevision()

	if st.btnCryptoPatch.Clicked(gtx) && hc != nil && hc.Buf != nil && len(st.cryptoOutput) > 0 {
		if !cryptoMatched {
			st.cryptoStatusMsg = "차단: 변환 결과 생성 이후 탭이 전환되었거나 버퍼가 변경되었습니다. [변환 미리보기]를 다시 실행하세요."
		} else if hc.Buf.ReadOnly {
			st.cryptoStatusMsg = "차단: 읽기 전용 버퍼에는 패치를 적용할 수 없습니다."
		} else if len(st.cryptoOutput) != st.cryptoOrigLen {
			st.cryptoStatusMsg = fmt.Sprintf("결과 길이(%d B)가 원본 선택 길이(%d B)와 다릅니다. 데이터 밀림 방지를 위해 [새 탭으로 열기]를 사용하세요.", len(st.cryptoOutput), st.cryptoOrigLen)
		} else if st.cryptoOrigStart < 0 || st.cryptoOrigStart+len(st.cryptoOutput) > hc.Buf.Len() {
			st.cryptoStatusMsg = "차단: 대상 오프셋이 현재 버퍼 범위를 벗어났습니다."
		} else {
			if hc.Buf.WriteBytes(st.cryptoOrigStart, st.cryptoOutput, "Crypto pipeline patch") {
				st.cryptoRev = hc.Buf.GetRevision()
				hc.SelectRange(st.cryptoOrigStart, len(st.cryptoOutput), hc.VisRows())
				ps.Sync(hc)
				st.cryptoStatusMsg = fmt.Sprintf("0x%08X (%d B) 영역에 변환 결과를 안전하게 패치했습니다 (Ctrl+Z 실행 취소 가능).", st.cryptoOrigStart, len(st.cryptoOutput))
			} else {
				st.cryptoStatusMsg = "패치 미적용: 기존 바이트와 동일하거나 쓰기가 거부되었습니다."
			}
		}
	}

	if st.btnCryptoNewTab.Clicked(gtx) && len(st.cryptoOutput) > 0 && ps.Hooks.OpenNewTab != nil {
		resAlg := st.cryptoResultAlg
		if resAlg == "" {
			resAlg = alg
		}
		title := fmt.Sprintf("[%s] 0x%06X (%dB)", resAlg, st.cryptoOrigStart, len(st.cryptoOutput))
		if st.xorMode && st.xorSelected >= 0 && st.xorSelected < len(st.xorCands) {
			title = fmt.Sprintf("[XOR-0x%02X] 0x%06X", st.xorCands[st.xorSelected].Key, st.cryptoOrigStart)
		}
		ps.Hooks.OpenNewTab(title, st.cryptoOutput)
		st.cryptoStatusMsg = fmt.Sprintf("변환 결과 %d 바이트를 새 탭 '%s'로 열었습니다.", len(st.cryptoOutput), title)
	}

	if st.btnCryptoCopyHex.Clicked(gtx) && len(st.cryptoOutput) > 0 {
		if platform.SetClipboardText(strings.ToUpper(hex.EncodeToString(st.cryptoOutput))) {
			st.cryptoStatusMsg = fmt.Sprintf("변환 결과 %d 바이트 Hex 문자열을 클립보드에 복사했습니다.", len(st.cryptoOutput))
		} else {
			st.cryptoStatusMsg = "클립보드 복사 실패: 다른 프로그램이 클립보드를 사용 중일 수 있습니다."
		}
	}

	for i := 0; i < len(st.xorCands) && i < maxXORCandRow; i++ {
		if st.xorClicks[i].Clicked(gtx) {
			st.xorSelected = i
			st.setCryptoResult(st.xorCands[i].Decoded, st.cryptoOrigStart, st.cryptoOrigLen)
			st.cryptoStatusMsg = fmt.Sprintf("XOR 키 0x%02X 선택됨 (ASCII %.0f%%, 엔트로피 %.2f) — [선택 영역에 패치] 또는 [새 탭으로 열기]", st.xorCands[i].Key, st.xorCands[i].PrintableRatio*100, st.xorCands[i].Entropy)
		}
	}

	modeLbl := "모드: 복호화/디코딩"
	if !st.cryptoDecrypt {
		modeLbl = "모드: 암호화/인코딩"
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Row 1: Algorithm, Mode, Key, IV, Run, XOR Brute-Force (horizontally scrollable so nothing clips at 1100px)
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return st.cryptoToolbarList.Layout(gtx, 1, func(gtx C, _ int) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoAlg, "알고리즘: "+string(alg), false, true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoMode, modeLbl, false, st.cryptoDecrypt)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "Key:", unit.Sp(10.5), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &st.cryptoKeyEd, "0x... 또는 문자열", unit.Dp(135), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "IV:", unit.Sp(10.5), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &st.cryptoIVEd, "16B/12B (선택)", unit.Dp(115), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoRun, "변환 미리보기", true, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoAddPipe, "+파이프", false, len(st.pipelineSteps) > 0)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoPresetB64, "B64→Zlib", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &st.btnCryptoBrute, "XOR 브루트포스", false, st.xorMode)
						}),
					)
				})
			})
		}),
		// Row 1.5: Active Multi-Stage Pipeline Chain Bar (shown when steps > 0)
		layout.Rigid(func(gtx C) D {
			if len(st.pipelineSteps) == 0 {
				return D{}
			}
			return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, fmt.Sprintf("파이프라인(%d):", len(st.pipelineSteps)), unit.Sp(10.5), p.DiagTeal, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return DrawMonoLabel(gtx, th, crypto.FormatPipelineChain(st.pipelineSteps), unit.Sp(10.5), p.TextAlabaster, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCryptoRunPipe, "체인 실행", true, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCryptoPopPipe, "마지막 제거", false, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &st.btnCryptoClearPipe, "초기화", false, false)
					}),
				)
			})
		}),
		// Row 2: Status & Result Actions
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return DrawLabel(gtx, th, st.cryptoStatusMsg, unit.Sp(11), p.SignalAmber, true)
					}),
					layout.Rigid(func(gtx C) D {
						if len(st.cryptoOutput) == 0 {
							return D{}
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &st.btnCryptoPatch, "선택 영역에 패치", false, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &st.btnCryptoNewTab, "새 탭으로 열기", true, false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &st.btnCryptoCopyHex, "Hex 복사", false, false)
							}),
						)
					}),
				)
			})
		}),
		layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
		// Row 3: XOR Candidates List OR Hex/ASCII Preview
		layout.Flexed(1, func(gtx C) D {
			if st.xorMode && len(st.xorCands) > 0 {
				cnt := len(st.xorCands)
				if cnt > maxXORCandRow {
					cnt = maxXORCandRow
				}
				return st.xorList.Layout(gtx, cnt, func(gtx C, i int) D {
					c := st.xorCands[i]
					return st.xorClicks[i].Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						rowH := gtx.Dp(unit.Dp(23))
						w := gtx.Constraints.Max.X
						bg := p.BilletPanel
						if i == st.xorSelected {
							bg = ARGB(0xFF24334A)
						} else if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						if st.xorClicks[i].Hovered() && i != st.xorSelected {
							bg = ARGB(0xFF222832)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)

						layout.Inset{Top: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(82))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(82))
									return DrawMonoLabel(gtx, th, fmt.Sprintf("Key 0x%02X", c.Key), unit.Sp(11), p.SignalAmber, true)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(88))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(88))
									return DrawMonoLabel(gtx, th, fmt.Sprintf("Score %5.1f", c.Score), unit.Sp(10.5), p.StatusOK, false)
								}),
								layout.Rigid(func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Dp(unit.Dp(95))
									gtx.Constraints.Max.X = gtx.Dp(unit.Dp(95))
									return DrawMonoLabel(gtx, th, fmt.Sprintf("ASCII %3.0f%%", c.PrintableRatio*100), unit.Sp(10.5), p.DiagTeal, false)
								}),
								layout.Flexed(1, func(gtx C) D {
									return DrawMonoLabel(gtx, th, c.Preview, unit.Sp(11), p.TextAlabaster, false)
								}),
							)
						})
						return D{Size: image.Pt(w, rowH)}
					})
				})
			}

			return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
				if len(st.cryptoOutput) == 0 {
					return DrawLabel(gtx, th, "선택 영역을 지정한 뒤 [변환 미리보기] 또는 [XOR 브루트포스]를 실행하면 결과가 여기에 표시됩니다.", unit.Sp(11), p.TextMuted, false)
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, "HEX:   "+st.cryptoPreviewHex, unit.Sp(11), p.TextAlabaster, false)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, "ASCII: "+st.cryptoPreviewASC, unit.Sp(11), p.DiagTeal, false)
					}),
				)
			})
		}),
	)
}

func (st *V31TabsState) setCryptoResult(out []byte, origStart, origLen int) {
	cp := make([]byte, len(out))
	copy(cp, out)
	st.cryptoOutput = cp
	st.cryptoOrigStart = origStart
	st.cryptoOrigLen = origLen

	n := len(cp)
	truncated := false
	if n > 96 {
		n = 96
		truncated = true
	}
	hexParts := make([]string, n)
	var asc strings.Builder
	for i := 0; i < n; i++ {
		hexParts[i] = fmt.Sprintf("%02X", cp[i])
		if cp[i] >= 0x20 && cp[i] <= 0x7E {
			asc.WriteByte(cp[i])
		} else {
			asc.WriteByte('.')
		}
	}
	st.cryptoPreviewHex = strings.Join(hexParts, " ")
	st.cryptoPreviewASC = asc.String()
	if truncated {
		st.cryptoPreviewHex += " ..."
		st.cryptoPreviewASC += " ..."
	}
}
