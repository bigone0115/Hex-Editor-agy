package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"strconv"
	"strings"
	"sync"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/platform"
)

type scanAsyncResult struct {
	pid         uint32
	procName    string
	hits        []platform.MemoryScanHit
	scannedRegs int
	canceled    bool
	err         error
}

// ramWatchEntry tracks one pinned RAM address in the live Watchlist.
type ramWatchEntry struct {
	PID        uint32
	ProcName   string
	Addr       uint64
	RegionBase uint64
	RegionSize uint64
	Type       platform.ScanValueType
	Raw        []byte
	CurVal     string
	PrevVal    string
	Changed    bool
}

// SystemModalState manages the Low-Level OS Inspector modal (Live Process RAM & Raw Disk Sectors).
type SystemModalState struct {
	Visible   bool
	ActiveTab int // 0 = Process RAM, 1 = Physical/Logical Disk Sectors, 2 = RAM Value Scanner

	btnTabRAM     widget.Clickable
	btnTabDisk    widget.Clickable
	btnTabScanner widget.Clickable
	btnClose      widget.Clickable
	backdropTag   int

	// Process RAM state
	procFilterEd   widget.Editor
	lastProcFilter string
	btnRefreshProc widget.Clickable
	allProcs       []platform.ProcessInfo
	filteredProcs  []platform.ProcessInfo
	procList       widget.List
	procClicks     []widget.Clickable
	selectedProc   int

	regions        []platform.MemoryRegion
	regionList     widget.List
	regionClicks   []widget.Clickable
	selectedRegion int
	ramReadSizeEd  widget.Editor
	btnOpenRAM     widget.Clickable

	// RAM Value Scanner state (Async First Scan / Next Scan + Live Watchlist)
	scanTypeIdx     int
	scanOpIdx       int
	btnScanType     widget.Clickable
	btnScanOp       widget.Clickable
	scanValueEd     widget.Editor
	btnFirstScan    widget.Clickable
	btnCancelScan   widget.Clickable
	btnNextScan     widget.Clickable
	btnResetScan    widget.Clickable
	scanPID         uint32
	scanProcName    string
	scanHits        []platform.MemoryScanHit
	scanList        widget.List
	scanClicks      []widget.Clickable
	scanWatchClicks []widget.Clickable

	scanMu         sync.Mutex
	scanRunning    bool
	scanCancel     context.CancelFunc
	scanProg       platform.ScanProgress
	pendingScanRes *scanAsyncResult

	// Live Watchlist state
	watchItems       []ramWatchEntry
	watchSelected    int
	watchAutoRefresh bool
	watchLastTick    time.Time
	btnWatchAuto     widget.Clickable
	btnWatchRefresh  widget.Clickable
	btnWatchPatch    widget.Clickable
	btnWatchRemove   widget.Clickable
	watchPatchEd     widget.Editor
	watchConfirmAddr uint64
	watchConfirmVal  string
	watchList        widget.List
	watchRowClicks   []widget.Clickable

	// Disk Sector state
	diskTargets   []platform.DiskVolumeInfo
	diskList      widget.List
	diskClicks    []widget.Clickable
	selectedDisk  int
	lbaStartEd    widget.Editor
	sectorCountEd widget.Editor
	btnPresetMBR  widget.Clickable
	btnPresetGPT  widget.Clickable
	btnReadDisk   widget.Clickable

	statusMsg string
}

func ensureClickSlice(s []widget.Clickable, n int) []widget.Clickable {
	if len(s) < n {
		s = append(s, make([]widget.Clickable, n-len(s))...)
	}
	return s
}

func (ws *WorkstationApp) initSystemModal() {
	sm := &ws.SystemModal
	sm.procList.Axis = layout.Vertical
	sm.regionList.Axis = layout.Vertical
	sm.diskList.Axis = layout.Vertical
	sm.scanList.Axis = layout.Vertical
	sm.watchList.Axis = layout.Vertical
	sm.procFilterEd.SingleLine = true
	sm.scanValueEd.SingleLine = true
	sm.scanValueEd.Submit = true
	sm.watchPatchEd.SingleLine = true
	sm.watchPatchEd.Submit = true
	sm.watchSelected = -1
	sm.ramReadSizeEd.SingleLine = true
	sm.ramReadSizeEd.Submit = true
	sm.ramReadSizeEd.SetText("65536")
	sm.lbaStartEd.SingleLine = true
	sm.lbaStartEd.Submit = true
	sm.lbaStartEd.SetText("0")
	sm.sectorCountEd.SingleLine = true
	sm.sectorCountEd.Submit = true
	sm.sectorCountEd.SetText("64")
	sm.selectedProc = -1
	sm.selectedRegion = -1
	sm.selectedDisk = 0
}

func (ws *WorkstationApp) openSystemModal() {
	sm := &ws.SystemModal
	sm.Visible = true
	sm.refreshProcesses()
	sm.diskTargets = platform.ListDiskTargets()
	if sm.selectedDisk >= len(sm.diskTargets) {
		sm.selectedDisk = 0
	}
}

func (sm *SystemModalState) refreshProcesses() {
	procs, err := platform.ListProcesses()
	if err != nil {
		sm.statusMsg = err.Error()
		sm.allProcs = nil
		sm.filteredProcs = nil
		return
	}
	sm.allProcs = procs
	sm.applyProcFilter(sm.procFilterEd.Text())
	sm.statusMsg = fmt.Sprintf("실행 중인 프로세스 %d개 조회 완료 — 분석할 프로세스를 선택하세요.", len(procs))
}

func (sm *SystemModalState) applyProcFilter(q string) {
	sm.lastProcFilter = q
	trimmed := strings.ToLower(strings.TrimSpace(q))
	if trimmed == "" {
		sm.filteredProcs = sm.allProcs
	} else {
		out := make([]platform.ProcessInfo, 0, 32)
		for _, p := range sm.allProcs {
			if strings.Contains(strings.ToLower(p.Name), trimmed) || strings.Contains(strconv.Itoa(int(p.PID)), trimmed) {
				out = append(out, p)
			}
		}
		sm.filteredProcs = out
	}
	// Always clear selected process & regions when the filtered list changes so PID and BaseAddr can never mismatch.
	sm.selectedProc = -1
	sm.regions = nil
	sm.selectedRegion = -1
}

func (ws *WorkstationApp) closeSystemModal() {
	sm := &ws.SystemModal
	sm.Visible = false
	sm.watchAutoRefresh = false
	sm.watchConfirmAddr = 0
	sm.watchConfirmVal = ""
	sm.cancelAsyncScan()
}

func (sm *SystemModalState) cancelAsyncScan() {
	sm.scanMu.Lock()
	cancel := sm.scanCancel
	sm.scanMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (ws *WorkstationApp) isSystemModalEditorFocused(gtx C) bool {
	sm := &ws.SystemModal
	if !sm.Visible {
		return false
	}
	return gtx.Source.Focused(&sm.procFilterEd) ||
		gtx.Source.Focused(&sm.ramReadSizeEd) ||
		gtx.Source.Focused(&sm.scanValueEd) ||
		gtx.Source.Focused(&sm.watchPatchEd) ||
		gtx.Source.Focused(&sm.lbaStartEd) ||
		gtx.Source.Focused(&sm.sectorCountEd)
}

func (ws *WorkstationApp) layoutSystemModal(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	sm := &ws.SystemModal

	if sm.btnClose.Clicked(gtx) {
		ws.closeSystemModal()
		ws.focusCanvas(gtx, ws.ActiveCanvas())
		return D{Size: gtx.Constraints.Max}
	}
	if sm.btnTabRAM.Clicked(gtx) {
		sm.ActiveTab = 0
	}
	if sm.btnTabDisk.Clicked(gtx) {
		sm.ActiveTab = 1
		sm.diskTargets = platform.ListDiskTargets()
		if sm.selectedDisk >= len(sm.diskTargets) {
			sm.selectedDisk = 0
		}
	}
	if sm.btnTabScanner.Clicked(gtx) {
		sm.ActiveTab = 2
	}

	// Dark dimmed backdrop absorbing all pointer events (clicks, right-clicks, wheel scroll)
	backdropSz := gtx.Constraints.Max
	if backdropSz.X > 0 && backdropSz.Y > 0 {
		bStack := clip.Rect{Max: backdropSz}.Push(gtx.Ops)
		event.Op(gtx.Ops, &sm.backdropTag)
		for {
			_, ok := gtx.Event(pointer.Filter{
				Target:  &sm.backdropTag,
				Kinds:   pointer.Press | pointer.Release | pointer.Drag | pointer.Scroll | pointer.Move,
				ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
				ScrollX: pointer.ScrollRange{Min: -1000, Max: 1000},
			})
			if !ok {
				break
			}
		}
		FillRect(gtx, backdropSz, ARGB(0xC2090B0F))
		bStack.Pop()
	}

	return layout.Center.Layout(gtx, func(gtx C) D {
		modalW := gtx.Dp(unit.Dp(860))
		modalH := gtx.Dp(unit.Dp(580))
		if maxW := gtx.Constraints.Max.X - 40; modalW > maxW {
			modalW = maxW
		}
		if modalW < 0 {
			modalW = 0
		}
		if maxH := gtx.Constraints.Max.Y - 40; modalH > maxH {
			modalH = maxH
		}
		if modalH < 0 {
			modalH = 0
		}
		gtx.Constraints.Min = image.Pt(modalW, modalH)
		gtx.Constraints.Max = image.Pt(modalW, modalH)
		rad := gtx.Dp(unit.Dp(10))

		return layout.Stack{}.Layout(gtx,
			layout.Expanded(func(gtx C) D {
				FillCardRRect(gtx, image.Rect(0, 0, modalW, modalH), rad, p.BilletPanel, p.SignalAmber)
				return D{Size: image.Pt(modalW, modalH)}
			}),
			layout.Stacked(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// 1. Header Bar (Title + Close on Row 1, Tab Switcher on Row 2 so buttons never clip)
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									return DrawLabel(gtx, th, "시스템 도구 (System Tools) — 프로세스 메모리 / 원시 디스크", unit.Sp(14), p.SignalAmber, true)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &sm.btnClose, "닫기 (Esc)", false, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &sm.btnTabRAM, "프로세스 메모리 (RAM)", false, sm.ActiveTab == 0)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &sm.btnTabDisk, "물리·논리 디스크 섹터", false, sm.ActiveTab == 1)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &sm.btnTabScanner, "RAM 값 스캐너", false, sm.ActiveTab == 2)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

						// 2. Active Tab Body
						layout.Flexed(1, func(gtx C) D {
							switch sm.ActiveTab {
							case 0:
								return ws.layoutSystemRAMTab(gtx)
							case 1:
								return ws.layoutSystemDiskTab(gtx)
							default:
								return ws.layoutSystemScannerTab(gtx)
							}
						}),

						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),

						// 3. Footer Status Message
						layout.Rigid(func(gtx C) D {
							msg := sm.statusMsg
							if msg == "" {
								msg = "준비됨"
							}
							return DrawLabel(gtx, th, msg, unit.Sp(11), p.DiagTeal, false)
						}),
					)
				})
			}),
		)
	})
}

func (ws *WorkstationApp) layoutSystemRAMTab(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	sm := &ws.SystemModal

	for {
		_, ok := sm.procFilterEd.Update(gtx)
		if !ok {
			break
		}
	}
	if cur := sm.procFilterEd.Text(); cur != sm.lastProcFilter {
		sm.applyProcFilter(cur)
	}
	if sm.btnRefreshProc.Clicked(gtx) {
		sm.refreshProcesses()
	}

	sm.procClicks = ensureClickSlice(sm.procClicks, len(sm.filteredProcs))
	for i := 0; i < len(sm.filteredProcs); i++ {
		if sm.procClicks[i].Clicked(gtx) {
			sm.selectedProc = i
			sm.selectedRegion = -1
			proc := sm.filteredProcs[i]
			regs, err := platform.ListProcessMemoryRegions(proc.PID)
			if err != nil {
				sm.regions = nil
				sm.statusMsg = err.Error()
			} else {
				sm.regions = regs
				if len(regs) > 0 {
					sm.selectedRegion = 0
					readSz := regs[0].Size
					if readSz > 65536 {
						readSz = 65536
					}
					sm.ramReadSizeEd.SetText(strconv.FormatUint(readSz, 10))
				}
				sm.statusMsg = fmt.Sprintf("%s (PID %d): 읽기 가능한 메모리 영역 %d개 발견", proc.Name, proc.PID, len(regs))
			}
		}
	}

	sm.regionClicks = ensureClickSlice(sm.regionClicks, len(sm.regions))
	for i := 0; i < len(sm.regions); i++ {
		if sm.regionClicks[i].Clicked(gtx) {
			sm.selectedRegion = i
			reg := sm.regions[i]
			readSz := reg.Size
			if readSz > 65536 {
				readSz = 65536
			}
			sm.ramReadSizeEd.SetText(strconv.FormatUint(readSz, 10))
		}
	}

	openRAM := sm.btnOpenRAM.Clicked(gtx)
	for {
		ev, ok := sm.ramReadSizeEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			openRAM = true
		}
	}
	if openRAM {
		if sm.selectedProc < 0 || sm.selectedProc >= len(sm.filteredProcs) || sm.selectedRegion < 0 || sm.selectedRegion >= len(sm.regions) {
			sm.statusMsg = "오류: 먼저 좌측에서 프로세스를 선택하고 우측에서 메모리 영역을 선택하세요."
		} else {
			proc := sm.filteredProcs[sm.selectedProc]
			reg := sm.regions[sm.selectedRegion]
			rawSize := strings.TrimSpace(sm.ramReadSizeEd.Text())
			parsedSize, err := strconv.ParseUint(rawSize, 0, 64)
			if err != nil || parsedSize == 0 {
				sm.statusMsg = fmt.Sprintf("오류: 잘못된 읽기 크기 '%s' (1 이상의 정수 또는 0xHex를 입력하세요)", rawSize)
			} else {
				const maxRAMRead = 8 * 1024 * 1024
				if parsedSize > reg.Size {
					parsedSize = reg.Size
				}
				if parsedSize > maxRAMRead {
					parsedSize = maxRAMRead
				}
				data, err := platform.ReadProcessMemoryRegion(proc.PID, reg.BaseAddr, int(parsedSize))
				if err != nil {
					sm.statusMsg = err.Error()
				} else if len(data) == 0 {
					sm.statusMsg = fmt.Sprintf("오류: PID %d (0x%X)에서 읽은 데이터가 0 바이트입니다.", proc.PID, reg.BaseAddr)
				} else {
					title := fmt.Sprintf("RAM:%s@0x%X", proc.Name, reg.BaseAddr)
					buf := buffer.FromMemorySnapshot(title, data, "RAM", proc.PID, reg.BaseAddr)
					ws.AddBufferTab(buf)
					ws.StatusBanner = fmt.Sprintf("프로세스 RAM 로드 완료: %s (PID %d, 0x%X, %d B)", proc.Name, proc.PID, reg.BaseAddr, len(data))
					sm.Visible = false
					ws.focusCanvas(gtx, ws.ActiveCanvas())
				}
			}
		}
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Column: Running Processes
		layout.Flexed(0.46, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return DrawEditorBox(gtx, th, &sm.procFilterEd, "프로세스 이름 또는 PID 검색...", unit.Dp(320), false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnRefreshProc, "새로고침", false, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					count := len(sm.filteredProcs)
					sm.procClicks = ensureClickSlice(sm.procClicks, count)
					return sm.procList.Layout(gtx, count, func(gtx C, i int) D {
						proc := sm.filteredProcs[i]
						return sm.procClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedProc {
								bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.24)
							} else if sm.procClicks[i].Hovered() {
								bg = p.HeaderStrip
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(62))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(62))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("%d", proc.PID), unit.Sp(10.5), p.SignalAmber, i == sm.selectedProc)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawLabel(gtx, th, proc.Name, unit.Sp(11), p.TextAlabaster, i == sm.selectedProc)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
			)
		}),

		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),

		// Right Column: Memory Regions & Read Action
		layout.Flexed(0.54, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "커밋된 가상 메모리 영역 (VirtualQueryEx)", unit.Sp(11.5), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					count := len(sm.regions)
					sm.regionClicks = ensureClickSlice(sm.regionClicks, count)
					return sm.regionList.Layout(gtx, count, func(gtx C, i int) D {
						reg := sm.regions[i]
						return sm.regionClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedRegion {
								bg = BlendOpaque(p.ChassisSlate, p.LogicBlue, 0.30)
							} else if sm.regionClicks[i].Hovered() {
								bg = p.HeaderStrip
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(145))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(145))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%012X", reg.BaseAddr), unit.Sp(10.5), p.SignalAmber, i == sm.selectedRegion)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(100))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(100))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("%d KB", reg.Size/1024), unit.Sp(10.5), p.TextAlabaster, false)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawMonoLabel(gtx, th, reg.Protect, unit.Sp(10.5), p.DiagTeal, true)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "크기(B):", unit.Sp(11), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &sm.ramReadSizeEd, "65536", unit.Dp(92), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnOpenRAM, "RAM 탭 열기", true, false)
						}),
					)
				}),
			)
		}),
	)
}

func (ws *WorkstationApp) layoutSystemDiskTab(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	sm := &ws.SystemModal

	sm.diskClicks = ensureClickSlice(sm.diskClicks, len(sm.diskTargets))
	for i := 0; i < len(sm.diskTargets); i++ {
		if sm.diskClicks[i].Clicked(gtx) {
			sm.selectedDisk = i
		}
	}
	if sm.btnPresetMBR.Clicked(gtx) {
		sm.lbaStartEd.SetText("0")
		sm.sectorCountEd.SetText("16")
	}
	if sm.btnPresetGPT.Clicked(gtx) {
		sm.lbaStartEd.SetText("1")
		sm.sectorCountEd.SetText("33")
	}
	readDisk := sm.btnReadDisk.Clicked(gtx)
	for {
		ev, ok := sm.lbaStartEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			readDisk = true
		}
	}
	for {
		ev, ok := sm.sectorCountEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			readDisk = true
		}
	}
	if readDisk {
		if sm.selectedDisk < 0 || sm.selectedDisk >= len(sm.diskTargets) {
			sm.statusMsg = "오류: 읽을 물리 디스크 또는 논리 볼륨을 선택하세요."
		} else {
			target := sm.diskTargets[sm.selectedDisk]
			rawLBA := strings.TrimSpace(sm.lbaStartEd.Text())
			rawCnt := strings.TrimSpace(sm.sectorCountEd.Text())
			if rawLBA == "" {
				sm.statusMsg = "오류: 시작 섹터(LBA) 값을 입력하세요 (0 이상의 정수)."
			} else if lba, err := strconv.ParseUint(rawLBA, 0, 64); err != nil {
				sm.statusMsg = fmt.Sprintf("오류: 잘못된 LBA 입력 '%s' (0 이상의 정수 또는 0xHex만 허용)", rawLBA)
			} else if rawCnt == "" {
				sm.statusMsg = "오류: 읽을 섹터 수를 입력하세요 (1 이상)."
			} else if cnt, err := strconv.Atoi(rawCnt); err != nil || cnt <= 0 {
				sm.statusMsg = fmt.Sprintf("오류: 잘못된 섹터 수 '%s' (1 이상의 정수를 입력하세요)", rawCnt)
			} else {
				data, secSize, err := platform.ReadDiskSectorsEx(target.DevicePath, lba, cnt)
				if err != nil {
					sm.statusMsg = err.Error()
				} else if len(data) == 0 {
					sm.statusMsg = fmt.Sprintf("오류: %s (LBA %d)에서 읽은 데이터가 0 바이트입니다.", target.DevicePath, lba)
				} else {
					shortDev := strings.TrimPrefix(target.DevicePath, `\\.\`)
					title := fmt.Sprintf("DISK:%s[LBA %d]", shortDev, lba)
					buf := buffer.FromMemorySnapshot(title, data, "DISK", 0, lba*uint64(secSize))
					buf.SourceSectorSize = secSize
					buf.ReadOnly = true // Keep raw disk sector views strictly read-only
					ws.AddBufferTab(buf)
					ws.StatusBanner = fmt.Sprintf("디스크 섹터 읽기 완료 (읽기 전용): %s (LBA %d, 섹터 크기 %d B, 총 %d B)", target.DevicePath, lba, secSize, len(data))
					sm.Visible = false
					ws.focusCanvas(gtx, ws.ActiveCanvas())
				}
			}
		}
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Column: Physical Drives & Logical Volumes
		layout.Flexed(0.55, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "물리 디스크 및 논리 볼륨 목록 (장치 논리 섹터 크기 자동 조회 · 읽기 전용)", unit.Sp(11.5), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					count := len(sm.diskTargets)
					sm.diskClicks = ensureClickSlice(sm.diskClicks, count)
					return sm.diskList.Layout(gtx, count, func(gtx C, i int) D {
						d := sm.diskTargets[i]
						return sm.diskClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(30))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedDisk {
								bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.24)
							} else if sm.diskClicks[i].Hovered() {
								bg = p.HeaderStrip
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							layout.Inset{Top: unit.Dp(6), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return DrawLabel(gtx, th, d.DisplayName, unit.Sp(11), p.TextAlabaster, i == sm.selectedDisk)
									}),
									layout.Rigid(func(gtx C) D {
										col := p.DiagTeal
										if d.IsPhysical {
											col = p.SignalAmber
										}
										return DrawMonoLabel(gtx, th, "["+d.TypeName+"]", unit.Sp(10), col, true)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
			)
		}),

		layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
		layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
		layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),

		// Right Column: LBA & Sector Count Controls
		layout.Flexed(0.45, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "원시 섹터 읽기 설정", unit.Sp(12), p.SignalAmber, true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "시작 섹터 (LBA, 장치 논리 섹터 단위):", unit.Sp(11), p.TextSilver, false)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &sm.lbaStartEd, "0", unit.Dp(160), true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawLabel(gtx, th, "읽을 섹터 수 (기본 64, 최대 16 MB):", unit.Sp(11), p.TextSilver, false)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawEditorBox(gtx, th, &sm.sectorCountEd, "64", unit.Dp(160), true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnPresetMBR, "MBR (LBA 0)", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnPresetGPT, "GPT 헤더 (LBA 1)", false, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawInstrumentButton(gtx, th, &sm.btnReadDisk, "디스크 섹터 읽기 (Hex 탭 열기)", true, false)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawWrappedLabel(gtx, th, "안내: Windows 보안 정책상 물리 디스크 및 C: 드라이브\n원시 섹터를 읽으려면 관리자 권한 실행이 필요합니다.", unit.Sp(10.5), p.TextMuted, false)
				}),
			)
		}),
	)
}

func (ws *WorkstationApp) layoutSystemScannerTab(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	sm := &ws.SystemModal

	// Process search/refresh shared with RAM tab
	for {
		_, ok := sm.procFilterEd.Update(gtx)
		if !ok {
			break
		}
	}
	if cur := sm.procFilterEd.Text(); cur != sm.lastProcFilter {
		sm.applyProcFilter(cur)
	}
	if sm.btnRefreshProc.Clicked(gtx) {
		sm.refreshProcesses()
	}

	sm.procClicks = ensureClickSlice(sm.procClicks, len(sm.filteredProcs))
	for i := 0; i < len(sm.filteredProcs); i++ {
		if sm.procClicks[i].Clicked(gtx) {
			sm.selectedProc = i
			sm.selectedRegion = -1
			proc := sm.filteredProcs[i]
			if sm.scanPID != proc.PID {
				sm.scanHits = nil
				sm.scanPID = proc.PID
				sm.scanProcName = proc.Name
			}
			regs, err := platform.ListProcessMemoryRegions(proc.PID)
			if err != nil {
				sm.regions = nil
				sm.statusMsg = err.Error()
			} else {
				sm.regions = regs
				sm.statusMsg = fmt.Sprintf("스캔 대상 선택: %s (PID %d, 읽기 가능 영역 %d개)", proc.Name, proc.PID, len(regs))
			}
		}
	}

	if sm.btnScanType.Clicked(gtx) {
		sm.scanTypeIdx = (sm.scanTypeIdx + 1) % len(platform.AllScanValueTypes)
	}
	if sm.btnScanOp.Clicked(gtx) {
		sm.scanOpIdx = (sm.scanOpIdx + 1) % len(platform.AllScanFilterOps)
	}
	curType := platform.AllScanValueTypes[sm.scanTypeIdx%len(platform.AllScanValueTypes)]
	curOp := platform.AllScanFilterOps[sm.scanOpIdx%len(platform.AllScanFilterOps)]

	// Drain completed async scan result on UI thread
	sm.scanMu.Lock()
	scanRunning := sm.scanRunning
	scanProg := sm.scanProg
	completedRes := sm.pendingScanRes
	sm.pendingScanRes = nil
	sm.scanMu.Unlock()

	if completedRes != nil {
		if completedRes.canceled {
			sm.scanPID = completedRes.pid
			sm.scanProcName = completedRes.procName
			sm.scanHits = completedRes.hits
			sm.statusMsg = fmt.Sprintf("1차 스캔 중단됨: %s (PID %d) — 영역 %d개 스캔, 부분 결과 %d건 유지", completedRes.procName, completedRes.pid, completedRes.scannedRegs, len(completedRes.hits))
		} else if completedRes.err != nil {
			sm.statusMsg = "스캔 오류: " + completedRes.err.Error()
		} else {
			sm.scanPID = completedRes.pid
			sm.scanProcName = completedRes.procName
			sm.scanHits = completedRes.hits
			capNote := ""
			if len(completedRes.hits) >= 1000 {
				capNote = " (상한 1000건 도달)"
			}
			sm.statusMsg = fmt.Sprintf("1차 스캔 완료: %s (PID %d) — 영역 %d개 중 %d건 일치%s", completedRes.procName, completedRes.pid, completedRes.scannedRegs, len(completedRes.hits), capNote)
		}
	}

	if sm.btnCancelScan.Clicked(gtx) {
		sm.cancelAsyncScan()
		sm.statusMsg = "스캔 중단 요청 중..."
	}

	doFirst := sm.btnFirstScan.Clicked(gtx)
	doNext := sm.btnNextScan.Clicked(gtx)
	if sm.btnResetScan.Clicked(gtx) {
		sm.cancelAsyncScan()
		sm.scanHits = nil
		sm.statusMsg = "RAM 스캔 결과가 초기화되었습니다."
	}
	for {
		ev, ok := sm.scanValueEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub && !scanRunning {
			if len(sm.scanHits) == 0 {
				doFirst = true
			} else {
				doNext = true
			}
		}
	}

	if doFirst && !scanRunning {
		if sm.selectedProc < 0 || sm.selectedProc >= len(sm.filteredProcs) {
			sm.statusMsg = "오류: 먼저 좌측에서 스캔할 프로세스를 선택하세요."
		} else {
			proc := sm.filteredProcs[sm.selectedProc]
			if len(sm.regions) == 0 {
				if regs, err := platform.ListProcessMemoryRegions(proc.PID); err == nil {
					sm.regions = regs
				} else {
					sm.statusMsg = err.Error()
				}
			}
			queryStr := sm.scanValueEd.Text()
			if _, verr := platform.EncodeScanValue(curType, queryStr); verr != nil {
				sm.statusMsg = "스캔 입력 오류: " + verr.Error()
			} else if len(sm.regions) > 0 {
				const maxScanBytes = 64 * 1024 * 1024
				const maxScanHits = 1000
				regsCopy := append([]platform.MemoryRegion(nil), sm.regions...)
				ctx, cancel := context.WithCancel(context.Background())
				sm.scanMu.Lock()
				sm.scanRunning = true
				sm.scanCancel = cancel
				sm.scanProg = platform.ScanProgress{TotalRegions: len(regsCopy), TargetBytes: maxScanBytes}
				sm.pendingScanRes = nil
				sm.scanMu.Unlock()
				scanRunning = true
				sm.statusMsg = fmt.Sprintf("비동기 1차 스캔 시작: %s (PID %d)...", proc.Name, proc.PID)

				go func(pid uint32, procName string, regions []platform.MemoryRegion, typ platform.ScanValueType, q string) {
					defer cancel()
					hits, scannedRegs, err := platform.FirstScanProcessMemoryCtx(ctx, pid, regions, typ, q, maxScanBytes, maxScanHits, func(pr platform.ScanProgress) {
						sm.scanMu.Lock()
						sm.scanProg = pr
						sm.scanMu.Unlock()
						ws.invalidateWin()
					})
					sm.scanMu.Lock()
					sm.scanRunning = false
					sm.scanCancel = nil
					sm.pendingScanRes = &scanAsyncResult{
						pid:         pid,
						procName:    procName,
						hits:        hits,
						scannedRegs: scannedRegs,
						canceled:    errors.Is(err, context.Canceled),
						err:         err,
					}
					sm.scanMu.Unlock()
					ws.invalidateWin()
				}(proc.PID, proc.Name, regsCopy, curType, queryStr)
			}
		}
	}

	if doNext && !scanRunning {
		if sm.scanPID == 0 || len(sm.scanHits) == 0 {
			sm.statusMsg = "먼저 [1차 스캔]으로 기준 주소 목록을 수집하세요."
		} else {
			prevCnt := len(sm.scanHits)
			hits, err := platform.NextScanProcessMemory(sm.scanPID, sm.scanHits, curType, curOp, sm.scanValueEd.Text())
			if err != nil {
				sm.statusMsg = "재검색 오류: " + err.Error()
			} else {
				sm.scanHits = hits
				sm.statusMsg = fmt.Sprintf("재검색(%s) 완료: %d건 → %d건", curOp, prevCnt, len(hits))
			}
		}
	}

	// Pin hit to live Watchlist
	sm.scanWatchClicks = ensureClickSlice(sm.scanWatchClicks, len(sm.scanHits))
	for i := 0; i < len(sm.scanHits); i++ {
		if sm.scanWatchClicks[i].Clicked(gtx) {
			sm.addWatchEntry(sm.scanPID, sm.scanProcName, sm.scanHits[i], curType)
		}
	}

	// Watchlist actions (refresh, auto-refresh timer, remove, 2-step safe patch)
	refreshWatchNow := sm.btnWatchRefresh.Clicked(gtx)
	if sm.btnWatchAuto.Clicked(gtx) {
		sm.watchAutoRefresh = !sm.watchAutoRefresh
		if sm.watchAutoRefresh {
			refreshWatchNow = true
			sm.statusMsg = "워치리스트 0.5초 실시간 자동 갱신이 활성화되었습니다."
		} else {
			sm.statusMsg = "워치리스트 자동 갱신이 중지되었습니다."
		}
	}
	if sm.watchAutoRefresh && len(sm.watchItems) > 0 {
		if sm.watchLastTick.IsZero() || gtx.Now.Sub(sm.watchLastTick) >= 500*time.Millisecond {
			refreshWatchNow = true
		}
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(500 * time.Millisecond)})
	}
	if refreshWatchNow && len(sm.watchItems) > 0 {
		sm.watchLastTick = gtx.Now
		sm.refreshWatchlistValues()
	}

	sm.watchRowClicks = ensureClickSlice(sm.watchRowClicks, len(sm.watchItems))
	for i := 0; i < len(sm.watchItems); i++ {
		if sm.watchRowClicks[i].Clicked(gtx) {
			sm.watchSelected = i
			sm.watchConfirmAddr = 0
			sm.watchConfirmVal = ""
			sm.watchPatchEd.SetText(sm.watchItems[i].CurVal)
		}
	}
	if sm.watchSelected >= len(sm.watchItems) {
		sm.watchSelected = len(sm.watchItems) - 1
	}

	if sm.btnWatchRemove.Clicked(gtx) && sm.watchSelected >= 0 && sm.watchSelected < len(sm.watchItems) {
		removed := sm.watchItems[sm.watchSelected]
		sm.watchItems = append(sm.watchItems[:sm.watchSelected], sm.watchItems[sm.watchSelected+1:]...)
		if sm.watchSelected >= len(sm.watchItems) {
			sm.watchSelected = len(sm.watchItems) - 1
		}
		sm.watchConfirmAddr = 0
		sm.watchConfirmVal = ""
		sm.statusMsg = fmt.Sprintf("워치리스트 항목 제거: 0x%X", removed.Addr)
	}

	patchWatch := sm.btnWatchPatch.Clicked(gtx)
	for {
		ev, ok := sm.watchPatchEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			patchWatch = true
		}
	}
	if patchWatch && sm.watchSelected >= 0 && sm.watchSelected < len(sm.watchItems) {
		item := &sm.watchItems[sm.watchSelected]
		valText := sm.watchPatchEd.Text()
		encoded, err := platform.EncodeScanValue(item.Type, valText)
		if err != nil {
			sm.statusMsg = "패치 값 오류: " + err.Error()
		} else if len(encoded) != len(item.Raw) {
			sm.statusMsg = fmt.Sprintf("길이 불일치: 원본 %d B와 동일한 바이트 길이(%d B)만 안전 패치할 수 있습니다.", len(item.Raw), len(encoded))
		} else if sm.watchConfirmAddr == item.Addr && sm.watchConfirmVal == valText {
			// Step 2 confirmed: verify live bytes still match before patching
			spans := []platform.MemoryPatchSpan{{Offset: 0, OrigData: item.Raw, NewData: encoded}}
			written, perr := platform.VerifyAndPatchProcessMemory(item.PID, item.Addr, spans)
			sm.watchConfirmAddr = 0
			sm.watchConfirmVal = ""
			if perr != nil {
				sm.statusMsg = "RAM 패치 실패: " + perr.Error()
			} else {
				item.PrevVal = item.CurVal
				item.Raw = append([]byte(nil), encoded...)
				item.CurVal = platform.FormatScanValue(item.Type, item.Raw)
				item.Changed = true
				sm.statusMsg = fmt.Sprintf("RAM 안전 패치 완료: PID %d @ 0x%X (%d B → %s)", item.PID, item.Addr, written, item.CurVal)
			}
		} else {
			// Step 1: arm explicit 2-step confirmation
			sm.watchConfirmAddr = item.Addr
			sm.watchConfirmVal = valText
			sm.statusMsg = fmt.Sprintf("재확인 필요: PID %d @ 0x%X에 '%s' 기록하려면 [패치 확인!]을 다시 클릭하세요.", item.PID, item.Addr, valText)
		}
	}

	// Open clicked hit in a live RAM buffer tab centered/aligned at the hit page
	sm.scanClicks = ensureClickSlice(sm.scanClicks, len(sm.scanHits))
	for i := 0; i < len(sm.scanHits); i++ {
		if sm.scanClicks[i].Clicked(gtx) {
			hit := sm.scanHits[i]
			base := hit.Addr &^ uint64(0xFFF)
			if base < hit.RegionBase {
				base = hit.RegionBase
			}
			regEnd := hit.RegionBase + hit.RegionSize
			readSz := uint64(65536)
			if regEnd > base && base+readSz > regEnd {
				readSz = regEnd - base
			}
			if readSz < uint64(len(hit.Raw)) {
				readSz = uint64(len(hit.Raw))
			}
			if readSz == 0 {
				readSz = 4096
			}
			data, err := platform.ReadProcessMemoryRegion(sm.scanPID, base, int(readSz))
			if err != nil {
				sm.statusMsg = err.Error()
			} else if len(data) == 0 {
				sm.statusMsg = fmt.Sprintf("오류: 주소 0x%X 읽기 결과가 0 바이트입니다.", base)
			} else {
				title := fmt.Sprintf("RAM:%s@0x%X", sm.scanProcName, base)
				buf := buffer.FromMemorySnapshot(title, data, "RAM", sm.scanPID, base)
				ws.AddBufferTab(buf)
				if hc := ws.ActiveCanvas(); hc != nil {
					rel := int(hit.Addr - base)
					if rel >= 0 && rel < len(data) {
						selLen := len(hit.Raw)
						if selLen < 1 {
							selLen = 1
						}
						hc.SelectRange(rel, selLen, hc.VisRows())
					}
					ws.focusCanvas(gtx, hc)
				}
				ws.StatusBanner = fmt.Sprintf("RAM 스캔 주소 열기: %s (PID %d) 0x%X = %s", sm.scanProcName, sm.scanPID, hit.Addr, hit.DisplayValue)
				ws.closeSystemModal()
				return D{Size: gtx.Constraints.Max}
			}
		}
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Column: Process Selector
		layout.Flexed(0.38, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return DrawEditorBox(gtx, th, &sm.procFilterEd, "프로세스/PID 검색...", unit.Dp(260), false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnRefreshProc, "새로고침", false, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					count := len(sm.filteredProcs)
					sm.procClicks = ensureClickSlice(sm.procClicks, count)
					return sm.procList.Layout(gtx, count, func(gtx C, i int) D {
						proc := sm.filteredProcs[i]
						return sm.procClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedProc {
								bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.24)
							} else if sm.procClicks[i].Hovered() {
								bg = p.HeaderStrip
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							layout.Inset{Top: unit.Dp(4), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(54))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(54))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("%d", proc.PID), unit.Sp(10), p.SignalAmber, i == sm.selectedProc)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawLabel(gtx, th, proc.Name, unit.Sp(10.5), p.TextAlabaster, i == sm.selectedProc)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
			)
		}),

		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),

		// Right Column: Value Scanner Controls & Hits Table
		layout.Flexed(0.62, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Row 1: Value Type + Next Scan Op
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "타입:", unit.Sp(11), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnScanType, string(curType)+" ▼", false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, "재검색:", unit.Sp(11), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnScanOp, string(curOp)+" ▼", false, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				// Row 2: Value input + First / Next / Reset buttons
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							hint := "값 (100, 0xFF, 3.14, 문자열)..."
							if curOp != platform.ScanOpExact && len(sm.scanHits) > 0 {
								hint = "값 없이 [재검색] 가능"
							}
							return DrawEditorBox(gtx, th, &sm.scanValueEd, hint, unit.Dp(360), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							if scanRunning {
								return DrawCautionButton(gtx, th, &sm.btnCancelScan, "중단", true)
							}
							return DrawInstrumentButton(gtx, th, &sm.btnFirstScan, "1차 스캔", true, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnNextScan, "재검색", false, !scanRunning && len(sm.scanHits) > 0)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnResetScan, "초기화", false, false)
						}),
					)
				}),
				// Optional Row 2.5: Live Async Scan Progress Bar
				layout.Rigid(func(gtx C) D {
					if !scanRunning {
						return D{}
					}
					return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						barW := gtx.Constraints.Max.X
						barH := gtx.Dp(unit.Dp(18))
						frac := float32(0)
						if scanProg.TargetBytes > 0 {
							frac = float32(scanProg.ScannedBytes) / float32(scanProg.TargetBytes)
						} else if scanProg.TotalRegions > 0 {
							frac = float32(scanProg.ScannedRegions) / float32(scanProg.TotalRegions)
						}
						if frac > 1 {
							frac = 1
						}
						FillBox(gtx, image.Rect(0, 0, barW, barH), p.InputWell)
						fillW := int(float32(barW) * frac)
						if fillW > 0 {
							FillBox(gtx, image.Rect(0, 0, fillW, barH), BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.45))
						}
						StrokeBox1px(gtx, image.Rect(0, 0, barW, barH), p.SignalAmber)
						lbl := fmt.Sprintf("스캔 중... 영역 %d/%d · %.1f MiB · %d건 일치",
							scanProg.ScannedRegions, scanProg.TotalRegions,
							float64(scanProg.ScannedBytes)/(1024*1024), scanProg.HitCount)
						layout.Inset{Top: unit.Dp(2), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return DrawMonoLabel(gtx, th, lbl, unit.Sp(9.5), p.TextAlabaster, true)
						})
						return D{Size: image.Pt(barW, barH)}
					})
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				// Row 3: Table Header
				layout.Rigid(func(gtx C) D {
					hdr := fmt.Sprintf("매치 주소 목록 (%d건 · 행 클릭 시 RAM 열기 · [+감시]로 실시간 추적)", len(sm.scanHits))
					return DrawLabel(gtx, th, hdr, unit.Sp(10.5), p.TextSilver, true)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					rowH := gtx.Dp(unit.Dp(22))
					w := gtx.Constraints.Max.X
					FillRect(gtx, image.Pt(w, rowH), p.HeaderStrip)
					layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(132))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(132))
								return DrawMonoLabel(gtx, th, "주소 (VA)", unit.Sp(10), p.TextMuted, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(100))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(100))
								return DrawMonoLabel(gtx, th, "현재 값", unit.Sp(10), p.TextMuted, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(90))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(90))
								return DrawMonoLabel(gtx, th, "이전 값", unit.Sp(10), p.TextMuted, true)
							}),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, "영역", unit.Sp(10), p.TextMuted, true)
							}),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(46))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(46))
								return DrawMonoLabel(gtx, th, "감시", unit.Sp(10), p.TextMuted, true)
							}),
						)
					})
					return D{Size: image.Pt(w, rowH)}
				}),
				// Row 4: Hits List
				layout.Flexed(0.58, func(gtx C) D {
					if len(sm.scanHits) == 0 {
						return layout.Inset{Top: unit.Dp(12), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return DrawWrappedLabel(gtx, th, "좌측에서 프로세스를 선택한 뒤 값을 입력하고 [1차 스캔]을 실행하세요.\n값 변경 후 [재검색]으로 주소를 좁히고 [+감시]로 워치리스트에 고정할 수 있습니다.", unit.Sp(10.5), p.TextMuted, false)
						})
					}
					count := len(sm.scanHits)
					sm.scanClicks = ensureClickSlice(sm.scanClicks, count)
					sm.scanWatchClicks = ensureClickSlice(sm.scanWatchClicks, count)
					return sm.scanList.Layout(gtx, count, func(gtx C, i int) D {
						hit := sm.scanHits[i]
						rowH := gtx.Dp(unit.Dp(24))
						w := gtx.Constraints.Max.X
						bg := p.ChassisSlate
						if sm.scanClicks[i].Hovered() {
							bg = p.HeaderStrip
						} else if i%2 == 1 {
							bg = ARGB(0xFF171A1F)
						}
						FillRect(gtx, image.Pt(w, rowH), bg)
						gtxRow := gtx
						gtxRow.Constraints.Min = image.Pt(w, rowH)
						gtxRow.Constraints.Max = image.Pt(w, rowH)
						layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtxRow,
							layout.Flexed(1, func(gtx C) D {
								return sm.scanClicks[i].Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(132))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(132))
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%012X", hit.Addr), unit.Sp(10), p.SignalAmber, true)
											}),
											layout.Rigid(func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(100))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(100))
												return DrawMonoLabel(gtx, th, hit.DisplayValue, unit.Sp(10), p.DiagTeal, true)
											}),
											layout.Rigid(func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(90))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(90))
												return DrawMonoLabel(gtx, th, hit.PrevDisplay, unit.Sp(10), p.TextSilver, false)
											}),
											layout.Flexed(1, func(gtx C) D {
												return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%X", hit.RegionBase), unit.Sp(9.5), p.TextMuted, false)
											}),
										)
									})
								})
							}),
							layout.Rigid(func(gtx C) D {
								return sm.scanWatchClicks[i].Layout(gtx, func(gtx C) D {
									pointer.CursorPointer.Add(gtx.Ops)
									return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(4), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
										col := p.DiagTeal
										if sm.scanWatchClicks[i].Hovered() {
											col = p.SignalAmber
										}
										return DrawMonoLabel(gtx, th, "[+감시]", unit.Sp(9.5), col, true)
									})
								})
							}),
						)
						return D{Size: image.Pt(w, rowH)}
					})
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
				layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				// Row 5: Live Watchlist Header & Controls
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return DrawLabel(gtx, th, fmt.Sprintf("실시간 워치리스트 (%d건)", len(sm.watchItems)), unit.Sp(10.5), p.SignalAmber, true)
						}),
						layout.Rigid(func(gtx C) D {
							lbl := "자동 갱신 OFF"
							if sm.watchAutoRefresh {
								lbl = "자동 0.5s ON"
							}
							return DrawInstrumentButton(gtx, th, &sm.btnWatchAuto, lbl, false, sm.watchAutoRefresh)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnWatchRefresh, "갱신", false, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
				// Row 6: Watchlist Rows
				layout.Flexed(0.42, func(gtx C) D {
					if len(sm.watchItems) == 0 {
						return layout.Inset{Top: unit.Dp(6), Left: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, "매치 행의 [+감시]를 누르면 주소가 등록되어 0.5초마다 변화 추적 및 안전 패치가 가능합니다.", unit.Sp(10), p.TextMuted, false)
						})
					}
					count := len(sm.watchItems)
					sm.watchRowClicks = ensureClickSlice(sm.watchRowClicks, count)
					return sm.watchList.Layout(gtx, count, func(gtx C, i int) D {
						it := sm.watchItems[i]
						return sm.watchRowClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(23))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.watchSelected {
								bg = BlendOpaque(p.ChassisSlate, p.LogicBlue, 0.28)
							} else if sm.watchRowClicks[i].Hovered() {
								bg = p.HeaderStrip
							} else if i%2 == 1 {
								bg = ARGB(0xFF171A1F)
							}
							FillRect(gtx, image.Pt(w, rowH), bg)
							layout.Inset{Top: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(132))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(132))
										return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%012X", it.Addr), unit.Sp(9.5), p.SignalAmber, i == sm.watchSelected)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(64))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(64))
										return DrawMonoLabel(gtx, th, string(it.Type), unit.Sp(9.5), p.TextMuted, false)
									}),
									layout.Rigid(func(gtx C) D {
										gtx.Constraints.Min.X = gtx.Dp(unit.Dp(100))
										gtx.Constraints.Max.X = gtx.Dp(unit.Dp(100))
										col := p.DiagTeal
										if it.Changed {
											col = p.SignalAmber
										}
										return DrawMonoLabel(gtx, th, it.CurVal, unit.Sp(10), col, true)
									}),
									layout.Flexed(1, func(gtx C) D {
										return DrawMonoLabel(gtx, th, "이전: "+it.PrevVal, unit.Sp(9.5), p.TextSilver, false)
									}),
								)
							})
							return D{Size: image.Pt(w, rowH)}
						})
					})
				}),
				// Row 7: Safe 2-Step Watchlist Patch Bar
				layout.Rigid(func(gtx C) D {
					if len(sm.watchItems) == 0 || sm.watchSelected < 0 || sm.watchSelected >= len(sm.watchItems) {
						return D{}
					}
					sel := sm.watchItems[sm.watchSelected]
					armed := sm.watchConfirmAddr == sel.Addr && sm.watchConfirmVal == sm.watchPatchEd.Text()
					return layout.Inset{Top: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return DrawMonoLabel(gtx, th, fmt.Sprintf("0x%X =", sel.Addr), unit.Sp(10), p.TextSilver, true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return DrawEditorBox(gtx, th, &sm.watchPatchEd, "새 값 입력...", unit.Dp(200), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								if armed {
									return DrawCautionButton(gtx, th, &sm.btnWatchPatch, "패치 확인!", true)
								}
								return DrawCautionButton(gtx, th, &sm.btnWatchPatch, "RAM 패치", false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &sm.btnWatchRemove, "제거", false, false)
							}),
						)
					})
				}),
			)
		}),
	)
}

func (sm *SystemModalState) addWatchEntry(pid uint32, procName string, hit platform.MemoryScanHit, typ platform.ScanValueType) {
	for i := range sm.watchItems {
		if sm.watchItems[i].PID == pid && sm.watchItems[i].Addr == hit.Addr {
			sm.watchSelected = i
			sm.watchPatchEd.SetText(sm.watchItems[i].CurVal)
			sm.statusMsg = fmt.Sprintf("이미 워치리스트에 등록된 주소입니다: 0x%X", hit.Addr)
			return
		}
	}
	if len(sm.watchItems) >= 64 {
		sm.statusMsg = "워치리스트는 최대 64개 주소까지 등록할 수 있습니다."
		return
	}
	entry := ramWatchEntry{
		PID:        pid,
		ProcName:   procName,
		Addr:       hit.Addr,
		RegionBase: hit.RegionBase,
		RegionSize: hit.RegionSize,
		Type:       typ,
		Raw:        append([]byte(nil), hit.Raw...),
		CurVal:     hit.DisplayValue,
		PrevVal:    hit.DisplayValue,
	}
	sm.watchItems = append(sm.watchItems, entry)
	sm.watchSelected = len(sm.watchItems) - 1
	sm.watchPatchEd.SetText(entry.CurVal)
	sm.statusMsg = fmt.Sprintf("워치리스트 등록 완료: 0x%X (%s = %s)", entry.Addr, entry.Type, entry.CurVal)
}

func (sm *SystemModalState) refreshWatchlistValues() {
	changed := 0
	for i := range sm.watchItems {
		it := &sm.watchItems[i]
		if len(it.Raw) == 0 {
			continue
		}
		cur, err := platform.ReadProcessMemoryRegion(it.PID, it.Addr, len(it.Raw))
		if err != nil || len(cur) < len(it.Raw) {
			continue
		}
		cur = cur[:len(it.Raw)]
		if !bytes.Equal(cur, it.Raw) {
			it.PrevVal = it.CurVal
			it.Raw = append([]byte(nil), cur...)
			it.CurVal = platform.FormatScanValue(it.Type, it.Raw)
			it.Changed = true
			changed++
		} else {
			it.Changed = false
		}
	}
	if changed > 0 {
		sm.statusMsg = fmt.Sprintf("워치리스트 갱신: %d개 주소 값 변경 감지", changed)
	}
}
