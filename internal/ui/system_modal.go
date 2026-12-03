package ui

import (
	"fmt"
	"image"
	"strconv"
	"strings"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/platform"
)

const maxSysListClicks = 256

// SystemModalState manages the Low-Level OS Inspector modal (Live Process RAM & Raw Disk Sectors).
type SystemModalState struct {
	Visible   bool
	ActiveTab int // 0 = Process RAM, 1 = Physical/Logical Disk Sectors

	btnTabRAM        widget.Clickable
	btnTabDisk       widget.Clickable
	btnClose         widget.Clickable
	backdropBlocker  widget.Clickable

	// Process RAM state
	procFilterEd   widget.Editor
	lastProcFilter string
	btnRefreshProc widget.Clickable
	allProcs       []platform.ProcessInfo
	filteredProcs  []platform.ProcessInfo
	procList       widget.List
	procClicks     [maxSysListClicks]widget.Clickable
	selectedProc   int

	regions        []platform.MemoryRegion
	regionList     widget.List
	regionClicks   [maxSysListClicks]widget.Clickable
	selectedRegion int
	ramReadSizeEd  widget.Editor
	btnOpenRAM     widget.Clickable

	// Disk Sector state
	diskTargets   []platform.DiskVolumeInfo
	diskList      widget.List
	diskClicks    [32]widget.Clickable
	selectedDisk  int
	lbaStartEd    widget.Editor
	sectorCountEd widget.Editor
	btnPresetMBR  widget.Clickable
	btnPresetGPT  widget.Clickable
	btnReadDisk   widget.Clickable

	statusMsg string
}

func (ws *WorkstationApp) initSystemModal() {
	sm := &ws.SystemModal
	sm.procList.Axis = layout.Vertical
	sm.regionList.Axis = layout.Vertical
	sm.diskList.Axis = layout.Vertical
	sm.procFilterEd.SingleLine = true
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
		return
	}
	out := make([]platform.ProcessInfo, 0, 32)
	for _, p := range sm.allProcs {
		if strings.Contains(strings.ToLower(p.Name), trimmed) || strings.Contains(strconv.Itoa(int(p.PID)), trimmed) {
			out = append(out, p)
		}
	}
	sm.filteredProcs = out
	sm.selectedProc = -1
	sm.regions = nil
	sm.selectedRegion = -1
}

func (ws *WorkstationApp) isSystemModalEditorFocused(gtx C) bool {
	sm := &ws.SystemModal
	if !sm.Visible {
		return false
	}
	return gtx.Source.Focused(&sm.procFilterEd) ||
		gtx.Source.Focused(&sm.ramReadSizeEd) ||
		gtx.Source.Focused(&sm.lbaStartEd) ||
		gtx.Source.Focused(&sm.sectorCountEd)
}

func (ws *WorkstationApp) layoutSystemModal(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	sm := &ws.SystemModal

	if sm.btnClose.Clicked(gtx) {
		sm.Visible = false
		return D{Size: gtx.Constraints.Max}
	}
	if sm.btnTabRAM.Clicked(gtx) {
		sm.ActiveTab = 0
	}
	if sm.btnTabDisk.Clicked(gtx) {
		sm.ActiveTab = 1
		sm.diskTargets = platform.ListDiskTargets()
	}

	// Dark dimmed backdrop (swallows clicks so underlying editor controls cannot be clicked through)
	_ = sm.backdropBlocker.Clicked(gtx)
	sm.backdropBlocker.Layout(gtx, func(gtx C) D {
		FillRect(gtx, gtx.Constraints.Max, ARGB(0xC2090B0F))
		return D{Size: gtx.Constraints.Max}
	})

	return layout.Center.Layout(gtx, func(gtx C) D {
		modalW := gtx.Dp(unit.Dp(820))
		modalH := gtx.Dp(unit.Dp(540))
		if modalW > gtx.Constraints.Max.X-40 {
			modalW = gtx.Constraints.Max.X - 40
		}
		if modalH > gtx.Constraints.Max.Y-40 {
			modalH = gtx.Constraints.Max.Y - 40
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
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(14), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// 1. Header Bar
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											return DrawLabel(gtx, th, "시스템 도구 (System Tools) — 프로세스 메모리 / 원시 디스크", unit.Sp(14), p.SignalAmber, true)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &sm.btnTabRAM, "프로세스 메모리 (RAM)", false, sm.ActiveTab == 0)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx C) D {
											return DrawInstrumentButton(gtx, th, &sm.btnTabDisk, "물리·논리 디스크 섹터", false, sm.ActiveTab == 1)
										}),
									)
								}),
								layout.Rigid(func(gtx C) D {
									return DrawInstrumentButton(gtx, th, &sm.btnClose, "닫기 (Esc)", false, false)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

						// 2. Active Tab Body
						layout.Flexed(1, func(gtx C) D {
							if sm.ActiveTab == 0 {
								return ws.layoutSystemRAMTab(gtx)
							}
							return ws.layoutSystemDiskTab(gtx)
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

	if cur := sm.procFilterEd.Text(); cur != sm.lastProcFilter {
		sm.applyProcFilter(cur)
	}
	if sm.btnRefreshProc.Clicked(gtx) {
		sm.refreshProcesses()
	}

	for i := 0; i < len(sm.filteredProcs) && i < maxSysListClicks; i++ {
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
				}
				sm.statusMsg = fmt.Sprintf("%s (PID %d): 읽기 가능한 메모리 영역 %d개 발견", proc.Name, proc.PID, len(regs))
			}
		}
	}

	for i := 0; i < len(sm.regions) && i < maxSysListClicks; i++ {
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
	if openRAM && sm.selectedProc >= 0 && sm.selectedProc < len(sm.filteredProcs) && sm.selectedRegion >= 0 && sm.selectedRegion < len(sm.regions) {
		proc := sm.filteredProcs[sm.selectedProc]
		reg := sm.regions[sm.selectedRegion]
		reqSize, err := strconv.Atoi(strings.TrimSpace(sm.ramReadSizeEd.Text()))
		if err != nil || reqSize <= 0 {
			reqSize = 65536
		}
		if uint64(reqSize) > reg.Size {
			reqSize = int(reg.Size)
		}
		data, err := platform.ReadProcessMemoryRegion(proc.PID, reg.BaseAddr, reqSize)
		if err != nil {
			sm.statusMsg = err.Error()
		} else {
			title := fmt.Sprintf("RAM:%s@0x%X", proc.Name, reg.BaseAddr)
			buf := buffer.FromMemorySnapshot(title, data, "RAM", proc.PID, reg.BaseAddr)
			ws.AddBufferTab(buf)
			ws.StatusBanner = fmt.Sprintf("프로세스 RAM 로드 완료: %s (PID %d, 0x%X, %d B)", proc.Name, proc.PID, reg.BaseAddr, len(data))
			sm.Visible = false
		}
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Column: Running Processes
		layout.Flexed(0.46, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return DrawEditorBox(gtx, th, &sm.procFilterEd, "프로세스 이름 또는 PID 검색...", unit.Dp(210), false)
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
					if count > maxSysListClicks {
						count = maxSysListClicks
					}
					return sm.procList.Layout(gtx, count, func(gtx C, i int) D {
						proc := sm.filteredProcs[i]
						return sm.procClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedProc {
								bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.24)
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
					if count > maxSysListClicks {
						count = maxSysListClicks
					}
					return sm.regionList.Layout(gtx, count, func(gtx C, i int) D {
						reg := sm.regions[i]
						return sm.regionClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(25))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedRegion {
								bg = BlendOpaque(p.ChassisSlate, p.LogicBlue, 0.30)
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
							return DrawLabel(gtx, th, "읽기 크기(Bytes):", unit.Sp(11), p.TextSilver, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &sm.ramReadSizeEd, "65536", unit.Dp(100), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &sm.btnOpenRAM, "선택 RAM 영역 Hex 탭으로 열기", true, false)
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

	for i := 0; i < len(sm.diskTargets) && i < len(sm.diskClicks); i++ {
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
	if readDisk && sm.selectedDisk >= 0 && sm.selectedDisk < len(sm.diskTargets) {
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
			} else {
				shortDev := strings.TrimPrefix(target.DevicePath, `\\.\`)
				title := fmt.Sprintf("DISK:%s[LBA %d]", shortDev, lba)
				buf := buffer.FromMemorySnapshot(title, data, "DISK", 0, lba*uint64(secSize))
				buf.SourceSectorSize = secSize
				buf.ReadOnly = true // Keep raw disk sector views strictly read-only
				ws.AddBufferTab(buf)
				ws.StatusBanner = fmt.Sprintf("디스크 섹터 읽기 완료 (읽기 전용): %s (LBA %d, 섹터 크기 %d B, 총 %d B)", target.DevicePath, lba, secSize, len(data))
				sm.Visible = false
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
					if count > len(sm.diskClicks) {
						count = len(sm.diskClicks)
					}
					return sm.diskList.Layout(gtx, count, func(gtx C, i int) D {
						d := sm.diskTargets[i]
						return sm.diskClicks[i].Layout(gtx, func(gtx C) D {
							pointer.CursorPointer.Add(gtx.Ops)
							rowH := gtx.Dp(unit.Dp(30))
							w := gtx.Constraints.Max.X
							bg := p.ChassisSlate
							if i == sm.selectedDisk {
								bg = BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.24)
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
					return DrawLabel(gtx, th, "안내: Windows 보안 정책상 물리 디스크 및 C: 드라이브\n원시 섹터를 읽으려면 관리자 권한 실행이 필요합니다.", unit.Sp(10.5), p.TextMuted, false)
				}),
			)
		}),
	)
}
