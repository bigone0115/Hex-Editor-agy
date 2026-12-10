package ui

import (
	"gioui.org/widget"
)

type virtualClickEntry struct {
	click     widget.Clickable
	lastFrame uint64
}

// VirtualClickPool manages widget.Clickable instances strictly for visible rows of a virtualized
// widget.List, removing fixed 256-row UI array caps while keeping memory and per-frame click checks
// bounded to O(visible rows) regardless of whether the list contains 100 or 100,000 entries.
type VirtualClickPool struct {
	frame uint64
	items map[int]*virtualClickEntry
}

// BeginFrame advances the frame epoch and evicts click entries that have not been rendered
// for more than 2 frames (preserving in-flight clicks across a single scroll frame).
func (p *VirtualClickPool) BeginFrame() {
	p.frame++
	if len(p.items) == 0 {
		return
	}
	for idx, ent := range p.items {
		if p.frame > ent.lastFrame+2 {
			delete(p.items, idx)
		}
	}
}

// Get returns the stable widget.Clickable for row idx and refreshes its frame timestamp.
func (p *VirtualClickPool) Get(idx int) *widget.Clickable {
	if p.items == nil {
		p.items = make(map[int]*virtualClickEntry, 48)
	}
	ent, ok := p.items[idx]
	if !ok {
		ent = &virtualClickEntry{}
		p.items[idx] = ent
	}
	ent.lastFrame = p.frame
	return &ent.click
}

// Clicked checks active pooled rows in deterministic lowest-index order and returns the clicked
// row index (strictly < maxValid), draining any additional clicks from the current frame.
func (p *VirtualClickPool) Clicked(gtx C, maxValid int) (int, bool) {
	if len(p.items) == 0 || maxValid <= 0 {
		return -1, false
	}
	clickedIdx := -1
	for idx, ent := range p.items {
		if ent.click.Clicked(gtx) {
			if idx >= 0 && idx < maxValid && (clickedIdx == -1 || idx < clickedIdx) {
				clickedIdx = idx
			}
		}
	}
	if clickedIdx >= 0 {
		return clickedIdx, true
	}
	return -1, false
}

// Len reports the number of currently pooled row clickables (used for diagnostics and tests).
func (p *VirtualClickPool) Len() int {
	return len(p.items)
}

// Reset clears all pooled clickables immediately.
func (p *VirtualClickPool) Reset() {
	p.items = nil
}
