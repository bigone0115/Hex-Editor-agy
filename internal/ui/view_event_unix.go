//go:build !windows

package ui

import (
	"sync/atomic"

	"gioui.org/app"
	"gioui.org/io/event"
)

func (ws *WorkstationApp) handlePlatformWindowEvent(ev event.Event, w *app.Window, icoPath string, activeHWND *uintptr, activeHWNDAtom *atomic.Uintptr) bool {
	if e, ok := ev.(app.ViewEvent); ok && e.Valid() {
		return true
	}
	return false
}
