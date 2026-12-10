//go:build windows

package ui

import (
	"sync/atomic"

	"gioui.org/app"
	"gioui.org/io/event"

	"hex_editor_agy/internal/platform"
)

func (ws *WorkstationApp) handlePlatformWindowEvent(ev event.Event, w *app.Window, icoPath string, activeHWND *uintptr, activeHWNDAtom *atomic.Uintptr) bool {
	e, ok := ev.(app.Win32ViewEvent)
	if !ok {
		return false
	}
	if e.Valid() && e.HWND != *activeHWND {
		*activeHWND = e.HWND
		activeHWNDAtom.Store(e.HWND)
		hwndCopy := e.HWND
		// Run Win32 window icon & DragAcceptFiles setup asynchronously on Gio's window thread
		// so Win32ViewEvent returns immediately and never deadlocks the message loop.
		go func() {
			platform.ApplyWindowIcon(hwndCopy, icoPath)
			w.Run(func() {
				platform.EnableFileDragDrop(hwndCopy, func(paths []string) {
					ws.handleDroppedPaths(w, paths)
				})
			})
		}()
		return true
	}
	return false
}
