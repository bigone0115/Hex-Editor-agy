//go:build !windows

package platform

import (
	"fmt"
	"runtime"
)

// ExplorerContextMenuSupported reports whether Windows Explorer context menu registration is available.
func ExplorerContextMenuSupported() bool {
	return false
}

// IsExplorerContextMenuRegistered always returns false on non-Windows platforms.
func IsExplorerContextMenuRegistered() bool {
	return false
}

// SetExplorerContextMenu returns an explanatory error on non-Windows platforms.
func SetExplorerContextMenu(enabled bool, exePath string) error {
	return fmt.Errorf("탐색기 우클릭 메뉴 등록은 Windows에서만 지원됩니다 (현재 OS: %s)", runtime.GOOS)
}
