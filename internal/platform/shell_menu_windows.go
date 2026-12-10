//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	explorerShellKeyPath   = `Software\Classes\*\shell\AGY-HEX`
	explorerCommandKeyPath = `Software\Classes\*\shell\AGY-HEX\command`
)

// ExplorerContextMenuSupported reports whether the current OS supports explorer context menu registration.
func ExplorerContextMenuSupported() bool {
	return true
}

// IsExplorerContextMenuRegistered checks whether HKCU\Software\Classes\*\shell\AGY-HEX\command exists.
func IsExplorerContextMenuRegistered() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, explorerCommandKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

// SetExplorerContextMenu registers or unregisters the "AGY-HEX로 열기" entry under HKCU (no Administrator rights needed).
func SetExplorerContextMenu(enabled bool, exePath string) error {
	if !enabled {
		_ = registry.DeleteKey(registry.CURRENT_USER, explorerCommandKeyPath)
		err := registry.DeleteKey(registry.CURRENT_USER, explorerShellKeyPath)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("탐색기 메뉴 레지스트리 삭제 실패: %w", err)
		}
		return nil
	}

	resolved := strings.TrimSpace(exePath)
	if resolved == "" {
		var err error
		resolved, err = os.Executable()
		if err != nil {
			return fmt.Errorf("실행 파일 경로 조회 실패: %w", err)
		}
	}
	resolved, err := filepath.Abs(resolved)
	if err != nil {
		return fmt.Errorf("실행 파일 절대 경로 변환 실패: %w", err)
	}
	if strings.ContainsAny(resolved, "\"\r\n") {
		return errors.New("실행 파일 경로에 허용되지 않는 문자가 포함되어 있습니다")
	}

	kShell, _, err := registry.CreateKey(registry.CURRENT_USER, explorerShellKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("HKCU 셸 키 생성 실패: %w", err)
	}
	defer kShell.Close()
	if err := kShell.SetStringValue("", "AGY-HEX로 열기"); err != nil {
		return fmt.Errorf("메뉴 라벨 기록 실패: %w", err)
	}
	if err := kShell.SetStringValue("Icon", fmt.Sprintf(`"%s",0`, resolved)); err != nil {
		return fmt.Errorf("아이콘 경로 기록 실패: %w", err)
	}

	kCmd, _, err := registry.CreateKey(registry.CURRENT_USER, explorerCommandKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("HKCU 명령 키 생성 실패: %w", err)
	}
	defer kCmd.Close()
	if err := kCmd.SetStringValue("", fmt.Sprintf(`"%s" "%%1"`, resolved)); err != nil {
		return fmt.Errorf("실행 명령 기록 실패: %w", err)
	}
	return nil
}
