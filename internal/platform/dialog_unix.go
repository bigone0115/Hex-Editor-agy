//go:build !windows

package platform

import (
	"bytes"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// AttachParentConsoleIfNeeded is a no-op on Unix where stdout/stderr are already attached.
func AttachParentConsoleIfNeeded() {}

// EnableFileDragDrop is currently a Win32-only hook; Unix builds safely no-op.
func EnableFileDragDrop(hwnd uintptr, onDrop func(paths []string)) {}

// ApplyWindowIcon is currently a Win32-only hook; Unix builds safely no-op.
func ApplyWindowIcon(hwnd uintptr, icoPath string) {}

// CaptureWindowPNG is only implemented for Win32 HWNDs.
func CaptureWindowPNG(hwnd uintptr, outPath string) error {
	return fmt.Errorf("창 PNG 캡처는 현재 Windows에서만 지원됩니다 (OS: %s)", runtime.GOOS)
}

func runTool(name string, stdin string, args ...string) (string, bool) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	cmd := exec.Command(path, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	return strings.TrimRight(out.String(), "\r\n"), true
}

func escapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// OpenFileDialog invokes native macOS (osascript) or Linux (zenity/kdialog) open file dialogs.
func OpenFileDialog(title string) (string, bool) {
	if runtime.GOOS == "darwin" {
		script := fmt.Sprintf(`POSIX path of (choose file with prompt "%s")`, escapeAppleScriptString(title))
		if p, ok := runTool("osascript", "", "-e", script); ok && p != "" {
			return p, true
		}
		return "", false
	}
	if p, ok := runTool("zenity", "", "--file-selection", "--title="+title); ok && p != "" {
		return p, true
	}
	if p, ok := runTool("kdialog", "", "--getopenfilename", ".", "--title", title); ok && p != "" {
		return p, true
	}
	return "", false
}

// SaveFileDialog invokes native macOS (osascript) or Linux (zenity/kdialog) save file dialogs.
func SaveFileDialog(title, defaultName string) (string, bool) {
	if runtime.GOOS == "darwin" {
		script := fmt.Sprintf(`POSIX path of (choose file name with prompt "%s" default name "%s")`,
			escapeAppleScriptString(title), escapeAppleScriptString(defaultName))
		if p, ok := runTool("osascript", "", "-e", script); ok && p != "" {
			return p, true
		}
		return "", false
	}
	args := []string{"--file-selection", "--save", "--confirm-overwrite", "--title=" + title}
	if defaultName != "" {
		args = append(args, "--filename="+defaultName)
	}
	if p, ok := runTool("zenity", "", args...); ok && p != "" {
		return p, true
	}
	if p, ok := runTool("kdialog", "", "--getsavefilename", defaultName, "--title", title); ok && p != "" {
		return p, true
	}
	return "", false
}

// BrowseFolderDialog invokes native macOS (osascript) or Linux (zenity/kdialog) directory picker dialogs.
func BrowseFolderDialog(title string) (string, bool) {
	if runtime.GOOS == "darwin" {
		script := fmt.Sprintf(`POSIX path of (choose folder with prompt "%s")`, escapeAppleScriptString(title))
		if p, ok := runTool("osascript", "", "-e", script); ok && p != "" {
			return p, true
		}
		return "", false
	}
	if p, ok := runTool("zenity", "", "--file-selection", "--directory", "--title="+title); ok && p != "" {
		return p, true
	}
	if p, ok := runTool("kdialog", "", "--getexistingdirectory", ".", "--title", title); ok && p != "" {
		return p, true
	}
	return "", false
}

// SetClipboardText writes text to the OS clipboard via pbcopy (macOS) or wl-copy/xclip/xsel (Linux).
func SetClipboardText(text string) bool {
	clean := strings.ReplaceAll(text, "\x00", "")
	if runtime.GOOS == "darwin" {
		_, ok := runTool("pbcopy", clean)
		return ok
	}
	if _, ok := runTool("wl-copy", clean); ok {
		return true
	}
	if _, ok := runTool("xclip", clean, "-selection", "clipboard"); ok {
		return true
	}
	if _, ok := runTool("xsel", clean, "--clipboard", "--input"); ok {
		return true
	}
	return false
}

// GetClipboardText reads text from the OS clipboard via pbpaste (macOS) or wl-paste/xclip/xsel (Linux).
func GetClipboardText() (string, bool) {
	if runtime.GOOS == "darwin" {
		return runTool("pbpaste", "")
	}
	if s, ok := runTool("wl-paste", "", "-n"); ok {
		return s, true
	}
	if s, ok := runTool("xclip", "", "-o", "-selection", "clipboard"); ok {
		return s, true
	}
	if s, ok := runTool("xsel", "", "--clipboard", "--output"); ok {
		return s, true
	}
	return "", false
}
