//go:build windows

package platform

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	comdlg32               = syscall.NewLazyDLL("comdlg32.dll")
	procGetOpenFileW       = comdlg32.NewProc("GetOpenFileNameW")
	procGetSaveFileW       = comdlg32.NewProc("GetSaveFileNameW")
	user32                 = syscall.NewLazyDLL("user32.dll")
	procOpenClipboard      = user32.NewProc("OpenClipboard")
	procCloseClip          = user32.NewProc("CloseClipboard")
	procEmptyClip          = user32.NewProc("EmptyClipboard")
	procSetClipData        = user32.NewProc("SetClipboardData")
	procGetClipData        = user32.NewProc("GetClipboardData")
	procLoadImageW         = user32.NewProc("LoadImageW")
	procPostMessageW       = user32.NewProc("PostMessageW")
	procGetWindowLongPtrW  = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW  = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW    = user32.NewProc("CallWindowProcW")
	procGetWindowRect      = user32.NewProc("GetWindowRect")
	procPrintWindow        = user32.NewProc("PrintWindow")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procDestroyIcon        = user32.NewProc("DestroyIcon")
	shell32                = syscall.NewLazyDLL("shell32.dll")
	procDragAcceptFiles    = shell32.NewProc("DragAcceptFiles")
	procDragQueryFileW     = shell32.NewProc("DragQueryFileW")
	procDragFinish         = shell32.NewProc("DragFinish")
	procSHBrowseForFolderW = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDL   = shell32.NewProc("SHGetPathFromIDListW")
	ole32                  = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx     = ole32.NewProc("CoInitializeEx")
	procCoUninitialize     = ole32.NewProc("CoUninitialize")
	procCoTaskMemFree      = ole32.NewProc("CoTaskMemFree")
	gdi32                  = syscall.NewLazyDLL("gdi32.dll")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBM = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procBitBlt             = gdi32.NewProc("BitBlt")
	procGetDIBits          = gdi32.NewProc("GetDIBits")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGlobalAlloc        = kernel32.NewProc("GlobalAlloc")
	procGlobalFree         = kernel32.NewProc("GlobalFree")
	procGlobalLock         = kernel32.NewProc("GlobalLock")
	procGlobalUnlock       = kernel32.NewProc("GlobalUnlock")
	procGlobalSize         = kernel32.NewProc("GlobalSize")
	procGetModHandleW      = kernel32.NewProc("GetModuleHandleW")
	procAttachConsole      = kernel32.NewProc("AttachConsole")
	procGetStdHandle       = kernel32.NewProc("GetStdHandle")
)

// AttachParentConsoleIfNeeded binds os.Stdout and os.Stderr to the parent console when a
// -H=windowsgui binary is invoked with --cli from a terminal without output redirection.
func AttachParentConsoleIfNeeded() {
	const (
		attachParentProcess = uintptr(0xFFFFFFFF)
		stdOutputHandle     = uintptr(0xFFFFFFF5) // (DWORD)-11
		stdErrorHandle      = uintptr(0xFFFFFFF4) // (DWORD)-12
		invalidHandleVal    = ^uintptr(0)
	)
	hOut, _, _ := procGetStdHandle.Call(stdOutputHandle)
	hErr, _, _ := procGetStdHandle.Call(stdErrorHandle)
	needOut := hOut == 0 || hOut == invalidHandleVal
	needErr := hErr == 0 || hErr == invalidHandleVal
	if !needOut && !needErr {
		return
	}
	r, _, _ := procAttachConsole.Call(attachParentProcess)
	if r == 0 {
		return
	}
	if needOut {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
		}
	}
	if needErr {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = f
		}
	}
}

const (
	ofnExplorer        = 0x00080000
	ofnFileMustExist   = 0x00001000
	ofnPathMustExist   = 0x00000800
	ofnOverwritePrompt = 0x00000002
	ofnNoChangeDir     = 0x00000008
	cfUnicodeText      = 13
	gmemMoveable       = 0x0002

	wmSetIcon      = 0x0080
	wmDropFiles    = 0x0233
	gwlpWndProc    = ^uintptr(3) // -4
	iconSmall      = 0
	iconBig        = 1
	imageIcon      = 1
	lrLoadFromFile = 0x0010
	lrDefaultSize  = 0x0040
	lrShared       = 0x8000
	srccopy        = 0x00CC0020
	dibRGBColors   = 0
)

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

type dropSubclassEntry struct {
	origProc uintptr
	callback func(paths []string)
}

var (
	dropMu          sync.RWMutex
	dropSubclasses  = make(map[uintptr]dropSubclassEntry)
	subclassWndProc = syscall.NewCallback(dropSubclassProc)

	iconMu         sync.Mutex
	cachedIconPath string
	cachedIconBig  uintptr
	cachedIconSm   uintptr
	cachedOwnedBig bool
	cachedOwnedSm  bool
)

func dropSubclassProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	dropMu.RLock()
	entry := dropSubclasses[hwnd]
	dropMu.RUnlock()

	if msg == wmDropFiles {
		hDrop := wParam
		cnt, _, _ := procDragQueryFileW.Call(hDrop, 0xFFFFFFFF, 0, 0)
		if cnt > 0 {
			const maxDropPathChars = 32768
			paths := make([]string, 0, cnt)
			for i := uintptr(0); i < cnt; i++ {
				reqLen, _, _ := procDragQueryFileW.Call(hDrop, i, 0, 0)
				if reqLen == 0 {
					continue
				}
				if reqLen >= maxDropPathChars {
					reqLen = maxDropPathChars - 1
				}
				buf := make([]uint16, reqLen+1)
				n, _, _ := procDragQueryFileW.Call(hDrop, i, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
				if n > 0 && n <= uintptr(len(buf)) {
					paths = append(paths, syscall.UTF16ToString(buf[:n]))
				}
			}
			procDragFinish.Call(hDrop)
			if entry.callback != nil && len(paths) > 0 {
				entry.callback(paths)
			}
			return 0
		}
		procDragFinish.Call(hDrop)
		return 0
	}
	if entry.origProc != 0 {
		ret, _, _ := procCallWindowProcW.Call(entry.origProc, hwnd, uintptr(msg), wParam, lParam)
		return ret
	}
	return 0
}

// EnableFileDragDrop enables native Windows Explorer file drag-and-drop (WM_DROPFILES) on hwnd.
// Must be invoked on the Win32 window thread (via w.Run).
func EnableFileDragDrop(hwnd uintptr, onDrop func(paths []string)) {
	if hwnd == 0 {
		return
	}
	procDragAcceptFiles.Call(hwnd, 1)

	dropMu.Lock()
	defer dropMu.Unlock()
	entry := dropSubclasses[hwnd]
	entry.callback = onDrop
	if entry.origProc == 0 {
		cur, _, _ := procGetWindowLongPtrW.Call(hwnd, gwlpWndProc)
		if cur != 0 && cur != subclassWndProc {
			prev, _, _ := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, subclassWndProc)
			if prev != 0 {
				entry.origProc = prev
			}
		}
	}
	dropSubclasses[hwnd] = entry
}

func makeFilterUTF16() []uint16 {
	s := "All Binary Files (*.*)\x00*.*\x00Executables (*.exe;*.dll;*.elf;*.bin;*.fw)\x00*.exe;*.dll;*.elf;*.bin;*.fw\x00\x00"
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		out = append(out, uint16(r))
	}
	return out
}

// OpenFileDialog invokes the native Windows comdlg32 Open File dialog without CGO.
func OpenFileDialog(title string) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fileBuf := make([]uint16, 4096)
	filter := makeFilterUTF16()
	titlePtr, _ := syscall.UTF16PtrFromString(title)

	var ofn openFileNameW
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
	ofn.lpstrFilter = &filter[0]
	ofn.lpstrFile = &fileBuf[0]
	ofn.nMaxFile = uint32(len(fileBuf))
	ofn.lpstrTitle = titlePtr
	ofn.flags = ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir

	ret, _, _ := procGetOpenFileW.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(fileBuf)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(titlePtr)
	if ret == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

// SaveFileDialog invokes the native Windows comdlg32 Save File dialog without CGO.
func SaveFileDialog(title, defaultName string) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fileBuf := make([]uint16, 4096)
	if defaultName != "" {
		u16, err := syscall.UTF16FromString(defaultName)
		if err == nil {
			copy(fileBuf[:len(fileBuf)-1], u16)
			fileBuf[len(fileBuf)-1] = 0
		}
	}
	filter := makeFilterUTF16()
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	defExtPtr, _ := syscall.UTF16PtrFromString("bin")

	var ofn openFileNameW
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
	ofn.lpstrFilter = &filter[0]
	ofn.lpstrFile = &fileBuf[0]
	ofn.nMaxFile = uint32(len(fileBuf))
	ofn.lpstrTitle = titlePtr
	ofn.lpstrDefExt = defExtPtr
	ofn.flags = ofnExplorer | ofnPathMustExist | ofnOverwritePrompt | ofnNoChangeDir

	ret, _, _ := procGetSaveFileW.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(fileBuf)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(titlePtr)
	runtime.KeepAlive(defExtPtr)
	if ret == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

type browseInfoW struct {
	hwndOwner      uintptr
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

// BrowseFolderDialog opens the native Windows folder selection dialog without CGO.
func BrowseFolderDialog(title string) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const (
		coinitApartmentThreaded = 0x00000002
		bifReturnOnlyFSDirs     = 0x00000001
		bifNewDialogStyle       = 0x00000040
	)
	// SHBrowseForFolderW with BIF_NEWDIALOGSTYLE requires STA COM initialization on this OS thread.
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 { // S_OK or S_FALSE
		defer procCoUninitialize.Call()
	}

	dispBuf := make([]uint16, 4096)
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	bi := browseInfoW{
		pszDisplayName: &dispBuf[0],
		lpszTitle:      titlePtr,
		ulFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	runtime.KeepAlive(dispBuf)
	runtime.KeepAlive(titlePtr)
	if pidl == 0 {
		return "", false
	}
	defer procCoTaskMemFree.Call(pidl)

	pathBuf := make([]uint16, 4096)
	ok, _, _ := procSHGetPathFromIDL.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	runtime.KeepAlive(pathBuf)
	if ok == 0 {
		return "", false
	}
	return syscall.UTF16ToString(pathBuf), true
}

// SetClipboardText writes a UTF-16 string directly to the Windows system clipboard.
func SetClipboardText(text string) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Strip embedded NUL bytes so binary/extracted strings can still be copied cleanly.
	clean := strings.ReplaceAll(text, "\x00", "")
	u16 := utf16.Encode([]rune(clean))
	u16 = append(u16, 0)

	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
		return false
	}
	defer procCloseClip.Call()

	if er, _, _ := procEmptyClip.Call(); er == 0 {
		return false
	}

	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	dst := unsafe.Slice((*uint16)(unsafe.Add(nil, ptr)), len(u16))
	copy(dst, u16)
	procGlobalUnlock.Call(hMem)

	res, _, _ := procSetClipData.Call(cfUnicodeText, hMem)
	if res == 0 {
		procGlobalFree.Call(hMem)
		return false
	}
	return true
}

// GetClipboardText reads a UTF-16 string from the Windows system clipboard.
func GetClipboardText() (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
		return "", false
	}
	defer procCloseClip.Call()

	hMem, _, _ := procGetClipData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", false
	}
	byteSize, _, lastErr := procGlobalSize.Call(hMem)
	if byteSize == 0 && lastErr != nil && lastErr != syscall.Errno(0) {
		return "", false
	}
	const maxClipboardBytes = 16 * 1024 * 1024
	if byteSize > maxClipboardBytes {
		byteSize = maxClipboardBytes
	}
	nUnits := int(byteSize / 2)
	if nUnits <= 0 {
		return "", true
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(hMem)

	u16Slice := unsafe.Slice((*uint16)(unsafe.Add(nil, ptr)), nUnits)
	return syscall.UTF16ToString(u16Slice), true
}

// ApplyWindowIcon assigns the embedded PE icon resource (ID 1) or external .ico file
// to both ICON_SMALL (titlebar) and ICON_BIG (taskbar / Alt+Tab) of the Win32 window.
func ApplyWindowIcon(hwnd uintptr, icoPath string) {
	if hwnd == 0 {
		return
	}
	iconMu.Lock()
	hIconBig := cachedIconBig
	hIconSmall := cachedIconSm
	if (hIconBig == 0 && hIconSmall == 0) || cachedIconPath != icoPath {
		if cachedOwnedBig && cachedIconBig != 0 {
			procDestroyIcon.Call(cachedIconBig)
		}
		if cachedOwnedSm && cachedIconSm != 0 {
			procDestroyIcon.Call(cachedIconSm)
		}
		cachedIconBig, cachedIconSm = 0, 0
		cachedOwnedBig, cachedOwnedSm = false, false
		cachedIconPath = icoPath

		hInst, _, _ := procGetModHandleW.Call(0)
		hIconBig, _, _ = procLoadImageW.Call(hInst, 1, imageIcon, 48, 48, lrShared)
		hIconSmall, _, _ = procLoadImageW.Call(hInst, 1, imageIcon, 16, 16, lrShared)

		if (hIconBig == 0 || hIconSmall == 0) && icoPath != "" {
			if pathPtr, err := syscall.UTF16PtrFromString(icoPath); err == nil {
				if hIconBig == 0 {
					hIconBig, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(pathPtr)), imageIcon, 48, 48, lrLoadFromFile)
					cachedOwnedBig = hIconBig != 0
				}
				if hIconSmall == 0 {
					hIconSmall, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(pathPtr)), imageIcon, 16, 16, lrLoadFromFile)
					cachedOwnedSm = hIconSmall != 0
				}
				runtime.KeepAlive(pathPtr)
			}
		}
		cachedIconBig = hIconBig
		cachedIconSm = hIconSmall
	}
	iconMu.Unlock()

	if hIconBig != 0 {
		procPostMessageW.Call(hwnd, wmSetIcon, iconBig, hIconBig)
	}
	if hIconSmall != 0 {
		procPostMessageW.Call(hwnd, wmSetIcon, iconSmall, hIconSmall)
	}
}

// CaptureWindowPNG captures the visible screen rectangle of hwnd to a PNG file atomically.
func CaptureWindowPNG(hwnd uintptr, outPath string) error {
	if hwnd == 0 || outPath == "" {
		return errors.New("유효한 창 핸들 또는 출력 경로가 없습니다")
	}
	var rc winRect
	r, _, err := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	if r == 0 {
		return fmt.Errorf("GetWindowRect 실패: %v", err)
	}
	w := int(rc.Right - rc.Left)
	h := int(rc.Bottom - rc.Top)
	if w <= 10 || h <= 10 || w > 16384 || h > 16384 {
		return fmt.Errorf("캡처 가능한 창 크기가 아닙니다 (%dx%d)", w, h)
	}

	hdcScreen, _, err := procGetDC.Call(0)
	if hdcScreen == 0 {
		return fmt.Errorf("GetDC 실패: %v", err)
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, err := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return fmt.Errorf("CreateCompatibleDC 실패: %v", err)
	}
	defer procDeleteDC.Call(hdcMem)

	hbm, _, err := procCreateCompatibleBM.Call(hdcScreen, uintptr(w), uintptr(h))
	if hbm == 0 {
		return fmt.Errorf("CreateCompatibleBitmap 실패: %v", err)
	}
	defer procDeleteObject.Call(hbm)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hbm)
	const pwRenderFullContent = 2
	bltOK, _, bltErr := procBitBlt.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), hdcScreen, uintptr(rc.Left), uintptr(rc.Top), srccopy)
	if bltOK == 0 {
		bltOK, _, bltErr = procPrintWindow.Call(hwnd, hdcMem, pwRenderFullContent)
	}
	procSelectObject.Call(hdcMem, oldObj)
	if bltOK == 0 {
		return fmt.Errorf("BitBlt/PrintWindow 실패: %v", bltErr)
	}

	bmi := bitmapInfo{
		Header: bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       int32(w),
			BiHeight:      -int32(h), // top-down DIB
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: 0,
		},
	}
	buf := make([]byte, w*h*4)
	lines, _, dibErr := procGetDIBits.Call(hdcMem, hbm, 0, uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bmi)), dibRGBColors)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(&bmi)
	if lines == 0 {
		return fmt.Errorf("GetDIBits 실패: %v", dibErr)
	}

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			img.SetRGBA(x, y, color.RGBA{
				R: buf[off+2],
				G: buf[off+1],
				B: buf[off+0],
				A: 0xFF,
			})
		}
	}

	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agy_cap_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := png.Encode(tmp, img); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
