//go:build windows

package platform

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"syscall"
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
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	shell32                = syscall.NewLazyDLL("shell32.dll")
	procDragAcceptFiles    = shell32.NewProc("DragAcceptFiles")
	procDragQueryFileW     = shell32.NewProc("DragQueryFileW")
	procDragFinish         = shell32.NewProc("DragFinish")
	procSHBrowseForFolderW = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDL   = shell32.NewProc("SHGetPathFromIDListW")
	ole32                  = syscall.NewLazyDLL("ole32.dll")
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
)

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

var (
	origWndProc     uintptr
	dropCallback    func(paths []string)
	subclassWndProc = syscall.NewCallback(dropSubclassProc)
)

func dropSubclassProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmDropFiles {
		hDrop := wParam
		cnt, _, _ := procDragQueryFileW.Call(hDrop, 0xFFFFFFFF, 0, 0)
		if cnt > 0 {
			paths := make([]string, 0, cnt)
			buf := make([]uint16, 2048)
			for i := uintptr(0); i < cnt; i++ {
				n, _, _ := procDragQueryFileW.Call(hDrop, i, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
				if n > 0 {
					paths = append(paths, syscall.UTF16ToString(buf[:n]))
				}
			}
			procDragFinish.Call(hDrop)
			if dropCallback != nil && len(paths) > 0 {
				dropCallback(paths)
			}
			return 0
		}
		procDragFinish.Call(hDrop)
		return 0
	}
	if origWndProc != 0 {
		ret, _, _ := procCallWindowProcW.Call(origWndProc, hwnd, uintptr(msg), wParam, lParam)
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
	dropCallback = onDrop
	procDragAcceptFiles.Call(hwnd, 1)
	if origWndProc == 0 {
		cur, _, _ := procGetWindowLongPtrW.Call(hwnd, gwlpWndProc)
		if cur != 0 && cur != subclassWndProc {
			origWndProc = cur
			procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, subclassWndProc)
		}
	}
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
	if ret == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

// SaveFileDialog invokes the native Windows comdlg32 Save File dialog without CGO.
func SaveFileDialog(title, defaultName string) (string, bool) {
	fileBuf := make([]uint16, 4096)
	if defaultName != "" {
		u16, err := syscall.UTF16FromString(defaultName)
		if err == nil {
			copy(fileBuf, u16)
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
	const (
		bifReturnOnlyFSDirs = 0x00000001
		bifNewDialogStyle   = 0x00000040
	)
	dispBuf := make([]uint16, 4096)
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	bi := browseInfoW{
		pszDisplayName: &dispBuf[0],
		lpszTitle:      titlePtr,
		ulFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return "", false
	}
	defer procCoTaskMemFree.Call(pidl)

	pathBuf := make([]uint16, 4096)
	ok, _, _ := procSHGetPathFromIDL.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return "", false
	}
	return syscall.UTF16ToString(pathBuf), true
}

// SetClipboardText writes a UTF-16 string directly to the Windows system clipboard.
func SetClipboardText(text string) bool {
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return false
	}
	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
		return false
	}
	defer procCloseClip.Call()
	procEmptyClip.Call()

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
	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
		return "", false
	}
	defer procCloseClip.Call()

	hMem, _, _ := procGetClipData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", false
	}
	byteSize, _, _ := procGlobalSize.Call(hMem)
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
	hInst, _, _ := procGetModHandleW.Call(0)

	hIconBig, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 48, 48, lrShared)
	hIconSmall, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 16, 16, lrShared)

	if (hIconBig == 0 || hIconSmall == 0) && icoPath != "" {
		if pathPtr, err := syscall.UTF16PtrFromString(icoPath); err == nil {
			if hIconBig == 0 {
				hIconBig, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(pathPtr)), imageIcon, 48, 48, lrLoadFromFile)
			}
			if hIconSmall == 0 {
				hIconSmall, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(pathPtr)), imageIcon, 16, 16, lrLoadFromFile)
			}
		}
	}

	if hIconBig != 0 {
		procPostMessageW.Call(hwnd, wmSetIcon, iconBig, hIconBig)
	}
	if hIconSmall != 0 {
		procPostMessageW.Call(hwnd, wmSetIcon, iconSmall, hIconSmall)
	}
}

// CaptureWindowPNG captures the visible screen rectangle of hwnd to a PNG file without blocking hwnd's thread.
func CaptureWindowPNG(hwnd uintptr, outPath string) error {
	if hwnd == 0 || outPath == "" {
		return nil
	}
	var rc winRect
	r, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	if r == 0 {
		return nil
	}
	w := int(rc.Right - rc.Left)
	h := int(rc.Bottom - rc.Top)
	if w <= 10 || h <= 10 || w > 16384 || h > 16384 {
		return nil
	}

	hdcScreen, _, _ := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, _ := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil
	}
	defer procDeleteDC.Call(hdcMem)

	hbm, _, _ := procCreateCompatibleBM.Call(hdcScreen, uintptr(w), uintptr(h))
	if hbm == 0 {
		return nil
	}
	defer procDeleteObject.Call(hbm)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hbm)
	procBitBlt.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), hdcScreen, uintptr(rc.Left), uintptr(rc.Top), srccopy)
	procSelectObject.Call(hdcMem, oldObj)

	bi := bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		BiWidth:       int32(w),
		BiHeight:      -int32(h), // top-down DIB
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: 0,
	}
	buf := make([]byte, w*h*4)
	procGetDIBits.Call(hdcMem, hbm, 0, uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bi)), dibRGBColors)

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

	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
