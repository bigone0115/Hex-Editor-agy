//go:build windows

package buffer

import (
	"fmt"
	"math"
	"os"
	"syscall"
	"unsafe"
)

const mmapThresholdBytes = 8 * 1024 * 1024 // Use Win32 memory-mapped I/O for files >= 8 MB

type mmapBacking struct {
	file    *os.File
	mapping syscall.Handle
	addr    uintptr
	size    int
}

func openMmapReadOnly(path string) ([]byte, *mmapBacking, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	size := st.Size()
	if size <= 0 {
		_ = f.Close()
		return nil, nil, nil
	}
	if size > int64(math.MaxInt) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("mmap 크기가 플랫폼 최대치를 초과했습니다: %d", size)
	}
	hMap, err := syscall.CreateFileMapping(
		syscall.Handle(f.Fd()),
		nil,
		syscall.PAGE_READONLY,
		0,
		0,
		nil,
	)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	addr, err := syscall.MapViewOfFile(hMap, syscall.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		_ = syscall.CloseHandle(hMap)
		_ = f.Close()
		return nil, nil, err
	}
	slice := unsafe.Slice((*byte)(unsafe.Add(nil, addr)), int(size))
	return slice, &mmapBacking{
		file:    f,
		mapping: hMap,
		addr:    addr,
		size:    int(size),
	}, nil
}

func (m *mmapBacking) Close() {
	if m == nil {
		return
	}
	if m.addr != 0 {
		_ = syscall.UnmapViewOfFile(m.addr)
		m.addr = 0
	}
	if m.mapping != 0 {
		_ = syscall.CloseHandle(m.mapping)
		m.mapping = 0
	}
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
}
