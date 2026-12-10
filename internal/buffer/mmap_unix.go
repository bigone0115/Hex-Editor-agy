//go:build !windows

package buffer

import (
	"fmt"
	"math"
	"os"
	"syscall"
)

const mmapThresholdBytes = 8 * 1024 * 1024 // Use POSIX mmap I/O for files >= 8 MB

type mmapBacking struct {
	file *os.File
	data []byte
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
	mapped, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return mapped, &mmapBacking{
		file: f,
		data: mapped,
	}, nil
}

func (m *mmapBacking) Close() {
	if m == nil {
		return
	}
	if m.data != nil {
		_ = syscall.Munmap(m.data)
		m.data = nil
	}
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
}
