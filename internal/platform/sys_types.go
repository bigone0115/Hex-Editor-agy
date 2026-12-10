package platform

import (
	"errors"
	"fmt"
	"math"
)

// MemoryPatchSpan describes a contiguous modified range to verify and patch in a target process.
type MemoryPatchSpan struct {
	Offset   int
	OrigData []byte
	NewData  []byte
}

// ProcessInfo represents a running OS process.
type ProcessInfo struct {
	PID     uint32
	Name    string
	Threads uint32
}

// MemoryRegion represents a committed, readable virtual memory region of a process.
type MemoryRegion struct {
	BaseAddr uint64
	Size     uint64
	Protect  string
}

// DiskVolumeInfo represents a physical drive or logical volume target for raw sector reading.
type DiskVolumeInfo struct {
	DevicePath  string
	DisplayName string
	TypeName    string
	IsPhysical  bool
}

const maxDiskReadBytes = 16 * 1024 * 1024 // 16 MB safety cap per read

// CalcSectorByteOffset safely computes startLBA * sectorSize with uint64/int64 overflow protection.
func CalcSectorByteOffset(startLBA uint64, sectorSize uint32) (int64, error) {
	if sectorSize == 0 {
		return 0, errors.New("잘못된 섹터 크기(0)")
	}
	ss := uint64(sectorSize)
	if startLBA > uint64(math.MaxInt64)/ss {
		return 0, fmt.Errorf("LBA 오프셋 오버플로: LBA %d * %d bytes가 64비트 범위를 초과합니다", startLBA, sectorSize)
	}
	return int64(startLBA * ss), nil
}

// CalcSectorReadSize safely computes sectorCount * sectorSize with bounds and overflow protection.
func CalcSectorReadSize(sectorCount int, sectorSize uint32) (int, error) {
	if sectorCount <= 0 {
		return 0, errors.New("섹터 수는 1 이상이어야 합니다")
	}
	if sectorSize == 0 {
		return 0, errors.New("잘못된 섹터 크기(0)")
	}
	ss := uint64(sectorSize)
	sc := uint64(sectorCount)
	if sc > uint64(maxDiskReadBytes)/ss {
		return 0, fmt.Errorf("읽기 크기 초과: 최대 %d MB(%d 섹터)까지 한 번에 읽을 수 있습니다", maxDiskReadBytes/(1024*1024), uint64(maxDiskReadBytes)/ss)
	}
	return int(sc * ss), nil
}
