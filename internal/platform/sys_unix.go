//go:build !windows

package platform

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// ListProcesses enumerates running processes on Linux via /proc, and returns an explanatory error on unsupported OSes.
func ListProcesses() ([]ProcessInfo, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("프로세스 목록 조회는 Windows 및 Linux(/proc)에서 지원됩니다 (현재 OS: %s)", runtime.GOOS)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("/proc 조회 실패: %w", err)
	}
	out := make([]ProcessInfo, 0, 128)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.ParseUint(ent.Name(), 10, 32)
		if err != nil || pid == 0 {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if name == "" {
			name = ent.Name()
		}
		out = append(out, ProcessInfo{
			PID:     uint32(pid),
			Name:    name,
			Threads: 1,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].PID < out[j].PID
	})
	return out, nil
}

// ListProcessMemoryRegions parses /proc/<pid>/maps on Linux to list readable memory regions.
func ListProcessMemoryRegions(pid uint32) ([]MemoryRegion, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("메모리 영역 조회는 Windows 및 Linux(/proc)에서 지원됩니다 (현재 OS: %s)", runtime.GOOS)
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, fmt.Errorf("/proc/%d/maps 열기 실패 (권한/ptrace 설정 확인): %w", pid, err)
	}
	defer f.Close()

	regions := make([]MemoryRegion, 0, 128)
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(regions) < 4096 {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		perms := fields[1]
		if !strings.HasPrefix(perms, "r") {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(bounds[0], 16, 64)
		end, err2 := strconv.ParseUint(bounds[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		prot := perms
		if len(prot) > 3 {
			prot = strings.ToUpper(prot[:3])
		}
		regions = append(regions, MemoryRegion{
			BaseAddr: start,
			Size:     end - start,
			Protect:  prot,
		})
	}
	return regions, nil
}

// ReadProcessMemoryRegion reads up to 8 MB of virtual memory from /proc/<pid>/mem on Linux.
func ReadProcessMemoryRegion(pid uint32, baseAddr uint64, size int) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("프로세스 RAM 읽기는 Windows 및 Linux(/proc/mem)에서 지원됩니다 (현재 OS: %s)", runtime.GOOS)
	}
	if size <= 0 {
		return nil, errors.New("읽을 메모리 크기는 1 바이트 이상이어야 합니다")
	}
	const maxSingleRead = 8 * 1024 * 1024
	if size > maxSingleRead {
		size = maxSingleRead
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, fmt.Errorf("/proc/%d/mem 열기 실패 (root 또는 CAP_SYS_PTRACE 권한 필요): %w", pid, err)
	}
	defer f.Close()

	buf := make([]byte, size)
	n, err := f.ReadAt(buf, int64(baseAddr))
	if err != nil && !errors.Is(err, io.EOF) && n == 0 {
		return nil, fmt.Errorf("메모리 읽기 실패 (0x%X): %w", baseAddr, err)
	}
	if n == 0 {
		return nil, fmt.Errorf("읽은 메모리가 0 바이트입니다 (0x%X)", baseAddr)
	}
	return buf[:n], nil
}

// WriteProcessMemoryRegion is guarded on non-Windows platforms.
func WriteProcessMemoryRegion(pid uint32, baseAddr uint64, data []byte) error {
	return fmt.Errorf("실시간 프로세스 RAM 직접 쓰기는 현재 Windows에서만 지원됩니다 (OS: %s)", runtime.GOOS)
}

// VerifyAndPatchProcessMemory is guarded on non-Windows platforms.
func VerifyAndPatchProcessMemory(pid uint32, baseAddr uint64, spans []MemoryPatchSpan) (int, error) {
	return 0, fmt.Errorf("실시간 프로세스 RAM 검증 패치는 현재 Windows에서만 지원됩니다 (OS: %s)", runtime.GOOS)
}

// ListDiskTargets probes standard block device paths on Linux and macOS.
func ListDiskTargets() []DiskVolumeInfo {
	var patterns []string
	if runtime.GOOS == "darwin" {
		patterns = []string{"/dev/rdisk[0-9]", "/dev/disk[0-9]"}
	} else {
		patterns = []string{"/dev/nvme[0-9]n[0-9]", "/dev/sd[a-z]", "/dev/vd[a-z]"}
	}
	seen := make(map[string]bool)
	var out []DiskVolumeInfo
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, DiskVolumeInfo{
				DevicePath:  m,
				DisplayName: fmt.Sprintf("%s (블록 장치 · 읽기 전용)", m),
				TypeName:    "BLOCK",
				IsPhysical:  true,
			})
		}
	}
	return out
}

// ReadDiskSectors reads sectorCount logical sectors starting at startLBA (read-only).
func ReadDiskSectors(devicePath string, startLBA uint64, sectorCount int) ([]byte, error) {
	data, _, err := ReadDiskSectorsEx(devicePath, startLBA, sectorCount)
	return data, err
}

// ReadDiskSectorsEx reads sectorCount 512-byte sectors from a Unix block device in read-only mode.
func ReadDiskSectorsEx(devicePath string, startLBA uint64, sectorCount int) ([]byte, uint32, error) {
	const sectorSize uint32 = 512
	byteOffset, err := CalcSectorByteOffset(startLBA, sectorSize)
	if err != nil {
		return nil, sectorSize, err
	}
	totalBytes, err := CalcSectorReadSize(sectorCount, sectorSize)
	if err != nil {
		return nil, sectorSize, err
	}
	f, err := os.Open(devicePath)
	if err != nil {
		return nil, sectorSize, fmt.Errorf("블록 장치 열기 실패 (%s — root/sudo 권한 확인): %w", devicePath, err)
	}
	defer f.Close()

	buf := make([]byte, totalBytes)
	n, err := f.ReadAt(buf, byteOffset)
	if err != nil && !errors.Is(err, io.EOF) && n == 0 {
		return nil, sectorSize, fmt.Errorf("디스크 섹터 읽기 실패 (%s, LBA %d): %w", devicePath, startLBA, err)
	}
	if n == 0 {
		return nil, sectorSize, fmt.Errorf("디스크 범위를 초과했거나 읽을 수 있는 섹터가 없습니다 (%s, LBA %d)", devicePath, startLBA)
	}
	return buf[:n], sectorSize, nil
}
