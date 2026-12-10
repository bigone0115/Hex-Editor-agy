//go:build windows

package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ListProcesses enumerates currently running Windows processes.
func ListProcesses() ([]ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("프로세스 스냅샷 생성 실패: %w", err)
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, fmt.Errorf("프로세스 목록 조회 실패: %w", err)
	}

	out := make([]ProcessInfo, 0, 128)
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if entry.ProcessID != 0 {
			out = append(out, ProcessInfo{
				PID:     entry.ProcessID,
				Name:    name,
				Threads: entry.Threads,
			})
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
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

// ListProcessMemoryRegions enumerates committed readable memory regions for pid via VirtualQueryEx.
func ListProcessMemoryRegions(pid uint32) ([]MemoryRegion, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("접근 거부됨 (PID %d) — 시스템/보호 프로세스는 관리자 권한이 필요합니다", pid)
		}
		return nil, fmt.Errorf("프로세스 열기 실패 (PID %d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	regions := make([]MemoryRegion, 0, 128)
	var addr uintptr
	const maxRegions = 4096

	for len(regions) < maxRegions {
		var mbi windows.MemoryBasicInformation
		err := windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi))
		if err != nil {
			break
		}
		if mbi.RegionSize == 0 {
			break
		}

		isCommitted := mbi.State == windows.MEM_COMMIT
		isGuard := (mbi.Protect & windows.PAGE_GUARD) != 0
		baseProt := mbi.Protect & 0xFF
		isNoAccess := baseProt == 0 || baseProt == windows.PAGE_NOACCESS
		if isCommitted && !isGuard && !isNoAccess && mbi.RegionSize > 0 {
			regions = append(regions, MemoryRegion{
				BaseAddr: uint64(mbi.BaseAddress),
				Size:     uint64(mbi.RegionSize),
				Protect:  formatPageProtect(mbi.Protect),
			})
		}

		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return regions, nil
}

func formatPageProtect(prot uint32) string {
	switch prot & 0xFF {
	case windows.PAGE_READONLY:
		return "R--"
	case windows.PAGE_READWRITE:
		return "RW-"
	case windows.PAGE_WRITECOPY:
		return "RWC"
	case windows.PAGE_EXECUTE:
		return "--X"
	case windows.PAGE_EXECUTE_READ:
		return "R-X"
	case windows.PAGE_EXECUTE_READWRITE:
		return "RWX"
	case windows.PAGE_EXECUTE_WRITECOPY:
		return "RWXC"
	default:
		return fmt.Sprintf("0x%02X", prot&0xFF)
	}
}

// ReadProcessMemoryRegion reads up to 8 MB of live virtual memory from pid at baseAddr.
func ReadProcessMemoryRegion(pid uint32, baseAddr uint64, size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("읽을 메모리 크기는 1 바이트 이상이어야 합니다")
	}
	if baseAddr > uint64(^uintptr(0)) {
		return nil, fmt.Errorf("메모리 주소(0x%X)가 현재 플랫폼 포인터 범위를 초과합니다", baseAddr)
	}
	const maxSingleRead = 8 * 1024 * 1024 // 8 MB safety cap
	if size > maxSingleRead {
		size = maxSingleRead
	}

	h, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("메모리 읽기 권한 없음 (PID %d) — 관리자 권한으로 실행해 보세요", pid)
		}
		return nil, fmt.Errorf("프로세스 열기 실패: %w", err)
	}
	defer windows.CloseHandle(h)

	buf := make([]byte, size)
	var readBytes uintptr
	err = windows.ReadProcessMemory(h, uintptr(baseAddr), &buf[0], uintptr(size), &readBytes)
	if err != nil && readBytes == 0 {
		return nil, fmt.Errorf("ReadProcessMemory 실패 (0x%X): %w", baseAddr, err)
	}
	if readBytes == 0 {
		return nil, fmt.Errorf("읽은 메모리가 0 바이트입니다 (0x%X)", baseAddr)
	}
	return buf[:readBytes], nil
}

// WriteProcessMemoryRegion writes patched bytes back to live virtual memory of pid at baseAddr,
// verifying that all requested bytes were written (partial writes are treated as errors).
func WriteProcessMemoryRegion(pid uint32, baseAddr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if baseAddr > uint64(^uintptr(0)) {
		return fmt.Errorf("메모리 주소(0x%X)가 현재 플랫폼 포인터 범위를 초과합니다", baseAddr)
	}
	h, err := windows.OpenProcess(windows.PROCESS_VM_WRITE|windows.PROCESS_VM_OPERATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("메모리 쓰기 권한 없음 (PID %d) — 관리자 권한으로 실행해 보세요", pid)
		}
		return fmt.Errorf("프로세스 쓰기 열기 실패: %w", err)
	}
	defer windows.CloseHandle(h)

	var written uintptr
	if err := windows.WriteProcessMemory(h, uintptr(baseAddr), &data[0], uintptr(len(data)), &written); err != nil {
		return fmt.Errorf("WriteProcessMemory 실패 (0x%X): %w", baseAddr, err)
	}
	if int(written) != len(data) {
		return fmt.Errorf("부분 기록 오류 (0x%X): 요청 %d 바이트 중 %d 바이트만 기록됨", baseAddr, len(data), int(written))
	}
	return nil
}

// VerifyAndPatchProcessMemory checks that live memory at every modified span still matches
// the original snapshot before writing ONLY the modified spans. If any byte in the target
// process changed since the snapshot was read, the operation aborts without writing anything.
func VerifyAndPatchProcessMemory(pid uint32, baseAddr uint64, spans []MemoryPatchSpan) (int, error) {
	if len(spans) == 0 {
		return 0, errors.New("기록할 수정 바이트가 없습니다")
	}
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE|windows.PROCESS_VM_OPERATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, fmt.Errorf("메모리 읽기/쓰기 권한 없음 (PID %d) — 관리자 권한으로 실행해 보세요", pid)
		}
		return 0, fmt.Errorf("프로세스 열기 실패 (PID %d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	// Phase 1: Verify all target spans still match OrigData before modifying a single byte.
	validCount := 0
	for _, sp := range spans {
		if len(sp.NewData) == 0 {
			continue
		}
		validCount++
		if sp.Offset < 0 || uint64(sp.Offset) > math.MaxUint64-baseAddr {
			return 0, fmt.Errorf("잘못된 메모리 오프셋 (0x%X)", sp.Offset)
		}
		if len(sp.OrigData) != len(sp.NewData) {
			return 0, errors.New("원본 RAM 스냅샷과 크기가 일치하지 않습니다 (삽입/삭제가 포함된 RAM 탭은 직접 기록할 수 없습니다)")
		}
		targetAddr := baseAddr + uint64(sp.Offset)
		if targetAddr > uint64(^uintptr(0)) {
			return 0, fmt.Errorf("메모리 주소(0x%X)가 현재 플랫폼 포인터 범위를 초과합니다", targetAddr)
		}
		if uint64(len(sp.NewData)) > math.MaxUint64-targetAddr {
			return 0, fmt.Errorf("메모리 패치 범위 오버플로 (0x%X + %d B)", targetAddr, len(sp.NewData))
		}
		live := make([]byte, len(sp.OrigData))
		var nRead uintptr
		if err := windows.ReadProcessMemory(h, uintptr(targetAddr), &live[0], uintptr(len(live)), &nRead); err != nil {
			return 0, fmt.Errorf("대상 메모리 검증 읽기 실패 (0x%X): %w", targetAddr, err)
		}
		if int(nRead) != len(live) {
			return 0, fmt.Errorf("대상 메모리 검증 부분 읽기 오류 (0x%X): 요청 %d B 중 %d B만 읽힘", targetAddr, len(live), int(nRead))
		}
		if !bytes.Equal(live, sp.OrigData) {
			return 0, fmt.Errorf("충돌 감지 (0x%X): 최초 읽기 이후 대상 프로세스 메모리가 변경되었습니다. 쓰기를 취소했으니 RAM을 다시 읽어 오세요", targetAddr)
		}
	}
	if validCount == 0 {
		return 0, errors.New("기록할 수정 바이트가 없습니다")
	}

	// Phase 2: Write only modified spans and verify exact written byte count.
	// On mid-batch failure, attempt best-effort rollback of previously written spans.
	rollbackWritten := func(applied []MemoryPatchSpan) string {
		if len(applied) == 0 {
			return ""
		}
		okAll := true
		for i := len(applied) - 1; i >= 0; i-- {
			prev := applied[i]
			if len(prev.OrigData) == 0 {
				continue
			}
			addr := baseAddr + uint64(prev.Offset)
			var wBack uintptr
			if rerr := windows.WriteProcessMemory(h, uintptr(addr), &prev.OrigData[0], uintptr(len(prev.OrigData)), &wBack); rerr != nil || int(wBack) != len(prev.OrigData) {
				okAll = false
			}
		}
		if okAll {
			return " (이전 구간 원본 롤백 완료)"
		}
		return " (경고: 이전 구간 롤백 중 일부 실패 — RAM을 다시 읽어 상태를 확인하세요)"
	}

	totalWritten := 0
	applied := make([]MemoryPatchSpan, 0, validCount)
	for _, sp := range spans {
		if len(sp.NewData) == 0 {
			continue
		}
		targetAddr := baseAddr + uint64(sp.Offset)
		var written uintptr
		if err := windows.WriteProcessMemory(h, uintptr(targetAddr), &sp.NewData[0], uintptr(len(sp.NewData)), &written); err != nil {
			rbMsg := rollbackWritten(applied)
			return totalWritten, fmt.Errorf("WriteProcessMemory 실패 (0x%X): %w%s", targetAddr, err, rbMsg)
		}
		if int(written) != len(sp.NewData) {
			rbMsg := rollbackWritten(applied)
			return totalWritten + int(written), fmt.Errorf("부분 기록 오류 (0x%X): 요청 %d B 중 %d B만 기록됨%s", targetAddr, len(sp.NewData), int(written), rbMsg)
		}
		applied = append(applied, sp)
		totalWritten += int(written)
	}
	return totalWritten, nil
}

func probePhysicalDrive(index int) (bool, uint32) {
	devPath := fmt.Sprintf(`\\.\PhysicalDrive%d`, index)
	ptr, err := windows.UTF16PtrFromString(devPath)
	if err != nil {
		return false, 0
	}
	// DesiredAccess=0 queries device existence & geometry without requiring Admin read rights.
	h, err := windows.CreateFile(
		ptr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil || h == windows.InvalidHandle {
		return false, 0
	}
	defer windows.CloseHandle(h)
	return true, QueryLogicalSectorSize(h)
}

// ListDiskTargets enumerates physical drive paths (probing PhysicalDrive0..15 while preserving 0..3 baseline)
// and mounted logical volumes.
func ListDiskTargets() []DiskVolumeInfo {
	out := make([]DiskVolumeInfo, 0, 16)

	for i := 0; i < 16; i++ {
		attached, secSize := probePhysicalDrive(i)
		if !attached && i >= 4 {
			continue
		}
		devPath := fmt.Sprintf(`\\.\PhysicalDrive%d`, i)
		disp := fmt.Sprintf("PhysicalDrive%d (물리 디스크 #%d — MBR/GPT)", i, i)
		if attached {
			disp = fmt.Sprintf("PhysicalDrive%d (장착됨 · %dB 섹터 — MBR/GPT)", i, secSize)
		}
		out = append(out, DiskVolumeInfo{
			DevicePath:  devPath,
			DisplayName: disp,
			TypeName:    "PHYSICAL",
			IsPhysical:  true,
		})
	}

	// Logical Drives (A..Z)
	mask, err := windows.GetLogicalDrives()
	if err == nil {
		for i := 0; i < 26; i++ {
			if (mask & (1 << uint(i))) == 0 {
				continue
			}
			letter := string(rune('A' + i))
			rootPtr, _ := windows.UTF16PtrFromString(letter + `:\`)
			dt := windows.GetDriveType(rootPtr)
			typeStr := "LOGICAL"
			switch dt {
			case windows.DRIVE_FIXED:
				typeStr = "FIXED"
			case windows.DRIVE_REMOVABLE:
				typeStr = "USB/REM"
			case windows.DRIVE_REMOTE:
				typeStr = "NETWORK"
			case windows.DRIVE_CDROM:
				typeStr = "CD-ROM"
			case windows.DRIVE_RAMDISK:
				typeStr = "RAMDISK"
			}
			out = append(out, DiskVolumeInfo{
				DevicePath:  fmt.Sprintf(`\\.\`+"%s:", letter),
				DisplayName: fmt.Sprintf("Volume %s: (논리 볼륨 %s:\\)", letter, letter),
				TypeName:    typeStr,
				IsPhysical:  false,
			})
		}
	}
	return out
}

const ioctlDiskGetDriveGeometry = 0x00070000

// QueryLogicalSectorSize queries the logical sector size (BytesPerSector) of an open disk/volume handle
// via IOCTL_DISK_GET_DRIVE_GEOMETRY. Falls back to 512 bytes if the device does not report geometry.
func QueryLogicalSectorSize(h windows.Handle) uint32 {
	// DISK_GEOMETRY is 24 bytes: Cylinders(8) + MediaType(4) + TracksPerCylinder(4) + SectorsPerTrack(4) + BytesPerSector(4)
	var outBuf [24]byte
	var bytesReturned uint32
	err := windows.DeviceIoControl(
		h,
		ioctlDiskGetDriveGeometry,
		nil, 0,
		&outBuf[0], uint32(len(outBuf)),
		&bytesReturned,
		nil,
	)
	if err == nil && bytesReturned >= 24 {
		bps := binary.LittleEndian.Uint32(outBuf[20:24])
		if bps >= 512 && bps <= 65536 && (bps&(bps-1)) == 0 {
			return bps
		}
	}
	return 512
}

// ReadDiskSectors reads sectorCount logical sectors starting at startLBA (read-only).
func ReadDiskSectors(devicePath string, startLBA uint64, sectorCount int) ([]byte, error) {
	data, _, err := ReadDiskSectorsEx(devicePath, startLBA, sectorCount)
	return data, err
}

// ReadDiskSectorsEx queries the device's logical sector size and reads sectorCount sectors starting at startLBA (strictly read-only).
func ReadDiskSectorsEx(devicePath string, startLBA uint64, sectorCount int) ([]byte, uint32, error) {
	if sectorCount <= 0 {
		return nil, 0, errors.New("읽을 섹터 수는 1 이상이어야 합니다")
	}

	pathPtr, err := windows.UTF16PtrFromString(devicePath)
	if err != nil {
		return nil, 0, err
	}

	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, syscall.EACCES) {
			return nil, 0, fmt.Errorf("접근 거부됨 (%s) — 원시 디스크 섹터를 읽으려면 AGY-HEX를 관리자 권한으로 실행하세요", devicePath)
		}
		return nil, 0, fmt.Errorf("디스크 장치 열기 실패 (%s): %w", devicePath, err)
	}
	defer windows.CloseHandle(h)

	sectorSize := QueryLogicalSectorSize(h)
	byteOffset, err := CalcSectorByteOffset(startLBA, sectorSize)
	if err != nil {
		return nil, sectorSize, err
	}
	totalBytes, err := CalcSectorReadSize(sectorCount, sectorSize)
	if err != nil {
		return nil, sectorSize, err
	}

	if byteOffset > 0 {
		if _, err := windows.Seek(h, byteOffset, 0); err != nil {
			return nil, sectorSize, fmt.Errorf("LBA %d 위치 이동 실패: %w", startLBA, err)
		}
	}

	buf := make([]byte, totalBytes)
	var nRead uint32
	if err := windows.ReadFile(h, buf, &nRead, nil); err != nil {
		if nRead > 0 {
			return buf[:nRead], sectorSize, fmt.Errorf("디스크 섹터 부분 읽기 오류 (%s, LBA %d, %d/%d B): %w", devicePath, startLBA, nRead, totalBytes, err)
		}
		return nil, sectorSize, fmt.Errorf("디스크 섹터 읽기 실패 (%s, LBA %d): %w", devicePath, startLBA, err)
	}
	if nRead == 0 {
		return nil, sectorSize, fmt.Errorf("디스크 범위를 초과했거나 읽을 수 있는 섹터가 없습니다 (%s, LBA %d)", devicePath, startLBA)
	}
	return buf[:nRead], sectorSize, nil
}
