//go:build openbsd || freebsd || netbsd || dragonfly

package node

import (
	"encoding/binary"
	"runtime"
	"syscall"
)

func readOSHostMetrics() HostMetrics {
	var m HostMetrics

	// struct loadavg on LP64 *BSD: uint32 ldavg[3] (0..11), 4-byte pad (12..15), int64 fscale (16..23).
	if b, ok := sysctlFixedBytes("vm.loadavg", 24); ok {
		ld0 := binary.LittleEndian.Uint32(b[0:4])
		fscale := binary.LittleEndian.Uint64(b[16:24])
		if fscale > 0 && fscale <= (1<<20) {
			m.Load1 = float64(ld0) / float64(fscale)
		}
	}

	var totalBytes uint64
	if b, ok := sysctlFixedBytes("hw.physmem64", 8); ok {
		totalBytes = binary.LittleEndian.Uint64(b)
	}
	if totalBytes == 0 {
		if b, ok := sysctlFixedBytes("hw.physmem", 8); ok {
			totalBytes = binary.LittleEndian.Uint64(b)
		}
	}
	if totalBytes == 0 {
		if u32, err := syscall.SysctlUint32("hw.physmem"); err == nil {
			totalBytes = uint64(u32)
		}
	}
	m.MemTotalMB = totalBytes / (1 << 20)
	if totalBytes == 0 {
		return m
	}

	switch runtime.GOOS {
	case "freebsd", "dragonfly":
		pageSize, err1 := syscall.SysctlUint32("hw.pagesize")
		freeCnt, err2 := syscall.SysctlUint32("vm.stats.vm.v_free_count")
		inactCnt, _ := syscall.SysctlUint32("vm.stats.vm.v_inactive_count")
		if err1 == nil && err2 == nil && pageSize > 0 {
			avail := uint64(freeCnt+inactCnt) * uint64(pageSize)
			if avail < totalBytes {
				m.MemUsedMB = (totalBytes - avail) / (1 << 20)
			}
		}

	case "openbsd":
		// struct uvmexp prefix: int32 pagesize (0), pagemask (4), pageshift (8), npages (12), free (16).
		if raw, err := syscall.Sysctl("vm.uvmexp"); err == nil && len(raw) >= 24 {
			var b [24]byte
			copy(b[:], raw)
			ps := int32(binary.LittleEndian.Uint32(b[0:4]))
			npages := int32(binary.LittleEndian.Uint32(b[12:16]))
			freePages := int32(binary.LittleEndian.Uint32(b[16:20]))
			if ps >= 4096 && (ps&(ps-1)) == 0 && npages > 0 && freePages >= 0 && freePages <= npages {
				avail := uint64(freePages) * uint64(ps)
				if avail < totalBytes {
					m.MemUsedMB = (totalBytes - avail) / (1 << 20)
				}
			}
		}

	case "netbsd":
		// struct uvmexp_sysctl prefix: int64 pagesize (0), pagemask (8), pageshift (16), npages (24), free (32).
		if raw, err := syscall.Sysctl("vm.uvmexp2"); err == nil && len(raw) >= 40 {
			var b [40]byte
			copy(b[:], raw)
			ps := int64(binary.LittleEndian.Uint64(b[0:8]))
			npages := int64(binary.LittleEndian.Uint64(b[24:32]))
			freePages := int64(binary.LittleEndian.Uint64(b[32:40]))
			if ps >= 4096 && (ps&(ps-1)) == 0 && npages > 0 && freePages >= 0 && freePages <= npages {
				avail := uint64(freePages) * uint64(ps)
				if avail < totalBytes {
					m.MemUsedMB = (totalBytes - avail) / (1 << 20)
				}
			}
		}
	}

	return m
}

// sysctlFixedBytes reconstructs a fixed-width binary sysctl result, accounting
// for Go's syscall.Sysctl stripping at most one trailing NUL byte.
func sysctlFixedBytes(name string, size int) ([]byte, bool) {
	raw, err := syscall.Sysctl(name)
	if err != nil || (len(raw) != size && len(raw) != size-1) {
		return nil, false
	}
	buf := make([]byte, size)
	copy(buf, raw)
	return buf, true
}
