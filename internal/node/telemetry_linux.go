//go:build linux

package node

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readOSHostMetrics() HostMetrics {
	var m HostMetrics

	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if load, perr := strconv.ParseFloat(fields[0], 64); perr == nil && load >= 0 {
				m.Load1 = load
			}
		}
	} else {
		var si syscall.Sysinfo_t
		if syscall.Sysinfo(&si) == nil {
			m.Load1 = float64(si.Loads[0]) / 65536.0
		}
	}

	var totalKB, availKB, freeKB, buffersKB, cachedKB uint64
	var hasAvail bool
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, perr := strconv.ParseUint(fields[1], 10, 64)
			if perr != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				totalKB = val
			case "MemAvailable:":
				availKB = val
				hasAvail = true
			case "MemFree:":
				freeKB = val
			case "Buffers:":
				buffersKB = val
			case "Cached:":
				cachedKB = val
			}
		}
	}

	if totalKB > 0 {
		m.MemTotalMB = totalKB / 1024
		avail := availKB
		if !hasAvail {
			avail = freeKB + buffersKB + cachedKB
		}
		if avail < totalKB {
			m.MemUsedMB = (totalKB - avail) / 1024
		}
		return m
	}

	var si syscall.Sysinfo_t
	if syscall.Sysinfo(&si) == nil {
		unit := uint64(si.Unit)
		if unit == 0 {
			unit = 1
		}
		total := uint64(si.Totalram) * unit
		free := (uint64(si.Freeram) + uint64(si.Bufferram)) * unit
		m.MemTotalMB = total / (1 << 20)
		if free < total {
			m.MemUsedMB = (total - free) / (1 << 20)
		}
	}
	return m
}
