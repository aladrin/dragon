// Package node implements the stateless dragon compute node daemon, assembling
// host telemetry, monotonic keeper epoch fencing, hitless dragon shim
// re-adoption, and the /proc dragonfs(4) supervision namespace.
package node

import "runtime"

// HostMetrics captures live single-host logical CPU count, load average, and
// physical memory telemetry exported by /status.
type HostMetrics struct {
	CPUs       int
	Load1      float64
	MemUsedMB  uint64
	MemTotalMB uint64
}

// ReadHostMetrics samples the local kernel's online logical CPU count,
// 1-minute load average, and physical memory usage without CGO.
func ReadHostMetrics() HostMetrics {
	m := readOSHostMetrics()
	if m.CPUs <= 0 {
		m.CPUs = runtime.NumCPU()
	}
	return m
}
