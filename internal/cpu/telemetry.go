// Package cpu implements the stateless dragon cpu server daemon, assembling
// host telemetry, monotonic keeper epoch fencing, hitless dragon shim
// re-adoption, and the /proc dragonfs(4) supervision namespace.
package cpu

// HostMetrics captures live single-host load and physical memory telemetry
// exported by /status.
type HostMetrics struct {
	Load1      float64
	MemUsedMB  uint64
	MemTotalMB uint64
}

// ReadHostMetrics samples the local kernel's 1-minute load average and
// physical memory usage without CGO.
func ReadHostMetrics() HostMetrics {
	return readOSHostMetrics()
}
