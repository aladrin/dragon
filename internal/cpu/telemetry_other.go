//go:build !linux && !openbsd && !freebsd && !netbsd && !dragonfly

package cpu

func readOSHostMetrics() HostMetrics {
	return HostMetrics{}
}
