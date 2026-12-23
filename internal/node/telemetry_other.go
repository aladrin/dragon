//go:build !linux && !openbsd && !freebsd && !netbsd && !dragonfly

package node

func readOSHostMetrics() HostMetrics {
	return HostMetrics{}
}
