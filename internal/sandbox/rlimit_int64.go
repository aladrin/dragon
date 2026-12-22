//go:build freebsd || dragonfly

package sandbox

import (
	"math"
	"syscall"
)

func setRlimitValue(resource int, val uint64) error {
	lim := int64(math.MaxInt64)
	if val < uint64(math.MaxInt64) {
		lim = int64(val)
	}
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: lim, Max: lim})
}

func setRlimitUnlimited(resource int) error {
	return syscall.Setrlimit(resource, &syscall.Rlimit{
		Cur: syscall.RLIM_INFINITY,
		Max: syscall.RLIM_INFINITY,
	})
}
