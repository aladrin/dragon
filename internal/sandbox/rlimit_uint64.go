//go:build linux || openbsd || netbsd || illumos

package sandbox

import "syscall"

func setRlimitValue(resource int, val uint64) error {
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: val, Max: val})
}

func setRlimitUnlimited(resource int) error {
	inf := int64(syscall.RLIM_INFINITY)
	u := uint64(inf)
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: u, Max: u})
}
