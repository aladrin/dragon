//go:build !illumos

package sandbox

import "syscall"

func makeFIFO(path string, mode uint32) error {
	return syscall.Mkfifo(path, mode)
}
