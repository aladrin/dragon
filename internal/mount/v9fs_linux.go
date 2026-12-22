//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/aladrin/dragon/internal/transport"
)

func runV9FS(ctx context.Context, cfg Config) error {
	dialCtx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	tlsConn, _, err := transport.Dial9PRaw(dialCtx, cfg.Addr, cfg.TLS)
	cancel()
	if err != nil {
		return err
	}
	defer func() { _ = tlsConn.Close() }()

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("mount: socketpair: %w", err)
	}
	userFile := os.NewFile(uintptr(fds[0]), "dragon-v9fs-user")
	kernelFD := fds[1]

	userConn, err := net.FileConn(userFile)
	_ = userFile.Close()
	if err != nil {
		_ = syscall.Close(kernelFD)
		return fmt.Errorf("mount: wrap user socket: %w", err)
	}
	defer func() { _ = userConn.Close() }()

	// Linux v9fs performs synchronous Tversion + Tattach inside mount(2) before
	// returning; launch the full-duplex mTLS splicer prior to invoking Mount.
	spliceCtx, spliceCancel := context.WithCancel(ctx)
	defer spliceCancel()

	spliceCh := make(chan error, 1)
	go func() {
		spliceCh <- transport.Splice(spliceCtx, userConn, tlsConn)
	}()

	var flags uintptr
	if cfg.ReadOnly {
		flags |= syscall.MS_RDONLY
	}
	opts := []string{
		"trans=fd",
		fmt.Sprintf("rfdno=%d", kernelFD),
		fmt.Sprintf("wfdno=%d", kernelFD),
		"version=9p2000",
		fmt.Sprintf("msize=%d", cfg.MSize),
	}
	if uname := sanitizeMountOpt(cfg.Uname); uname != "" {
		opts = append(opts, "uname="+uname)
	}
	if aname := sanitizeMountOpt(cfg.Aname); aname != "" && aname != "/" {
		opts = append(opts, "aname="+aname)
	}

	mountErr := syscall.Mount("dragon", cfg.Target, "9p", flags, strings.Join(opts, ","))
	// Kernel v9fs holds its own file reference via fget(2); drop ours immediately
	// so umount(2) delivers clean EOF to userConn.
	_ = syscall.Close(kernelFD)

	if mountErr != nil {
		spliceCancel()
		_ = userConn.Close()
		_ = tlsConn.Close()
		<-spliceCh
		if errors.Is(mountErr, syscall.ENODEV) {
			return fmt.Errorf("%w: Linux 9p filesystem driver not loaded (%v)", ErrV9FSUnsupported, mountErr)
		}
		return fmt.Errorf("mount: v9fs mount %s: %w", cfg.Target, mountErr)
	}

	if cfg.OnReady != nil {
		cfg.OnReady(BackendV9FS, cfg.Target)
	}

	select {
	case <-ctx.Done():
		_ = syscall.Unmount(cfg.Target, syscall.MNT_DETACH)
		spliceCancel()
		_ = userConn.Close()
		_ = tlsConn.Close()
		<-spliceCh
		return nil
	case err := <-spliceCh:
		_ = syscall.Unmount(cfg.Target, syscall.MNT_DETACH)
		return err
	}
}

func unmountOS(ctx context.Context, target string, lazy bool) error {
	flags := 0
	if lazy {
		flags = syscall.MNT_DETACH
	}
	if err := syscall.Unmount(target, flags); err == nil {
		return nil
	} else if os.Geteuid() == 0 {
		return fmt.Errorf("mount: unmount %s: %w", target, err)
	}

	for _, bin := range []string{"fusermount3", "fusermount"} {
		if path, err := exec.LookPath(bin); err == nil {
			args := []string{"-u"}
			if lazy {
				args = append(args, "-z")
			}
			args = append(args, target)
			if out, cerr := exec.CommandContext(ctx, path, args...).CombinedOutput(); cerr == nil {
				return nil
			} else if len(out) > 0 {
				return fmt.Errorf("mount: %s -u %s: %w (%s)", bin, target, cerr, strings.TrimSpace(string(out)))
			}
		}
	}
	return fmt.Errorf("mount: unmount %s requires root or fusermount", target)
}

func sanitizeMountOpt(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ',' || r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}
