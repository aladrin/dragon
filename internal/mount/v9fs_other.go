//go:build !linux

package mount

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

func runV9FS(_ context.Context, _ Config) error {
	return fmt.Errorf("%w on %s (use -backend 9pfuse or -backend unix)", ErrV9FSUnsupported, runtime.GOOS)
}

func unmountOS(ctx context.Context, target string, lazy bool) error {
	var args []string
	if lazy && (runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" || runtime.GOOS == "dragonfly") {
		args = append(args, "-f")
	}
	args = append(args, target)
	out, err := exec.CommandContext(ctx, "umount", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("mount: umount %s: %w (%s)", target, err, msg)
		}
		return fmt.Errorf("mount: umount %s: %w", target, err)
	}
	return nil
}
