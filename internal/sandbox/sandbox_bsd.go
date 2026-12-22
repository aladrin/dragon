//go:build freebsd || netbsd || dragonfly || illumos

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/aladrin/dragon/internal/jobfile"
)

// 4.4BSD <sys/resource.h> resource identifiers on FreeBSD, NetBSD, and DragonFly BSD.
const (
	bsdRlimitMemlock = 6
	bsdRlimitNproc   = 7
)

// BSDDriver provides portable chroot(2), setsid(2), setrlimit(2), RootStager,
// and FIFO secret isolation across FreeBSD, NetBSD, DragonFly BSD, and illumos.
type BSDDriver struct{}

func newDefaultDriver() Driver { return BSDDriver{} }

func (BSDDriver) Name() string { return runtime.GOOS }

func (d BSDDriver) Prepare(ctx context.Context, rawCfg PrepareConfig) (*Prepared, error) {
	cfg, srcRoot, err := normalizePrepareConfig(rawCfg)
	if err != nil {
		return nil, err
	}
	if err := validateBSDSpec(cfg.Spec, cfg.Mode); err != nil {
		return nil, err
	}

	stager, err := LookupStager(cfg.Stager)
	if err != nil {
		return nil, err
	}

	runBase := filepath.Join(cfg.RunDir, cfg.ID)
	stageRoot := filepath.Join(runBase, "root")
	if err := stager.Stage(ctx, srcRoot, stageRoot); err != nil {
		return nil, err
	}

	for _, bm := range cfg.Spec.BindRO {
		dst := filepath.Join(stageRoot, strings.TrimPrefix(filepath.Clean(bm.Target), "/"))
		if err := stagePortableROBind(ctx, stager, bm.Source, dst); err != nil {
			_ = stager.Unstage(stageRoot)
			_ = os.RemoveAll(runBase)
			return nil, err
		}
	}

	if cfg.Mode == ModeStrict && (cfg.Spec.HasUID || cfg.Spec.HasGID) && os.Geteuid() == 0 {
		uid, gid := -1, -1
		if cfg.Spec.HasUID {
			uid = int(cfg.Spec.UID)
		}
		if cfg.Spec.HasGID {
			gid = int(cfg.Spec.GID)
		}
		for _, writable := range []string{"svc", "svc/listen", "tmp"} {
			_ = os.Chown(filepath.Join(stageRoot, writable), uid, gid)
		}
	}

	return &Prepared{
		id:         cfg.ID,
		driverName: d.Name(),
		mode:       cfg.Mode,
		stagerName: stager.Name(),
		sourceRoot: srcRoot,
		rootPath:   stageRoot,
		runtimeDir: runBase,
		spec:       cfg.Spec,
		secrets:    cloneSecrets(cfg.Secrets),
		useFIFOMem: true,
		sysProcAttr: func() *syscall.SysProcAttr {
			return &syscall.SysProcAttr{Setsid: true}
		},
		cleanupFn: func() error {
			err1 := stager.Unstage(stageRoot)
			err2 := os.RemoveAll(runBase)
			return errors.Join(err1, err2)
		},
	}, nil
}

func validateBSDSpec(spec *jobfile.Spec, mode Mode) error {
	if spec.CPUSet != "" || spec.NUMAMems != "" {
		return fmt.Errorf("sandbox: cpuset and numa_mems require linux cgroupsv2 (unsupported on %s)", runtime.GOOS)
	}
	if mode == ModeStrict && len(spec.BindRW) > 0 {
		return fmt.Errorf("sandbox: bind_rw requires mount namespaces (unsupported on %s chroot)", runtime.GOOS)
	}
	if runtime.GOOS == "illumos" && spec.MemLock.IsSet() {
		return errors.New("sandbox: memlock rlimit unsupported on illumos")
	}
	for _, dev := range spec.Devices {
		switch dev {
		case "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random":
		default:
			return fmt.Errorf("sandbox: raw hardware device pass-through %q unsupported on %s", dev, runtime.GOOS)
		}
	}
	return nil
}

func stagePortableROBind(ctx context.Context, stager RootStager, src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("sandbox: stat bind_ro source %s: %w", src, err)
	}
	if info.IsDir() {
		return stager.Stage(ctx, src, dst)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	perm := os.FileMode(0o444)
	if info.Mode().Perm()&0o111 != 0 {
		perm = 0o555
	}
	return copyFileReadOnly(src, dst, perm)
}

// MaybeRunInit executes the pre-execve child sandbox setup when invoked as InternalInitArg.
func MaybeRunInit() bool {
	return runTrampoline(bsdApplyInit)
}

func bsdApplyInit(cfg *initPayload) (string, error) {
	if err := applyBSDRlimits(cfg); err != nil {
		return "", err
	}

	if cfg.Mode == ModeHost {
		execPath, workdir, err := resolveHostExecAndWorkdir(cfg)
		if err != nil {
			return "", err
		}
		if err := syscall.Chdir(workdir); err != nil {
			return "", fmt.Errorf("chdir %s: %w", workdir, err)
		}
		return execPath, nil
	}

	if err := syscall.Chroot(cfg.StageRoot); err != nil {
		return "", fmt.Errorf("chroot %s: %w", cfg.StageRoot, err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return "", fmt.Errorf("chdir /: %w", err)
	}
	if err := dropBSDCredentials(cfg); err != nil {
		return "", err
	}

	workdir := cfg.Workdir
	if workdir == "" {
		workdir = "/"
	}
	if err := syscall.Chdir(workdir); err != nil {
		return "", fmt.Errorf("chdir %s: %w", workdir, err)
	}
	return cfg.Argv[0], nil
}

func applyBSDRlimits(cfg *initPayload) error {
	if cfg.MemMax > 0 {
		if err := setRlimitValue(syscall.RLIMIT_DATA, cfg.MemMax); err != nil {
			return fmt.Errorf("set RLIMIT_DATA=%d: %w", cfg.MemMax, err)
		}
		if err := setRlimitValue(syscall.RLIMIT_AS, cfg.MemMax); err != nil {
			return fmt.Errorf("set RLIMIT_AS=%d: %w", cfg.MemMax, err)
		}
	}
	if cfg.NoFile > 0 {
		if err := setRlimitValue(syscall.RLIMIT_NOFILE, cfg.NoFile); err != nil {
			return fmt.Errorf("set RLIMIT_NOFILE=%d: %w", cfg.NoFile, err)
		}
	}
	if runtime.GOOS != "illumos" {
		if cfg.PidsMax > 0 && cfg.Mode == ModeStrict {
			if err := setRlimitValue(bsdRlimitNproc, uint64(cfg.PidsMax)); err != nil {
				return fmt.Errorf("set RLIMIT_NPROC=%d: %w", cfg.PidsMax, err)
			}
		}
		if cfg.MemLockSet {
			if cfg.MemLockInf {
				if err := setRlimitUnlimited(bsdRlimitMemlock); err != nil {
					return fmt.Errorf("set RLIMIT_MEMLOCK=unlimited: %w", err)
				}
			} else {
				if err := setRlimitValue(bsdRlimitMemlock, cfg.MemLock); err != nil {
					return fmt.Errorf("set RLIMIT_MEMLOCK=%d: %w", cfg.MemLock, err)
				}
			}
		}
	}
	if cfg.CPUMax > 0 && cfg.CPUMax < 100 && cfg.Mode == ModeStrict {
		nice := int((100 - cfg.CPUMax) / 5)
		if nice > 19 {
			nice = 19
		}
		if nice > 0 {
			_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, nice)
		}
	}
	return nil
}

func dropBSDCredentials(cfg *initPayload) error {
	if !cfg.HasUID && !cfg.HasGID {
		return nil
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if cfg.HasGID {
		if err := syscall.Setgid(int(cfg.GID)); err != nil {
			return fmt.Errorf("setgid(%d): %w", cfg.GID, err)
		}
	}
	if cfg.HasUID {
		if err := syscall.Setuid(int(cfg.UID)); err != nil {
			return fmt.Errorf("setuid(%d): %w", cfg.UID, err)
		}
	}
	return nil
}
