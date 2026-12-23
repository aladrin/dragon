//go:build openbsd

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/aladrin/dragon/internal/jobfile"
)

// OpenBSD <sys/resource.h> resource identifiers omitted from stdlib syscall.
const (
	openbsdRlimitRSS     = 5
	openbsdRlimitMemlock = 6
	openbsdRlimitNproc   = 7
)

// OpenBSDDriver implements workload isolation on OpenBSD via RootStager
// (ffs2 read-only baseline or pluggable gefs CoW stager), chroot(2), setsid(2),
// setrlimit(2), setpriority(2), UID/GID privilege drop, and FIFO RAM secrets.
type OpenBSDDriver struct{}

func newDefaultDriver() Driver { return OpenBSDDriver{} }

func (OpenBSDDriver) Name() string { return "openbsd" }

func (d OpenBSDDriver) Prepare(ctx context.Context, rawCfg PrepareConfig) (*Prepared, error) {
	cfg, srcRoot, err := normalizePrepareConfig(rawCfg)
	if err != nil {
		return nil, err
	}
	if err := validateOpenBSDSpec(cfg.Spec, cfg.Mode); err != nil {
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

	rollback := func(cause error) (*Prepared, error) {
		_ = stager.Unstage(stageRoot)
		_ = os.RemoveAll(runBase)
		return nil, cause
	}

	for _, bm := range cfg.Spec.BindRO {
		dst := filepath.Join(stageRoot, strings.TrimPrefix(filepath.Clean(bm.Target), "/"))
		if err := stageReadOnlyBind(ctx, stager, bm.Source, dst); err != nil {
			return rollback(err)
		}
	}

	if cfg.Mode == ModeStrict {
		_ = os.Chmod(filepath.Join(stageRoot, "tmp"), 0o1777)
		if len(cfg.Spec.Exec) > 0 {
			if err := stageChrootELFRuntime(ctx, "/", stageRoot, cfg.Spec.Exec[0]); err != nil {
				return rollback(err)
			}
		}
		if os.Geteuid() == 0 {
			populateOpenBSDDev(stageRoot)
			if cfg.Spec.HasUID || cfg.Spec.HasGID {
				uid, gid := -1, -1
				if cfg.Spec.HasUID {
					uid = int(cfg.Spec.UID)
				}
				if cfg.Spec.HasGID {
					gid = int(cfg.Spec.GID)
				}
				for _, writable := range []string{"svc", "svc/listen"} {
					_ = os.Chown(filepath.Join(stageRoot, writable), uid, gid)
				}
			}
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

func populateOpenBSDDev(stageRoot string) {
	devDir := filepath.Join(stageRoot, "dev")
	_ = os.MkdirAll(devDir, 0o755)
	for _, name := range []string{"null", "zero", "urandom", "random"} {
		hostDev := filepath.Join("/dev", name)
		var st syscall.Stat_t
		if err := syscall.Stat(hostDev, &st); err != nil {
			continue
		}
		dstDev := filepath.Join(devDir, name)
		_ = os.Remove(dstDev)
		if err := syscall.Mknod(dstDev, syscall.S_IFCHR|0o666, int(st.Rdev)); err == nil {
			_ = os.Chmod(dstDev, 0o666)
		}
	}
}

func validateOpenBSDSpec(spec *jobfile.Spec, mode Mode) error {
	if spec.CPUSet != "" || spec.NUMAMems != "" {
		return errors.New("sandbox: cpuset and numa_mems require linux cgroupsv2 (unsupported on openbsd)")
	}
	if mode == ModeStrict && len(spec.BindRW) > 0 {
		return errors.New("sandbox: bind_rw requires mount namespaces (unsupported in openbsd chroot)")
	}
	for _, dev := range spec.Devices {
		switch dev {
		case "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random":
		default:
			return fmt.Errorf("sandbox: raw hardware device pass-through %q unsupported in openbsd chroot", dev)
		}
	}
	return nil
}

func stageReadOnlyBind(ctx context.Context, stager RootStager, src, dst string) error {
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
	return runTrampoline(openbsdApplyInit)
}

func openbsdApplyInit(cfg *initPayload) (string, error) {
	if err := applyOpenBSDRlimits(cfg); err != nil {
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

	// ModeStrict: chroot into the staged workload root and drop privileges.
	if err := syscall.Chroot(cfg.StageRoot); err != nil {
		return "", fmt.Errorf("chroot %s: %w", cfg.StageRoot, err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return "", fmt.Errorf("chdir /: %w", err)
	}
	if err := dropOpenBSDCredentials(cfg); err != nil {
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

func applyOpenBSDRlimits(cfg *initPayload) error {
	if cfg.MemMax > 0 {
		if err := setRlimitValue(syscall.RLIMIT_DATA, cfg.MemMax); err != nil {
			return fmt.Errorf("set RLIMIT_DATA=%d: %w", cfg.MemMax, err)
		}
		if err := setRlimitValue(openbsdRlimitRSS, cfg.MemMax); err != nil {
			return fmt.Errorf("set RLIMIT_RSS=%d: %w", cfg.MemMax, err)
		}
	}
	if cfg.NoFile > 0 {
		if err := setRlimitValue(syscall.RLIMIT_NOFILE, cfg.NoFile); err != nil {
			return fmt.Errorf("set RLIMIT_NOFILE=%d: %w", cfg.NoFile, err)
		}
	}
	if cfg.PidsMax > 0 && cfg.Mode == ModeStrict {
		if err := setRlimitValue(openbsdRlimitNproc, uint64(cfg.PidsMax)); err != nil {
			return fmt.Errorf("set RLIMIT_NPROC=%d: %w", cfg.PidsMax, err)
		}
	}
	if cfg.MemLockSet {
		if cfg.MemLockInf {
			if err := setRlimitUnlimited(openbsdRlimitMemlock); err != nil {
				return fmt.Errorf("set RLIMIT_MEMLOCK=unlimited: %w", err)
			}
		} else {
			if err := setRlimitValue(openbsdRlimitMemlock, cfg.MemLock); err != nil {
				return fmt.Errorf("set RLIMIT_MEMLOCK=%d: %w", cfg.MemLock, err)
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

func dropOpenBSDCredentials(cfg *initPayload) error {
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
