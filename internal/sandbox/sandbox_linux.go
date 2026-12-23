//go:build linux

package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// linuxRlimitMemlock is RLIMIT_MEMLOCK (8) on Linux amd64/arm64.
const linuxRlimitMemlock = 8

// LinuxDriver implements workload isolation on Linux via CLONE_NEW* namespaces,
// read-only bind mounts + pivot_root, explicit /dev tmpfs pass-through, and cgroupsv2.
type LinuxDriver struct{}

func newDefaultDriver() Driver { return LinuxDriver{} }

func (LinuxDriver) Name() string { return "linux" }

func (d LinuxDriver) Prepare(ctx context.Context, rawCfg PrepareConfig) (*Prepared, error) {
	cfg, srcRoot, err := normalizePrepareConfig(rawCfg)
	if err != nil {
		return nil, err
	}

	runBase := filepath.Join(cfg.RunDir, cfg.ID)
	stageRoot := filepath.Join(runBase, "root")

	if cfg.Mode == ModeHost {
		stager, err := LookupStager(cfg.Stager)
		if err != nil {
			return nil, err
		}
		if err := stager.Stage(ctx, srcRoot, stageRoot); err != nil {
			return nil, err
		}
		return &Prepared{
			id:         cfg.ID,
			driverName: d.Name(),
			mode:       ModeHost,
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

	// ModeStrict: create host runtime anchor (<runBase>/root/svc/listen + <runBase>/mnt)
	// and configure the per-process cgroupsv2 leaf.
	mntRoot := filepath.Join(runBase, "mnt")
	for _, dir := range []string{
		filepath.Join(stageRoot, "svc", "listen"),
		mntRoot,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			_ = os.RemoveAll(runBase)
			return nil, fmt.Errorf("sandbox: prepare linux runtime dir %s: %w", dir, err)
		}
	}
	if (cfg.Spec.HasUID || cfg.Spec.HasGID) && os.Geteuid() == 0 {
		uid, gid := -1, -1
		if cfg.Spec.HasUID {
			uid = int(cfg.Spec.UID)
		}
		if cfg.Spec.HasGID {
			gid = int(cfg.Spec.GID)
		}
		_ = os.Chown(filepath.Join(stageRoot, "svc"), uid, gid)
		_ = os.Chown(filepath.Join(stageRoot, "svc", "listen"), uid, gid)
	}

	cgPath, err := ApplyCgroup(cfg.CgroupRoot, cfg.ID, CgroupSpec{
		MemMax:   cfg.Spec.MemMax,
		CPUMax:   cfg.Spec.CPUMax,
		PidsMax:  cfg.Spec.PidsMax,
		CPUSet:   cfg.Spec.CPUSet,
		NUMAMems: cfg.Spec.NUMAMems,
	})
	if err != nil {
		_ = os.RemoveAll(runBase)
		return nil, err
	}

	cloneFlags := uintptr(syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS)
	if !cfg.Spec.HostNet {
		cloneFlags |= uintptr(syscall.CLONE_NEWNET)
	}

	return &Prepared{
		id:         cfg.ID,
		driverName: d.Name(),
		mode:       ModeStrict,
		stagerName: "bind-ro",
		sourceRoot: srcRoot,
		rootPath:   stageRoot,
		runtimeDir: runBase,
		cgroupPath: cgPath,
		spec:       cfg.Spec,
		secrets:    cloneSecrets(cfg.Secrets),
		useFIFOMem: false,
		sysProcAttr: func() *syscall.SysProcAttr {
			return &syscall.SysProcAttr{
				Setsid:     true,
				Cloneflags: cloneFlags,
			}
		},
		preRelease: func(pid int) error {
			return AttachCgroupPID(cgPath, pid)
		},
		readMemFn: func() (uint64, error) {
			return ReadCgroupMemoryCurrent(cgPath)
		},
		cleanupFn: func() error {
			err1 := DestroyCgroup(cgPath)
			err2 := os.RemoveAll(runBase)
			return errors.Join(err1, err2)
		},
	}, nil
}

// MaybeRunInit executes the pre-execve child sandbox setup when invoked as InternalInitArg.
func MaybeRunInit() bool {
	return runTrampoline(linuxApplyInit)
}

func linuxApplyInit(cfg *initPayload) (string, error) {
	if err := applyLinuxRlimits(cfg); err != nil {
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

	// ModeStrict inside newly cloned namespaces.
	if !cfg.HostNet {
		if err := bringLinuxLoopbackUp(); err != nil {
			return "", err
		}
	}

	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return "", fmt.Errorf("make mounts private: %w", err)
	}

	runBase := filepath.Dir(filepath.Clean(cfg.StageRoot))
	mntRoot := filepath.Join(runBase, "mnt")
	if err := syscall.Mount("tmpfs", mntRoot, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755,size=64m"); err != nil {
		return "", fmt.Errorf("mount root tmpfs: %w", err)
	}

	if err := bindReadOnlyRootEntries(cfg.SourceRoot, mntRoot); err != nil {
		return "", err
	}
	if err := setupLinuxDev(mntRoot, cfg.Devices); err != nil {
		return "", err
	}

	procDir := filepath.Join(mntRoot, "proc")
	if err := os.MkdirAll(procDir, 0o555); err != nil {
		return "", fmt.Errorf("mkdir /proc: %w", err)
	}
	if err := syscall.Mount("proc", procDir, "proc", syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, ""); err != nil {
		return "", fmt.Errorf("mount /proc: %w", err)
	}

	tmpDir := filepath.Join(mntRoot, "tmp")
	if err := os.MkdirAll(tmpDir, 0o1777); err != nil {
		return "", fmt.Errorf("mkdir /tmp: %w", err)
	}
	if err := syscall.Mount("tmpfs", tmpDir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=1777,size=64m"); err != nil {
		return "", fmt.Errorf("mount /tmp tmpfs: %w", err)
	}

	for _, rel := range []struct {
		name string
		perm os.FileMode
	}{
		{"run", 0o755},
		{"sys", 0o555},
	} {
		p := filepath.Join(mntRoot, rel.name)
		if err := os.MkdirAll(p, rel.perm); err != nil {
			return "", err
		}
		_ = os.Chmod(p, rel.perm)
	}

	// Bind shared /svc anchor from <StageRoot>/svc into <mntRoot>/svc.
	svcSrc := filepath.Join(cfg.StageRoot, "svc")
	svcDst := filepath.Join(mntRoot, "svc")
	if err := os.MkdirAll(svcDst, 0o755); err != nil {
		return "", err
	}
	if err := syscall.Mount(svcSrc, svcDst, "", syscall.MS_BIND, ""); err != nil {
		return "", fmt.Errorf("bind /svc: %w", err)
	}

	for _, bm := range cfg.Binds {
		if err := bindIntoRoot(mntRoot, bm.Source, bm.Target, bm.ReadOnly); err != nil {
			return "", err
		}
	}

	if err := setupLinuxMemSecrets(mntRoot, cfg); err != nil {
		return "", err
	}

	_ = syscall.Sethostname([]byte(filepath.Base(runBase)))

	oldRoot := filepath.Join(mntRoot, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		return "", fmt.Errorf("mkdir .oldroot: %w", err)
	}
	if err := syscall.PivotRoot(mntRoot, oldRoot); err != nil {
		return "", fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return "", fmt.Errorf("chdir /: %w", err)
	}
	if err := syscall.Unmount("/.oldroot", syscall.MNT_DETACH); err != nil {
		return "", fmt.Errorf("unmount /.oldroot: %w", err)
	}
	_ = os.Remove("/.oldroot")

	// Seal the root tmpfs read-only now that all mountpoints are attached.
	if err := syscall.Mount("", "/", "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return "", fmt.Errorf("remount / read-only: %w", err)
	}

	if err := dropLinuxCredentials(cfg); err != nil {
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

func bringLinuxLoopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket AF_INET for lo: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()

	// struct ifreq: 16-byte ifr_name followed by 16-bit ifr_flags union (40 bytes total on 64-bit Linux).
	var ifr [40]byte
	copy(ifr[:16], "lo")
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(syscall.SIOCGIFFLAGS),
		uintptr(unsafe.Pointer(&ifr[0])),
	); errno != 0 {
		return fmt.Errorf("ioctl SIOCGIFFLAGS lo: %w", errno)
	}
	flags := binary.NativeEndian.Uint16(ifr[16:18])
	flags |= uint16(syscall.IFF_UP)
	binary.NativeEndian.PutUint16(ifr[16:18], flags)
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(syscall.SIOCSIFFLAGS),
		uintptr(unsafe.Pointer(&ifr[0])),
	); errno != 0 {
		return fmt.Errorf("ioctl SIOCSIFFLAGS lo: %w", errno)
	}
	return nil
}

func applyLinuxRlimits(cfg *initPayload) error {
	if cfg.NoFile > 0 {
		if err := setRlimitValue(syscall.RLIMIT_NOFILE, cfg.NoFile); err != nil {
			return fmt.Errorf("set RLIMIT_NOFILE=%d: %w", cfg.NoFile, err)
		}
	}
	if cfg.MemLockSet {
		if cfg.MemLockInf {
			if err := setRlimitUnlimited(linuxRlimitMemlock); err != nil {
				return fmt.Errorf("set RLIMIT_MEMLOCK=unlimited: %w", err)
			}
		} else {
			if err := setRlimitValue(linuxRlimitMemlock, cfg.MemLock); err != nil {
				return fmt.Errorf("set RLIMIT_MEMLOCK=%d: %w", cfg.MemLock, err)
			}
		}
	}
	return nil
}

func bindReadOnlyRootEntries(srcRoot, mntRoot string) error {
	entries, err := os.ReadDir(srcRoot)
	if err != nil {
		return fmt.Errorf("readdir root %s: %w", srcRoot, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		switch name {
		case "dev", "proc", "sys", "tmp", "run", "svc", ".oldroot":
			continue
		}
		src := filepath.Join(srcRoot, name)
		dst := filepath.Join(mntRoot, name)

		linfo, err := os.Lstat(src)
		if err != nil {
			return err
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(src)
			if err != nil {
				return err
			}
			if err := os.Symlink(target, dst); err != nil {
				return err
			}
			continue
		}
		if err := bindIntoRoot(mntRoot, src, "/"+name, true); err != nil {
			return err
		}
	}
	return nil
}

func setupLinuxDev(mntRoot string, extraDevs []string) error {
	devRoot := filepath.Join(mntRoot, "dev")
	if err := os.MkdirAll(devRoot, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", devRoot, "tmpfs", syscall.MS_NOSUID|syscall.MS_NOEXEC, "mode=0755,size=4m"); err != nil {
		return fmt.Errorf("mount /dev tmpfs: %w", err)
	}

	devs := []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"}
	for _, d := range extraDevs {
		devs = append(devs, d)
	}
	seen := make(map[string]struct{}, len(devs))
	for _, dev := range devs {
		if _, dup := seen[dev]; dup {
			continue
		}
		seen[dev] = struct{}{}
		if err := bindIntoRoot(mntRoot, dev, dev, false); err != nil {
			return fmt.Errorf("bind device %s: %w", dev, err)
		}
	}
	return nil
}

func bindIntoRoot(mntRoot, hostSrc, sandboxDst string, readOnly bool) error {
	info, err := os.Stat(hostSrc)
	if err != nil {
		return fmt.Errorf("stat bind source %s: %w", hostSrc, err)
	}
	dst := filepath.Join(mntRoot, strings.TrimPrefix(filepath.Clean(sandboxDst), "/"))
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o444)
		if err != nil {
			return err
		}
		_ = f.Close()
	}

	if err := syscall.Mount(hostSrc, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s -> %s: %w", hostSrc, sandboxDst, err)
	}
	if readOnly {
		if err := syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("remount %s read-only: %w", sandboxDst, err)
		}
	}
	return nil
}

func setupLinuxMemSecrets(mntRoot string, cfg *initPayload) error {
	if len(cfg.MemSecrets) == 0 {
		return nil
	}
	mountedDirs := make(map[string]struct{})
	for _, sec := range cfg.MemSecrets {
		dst := filepath.Join(mntRoot, strings.TrimPrefix(filepath.Clean(sec.Path), "/"))
		dir := filepath.Dir(dst)
		if _, ok := mountedDirs[dir]; !ok {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "mode=0755,size=4m"); err != nil {
				return fmt.Errorf("mount secret tmpfs %s: %w", filepath.Dir(sec.Path), err)
			}
			mountedDirs[dir] = struct{}{}
		}
		if err := os.WriteFile(dst, sec.Data, 0o400); err != nil {
			return fmt.Errorf("write mem secret %s: %w", sec.Path, err)
		}
		if cfg.HasUID || cfg.HasGID {
			uid, gid := -1, -1
			if cfg.HasUID {
				uid = int(cfg.UID)
			}
			if cfg.HasGID {
				gid = int(cfg.GID)
			}
			if err := os.Chown(dst, uid, gid); err != nil {
				return fmt.Errorf("chown mem secret %s: %w", sec.Path, err)
			}
		}
	}
	for dir := range mountedDirs {
		if err := syscall.Mount("", dir, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
			return fmt.Errorf("remount secret tmpfs read-only: %w", err)
		}
	}
	return nil
}

func dropLinuxCredentials(cfg *initPayload) error {
	if !cfg.HasUID && !cfg.HasGID {
		return nil
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if cfg.HasGID {
		gid := int(cfg.GID)
		if err := syscall.Setresgid(gid, gid, gid); err != nil {
			return fmt.Errorf("setresgid(%d): %w", gid, err)
		}
	}
	if cfg.HasUID {
		uid := int(cfg.UID)
		if err := syscall.Setresuid(uid, uid, uid); err != nil {
			return fmt.Errorf("setresuid(%d): %w", uid, err)
		}
	}
	return nil
}
