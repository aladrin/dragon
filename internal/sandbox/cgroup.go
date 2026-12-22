package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CgroupSpec defines Linux cgroupsv2 controller limits and NUMA/CPU pinning.
type CgroupSpec struct {
	MemMax   uint64
	CPUMax   uint32
	PidsMax  uint32
	CPUSet   string
	NUMAMems string
}

const cgroupCPUPeriodUS = 100000

// ApplyCgroup creates <root>/<id>, enables required cgroupsv2 subtree controllers
// on <root>, and writes configured resource and affinity limits.
func ApplyCgroup(root, id string, spec CgroupSpec) (string, error) {
	if root == "" {
		return "", errors.New("sandbox: empty cgroup root")
	}
	if id == "" || strings.ContainsRune(id, '/') || id == "." || id == ".." {
		return "", fmt.Errorf("sandbox: invalid cgroup id %q", id)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", fmt.Errorf("sandbox: mkdir cgroup root %s: %w", root, err)
	}

	var controllers []string
	if spec.MemMax > 0 {
		controllers = append(controllers, "+memory")
	}
	if spec.CPUMax > 0 {
		controllers = append(controllers, "+cpu")
	}
	if spec.PidsMax > 0 {
		controllers = append(controllers, "+pids")
	}
	if spec.CPUSet != "" || spec.NUMAMems != "" {
		controllers = append(controllers, "+cpuset")
	}
	if len(controllers) > 0 {
		// Best-effort enablement on parent root; leaf knob writes below enforce hard errors
		// if a required controller is unavailable or undelegated.
		_ = writeCgroupKnob(filepath.Join(root, "cgroup.subtree_control"), strings.Join(controllers, " "))
	}

	cgPath := filepath.Join(root, id)
	if err := os.MkdirAll(cgPath, 0o755); err != nil {
		return "", fmt.Errorf("sandbox: mkdir cgroup %s: %w", cgPath, err)
	}

	rollback := func(cause error) (string, error) {
		_ = DestroyCgroup(cgPath)
		return "", cause
	}

	if spec.MemMax > 0 {
		val := strconv.FormatUint(spec.MemMax, 10)
		if err := writeCgroupKnob(filepath.Join(cgPath, "memory.max"), val); err != nil {
			return rollback(fmt.Errorf("sandbox: write memory.max: %w", err))
		}
	}
	if spec.CPUMax > 0 {
		quota := uint64(spec.CPUMax) * (cgroupCPUPeriodUS / 100)
		val := fmt.Sprintf("%d %d", quota, cgroupCPUPeriodUS)
		if err := writeCgroupKnob(filepath.Join(cgPath, "cpu.max"), val); err != nil {
			return rollback(fmt.Errorf("sandbox: write cpu.max: %w", err))
		}
	}
	if spec.PidsMax > 0 {
		val := strconv.FormatUint(uint64(spec.PidsMax), 10)
		if err := writeCgroupKnob(filepath.Join(cgPath, "pids.max"), val); err != nil {
			return rollback(fmt.Errorf("sandbox: write pids.max: %w", err))
		}
	}
	if spec.CPUSet != "" {
		if err := writeCgroupKnob(filepath.Join(cgPath, "cpuset.cpus"), spec.CPUSet); err != nil {
			return rollback(fmt.Errorf("sandbox: write cpuset.cpus: %w", err))
		}
	}
	if spec.NUMAMems != "" {
		if err := writeCgroupKnob(filepath.Join(cgPath, "cpuset.mems"), spec.NUMAMems); err != nil {
			return rollback(fmt.Errorf("sandbox: write cpuset.mems: %w", err))
		}
	}

	return cgPath, nil
}

// AttachCgroupPID moves pid into cgroupPath by writing to cgroup.procs.
func AttachCgroupPID(cgroupPath string, pid int) error {
	if cgroupPath == "" {
		return errors.New("sandbox: empty cgroup path")
	}
	if pid <= 0 {
		return fmt.Errorf("sandbox: invalid pid %d", pid)
	}
	if err := writeCgroupKnob(filepath.Join(cgroupPath, "cgroup.procs"), strconv.Itoa(pid)); err != nil {
		return fmt.Errorf("sandbox: attach pid %d to %s: %w", pid, cgroupPath, err)
	}
	return nil
}

// ReadCgroupMemoryCurrent reads live memory usage in bytes from memory.current.
func ReadCgroupMemoryCurrent(cgroupPath string) (uint64, error) {
	if cgroupPath == "" {
		return 0, ErrTelemetryUnavailable
	}
	raw, err := os.ReadFile(filepath.Join(cgroupPath, "memory.current"))
	if err != nil {
		return 0, fmt.Errorf("sandbox: read memory.current: %w", err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("sandbox: parse memory.current: %w", err)
	}
	return n, nil
}

// KillCgroup terminates every task inside cgroupPath via cgroup.kill (Linux 5.14+)
// with a cgroup.procs SIGKILL scan fallback.
func KillCgroup(cgroupPath string) error {
	if cgroupPath == "" {
		return nil
	}
	if f, err := os.OpenFile(filepath.Join(cgroupPath, "cgroup.kill"), os.O_WRONLY, 0); err == nil {
		_, werr := f.Write([]byte("1"))
		_ = f.Close()
		if werr == nil {
			return nil
		}
	}

	raw, err := os.ReadFile(filepath.Join(cgroupPath, "cgroup.procs"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if pid, perr := strconv.Atoi(line); perr == nil && pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return nil
}

// DestroyCgroup kills remaining tasks and removes the cgroup directory.
func DestroyCgroup(cgroupPath string) error {
	if cgroupPath == "" || filepath.Clean(cgroupPath) == "/" {
		return nil
	}
	_ = KillCgroup(cgroupPath)
	err := os.Remove(cgroupPath)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// Allow clean removal of file-backed mock cgroup trees in unit tests.
	if !strings.HasPrefix(filepath.Clean(cgroupPath), "/sys/fs/cgroup") {
		return os.RemoveAll(cgroupPath)
	}
	return err
}

func writeCgroupKnob(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		_, werr := f.Write([]byte(value))
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(path, []byte(value), 0o644)
	}
	return err
}
