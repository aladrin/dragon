// Package sandbox implements dragon's OS-native workload namespace, resource
// ceiling, root staging, and RAM-only secret delivery backends.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/aladrin/dragon/internal/jobfile"
)

const (
	// DefaultStoreDir is the default host content-addressed /store root.
	DefaultStoreDir = "/var/dragon/store"
	// DefaultRunDir is the default host per-process runtime scratch directory.
	DefaultRunDir = "/var/dragon/run"
	// DefaultCgroupRoot is the default Linux cgroupsv2 hierarchy root.
	DefaultCgroupRoot = "/sys/fs/cgroup/dragon"

	// InternalInitArg identifies a self-reexec child sandbox trampoline invocation.
	InternalInitArg = "__dragon_sandbox_init__"
	internalInitEnv = "DRAGON_SANDBOX_INIT_FDS"
)

// ErrTelemetryUnavailable indicates live memory telemetry is unavailable for the sandbox.
var ErrTelemetryUnavailable = errors.New("sandbox: live memory telemetry unavailable")

// Mode selects strict OS kernel isolation versus explicit unprivileged host staging.
type Mode string

const (
	// ModeStrict enforces full kernel isolation (namespaces/pivot_root/cgroupsv2 or chroot/rlimit).
	ModeStrict Mode = "strict"
	// ModeHost runs inside a staged directory tree without privileged namespace/chroot syscalls.
	ModeHost Mode = "host"
)

// SecretPayload pairs a jobfile secret mount directive with its unsealed RAM-only bytes.
type SecretPayload struct {
	Mount jobfile.SecretMount
	Data  []byte
}

// ZeroBytes overwrites buf in place with zeroes.
func ZeroBytes(buf []byte) {
	clear(buf)
}

// PrepareConfig configures preparing an isolated execution environment for one process slot.
type PrepareConfig struct {
	ID         string
	Spec       *jobfile.Spec
	Mode       Mode
	StoreDir   string
	RunDir     string
	CgroupRoot string
	Stager     string
	Secrets    []SecretPayload
}

// StartConfig configures stdio streams for a launched sandboxed process.
type StartConfig struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Driver prepares OS-specific workload sandboxes.
type Driver interface {
	Name() string
	Prepare(ctx context.Context, cfg PrepareConfig) (*Prepared, error)
}

// NewDriver returns the native sandbox Driver for the running kernel.
func NewDriver() Driver {
	return newDefaultDriver()
}

// RootStager stages and tears down per-process root trees for chroot/host drivers.
type RootStager interface {
	Name() string
	Stage(ctx context.Context, srcRoot, dstRoot string) error
	Unstage(dstRoot string) error
}

var (
	stagerMu sync.RWMutex
	stagers  = map[string]RootStager{
		"ffs2": CopyROStager{backend: "ffs2"},
		"copy": CopyROStager{backend: "copy"},
	}
)

// RegisterStager registers or replaces a named RootStager backend (for example "gefs").
func RegisterStager(s RootStager) {
	if s == nil || s.Name() == "" {
		return
	}
	stagerMu.Lock()
	stagers[s.Name()] = s
	stagerMu.Unlock()
}

// LookupStager retrieves a registered RootStager by name (defaulting to "ffs2").
func LookupStager(name string) (RootStager, error) {
	if name == "" {
		name = "ffs2"
	}
	stagerMu.RLock()
	s, ok := stagers[name]
	stagerMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("sandbox: unknown root stager %q", name)
	}
	return s, nil
}

// CopyROStager stages an immutable read-only directory baseline with writable
// anchor directories (/dev, /svc, /run/secrets, /tmp).
type CopyROStager struct {
	backend string
}

func (s CopyROStager) Name() string {
	if s.backend == "" {
		return "ffs2"
	}
	return s.backend
}

func (s CopyROStager) Stage(ctx context.Context, srcRoot, dstRoot string) error {
	if err := os.MkdirAll(dstRoot, 0o755); err != nil {
		return fmt.Errorf("sandbox: mkdir dst root: %w", err)
	}
	if filepath.Clean(srcRoot) != "/" {
		var roDirs []string
		err := filepath.WalkDir(srcRoot, func(curr string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(srcRoot, curr)
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			target := filepath.Join(dstRoot, rel)
			info, err := d.Info()
			if err != nil {
				return err
			}
			mode := info.Mode()
			switch {
			case mode.IsDir():
				if err := os.MkdirAll(target, 0o755); err != nil {
					return err
				}
				roDirs = append(roDirs, target)
			case mode&os.ModeSymlink != 0:
				link, err := os.Readlink(curr)
				if err != nil {
					return err
				}
				_ = os.Remove(target)
				if err := os.Symlink(link, target); err != nil {
					return err
				}
			case mode.IsRegular():
				perm := os.FileMode(0o444)
				if mode.Perm()&0o111 != 0 {
					perm = 0o555
				}
				if err := copyFileReadOnly(curr, target, perm); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			_ = s.Unstage(dstRoot)
			return err
		}
		// Seal copied baseline directories read-only deepest-first, after ensuring
		// standard runtime anchors exist below.
		defer func() {
			for i := len(roDirs) - 1; i >= 0; i-- {
				switch roDirs[i] {
				case filepath.Join(dstRoot, "run"),
					filepath.Join(dstRoot, "run", "secrets"),
					filepath.Join(dstRoot, "svc"),
					filepath.Join(dstRoot, "tmp"),
					filepath.Join(dstRoot, "dev"):
					continue
				}
				_ = os.Chmod(roDirs[i], 0o555)
			}
		}()
	}

	for _, anchor := range []string{"dev", "svc", "svc/listen", "run/secrets", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dstRoot, anchor), 0o755); err != nil {
			_ = s.Unstage(dstRoot)
			return err
		}
	}
	return nil
}

func (s CopyROStager) Unstage(dstRoot string) error {
	if dstRoot == "" || filepath.Clean(dstRoot) == "/" {
		return errors.New("sandbox: refusing to unstage '/'")
	}
	if _, err := os.Lstat(dstRoot); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = filepath.WalkDir(dstRoot, func(curr string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(curr, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dstRoot)
}

func copyFileReadOnly(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Chmod(perm); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

type memSecretFile struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

type initBindMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// initPayload carries pre-execve sandbox directives over the barrier pipe into MaybeRunInit.
type initPayload struct {
	Driver     string          `json:"driver"`
	Mode       Mode            `json:"mode"`
	SourceRoot string          `json:"source_root"`
	StageRoot  string          `json:"stage_root"`
	Workdir    string          `json:"workdir"`
	Argv       []string        `json:"argv"`
	Env        []string        `json:"env"`
	CloseFDs   []int           `json:"close_fds,omitempty"`
	HasUID     bool            `json:"has_uid"`
	UID        uint32          `json:"uid"`
	HasGID     bool            `json:"has_gid"`
	GID        uint32          `json:"gid"`
	MemMax     uint64          `json:"mem_max"`
	CPUMax     uint32          `json:"cpu_max"`
	PidsMax    uint32          `json:"pids_max"`
	NoFile     uint64          `json:"nofile"`
	MemLockSet bool            `json:"memlock_set"`
	MemLockInf bool            `json:"memlock_inf"`
	MemLock    uint64          `json:"memlock"`
	HostNet    bool            `json:"host_net"`
	Binds      []initBindMount `json:"binds,omitempty"`
	Devices    []string        `json:"devices,omitempty"`
	MemSecrets []memSecretFile `json:"mem_secrets,omitempty"`
}

// Prepared holds a validated, staged workload sandbox ready to launch one or
// more supervised process incarnations.
type Prepared struct {
	id          string
	driverName  string
	mode        Mode
	stagerName  string
	sourceRoot  string
	rootPath    string
	runtimeDir  string
	cgroupPath  string
	spec        *jobfile.Spec
	secrets     []SecretPayload
	useFIFOMem  bool
	sysProcAttr func() *syscall.SysProcAttr
	preRelease  func(pid int) error
	readMemFn   func() (uint64, error)
	cleanupFn   func() error

	mu       sync.Mutex
	closed   bool
	cleanups []func()
}

func (p *Prepared) ID() string         { return p.id }
func (p *Prepared) DriverName() string { return p.driverName }
func (p *Prepared) Mode() Mode         { return p.mode }
func (p *Prepared) RootPath() string   { return p.rootPath }
func (p *Prepared) RuntimeDir() string { return p.runtimeDir }
func (p *Prepared) CgroupPath() string { return p.cgroupPath }

// MemoryCurrentBytes reports the sandbox's current memory usage in bytes when supported.
func (p *Prepared) MemoryCurrentBytes() (uint64, error) {
	if p.readMemFn == nil {
		return 0, ErrTelemetryUnavailable
	}
	return p.readMemFn()
}

// ResolveSandboxPath maps an absolute path inside the workload sandbox onto its
// host-visible path underneath RootPath, rejecting path escape attempts.
func (p *Prepared) ResolveSandboxPath(sandboxAbs string) (string, error) {
	if sandboxAbs == "" || sandboxAbs[0] != '/' {
		return "", fmt.Errorf("sandbox: path %q must be absolute", sandboxAbs)
	}
	base := filepath.Clean(p.rootPath)
	rel := strings.TrimPrefix(filepath.Clean(sandboxAbs), "/")
	joined := filepath.Join(base, rel)
	if base != "/" && joined != base && !strings.HasPrefix(joined, base+string(filepath.Separator)) {
		return "", fmt.Errorf("sandbox: path %q escapes root %q", sandboxAbs, base)
	}
	return joined, nil
}

// NSManifest formats /proc/<id>/ns as plain line-oriented UTF-8 key=value metadata.
func (p *Prepared) NSManifest() string {
	var b strings.Builder
	kv := func(k, v string) {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
	}

	kv("id", p.id)
	kv("job", p.spec.Name)
	kv("driver", p.driverName)
	kv("mode", string(p.mode))
	kv("stager", p.stagerName)
	kv("root", p.rootPath)
	kv("workdir", p.spec.Workdir)
	if p.spec.HostNet {
		kv("net", "host")
	} else {
		kv("net", "isolated")
	}
	if p.cgroupPath != "" {
		kv("cgroup", p.cgroupPath)
	}
	if p.spec.HasUID {
		kv("uid", strconv.FormatUint(uint64(p.spec.UID), 10))
	}
	if p.spec.HasGID {
		kv("gid", strconv.FormatUint(uint64(p.spec.GID), 10))
	}
	if p.spec.MemMax > 0 {
		kv("mem_max", strconv.FormatUint(p.spec.MemMax, 10))
	}
	if p.spec.CPUMax > 0 {
		kv("cpu_max", strconv.FormatUint(uint64(p.spec.CPUMax), 10))
	}
	if p.spec.PidsMax > 0 {
		kv("pids_max", strconv.FormatUint(uint64(p.spec.PidsMax), 10))
	}
	if p.spec.NoFile > 0 {
		kv("nofile", strconv.FormatUint(p.spec.NoFile, 10))
	}
	if p.spec.CPUSet != "" {
		kv("cpuset", p.spec.CPUSet)
	}
	if p.spec.NUMAMems != "" {
		kv("numa_mems", p.spec.NUMAMems)
	}
	if p.spec.MemLock.IsSet() {
		kv("memlock", p.spec.MemLock.String())
	}
	for _, bm := range p.spec.BindRO {
		kv("mount", "ro:"+bm.Source+":"+bm.Target)
	}
	for _, bm := range p.spec.BindRW {
		kv("mount", "rw:"+bm.Source+":"+bm.Target)
	}
	for _, dev := range p.spec.Devices {
		kv("dev", dev)
	}
	for _, pub := range p.spec.Publish {
		kv("svc_publish", pub.String())
	}
	for _, con := range p.spec.Consume {
		kv("svc_consume", con.String())
	}
	for _, sec := range p.spec.Secrets {
		if sec.Kind == jobfile.SecretFD {
			kv("secret", fmt.Sprintf("fd:%d", sec.FD))
		} else {
			kv("secret", "mem:"+sec.Path)
		}
	}
	return b.String()
}

// Start launches the workload binary inside the prepared sandbox via the child trampoline.
func (p *Prepared) Start(ctx context.Context, ioCfg StartConfig) (*Process, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("sandbox: prepared environment is closed")
	}
	p.mu.Unlock()

	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve executable: %w", err)
	}

	// Ensure /svc anchor parent directories exist inside RootPath prior to launch.
	for _, sb := range slices.Concat(p.spec.Publish, p.spec.Consume) {
		if sb.Proto == "unix" {
			if hostSock, rerr := p.ResolveSandboxPath(sb.Target); rerr == nil {
				_ = os.MkdirAll(filepath.Dir(hostSock), 0o755)
			}
		}
	}

	extraFiles, closeFDs, parentCleanup, err := p.buildSecretExtraFiles()
	if err != nil {
		return nil, err
	}
	defer parentCleanup()

	fifoStop, err := p.startMemSecretFIFOs()
	if err != nil {
		return nil, err
	}

	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		fifoStop()
		return nil, fmt.Errorf("sandbox: ctl pipe: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = ctlR.Close()
		_ = ctlW.Close()
		fifoStop()
		return nil, fmt.Errorf("sandbox: err pipe: %w", err)
	}

	ctlFD := 3 + len(extraFiles)
	errFD := ctlFD + 1
	extraFiles = append(extraFiles, ctlR, errW)

	payload := p.buildInitPayload(closeFDs)

	cmd := exec.Command(exePath, InternalInitArg)
	cmd.Env = []string{fmt.Sprintf("%s=%d,%d", internalInitEnv, ctlFD, errFD)}
	cmd.ExtraFiles = extraFiles
	if ioCfg.Stdin != nil {
		cmd.Stdin = ioCfg.Stdin
	}
	cmd.Stdout = ioCfg.Stdout
	cmd.Stderr = ioCfg.Stderr
	if p.sysProcAttr != nil {
		cmd.SysProcAttr = p.sysProcAttr()
	}

	if err := cmd.Start(); err != nil {
		_ = ctlR.Close()
		_ = ctlW.Close()
		_ = errR.Close()
		_ = errW.Close()
		fifoStop()
		return nil, fmt.Errorf("sandbox: spawn trampoline: %w", err)
	}

	// Close child-only descriptors in parent immediately so EOF semantics hold.
	_ = ctlR.Close()
	_ = errW.Close()

	pid := cmd.Process.Pid
	if p.preRelease != nil {
		if err := p.preRelease(pid); err != nil {
			_ = ctlW.Close()
			_ = errR.Close()
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			fifoStop()
			return nil, err
		}
	}

	encErr := json.NewEncoder(ctlW).Encode(&payload)
	closeErr := ctlW.Close()
	for i := range payload.MemSecrets {
		ZeroBytes(payload.MemSecrets[i].Data)
	}
	if encErr != nil || closeErr != nil {
		_ = errR.Close()
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		fifoStop()
		if encErr != nil {
			return nil, fmt.Errorf("sandbox: write trampoline payload: %w", encErr)
		}
		return nil, fmt.Errorf("sandbox: close trampoline pipe: %w", closeErr)
	}

	initErrBytes, _ := io.ReadAll(errR)
	_ = errR.Close()
	if len(initErrBytes) > 0 {
		_ = cmd.Wait()
		fifoStop()
		return nil, fmt.Errorf("sandbox: init failed: %s", strings.TrimSpace(string(initErrBytes)))
	}

	proc := &Process{
		pid:        pid,
		cgroupPath: p.cgroupPath,
		cmd:        cmd,
		done:       make(chan struct{}),
	}
	p.registerCleanup(fifoStop)

	go func() {
		waitErr := cmd.Wait()
		fifoStop()
		proc.finish(waitErr)
	}()

	return proc, nil
}

// Close tears down FIFO secret pumps, zeroes retained secret buffers, and removes
// cgroup and staged runtime directories.
func (p *Prepared) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cleanups := p.cleanups
	p.cleanups = nil
	p.mu.Unlock()

	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
	for i := range p.secrets {
		ZeroBytes(p.secrets[i].Data)
	}
	if p.cleanupFn != nil {
		return p.cleanupFn()
	}
	return nil
}

func (p *Prepared) registerCleanup(fn func()) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		fn()
		return
	}
	p.cleanups = append(p.cleanups, fn)
	p.mu.Unlock()
}

func (p *Prepared) buildSecretExtraFiles() ([]*os.File, []int, func(), error) {
	maxFD := 2
	byFD := make(map[int][]byte)
	for _, sec := range p.secrets {
		if sec.Mount.Kind == jobfile.SecretFD {
			if sec.Mount.FD > maxFD {
				maxFD = sec.Mount.FD
			}
			buf := make([]byte, len(sec.Data))
			copy(buf, sec.Data)
			byFD[sec.Mount.FD] = buf
		}
	}
	if maxFD < 3 {
		return nil, nil, func() {}, nil
	}

	var toCloseParent []*os.File
	cleanup := func() {
		for _, f := range toCloseParent {
			_ = f.Close()
		}
	}

	slots := maxFD - 2
	extra := make([]*os.File, slots)
	var closeInChild []int
	var devNull *os.File

	for slot := 0; slot < slots; slot++ {
		fdNum := 3 + slot
		if payload, ok := byFD[fdNum]; ok {
			r, w, err := os.Pipe()
			if err != nil {
				cleanup()
				return nil, nil, nil, fmt.Errorf("sandbox: secret fd:%d pipe: %w", fdNum, err)
			}
			extra[slot] = r
			toCloseParent = append(toCloseParent, r)
			go func(wf *os.File, data []byte) {
				_, _ = wf.Write(data)
				ZeroBytes(data)
				_ = wf.Close()
			}(w, payload)
			continue
		}
		if devNull == nil {
			dn, err := os.Open(os.DevNull)
			if err != nil {
				cleanup()
				return nil, nil, nil, fmt.Errorf("sandbox: open %s: %w", os.DevNull, err)
			}
			devNull = dn
			toCloseParent = append(toCloseParent, dn)
		}
		extra[slot] = devNull
		closeInChild = append(closeInChild, fdNum)
	}

	return extra, closeInChild, cleanup, nil
}

func (p *Prepared) startMemSecretFIFOs() (func(), error) {
	if !p.useFIFOMem {
		return func() {}, nil
	}
	var fifoPaths []string
	var wg sync.WaitGroup

	abort := func() {
		for _, fp := range fifoPaths {
			fd, err := syscall.Open(fp, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err == nil {
				_ = syscall.Close(fd)
			}
		}
		wg.Wait()
		for _, fp := range fifoPaths {
			_ = os.Remove(fp)
		}
	}

	var once sync.Once
	stopFn := func() { once.Do(abort) }

	for _, sec := range p.secrets {
		if sec.Mount.Kind != jobfile.SecretMem {
			continue
		}
		hostPath, err := p.ResolveSandboxPath(sec.Mount.Path)
		if err != nil {
			stopFn()
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
			stopFn()
			return nil, fmt.Errorf("sandbox: mkdir secret dir: %w", err)
		}
		_ = os.Remove(hostPath)
		if err := makeFIFO(hostPath, 0o600); err != nil {
			stopFn()
			return nil, fmt.Errorf("sandbox: mkfifo %s: %w", sec.Mount.Path, err)
		}
		if p.mode == ModeStrict && (p.spec.HasUID || p.spec.HasGID) && os.Geteuid() == 0 {
			uid := -1
			gid := -1
			if p.spec.HasUID {
				uid = int(p.spec.UID)
			}
			if p.spec.HasGID {
				gid = int(p.spec.GID)
			}
			_ = os.Chown(hostPath, uid, gid)
		}
		fifoPaths = append(fifoPaths, hostPath)

		buf := make([]byte, len(sec.Data))
		copy(buf, sec.Data)
		wg.Add(1)
		go func(fp string, data []byte) {
			defer wg.Done()
			defer ZeroBytes(data)
			wf, oerr := os.OpenFile(fp, os.O_WRONLY, 0)
			if oerr != nil {
				return
			}
			_, _ = wf.Write(data)
			_ = wf.Close()
		}(hostPath, buf)
	}

	return stopFn, nil
}

func (p *Prepared) buildInitPayload(closeFDs []int) initPayload {
	env := buildCleanEnv(p.spec)
	binds := make([]initBindMount, 0, len(p.spec.BindRO)+len(p.spec.BindRW))
	for _, bm := range p.spec.BindRO {
		binds = append(binds, initBindMount{Source: bm.Source, Target: bm.Target, ReadOnly: true})
	}
	for _, bm := range p.spec.BindRW {
		binds = append(binds, initBindMount{Source: bm.Source, Target: bm.Target, ReadOnly: false})
	}

	var memSecrets []memSecretFile
	if !p.useFIFOMem {
		for _, sec := range p.secrets {
			if sec.Mount.Kind == jobfile.SecretMem {
				buf := make([]byte, len(sec.Data))
				copy(buf, sec.Data)
				memSecrets = append(memSecrets, memSecretFile{
					Path: sec.Mount.Path,
					Data: buf,
				})
			}
		}
	}

	return initPayload{
		Driver:     p.driverName,
		Mode:       p.mode,
		SourceRoot: p.sourceRoot,
		StageRoot:  p.rootPath,
		Workdir:    p.spec.Workdir,
		Argv:       slices.Clone(p.spec.Exec),
		Env:        env,
		CloseFDs:   closeFDs,
		HasUID:     p.spec.HasUID,
		UID:        p.spec.UID,
		HasGID:     p.spec.HasGID,
		GID:        p.spec.GID,
		MemMax:     p.spec.MemMax,
		CPUMax:     p.spec.CPUMax,
		PidsMax:    p.spec.PidsMax,
		NoFile:     p.spec.NoFile,
		MemLockSet: p.spec.MemLock.IsSet(),
		MemLockInf: p.spec.MemLock.Unlimited,
		MemLock:    p.spec.MemLock.Bytes,
		HostNet:    p.spec.HostNet,
		Binds:      binds,
		Devices:    slices.Clone(p.spec.Devices),
		MemSecrets: memSecrets,
	}
}

func buildCleanEnv(spec *jobfile.Spec) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/",
		"LANG=C.UTF-8",
	}
	for _, kv := range spec.Env {
		k, _, _ := strings.Cut(kv, "=")
		replaced := false
		for i, cur := range env {
			ck, _, _ := strings.Cut(cur, "=")
			if ck == k {
				env[i] = kv
				replaced = true
				break
			}
		}
		if !replaced {
			env = append(env, kv)
		}
	}
	return env
}

// WaitResult captures a supervised process's terminal exit status.
type WaitResult struct {
	ExitCode int
	Signal   syscall.Signal
	Reason   string
}

// Process represents a running sandboxed process group.
type Process struct {
	pid        int
	cgroupPath string
	cmd        *exec.Cmd
	done       chan struct{}

	mu      sync.Mutex
	res     WaitResult
	waitErr error
}

// PID returns the process ID of the sandbox session leader.
func (p *Process) PID() int { return p.pid }

// Done returns a channel closed once the process exits and is reaped.
func (p *Process) Done() <-chan struct{} { return p.done }

// Signal delivers sig to the sandboxed process group.
func (p *Process) Signal(sig syscall.Signal) error {
	if p.pid <= 0 {
		return errors.New("sandbox: invalid pid")
	}
	if err := syscall.Kill(-p.pid, sig); err == nil {
		return nil
	}
	return syscall.Kill(p.pid, sig)
}

// KillTree terminates every process inside the sandbox session / cgroup.
func (p *Process) KillTree() error {
	if p.cgroupPath != "" {
		_ = KillCgroup(p.cgroupPath)
	}
	if err := syscall.Kill(-p.pid, syscall.SIGKILL); err == nil || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

// Wait blocks until the process exits or ctx is canceled.
func (p *Process) Wait(ctx context.Context) (WaitResult, error) {
	select {
	case <-p.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.res, p.waitErr
	case <-ctx.Done():
		return WaitResult{}, ctx.Err()
	}
}

func (p *Process) finish(err error) {
	res := WaitResult{ExitCode: 0, Reason: "exited"}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		err = nil
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			sig := ws.Signal()
			res.Signal = sig
			res.ExitCode = 128 + int(sig)
			res.Reason = "signal:" + strconv.Itoa(int(sig))
		} else {
			res.ExitCode = exitErr.ExitCode()
			res.Reason = "exited"
		}
	} else if err != nil {
		res.ExitCode = -1
		res.Reason = "wait-error"
	}

	p.mu.Lock()
	p.res = res
	p.waitErr = err
	p.mu.Unlock()
	close(p.done)
}

func normalizePrepareConfig(cfg PrepareConfig) (PrepareConfig, string, error) {
	if cfg.Spec == nil {
		return cfg, "", errors.New("sandbox: nil jobfile spec")
	}
	if err := cfg.Spec.Validate(); err != nil {
		return cfg, "", err
	}
	if strings.TrimSpace(cfg.ID) == "" || strings.ContainsAny(cfg.ID, "/\\ \t\n\x00") || cfg.ID == "." || cfg.ID == ".." {
		return cfg, "", fmt.Errorf("sandbox: invalid proc id %q", cfg.ID)
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeStrict
	}
	if cfg.Mode != ModeStrict && cfg.Mode != ModeHost {
		return cfg, "", fmt.Errorf("sandbox: invalid mode %q", cfg.Mode)
	}
	if cfg.StoreDir == "" {
		cfg.StoreDir = DefaultStoreDir
	}
	if cfg.RunDir == "" {
		cfg.RunDir = DefaultRunDir
	}
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = DefaultCgroupRoot
	}
	if cfg.Stager == "" {
		cfg.Stager = "ffs2"
	}

	srcRoot := cfg.Spec.Root
	if hash, ok := cfg.Spec.StoreHash(); ok {
		srcRoot = filepath.Join(cfg.StoreDir, hash)
	}
	st, err := os.Stat(srcRoot)
	if err != nil {
		return cfg, "", fmt.Errorf("sandbox: stat root %s: %w", srcRoot, err)
	}
	if !st.IsDir() {
		return cfg, "", fmt.Errorf("sandbox: root %s is not a directory", srcRoot)
	}
	return cfg, srcRoot, nil
}

func cloneSecrets(in []SecretPayload) []SecretPayload {
	if len(in) == 0 {
		return nil
	}
	out := make([]SecretPayload, len(in))
	for i, sp := range in {
		buf := make([]byte, len(sp.Data))
		copy(buf, sp.Data)
		out[i] = SecretPayload{
			Mount: sp.Mount,
			Data:  buf,
		}
	}
	return out
}

func resolveHostExecAndWorkdir(cfg *initPayload) (string, string, error) {
	base := filepath.Clean(cfg.StageRoot)
	workdir := filepath.Join(base, strings.TrimPrefix(filepath.Clean(cfg.Workdir), "/"))
	if _, err := os.Stat(workdir); err != nil {
		return "", "", fmt.Errorf("workdir %s: %w", workdir, err)
	}

	cand := filepath.Join(base, strings.TrimPrefix(filepath.Clean(cfg.Argv[0]), "/"))
	if base != "/" {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, workdir, nil
		}
	}
	if st, err := os.Stat(cfg.Argv[0]); err == nil && !st.IsDir() {
		return cfg.Argv[0], workdir, nil
	}
	return "", "", fmt.Errorf("executable %s not found under %s", cfg.Argv[0], base)
}

func runTrampoline(apply func(cfg *initPayload) (execPath string, err error)) bool {
	if len(os.Args) < 2 || os.Args[1] != InternalInitArg {
		return false
	}
	rawFDs := os.Getenv(internalInitEnv)
	if rawFDs == "" {
		os.Exit(125)
	}
	ctlStr, errStr, ok := strings.Cut(rawFDs, ",")
	if !ok {
		os.Exit(125)
	}
	ctlFD, err1 := strconv.Atoi(ctlStr)
	errFD, err2 := strconv.Atoi(errStr)
	if err1 != nil || err2 != nil {
		os.Exit(125)
	}

	syscall.CloseOnExec(errFD)
	errFile := os.NewFile(uintptr(errFD), "sandbox-err")
	fail := func(msg string) {
		_, _ = io.WriteString(errFile, msg+"\n")
		_ = errFile.Close()
		os.Exit(126)
	}

	ctlFile := os.NewFile(uintptr(ctlFD), "sandbox-ctl")
	rawPayload, err := io.ReadAll(ctlFile)
	_ = ctlFile.Close()
	if err != nil {
		fail("read ctl payload: " + err.Error())
	}

	var cfg initPayload
	if err := json.Unmarshal(rawPayload, &cfg); err != nil {
		fail("decode ctl payload: " + err.Error())
	}
	clear(rawPayload)

	for _, fd := range cfg.CloseFDs {
		_ = syscall.Close(fd)
	}

	execPath, err := apply(&cfg)
	for i := range cfg.MemSecrets {
		ZeroBytes(cfg.MemSecrets[i].Data)
	}
	if err != nil {
		fail(err.Error())
	}

	if err := syscall.Exec(execPath, cfg.Argv, cfg.Env); err != nil {
		fail(fmt.Sprintf("exec %s: %v", execPath, err))
	}
	return true
}
