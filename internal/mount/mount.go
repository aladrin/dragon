// Package mount bridges dragon's hybrid post-quantum (X25519MLKEM768 + Ed25519)
// mTLS 1.3 DRAGON/1 9P2000 transport to local OS VFS mountpoints (Linux kernel
// v9fs trans=fd and plan9port 9pfuse) and local 0600 UNIX domain 9P2000 sockets.
package mount

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
)

// Backend identifies the local VFS / 9P2000 exposure mechanism.
type Backend string

const (
	// BackendAuto selects Linux kernel v9fs when running as root on Linux,
	// falling back to 9pfuse when available.
	BackendAuto Backend = "auto"
	// BackendV9FS mounts directly via Linux kernel v9fs (trans=fd socketpair).
	BackendV9FS Backend = "v9fs"
	// Backend9PFuse mounts via plan9port 9pfuse over a private 0600 UNIX bridge socket.
	Backend9PFuse Backend = "9pfuse"
	// BackendUnix exposes an authenticated 0600 raw 9P2000 UNIX socket at Target.
	BackendUnix Backend = "unix"
)

// ErrV9FSUnsupported indicates kernel v9fs trans=fd is unavailable on this OS or kernel.
var ErrV9FSUnsupported = errors.New("mount: kernel v9fs is unavailable")

// Config configures a local dragon 9P2000 mount or UNIX socket bridge.
type Config struct {
	Backend     Backend
	Addr        string
	TLS         *tls.Config
	Target      string
	Aname       string
	Uname       string
	MSize       uint32
	ReadOnly    bool
	DialTimeout time.Duration
	FuseBin     string
	OnReady     func(backend Backend, target string)
}

// Gateway bridges incoming raw 9P2000 connections on a local 0600 UNIX domain
// socket to dedicated mTLS 1.3 DRAGON/1 9P2000 streams on a remote dragon server.
type Gateway struct {
	sockPath    string
	addr        string
	tlsCfg      *tls.Config
	dialTimeout time.Duration
	ln          net.Listener

	baseCtx    context.Context
	baseCancel context.CancelFunc
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

// StartUnixGateway verifies connectivity to addr with a probe mTLS handshake,
// binds a 0600 UNIX stream socket at sockPath, and splices each accepted local
// 9P2000 session to its own remote DRAGON/1 9P2000 connection.
func StartUnixGateway(ctx context.Context, sockPath, addr string, tlsCfg *tls.Config, dialTimeout time.Duration) (*Gateway, error) {
	if tlsCfg == nil {
		return nil, errors.New("mount: nil TLS config")
	}
	sockPath = strings.TrimSpace(sockPath)
	if sockPath == "" {
		return nil, errors.New("mount: empty UNIX socket path")
	}
	if addr == "" {
		addr = transport.DefaultAddr
	}
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, dialTimeout)
	probeCli, _, err := transport.Dial9P(probeCtx, addr, tlsCfg, p9.ClientConfig{})
	probeCancel()
	if err != nil {
		return nil, err
	}
	_ = probeCli.Close()

	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("mount: mkdir %s: %w", filepath.Dir(sockPath), err)
	}
	if st, lerr := os.Lstat(sockPath); lerr == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("mount: target %s exists and is not a UNIX socket", sockPath)
		}
		_ = os.Remove(sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("mount: listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("mount: chmod %s: %w", sockPath, err)
	}

	baseCtx, baseCancel := context.WithCancel(ctx)
	g := &Gateway{
		sockPath:    sockPath,
		addr:        addr,
		tlsCfg:      tlsCfg,
		dialTimeout: dialTimeout,
		ln:          ln,
		baseCtx:     baseCtx,
		baseCancel:  baseCancel,
	}
	g.wg.Add(1)
	go g.acceptLoop()
	return g, nil
}

// SocketPath returns the bound local UNIX domain socket path.
func (g *Gateway) SocketPath() string { return g.sockPath }

func (g *Gateway) acceptLoop() {
	defer g.wg.Done()
	for {
		localConn, err := g.ln.Accept()
		if err != nil {
			if g.baseCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		g.wg.Add(1)
		go func(downstream net.Conn) {
			defer g.wg.Done()
			dialCtx, cancel := context.WithTimeout(g.baseCtx, g.dialTimeout)
			upstream, _, derr := transport.Dial9PRaw(dialCtx, g.addr, g.tlsCfg)
			cancel()
			if derr != nil {
				_ = downstream.Close()
				return
			}
			_ = transport.Splice(g.baseCtx, downstream, upstream)
		}(localConn)
	}
}

// Close stops accepting connections, unlinks the UNIX socket, and waits for active splices.
func (g *Gateway) Close() error {
	g.closeOnce.Do(func() {
		g.baseCancel()
		_ = g.ln.Close()
		_ = os.Remove(g.sockPath)
		g.wg.Wait()
	})
	return nil
}

// Run mounts or exposes the remote dragon 9P2000 tree at cfg.Target and blocks
// serving the mTLS bridge until ctx is canceled or the mount terminates.
func Run(ctx context.Context, cfg Config) error {
	if cfg.TLS == nil {
		return errors.New("mount: TLS config is required")
	}
	cfg.Target = strings.TrimSpace(cfg.Target)
	if cfg.Target == "" {
		return errors.New("mount: missing mountpoint or socket path")
	}
	if cfg.Addr == "" {
		cfg.Addr = transport.DefaultAddr
	}
	if cfg.MSize == 0 {
		cfg.MSize = p9.DefaultMSize
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.Uname == "" && len(cfg.TLS.Certificates) > 0 && cfg.TLS.Certificates[0].Leaf != nil {
		cfg.Uname = cfg.TLS.Certificates[0].Leaf.Subject.CommonName
	}

	backend := cfg.Backend
	if backend == "" {
		backend = BackendAuto
	}

	switch backend {
	case BackendUnix:
		gw, err := StartUnixGateway(ctx, cfg.Target, cfg.Addr, cfg.TLS, cfg.DialTimeout)
		if err != nil {
			return err
		}
		defer func() { _ = gw.Close() }()
		if cfg.OnReady != nil {
			cfg.OnReady(BackendUnix, cfg.Target)
		}
		<-ctx.Done()
		return nil

	case BackendV9FS:
		if err := ensureMountDir(cfg.Target); err != nil {
			return err
		}
		return runV9FS(ctx, cfg)

	case Backend9PFuse:
		if err := ensureMountDir(cfg.Target); err != nil {
			return err
		}
		return run9PFuse(ctx, cfg)

	case BackendAuto:
		if err := ensureMountDir(cfg.Target); err != nil {
			return err
		}
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			err := runV9FS(ctx, cfg)
			if !errors.Is(err, ErrV9FSUnsupported) {
				return err
			}
		}
		if _, err := resolveFuseBin(cfg.FuseBin); err == nil {
			return run9PFuse(ctx, cfg)
		}
		if runtime.GOOS == "linux" {
			return errors.New("mount: automatic mount requires root for kernel v9fs, '9pfuse' in $PATH, or '-backend unix <sock>'")
		}
		return fmt.Errorf("mount: automatic mount on %s requires '9pfuse' in $PATH or '-backend unix <sock>'", runtime.GOOS)

	default:
		return fmt.Errorf("mount: unsupported backend %q (expected auto, v9fs, 9pfuse, or unix)", backend)
	}
}

func run9PFuse(ctx context.Context, cfg Config) error {
	fuseBin, err := resolveFuseBin(cfg.FuseBin)
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "drg-fuse-*")
	if err != nil {
		return fmt.Errorf("mount: mkdirtemp: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	sockPath := filepath.Join(tmpDir, "9p.sock")
	gw, err := StartUnixGateway(ctx, sockPath, cfg.Addr, cfg.TLS, cfg.DialTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = gw.Close() }()

	var args []string
	if aname := strings.TrimSpace(cfg.Aname); aname != "" && aname != "/" {
		args = append(args, "-a", aname)
	}
	args = append(args, sockPath, cfg.Target)

	cmd := exec.CommandContext(ctx, fuseBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("mount: 9pfuse failed: %w (%s)", err, msg)
		}
		return fmt.Errorf("mount: 9pfuse failed: %w", err)
	}

	if cfg.OnReady != nil {
		cfg.OnReady(Backend9PFuse, cfg.Target)
	}

	<-ctx.Done()
	unmountCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = Unmount(unmountCtx, cfg.Target, true)
	return nil
}

// Unmount detaches a mounted dragon VFS directory or unlinks a BackendUnix socket.
func Unmount(ctx context.Context, target string, lazy bool) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return errors.New("mount: empty unmount target")
	}
	if st, err := os.Lstat(target); err == nil && st.Mode()&os.ModeSocket != 0 {
		return os.Remove(target)
	}
	return unmountOS(ctx, target, lazy)
}

func resolveFuseBin(override string) (string, error) {
	name := strings.TrimSpace(override)
	if name == "" {
		name = "9pfuse"
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("mount: %q not found in $PATH: %w", name, err)
	}
	return p, nil
}

func ensureMountDir(target string) error {
	st, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("mount: stat %s: %w", target, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("mount: %s is not a directory", target)
	}
	return nil
}
