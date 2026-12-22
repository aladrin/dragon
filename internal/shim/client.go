package shim

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// SpawnOptions configures launching a detached dragon shim supervisor process.
type SpawnOptions struct {
	// Executable overrides os.Executable() when launching the dragon binary.
	Executable string
	// Config supplies the workload spec, runtime paths, and RAM-only secrets.
	Config BootstrapConfig
}

// Client communicates with a local dragon shim over <procDir>/<id>/ctl.
type Client struct {
	id       string
	sockPath string
}

// Spawn launches a detached dragon shim session leader, transfers opts.Config
// (including any unsealed secrets) over an anonymous stdin pipe, waits for the
// UNIX control socket to report READY, and returns a connected Client.
func Spawn(ctx context.Context, opts SpawnOptions) (*Client, error) {
	cfg := opts.Config
	defer ZeroBootstrapSecrets(cfg.Secrets)

	if cfg.ProcDir == "" {
		cfg.ProcDir = DefaultProcDir
	}
	if _, err := SocketPath(cfg.ProcDir, cfg.ID); err != nil {
		return nil, err
	}

	exe := opts.Executable
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("shim: resolve executable: %w", err)
		}
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("shim: open %s: %w", os.DevNull, err)
	}
	defer func() { _ = devNull.Close() }()

	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("shim: stdin pipe: %w", err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, fmt.Errorf("shim: ready pipe: %w", err)
	}

	cmd := exec.Command(exe, "shim", "-proc-dir", cfg.ProcDir, "-ready-fd", "3", cfg.ID)
	cmd.Stdin = inR
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return nil, fmt.Errorf("shim: spawn daemon: %w", err)
	}

	_ = inR.Close()
	_ = readyW.Close()

	shimPID := cmd.Process.Pid
	// Reap the child process while the spawning daemon remains alive so purged
	// shims never linger as zombies; across daemon restarts, init (PID 1) adopts it.
	go func() {
		_ = cmd.Wait()
	}()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = inW.Close()
		_ = readyR.Close()
	})
	defer stopCancel()

	encErr := json.NewEncoder(inW).Encode(&cfg)
	closeErr := inW.Close()
	ZeroBootstrapSecrets(cfg.Secrets)
	if encErr != nil || closeErr != nil {
		_ = readyR.Close()
		_ = syscall.Kill(shimPID, syscall.SIGKILL)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if encErr != nil {
			return nil, fmt.Errorf("shim: write bootstrap config: %w", encErr)
		}
		return nil, fmt.Errorf("shim: close bootstrap pipe: %w", closeErr)
	}

	line, readErr := readLineBounded(readyR, maxControlLineBytes)
	_ = readyR.Close()
	if readErr != nil {
		_ = syscall.Kill(shimPID, syscall.SIGKILL)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("shim: handshake failed: %w", readErr)
	}

	if reason, isErr := strings.CutPrefix(line, "ERR "); isErr {
		return nil, fmt.Errorf("shim: %s", strings.TrimSpace(reason))
	}
	sockPath, ok := strings.CutPrefix(line, "READY ")
	if !ok {
		_ = syscall.Kill(shimPID, syscall.SIGKILL)
		return nil, fmt.Errorf("shim: unexpected handshake banner %q", line)
	}

	return Connect(ctx, strings.TrimSpace(sockPath))
}

// Connect dials an existing dragon shim UNIX socket and verifies liveness via PING.
func Connect(ctx context.Context, sockPath string) (*Client, error) {
	c := &Client{sockPath: sockPath}
	id, err := c.Ping(ctx)
	if err != nil {
		return nil, err
	}
	c.id = id
	return c, nil
}

// ConnectProc connects to <procDir>/<id>/ctl.
func ConnectProc(ctx context.Context, procDir, id string) (*Client, error) {
	sockPath, err := SocketPath(procDir, id)
	if err != nil {
		return nil, err
	}
	return Connect(ctx, sockPath)
}

// Discover scans <procDir>/*/ctl in sorted ID order, returning connected Clients
// for all live shims and pruning stale refused UNIX sockets left by hard crashes.
func Discover(ctx context.Context, procDir string) ([]*Client, error) {
	if procDir == "" {
		procDir = DefaultProcDir
	}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("shim: readdir %s: %w", procDir, err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() && ValidateProcID(e.Name()) == nil {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)

	var out []*Client
	for _, id := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sockPath, err := SocketPath(procDir, id)
		if err != nil {
			continue
		}
		if _, stErr := os.Lstat(sockPath); stErr != nil {
			continue
		}

		probeCtx, cancel := context.WithTimeout(ctx, time.Second)
		cli, err := Connect(probeCtx, sockPath)
		cancel()
		if err == nil {
			out = append(out, cli)
			continue
		}
		if isStaleSocketErr(err) {
			_ = os.Remove(sockPath)
			_ = os.Remove(filepath.Dir(sockPath))
		}
	}
	return out, nil
}

func isStaleSocketErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, os.ErrNotExist)
}

// ID returns the supervised process slot identifier.
func (c *Client) ID() string { return c.id }

// SocketPath returns the UNIX control socket path for this shim.
func (c *Client) SocketPath() string { return c.sockPath }

// Ping verifies control socket responsiveness and returns the shim's process ID.
func (c *Client) Ping(ctx context.Context) (string, error) {
	rest, err := c.doLineRPC(ctx, "PING")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(rest)
	if id == "" {
		return "", errors.New("shim: empty PING identity")
	}
	return id, nil
}

// Status queries the live 1-line /proc/<id>/status record.
func (c *Client) Status(ctx context.Context) (Status, error) {
	rest, err := c.doLineRPC(ctx, "STATUS")
	if err != nil {
		return Status{}, err
	}
	return ParseStatusLine(rest)
}

// Spec retrieves the canonical formatted jobfile(5) stanza held by the shim.
func (c *Client) Spec(ctx context.Context) ([]byte, error) {
	return c.doDataRPC(ctx, "SPEC")
}

// NS retrieves the resolved /proc/<id>/ns sandbox manifest.
func (c *Client) NS(ctx context.Context) ([]byte, error) {
	return c.doDataRPC(ctx, "NS")
}

// Snapshot returns a non-blocking copy of buffered bytes in stdout, stderr, or events.
func (c *Client) Snapshot(ctx context.Context, stream string) ([]byte, error) {
	return c.doDataRPC(ctx, "SNAPSHOT "+stream)
}

// Start synchronously starts the supervised workload and waits for its readiness gate.
func (c *Client) Start(ctx context.Context) (Status, error) {
	rest, err := c.doLineRPC(ctx, "START")
	if err != nil {
		return Status{}, err
	}
	return ParseStatusLine(rest)
}

// Stop sends SIGTERM (escalating to SIGKILL after grace) and blocks until exit.
func (c *Client) Stop(ctx context.Context) error {
	_, err := c.doLineRPC(ctx, "STOP")
	return err
}

// Kill immediately terminates the workload process tree with SIGKILL.
func (c *Client) Kill(ctx context.Context) error {
	_, err := c.doLineRPC(ctx, "KILL")
	return err
}

// Signal delivers a named or numbered POSIX signal to the running workload.
func (c *Client) Signal(ctx context.Context, sig string) error {
	_, err := c.doLineRPC(ctx, "SIGNAL "+strings.TrimSpace(sig))
	return err
}

// Wait blocks until the workload reaches a terminal state (exited or failed).
func (c *Client) Wait(ctx context.Context) (WaitStatus, error) {
	rest, err := c.doLineRPC(ctx, "WAIT")
	if err != nil {
		return WaitStatus{}, err
	}
	return ParseWaitLine(rest)
}

// Purge terminates any running child, deletes the control socket and sandbox, and exits the shim.
func (c *Client) Purge(ctx context.Context) error {
	_, err := c.doLineRPC(ctx, "PURGE")
	if isStaleSocketErr(err) {
		_ = os.RemoveAll(filepath.Dir(c.sockPath))
		return nil
	}
	return err
}

// StreamConn dials the shim control socket, negotiates STREAM <name> <mode>
// under ctx, and returns the raw net.Conn positioned at the first stream byte
// without binding the returned connection's lifetime to ctx.
func (c *Client) StreamConn(ctx context.Context, stream string, live bool) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	mode := "replay"
	if live {
		mode = "live"
	}
	stopHandshake := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	if _, err := io.WriteString(conn, fmt.Sprintf("STREAM %s %s\n", stream, mode)); err != nil {
		stopHandshake()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	// Read the header byte-by-byte directly from conn so zero subsequent stream
	// bytes are trapped inside an intermediate bufio.Reader.
	hdr, err := readLineBounded(conn, maxControlLineBytes)
	if !stopHandshake() {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if reason, isErr := strings.CutPrefix(hdr, "ERR "); isErr {
		_ = conn.Close()
		return nil, errors.New(strings.TrimSpace(reason))
	}
	if hdr != "OK" && !strings.HasPrefix(hdr, "OK ") {
		_ = conn.Close()
		return nil, fmt.Errorf("shim: unexpected STREAM header %q", hdr)
	}
	return conn, nil
}

// Stream opens a live or replay reader over stdout, stderr, or events.
// Canceling ctx or calling Close immediately aborts any blocked Read.
func (c *Client) Stream(ctx context.Context, stream string, live bool) (io.ReadCloser, error) {
	conn, err := c.StreamConn(ctx, stream, live)
	if err != nil {
		return nil, err
	}
	sr := &streamConnReader{
		ctx:  ctx,
		conn: conn,
	}
	sr.stopCancel = context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	return sr, nil
}

type streamConnReader struct {
	ctx        context.Context
	conn       net.Conn
	stopCancel func() bool
}

func (r *streamConnReader) Read(p []byte) (int, error) {
	n, err := r.conn.Read(p)
	if err != nil && r.ctx.Err() != nil {
		return n, r.ctx.Err()
	}
	return n, err
}

func (r *streamConnReader) Close() error {
	if r.stopCancel != nil {
		r.stopCancel()
	}
	return r.conn.Close()
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, "unix", c.sockPath)
}

func (c *Client) doLineRPC(ctx context.Context, cmdLine string) (string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	if _, err := io.WriteString(conn, cmdLine+"\n"); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	line, err := readLineBounded(conn, maxControlLineBytes)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if reason, isErr := strings.CutPrefix(line, "ERR "); isErr {
		return "", errors.New(strings.TrimSpace(reason))
	}
	if line == "OK" {
		return "", nil
	}
	if rest, ok := strings.CutPrefix(line, "OK "); ok {
		return rest, nil
	}
	return "", fmt.Errorf("shim: unexpected response %q", line)
}

func (c *Client) doDataRPC(ctx context.Context, cmdLine string) ([]byte, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	if _, err := io.WriteString(conn, cmdLine+"\n"); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	br := bufio.NewReader(conn)
	hdr, err := readLineBounded(br, maxControlLineBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	data, err := readDataFrame(br, hdr)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return data, err
}
