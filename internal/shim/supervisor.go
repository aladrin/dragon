package shim

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/vfs"
)

// Supervisor owns one workload's prepared sandbox, child lifecycle, restart/backoff
// loop, 256 KiB stdout/stderr rings, and /run/dragon/proc/<id>/ctl UNIX listener.
type Supervisor struct {
	id        string
	jobName   string
	spec      *jobfile.Spec
	specCanon string
	nsText    string
	prep      *sandbox.Prepared
	sockPath  string
	procSlot  string
	ln        net.Listener
	stopGrace time.Duration

	stdout *vfs.Ring
	stderr *vfs.Ring
	events *vfs.Ring

	purgeOnce sync.Once
	purgeCh   chan struct{}

	mu          sync.Mutex
	state       State
	stateNotify chan struct{}
	activeLoop  bool
	stopReq     bool
	loopCancel  context.CancelFunc
	loopDone    chan struct{}
	curProc     *sandbox.Process
	pid         int
	startedAt   time.Time
	restarts    int
	exitCode    int
	waitReason  string
}

// NewSupervisor validates cfg, prepares the OS sandbox, and binds <procDir>/<id>/ctl.
func NewSupervisor(ctx context.Context, cfg BootstrapConfig, driver sandbox.Driver) (*Supervisor, error) {
	if err := ValidateProcID(cfg.ID); err != nil {
		return nil, err
	}
	spec, err := jobfile.ParseString(cfg.SpecText)
	if err != nil {
		return nil, err
	}
	sockPath, err := SocketPath(cfg.ProcDir, cfg.ID)
	if err != nil {
		return nil, err
	}

	// Refuse to clobber a live shim already listening on sockPath.
	if probeConn, derr := net.DialTimeout("unix", sockPath, 200*time.Millisecond); derr == nil {
		_ = probeConn.Close()
		return nil, fmt.Errorf("shim: supervisor %s already active on %s", cfg.ID, sockPath)
	}

	if driver == nil {
		driver = sandbox.NewDriver()
	}
	secrets := DecodeSecrets(cfg.Secrets)
	ZeroBootstrapSecrets(cfg.Secrets)

	prep, err := driver.Prepare(ctx, sandbox.PrepareConfig{
		ID:         cfg.ID,
		Spec:       spec,
		Mode:       cfg.Mode,
		StoreDir:   cfg.StoreDir,
		RunDir:     cfg.RunDir,
		CgroupRoot: cfg.CgroupRoot,
		Stager:     cfg.Stager,
		Secrets:    secrets,
	})
	for i := range secrets {
		sandbox.ZeroBytes(secrets[i].Data)
	}
	if err != nil {
		return nil, err
	}

	procSlot := filepath.Dir(sockPath)
	if err := os.MkdirAll(procSlot, 0o700); err != nil {
		_ = prep.Close()
		return nil, fmt.Errorf("shim: mkdir %s: %w", procSlot, err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = prep.Close()
		return nil, fmt.Errorf("shim: listen %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)

	jobName := strings.TrimSpace(cfg.JobName)
	if jobName == "" {
		jobName = spec.Name
	}
	stopGrace := cfg.StopGrace
	if stopGrace <= 0 {
		stopGrace = DefaultStopGrace
	}

	s := &Supervisor{
		id:          cfg.ID,
		jobName:     jobName,
		spec:        spec,
		specCanon:   spec.Format(),
		nsText:      prep.NSManifest(),
		prep:        prep,
		sockPath:    sockPath,
		procSlot:    procSlot,
		ln:          ln,
		stopGrace:   stopGrace,
		stdout:      vfs.NewRing(vfs.DefaultRingSize),
		stderr:      vfs.NewRing(vfs.DefaultRingSize),
		events:      vfs.NewRing(EventsRingSize),
		purgeCh:     make(chan struct{}),
		state:       StateAlloc,
		stateNotify: make(chan struct{}),
		waitReason:  "alloc",
	}
	s.emitEvent("alloc", fmt.Sprintf("job=%s root=%s", s.jobName, s.spec.Root))
	return s, nil
}

// SocketPath returns the bound UNIX control socket path.
func (s *Supervisor) SocketPath() string { return s.sockPath }

// Serve accepts and dispatches control connections until Purge or Close is called
// or ctx is canceled.
func (s *Supervisor) Serve(ctx context.Context) error {
	stopWatch := make(chan struct{})
	defer close(stopWatch)

	go func() {
		select {
		case <-ctx.Done():
			_ = s.ln.Close()
		case <-s.purgeCh:
			_ = s.ln.Close()
		case <-stopWatch:
		}
	}()

	var wg sync.WaitGroup
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.purgeCh:
				wg.Wait()
				return nil
			default:
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close terminates any running child, removes the UNIX socket, and tears down the sandbox.
func (s *Supervisor) Close() error {
	return s.Purge(context.Background())
}

// Status returns a live snapshot of /proc/<id>/status.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	state := s.state
	pid := s.pid
	startedAt := s.startedAt
	restarts := s.restarts
	exitCode := s.exitCode
	s.mu.Unlock()

	var upSec int64
	if (state == StateRunning || state == StateStopping) && pid > 0 && !startedAt.IsZero() {
		upSec = int64(time.Since(startedAt).Seconds())
		if upSec < 0 {
			upSec = 0
		}
	}

	var rssMB uint64
	if pid > 0 {
		rssMB = s.readRSSMB(pid)
	}

	return Status{
		ID:       s.id,
		Job:      s.jobName,
		State:    state,
		PID:      pid,
		UpSec:    upSec,
		Restarts: restarts,
		ExitCode: exitCode,
		RSSMB:    rssMB,
		MaxMemMB: s.spec.MemMax / (1 << 20),
		Root:     s.spec.Root,
	}
}

// Start launches the supervised workload and blocks synchronously until its
// readiness gate succeeds or startup fails.
func (s *Supervisor) Start(ctx context.Context) error {
	select {
	case <-s.purgeCh:
		return errors.New("shim: supervisor purged")
	default:
	}

	s.mu.Lock()
	if s.activeLoop {
		st := s.state
		s.mu.Unlock()
		return fmt.Errorf("shim: process %s already %s", s.id, st)
	}
	loopCtx, loopCancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	readyCh := make(chan error, 1)

	s.activeLoop = true
	s.stopReq = false
	s.loopCancel = loopCancel
	s.loopDone = loopDone
	s.pid = 0
	s.startedAt = time.Time{}
	s.setStateLocked(StateStarting)
	s.mu.Unlock()

	go s.runLoop(loopCtx, loopDone, readyCh)

	select {
	case err := <-readyCh:
		return err
	case <-ctx.Done():
		_ = s.Kill(context.Background())
		return ctx.Err()
	case <-s.purgeCh:
		return errors.New("shim: supervisor purged during startup")
	}
}

// Stop sends SIGTERM to the workload process group, waits up to stopGrace,
// escalates to SIGKILL, and blocks until the supervision loop exits.
func (s *Supervisor) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.activeLoop {
		s.mu.Unlock()
		return nil
	}
	s.stopReq = true
	cancel := s.loopCancel
	done := s.loopDone
	proc := s.curProc
	if proc != nil && (s.state == StateStarting || s.state == StateRunning) {
		s.setStateLocked(StateStopping)
	}
	s.mu.Unlock()

	s.emitEvent("stopping", "signal=SIGTERM")
	if cancel != nil {
		cancel()
	}
	if proc != nil {
		_ = proc.Signal(syscall.SIGTERM)
	}

	graceTimer := time.NewTimer(s.stopGrace)
	defer graceTimer.Stop()

	select {
	case <-done:
		return nil
	case <-graceTimer.C:
		s.mu.Lock()
		cur := s.curProc
		s.mu.Unlock()
		if cur != nil {
			s.emitEvent("kill_escalate", "signal=SIGKILL")
			_ = cur.KillTree()
		}
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Kill immediately terminates the entire workload process tree with SIGKILL.
func (s *Supervisor) Kill(ctx context.Context) error {
	s.mu.Lock()
	if !s.activeLoop {
		s.mu.Unlock()
		return nil
	}
	s.stopReq = true
	cancel := s.loopCancel
	done := s.loopDone
	proc := s.curProc
	if proc != nil && (s.state == StateStarting || s.state == StateRunning) {
		s.setStateLocked(StateStopping)
	}
	s.mu.Unlock()

	s.emitEvent("killing", "signal=SIGKILL")
	if cancel != nil {
		cancel()
	}
	if proc != nil {
		_ = proc.KillTree()
	}

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Signal delivers sig to the running workload process group.
func (s *Supervisor) Signal(sig syscall.Signal) error {
	s.mu.Lock()
	proc := s.curProc
	state := s.state
	s.mu.Unlock()

	if proc == nil || (state != StateRunning && state != StateStarting && state != StateStopping) {
		return fmt.Errorf("shim: process %s is not running (state=%s)", s.id, state)
	}
	return proc.Signal(sig)
}

// Wait blocks until the workload reaches a terminal state (exited or failed).
func (s *Supervisor) Wait(ctx context.Context) (WaitStatus, error) {
	for {
		s.mu.Lock()
		st := s.state
		active := s.activeLoop
		code := s.exitCode
		reason := s.waitReason
		ch := s.stateNotify
		s.mu.Unlock()

		if st.IsTerminal() && !active {
			return WaitStatus{
				ID:       s.id,
				ExitCode: code,
				Reason:   reason,
			}, nil
		}

		select {
		case <-ch:
		case <-s.purgeCh:
			return WaitStatus{}, errors.New("shim: supervisor purged")
		case <-ctx.Done():
			return WaitStatus{}, ctx.Err()
		}
	}
}

// Purge kills any active child, deletes <procDir>/<id>, releases the sandbox,
// and shuts down the shim listener.
func (s *Supervisor) Purge(ctx context.Context) error {
	var purgeErr error
	s.purgeOnce.Do(func() {
		_ = s.Kill(ctx)
		_ = os.Remove(s.sockPath)
		_ = os.RemoveAll(s.procSlot)
		_ = s.events.Close()
		purgeErr = s.prep.Close()
		close(s.purgeCh)
		_ = s.ln.Close()

		s.mu.Lock()
		s.broadcastLocked()
		s.mu.Unlock()
	})
	return purgeErr
}

func (s *Supervisor) runLoop(loopCtx context.Context, loopDone chan struct{}, readyCh chan<- error) {
	defer close(loopDone)
	initialAttempt := true

	finishInitial := func(err error) {
		if initialAttempt {
			initialAttempt = false
			readyCh <- err
		}
	}

	for {
		s.mu.Lock()
		stopping := s.stopReq
		if !stopping {
			s.setStateLocked(StateStarting)
		}
		s.mu.Unlock()

		if stopping {
			s.finishLoop(0, "stopped", StateExited)
			finishInitial(errors.New("shim: stopped before launch"))
			return
		}

		proc, err := s.prep.Start(loopCtx, sandbox.StartConfig{
			Stdout: s.stdout,
			Stderr: s.stderr,
		})
		if err != nil {
			s.emitEvent("spawn_failed", sanitizeReason(err.Error()))
			if initialAttempt {
				s.finishLoop(126, "spawn_failed", StateFailed)
				finishInitial(fmt.Errorf("%s: %w", s.id, err))
				return
			}
			if !s.sleepBackoff(loopCtx) {
				s.finishLoop(126, "stopped", StateExited)
				return
			}
			s.incRestarts()
			continue
		}

		now := time.Now().UTC()
		s.mu.Lock()
		s.curProc = proc
		s.pid = proc.PID()
		s.startedAt = now
		if s.stopReq {
			s.setStateLocked(StateStopping)
		}
		shouldKill := s.stopReq
		s.mu.Unlock()

		s.emitEvent("spawned", fmt.Sprintf("pid=%d", proc.PID()))
		if shouldKill {
			_ = proc.KillTree()
		}

		if err := s.checkReadiness(loopCtx, proc); err != nil {
			_ = proc.KillTree()
			res, _ := proc.Wait(context.Background())

			s.mu.Lock()
			s.curProc = nil
			s.pid = 0
			wasStop := s.stopReq
			s.mu.Unlock()

			failMsg := s.formatStartupFailure(res, err)
			s.emitEvent("ready_failed", sanitizeReason(failMsg))

			if initialAttempt {
				code := res.ExitCode
				if code == 0 {
					code = 1
				}
				reason := res.Reason
				if reason == "" || reason == "exited" {
					reason = "ready_failed"
				}
				s.finishLoop(code, reason, StateFailed)
				finishInitial(errors.New(failMsg))
				return
			}
			if wasStop || !s.shouldRestart(res, true) {
				termState := StateFailed
				if wasStop {
					termState = StateExited
				}
				s.finishLoop(res.ExitCode, res.Reason, termState)
				return
			}
			if !s.sleepBackoff(loopCtx) {
				s.finishLoop(res.ExitCode, "stopped", StateExited)
				return
			}
			s.incRestarts()
			continue
		}

		s.mu.Lock()
		if !s.stopReq {
			s.setStateLocked(StateRunning)
		}
		s.mu.Unlock()

		s.emitEvent("running", fmt.Sprintf("pid=%d", proc.PID()))
		finishInitial(nil)

		res, _ := proc.Wait(context.Background())

		s.mu.Lock()
		s.curProc = nil
		s.pid = 0
		wasStop := s.stopReq
		s.mu.Unlock()

		s.emitEvent("exit", fmt.Sprintf("code=%d reason=%s", res.ExitCode, res.Reason))

		if wasStop || !s.shouldRestart(res, false) {
			termState := StateExited
			if !wasStop && (res.ExitCode != 0 || res.Signal != 0) {
				termState = StateFailed
			}
			reason := res.Reason
			if wasStop && res.Signal != 0 {
				reason = "stopped"
			}
			s.finishLoop(res.ExitCode, reason, termState)
			return
		}

		s.emitEvent("backoff", fmt.Sprintf("delay=%s", s.spec.Backoff))
		if !s.sleepBackoff(loopCtx) {
			s.finishLoop(res.ExitCode, "stopped", StateExited)
			return
		}
		s.incRestarts()
	}
}

func (s *Supervisor) checkReadiness(ctx context.Context, proc *sandbox.Process) error {
	probe := s.spec.Ready
	if !probe.IsSet() {
		return nil
	}

	switch probe.Kind {
	case jobfile.ReadyDelay:
		timer := time.NewTimer(probe.Timeout)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-proc.Done():
			return errors.New("exited before ready delay elapsed")
		case <-ctx.Done():
			return ctx.Err()
		}

	case jobfile.ReadyUnix, jobfile.ReadyTCP:
		to := probe.Timeout
		if to <= 0 {
			to = jobfile.DefaultReadyTimeout
		}
		deadline := time.Now().Add(to)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()

		for {
			if s.probeEndpointOnce(probe) {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("readiness timeout (%s) waiting for %s:%s", to, probe.Kind, probe.Target)
			}
			select {
			case <-proc.Done():
				return errors.New("exited before readiness check passed")
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}

	default:
		return fmt.Errorf("unsupported readiness kind %q", probe.Kind)
	}
}

func (s *Supervisor) probeEndpointOnce(probe jobfile.ReadyProbe) bool {
	const dialTimeout = 100 * time.Millisecond
	if probe.Kind == jobfile.ReadyTCP {
		c, err := net.DialTimeout("tcp", probe.Target, dialTimeout)
		if err == nil {
			_ = c.Close()
			return true
		}
		return false
	}

	if hostPath, err := s.prep.ResolveSandboxPath(probe.Target); err == nil {
		if c, derr := net.DialTimeout("unix", hostPath, dialTimeout); derr == nil {
			_ = c.Close()
			return true
		}
	}
	if s.prep.Mode() == sandbox.ModeHost {
		if c, derr := net.DialTimeout("unix", probe.Target, dialTimeout); derr == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

func (s *Supervisor) formatStartupFailure(res sandbox.WaitResult, probeErr error) string {
	lastLine := lastNonEmptyLine(s.stderr.Snapshot())
	select {
	case <-s.purgeCh:
		return fmt.Sprintf("%s: purged", s.id)
	default:
	}
	if res.Reason != "" && (res.ExitCode != 0 || res.Signal != 0 || strings.Contains(probeErr.Error(), "exited before")) {
		if lastLine != "" {
			return fmt.Sprintf("%s: exited %d: %s", s.id, res.ExitCode, lastLine)
		}
		return fmt.Sprintf("%s: exited %d (%s)", s.id, res.ExitCode, res.Reason)
	}
	if lastLine != "" {
		return fmt.Sprintf("%s: %v: %s", s.id, probeErr, lastLine)
	}
	return fmt.Sprintf("%s: %v", s.id, probeErr)
}

func (s *Supervisor) shouldRestart(res sandbox.WaitResult, failedReady bool) bool {
	switch s.spec.Restart {
	case jobfile.RestartAlways:
		return true
	case jobfile.RestartOnFailure:
		return failedReady || res.ExitCode != 0 || res.Signal != 0
	default:
		return false
	}
}

func (s *Supervisor) sleepBackoff(ctx context.Context) bool {
	d := s.spec.Backoff
	if d <= 0 {
		select {
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	case <-s.purgeCh:
		return false
	}
}

func (s *Supervisor) incRestarts() {
	s.mu.Lock()
	s.restarts++
	n := s.restarts
	s.broadcastLocked()
	s.mu.Unlock()
	s.emitEvent("restart", fmt.Sprintf("count=%d", n))
}

func (s *Supervisor) finishLoop(exitCode int, reason string, finalState State) {
	if reason == "" {
		reason = "exited"
	}
	s.mu.Lock()
	s.curProc = nil
	s.pid = 0
	s.exitCode = exitCode
	s.waitReason = reason
	s.activeLoop = false
	s.setStateLocked(finalState)
	s.mu.Unlock()

	s.emitEvent(string(finalState), fmt.Sprintf("exit=%d reason=%s", exitCode, reason))
}

func (s *Supervisor) setStateLocked(next State) {
	s.state = next
	s.broadcastLocked()
}

func (s *Supervisor) broadcastLocked() {
	ch := s.stateNotify
	s.stateNotify = make(chan struct{})
	close(ch)
}

func (s *Supervisor) terminalWatch() (bool, <-chan struct{}) {
	s.mu.Lock()
	term := s.state.IsTerminal() && !s.activeLoop
	ch := s.stateNotify
	s.mu.Unlock()
	return term, ch
}

func (s *Supervisor) emitEvent(kind, detail string) {
	ts := time.Now().UTC().Unix()
	if detail == "" {
		_ = s.events.WriteLine(fmt.Sprintf("ts=%d id=%s event=%s", ts, s.id, kind))
		return
	}
	_ = s.events.WriteLine(fmt.Sprintf("ts=%d id=%s event=%s %s", ts, s.id, kind, detail))
}

func (s *Supervisor) readRSSMB(pid int) uint64 {
	if cur, err := s.prep.MemoryCurrentBytes(); err == nil && cur > 0 {
		return cur / (1 << 20)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	rssBytes := pages * uint64(os.Getpagesize())
	return rssBytes / (1 << 20)
}

func (s *Supervisor) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	br := bufio.NewReaderSize(conn, 4096)
	line, err := readLineBounded(br, maxControlLineBytes)
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		_ = writeErrLine(conn, "empty command")
		return
	}

	peerClosed := func() <-chan struct{} {
		ch := make(chan struct{})
		go func() {
			defer close(ch)
			var one [1]byte
			_, _ = br.Read(one[:])
		}()
		return ch
	}

	cmd := strings.ToUpper(fields[0])
	switch cmd {
	case "PING":
		_ = writeOKLine(conn, s.id)

	case "STATUS":
		_ = writeOKLine(conn, s.Status().FormatLine())

	case "SPEC":
		_ = writeDataFrame(conn, []byte(s.specCanon))

	case "NS":
		_ = writeDataFrame(conn, []byte(s.nsText))

	case "SNAPSHOT":
		if len(fields) != 2 {
			_ = writeErrLine(conn, "usage: SNAPSHOT <stdout|stderr|events>")
			return
		}
		ring, _, ok := s.lookupStream(fields[1])
		if !ok {
			_ = writeErrLine(conn, "unknown stream "+fields[1])
			return
		}
		_ = writeDataFrame(conn, ring.Snapshot())

	case "START":
		ctx, cancel := contextWithPeerClose(peerClosed())
		err := s.Start(ctx)
		cancel()
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, s.Status().FormatLine())

	case "STOP":
		ctx, cancel := contextWithPeerClose(peerClosed())
		err := s.Stop(ctx)
		cancel()
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, "")

	case "KILL":
		ctx, cancel := contextWithPeerClose(peerClosed())
		err := s.Kill(ctx)
		cancel()
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, "")

	case "SIGNAL":
		if len(fields) != 2 {
			_ = writeErrLine(conn, "usage: SIGNAL <sig>")
			return
		}
		sig, err := ParseSignal(fields[1])
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		if err := s.Signal(sig); err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, "")

	case "WAIT":
		ctx, cancel := contextWithPeerClose(peerClosed())
		ws, err := s.Wait(ctx)
		cancel()
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, ws.FormatLine())

	case "STREAM":
		if len(fields) < 2 || len(fields) > 3 {
			_ = writeErrLine(conn, "usage: STREAM <stdout|stderr|events> [replay|live]")
			return
		}
		ring, endOnTerminal, ok := s.lookupStream(fields[1])
		if !ok {
			_ = writeErrLine(conn, "unknown stream "+fields[1])
			return
		}
		live := len(fields) == 3 && strings.EqualFold(fields[2], "live")
		if err := writeOKLine(conn, ""); err != nil {
			return
		}
		s.streamRing(conn, ring, live, endOnTerminal, peerClosed())

	case "PURGE":
		err := s.Purge(context.Background())
		if err != nil {
			_ = writeErrLine(conn, err.Error())
			return
		}
		_ = writeOKLine(conn, "")

	default:
		_ = writeErrLine(conn, "unknown command "+fields[0])
	}
}

func (s *Supervisor) lookupStream(name string) (ring *vfs.Ring, endOnTerminal bool, ok bool) {
	switch strings.ToLower(name) {
	case StreamStdout:
		return s.stdout, true, true
	case StreamStderr:
		return s.stderr, true, true
	case StreamEvents:
		return s.events, false, true
	default:
		return nil, false, false
	}
}

func (s *Supervisor) streamRing(conn net.Conn, ring *vfs.Ring, live, endOnTerminal bool, peerDone <-chan struct{}) {
	cursor := ring.Oldest()
	if live {
		cursor = ring.Head()
	}
	buf := make([]byte, 32<<10)

	for {
		n, next, ringCh, ringClosed := ring.ReadFrom(cursor, buf)
		if n > 0 {
			cursor = next
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
			continue
		}
		cursor = next

		term, stateCh := s.terminalWatch()
		if ringClosed || (endOnTerminal && term) {
			n2, next2, _, _ := ring.ReadFrom(cursor, buf)
			if n2 > 0 {
				cursor = next2
				if _, err := conn.Write(buf[:n2]); err != nil {
					return
				}
				continue
			}
			return
		}

		select {
		case <-ringCh:
		case <-stateCh:
		case <-peerDone:
			return
		case <-s.purgeCh:
			return
		}
	}
}

func contextWithPeerClose(peerDone <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-peerDone:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func lastNonEmptyLine(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	lines := bytes.Split(trimmed, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(string(lines[i]))
		if ln != "" {
			return ln
		}
	}
	return ""
}
