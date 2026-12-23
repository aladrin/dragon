package node

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/vfs"
)

var noDeadline time.Time

type procSlot struct {
	node    *Node
	id      string
	dir     *vfs.Dir
	specQid uint64

	startMu sync.Mutex

	mu            sync.Mutex
	notifyCh      chan struct{}
	purged        bool
	fetching      bool
	jobName       string
	spec          *jobfile.Spec
	specRaw       []byte
	specVers      uint32
	stagedSecrets map[string][]byte
	shimCli       *shim.Client
	stopWatch     context.CancelFunc
}

func newProcSlot(node *Node, id string) *procSlot {
	s := &procSlot{
		node:          node,
		id:            id,
		specQid:       nextProcQid(),
		notifyCh:      make(chan struct{}),
		stagedSecrets: make(map[string][]byte),
	}
	s.dir = vfs.NewDir(id,
		vfs.NewLineCtlFile("ctl", s.handleCtl),
		vfs.NewSnapshotString("status", s.renderStatus),
		&procSpecEntry{slot: s},
		vfs.NewSnapshotFile("ns", s.renderNS),
		vfs.NewOpenFile("stdout", 0o444, s.openStream(shim.StreamStdout)),
		vfs.NewOpenFile("stderr", 0o444, s.openStream(shim.StreamStderr)),
		vfs.NewOpenFile("wait", 0o444, s.openWait),
	)
	return s
}

var (
	procQidMu  sync.Mutex
	procQidSeq uint64
)

func nextProcQid() uint64 {
	procQidMu.Lock()
	procQidSeq++
	v := uint64(1)<<48 | procQidSeq
	procQidMu.Unlock()
	return v
}

func (n *Node) newCloneEntry() vfs.Entry {
	return vfs.NewOpenFile("clone", 0o666, func(_ context.Context, _ uint8) (p9.Handle, error) {
		slot := n.allocateSlot()
		return &cloneHandle{
			slot:      slot,
			idBytes:   []byte(slot.id + "\n"),
			truncNext: true,
		}, nil
	})
}

func (n *Node) allocateSlot() *procSlot {
	n.mu.Lock()
	for {
		n.nextID++
		cand := strconv.FormatUint(n.nextID, 10)
		if _, exists := n.procs[cand]; !exists {
			slot := newProcSlot(n, cand)
			n.procs[cand] = slot
			n.mu.Unlock()

			_ = n.procDir.Add(slot.dir)
			n.emitEvent("proc_alloc", "id="+cand)
			return slot
		}
	}
}

func (n *Node) adoptClient(ctx context.Context, cli *shim.Client) error {
	specBytes, err := cli.Spec(ctx)
	if err != nil {
		return err
	}
	spec, err := jobfile.Parse(specBytes)
	if err != nil {
		return err
	}
	st, err := cli.Status(ctx)
	if err != nil {
		return err
	}

	slot := newProcSlot(n, cli.ID())
	slot.jobName = st.Job
	slot.spec = spec
	slot.specRaw = []byte(spec.Format())
	slot.shimCli = cli

	n.mu.Lock()
	if _, exists := n.procs[slot.id]; exists {
		n.mu.Unlock()
		return fmt.Errorf("node: duplicate proc slot %s", slot.id)
	}
	if num, perr := strconv.ParseUint(slot.id, 10, 64); perr == nil && num > n.nextID {
		n.nextID = num
	}
	n.procs[slot.id] = slot
	n.mu.Unlock()

	if st.State == shim.StateRunning || st.State == shim.State("starting") {
		_ = n.bindSlotConsumers(slot.id, spec)
	}
	if st.State == shim.StateRunning && st.PID > 0 {
		_ = n.publishSlotServices(slot, st.PID)
	}
	slot.stopWatch = n.watchShimEvents(slot, cli)

	_ = n.procDir.Add(slot.dir)
	n.emitEvent("proc_adopt", fmt.Sprintf("id=%s job=%s state=%s pid=%d", slot.id, st.Job, st.State, st.PID))
	return nil
}

func (s *procSlot) broadcastLocked() {
	ch := s.notifyCh
	s.notifyCh = make(chan struct{})
	close(ch)
}

func (s *procSlot) zeroSecrets() {
	s.mu.Lock()
	s.zeroSecretsLocked()
	s.mu.Unlock()
}

func (s *procSlot) zeroSecretsLocked() {
	for k, v := range s.stagedSecrets {
		sandbox.ZeroBytes(v)
		delete(s.stagedSecrets, k)
	}
}

func (s *procSlot) client() *shim.Client {
	s.mu.Lock()
	cli := s.shimCli
	s.mu.Unlock()
	return cli
}

func (s *procSlot) waitClient(ctx context.Context) (*shim.Client, error) {
	for {
		s.mu.Lock()
		if s.purged {
			s.mu.Unlock()
			return nil, p9.ErrNotFound
		}
		cli := s.shimCli
		ch := s.notifyCh
		s.mu.Unlock()

		if cli != nil {
			return cli, nil
		}
		select {
		case <-ch:
		case <-s.node.bgCtx.Done():
			return nil, errors.New("node: node shutting down")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *procSlot) setSpecBytes(next []byte) error {
	parsed, err := jobfile.Parse(next)
	if err != nil {
		return err
	}
	if !parsed.MatchesPlatform(runtime.GOOS, runtime.GOARCH) {
		return fmt.Errorf("node: job %q platform constraints (os=%v arch=%v) do not match %s/%s",
			parsed.Name, parsed.OS, parsed.Arch, runtime.GOOS, runtime.GOARCH)
	}

	canon := []byte(parsed.Format())

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.purged {
		return p9.ErrNotFound
	}
	if s.shimCli != nil || s.fetching {
		return fmt.Errorf("node: cannot modify spec of active slot %s (allocate /proc/clone)", s.id)
	}
	s.spec = parsed
	s.specRaw = canon
	if s.jobName == "" {
		s.jobName = parsed.Name
	}
	s.specVers++
	s.zeroSecretsLocked()
	s.broadcastLocked()
	return nil
}

func (s *procSlot) handleCtl(ctx context.Context, line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return errors.New("empty proc ctl command")
	}

	switch fields[0] {
	case "start":
		if len(fields) != 1 {
			return errors.New("usage: start")
		}
		return s.start(ctx)

	case "stop":
		if len(fields) != 1 {
			return errors.New("usage: stop")
		}
		s.node.svc.UnpublishProc(s.id)
		cli := s.client()
		var err error
		if cli != nil {
			err = cli.Stop(ctx)
		}
		s.node.svc.UnbindConsumers(s.id)
		return err

	case "kill":
		if len(fields) != 1 {
			return errors.New("usage: kill")
		}
		s.node.svc.UnpublishProc(s.id)
		cli := s.client()
		var err error
		if cli != nil {
			err = cli.Kill(ctx)
		}
		s.node.svc.UnbindConsumers(s.id)
		return err

	case "signal":
		if len(fields) != 2 {
			return errors.New("usage: signal <SIG>")
		}
		if _, err := shim.ParseSignal(fields[1]); err != nil {
			return err
		}
		cli := s.client()
		if cli == nil {
			return fmt.Errorf("node: process %s is not running (state=alloc)", s.id)
		}
		return cli.Signal(ctx, fields[1])

	case "purge":
		if len(fields) != 1 {
			return errors.New("usage: purge")
		}
		return s.purge(ctx)

	case "job":
		if len(fields) != 2 {
			return errors.New("usage: job <name>")
		}
		if err := shim.ValidateProcID(fields[1]); err != nil {
			return fmt.Errorf("node: invalid job name %q: %w", fields[1], err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.purged {
			return p9.ErrNotFound
		}
		if s.shimCli != nil || s.fetching {
			return fmt.Errorf("node: cannot rename active slot %s", s.id)
		}
		s.jobName = fields[1]
		return nil

	case "secret":
		if len(fields) != 3 {
			return errors.New("usage: secret <fd:N|mem:/path> <base64>")
		}
		return s.stageSecret(fields[1], fields[2])

	default:
		return fmt.Errorf("node: unknown proc ctl command %q", fields[0])
	}
}

func (s *procSlot) stageSecret(target, b64 string) error {
	var raw []byte
	if b64 != "-" {
		var err error
		raw, err = base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("node: decode secret payload for %s: %w", target, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.purged {
		sandbox.ZeroBytes(raw)
		return p9.ErrNotFound
	}
	if s.shimCli != nil || s.fetching {
		sandbox.ZeroBytes(raw)
		return fmt.Errorf("node: cannot stage secrets on active slot %s", s.id)
	}
	if s.spec == nil {
		sandbox.ZeroBytes(raw)
		return errors.New("node: write spec before staging secrets")
	}

	matched := false
	for _, sm := range s.spec.Secrets {
		if secretTargetKey(sm) == target {
			matched = true
			break
		}
	}
	if !matched {
		sandbox.ZeroBytes(raw)
		return fmt.Errorf("node: secret target %q not declared in spec", target)
	}

	if prev, exists := s.stagedSecrets[target]; exists {
		sandbox.ZeroBytes(prev)
	}
	s.stagedSecrets[target] = raw
	return nil
}

func secretTargetKey(sm jobfile.SecretMount) string {
	if sm.Kind == jobfile.SecretFD {
		return fmt.Sprintf("fd:%d", sm.FD)
	}
	return "mem:" + sm.Path
}

func (s *procSlot) start(ctx context.Context) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()

	s.mu.Lock()
	if s.purged {
		s.mu.Unlock()
		return p9.ErrNotFound
	}
	if s.spec == nil {
		s.mu.Unlock()
		return fmt.Errorf("node: proc %s has no jobfile spec", s.id)
	}
	cli := s.shimCli
	spec := s.spec
	specText := string(s.specRaw)
	jobName := s.jobName
	if jobName == "" {
		jobName = spec.Name
	}

	var payloads []sandbox.SecretPayload
	if cli == nil && len(spec.Secrets) > 0 {
		payloads = make([]sandbox.SecretPayload, 0, len(spec.Secrets))
		for _, sm := range spec.Secrets {
			tkey := secretTargetKey(sm)
			data, ok := s.stagedSecrets[tkey]
			if !ok {
				s.mu.Unlock()
				for i := range payloads {
					sandbox.ZeroBytes(payloads[i].Data)
				}
				return fmt.Errorf("node: missing unsealed secret for %s", tkey)
			}
			cp := make([]byte, len(data))
			copy(cp, data)
			payloads = append(payloads, sandbox.SecretPayload{Mount: sm, Data: cp})
		}
	}
	s.mu.Unlock()

	if cli == nil {
		if err := s.node.ensureStoreRoot(ctx, s, spec); err != nil {
			for i := range payloads {
				sandbox.ZeroBytes(payloads[i].Data)
			}
			return err
		}

		encodedSecrets := shim.EncodeSecrets(payloads)
		for i := range payloads {
			sandbox.ZeroBytes(payloads[i].Data)
		}

		spawned, err := shim.Spawn(ctx, shim.SpawnOptions{
			Executable: s.node.cfg.Executable,
			Config: shim.BootstrapConfig{
				ID:         s.id,
				JobName:    jobName,
				SpecText:   specText,
				Mode:       s.node.cfg.SandboxMode,
				ProcDir:    s.node.cfg.ProcDir,
				StoreDir:   s.node.cfg.StoreDir,
				RunDir:     s.node.cfg.RunDir,
				CgroupRoot: s.node.cfg.CgroupRoot,
				Stager:     s.node.cfg.Stager,
				StopGrace:  s.node.cfg.StopGrace,
				Secrets:    encodedSecrets,
			},
		})
		shim.ZeroBootstrapSecrets(encodedSecrets)
		if err != nil {
			return err
		}

		s.mu.Lock()
		if s.purged {
			s.mu.Unlock()
			_ = spawned.Purge(context.Background())
			return p9.ErrNotFound
		}
		s.zeroSecretsLocked()
		s.shimCli = spawned
		s.stopWatch = s.node.watchShimEvents(s, spawned)
		s.broadcastLocked()
		cli = spawned
		s.mu.Unlock()
	}

	// Bind /svc consumer sockets inside the prepared sandbox root prior to
	// launching the child process and running its readiness check.
	if err := s.node.bindSlotConsumers(s.id, spec); err != nil {
		return err
	}

	st, err := cli.Start(ctx)
	if err != nil {
		s.node.svc.UnpublishProc(s.id)
		s.node.svc.UnbindConsumers(s.id)
		return err
	}
	if st.State == shim.StateRunning && st.PID > 0 {
		if pubErr := s.node.publishSlotServices(s, st.PID); pubErr != nil {
			_ = cli.Stop(context.Background())
			s.node.svc.UnpublishProc(s.id)
			s.node.svc.UnbindConsumers(s.id)
			return pubErr
		}
	}
	return nil
}

func (s *procSlot) purge(ctx context.Context) error {
	s.mu.Lock()
	if s.purged {
		s.mu.Unlock()
		return nil
	}
	s.purged = true
	cli := s.shimCli
	stopWatch := s.stopWatch
	s.stopWatch = nil
	s.zeroSecretsLocked()
	s.broadcastLocked()
	s.mu.Unlock()

	if stopWatch != nil {
		stopWatch()
	}
	s.node.svc.UnpublishProc(s.id)
	s.node.svc.UnbindConsumers(s.id)

	s.node.mu.Lock()
	delete(s.node.procs, s.id)
	s.node.mu.Unlock()

	s.node.procDir.Remove(s.id)

	var err error
	if cli != nil {
		err = cli.Purge(ctx)
	}
	s.node.emitEvent("proc_purge", "id="+s.id)
	return err
}

func (s *procSlot) renderStatus(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.purged {
		s.mu.Unlock()
		return "", p9.ErrNotFound
	}
	cli := s.shimCli
	fetching := s.fetching
	job := s.jobName
	spec := s.spec
	s.mu.Unlock()

	if cli != nil {
		st, err := cli.Status(ctx)
		if err != nil {
			return "", err
		}
		return st.FormatLine() + "\n", nil
	}

	if job == "" {
		job = "unconfigured"
	}
	root := "/"
	var maxMemMB uint64
	if spec != nil {
		root = spec.Root
		maxMemMB = spec.MemMax / (1 << 20)
	}
	state := shim.StateAlloc
	if fetching {
		state = shim.State("fetching")
	}
	st := shim.Status{
		ID:       s.id,
		Job:      job,
		State:    state,
		Root:     root,
		MaxMemMB: maxMemMB,
	}
	return st.FormatLine() + "\n", nil
}

func (s *procSlot) renderNS(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	if s.purged {
		s.mu.Unlock()
		return nil, p9.ErrNotFound
	}
	cli := s.shimCli
	fetching := s.fetching
	job := s.jobName
	spec := s.spec
	s.mu.Unlock()

	if cli != nil {
		return cli.NS(ctx)
	}
	stateStr := "alloc"
	if fetching {
		stateStr = "fetching"
	}
	if spec == nil {
		return []byte(fmt.Sprintf("id=%s\nstate=%s\n", s.id, stateStr)), nil
	}
	if job == "" {
		job = spec.Name
	}

	var b strings.Builder
	kv := func(k, v string) {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	kv("id", s.id)
	kv("job", job)
	kv("state", stateStr)
	kv("mode", string(s.node.cfg.SandboxMode))
	kv("stager", s.node.cfg.Stager)
	kv("root", spec.Root)
	kv("workdir", spec.Workdir)
	if spec.HostNet {
		kv("net", "host")
	} else {
		kv("net", "isolated")
	}
	for _, bm := range spec.BindRO {
		kv("mount", "ro:"+bm.Source+":"+bm.Target)
	}
	for _, bm := range spec.BindRW {
		kv("mount", "rw:"+bm.Source+":"+bm.Target)
	}
	for _, dev := range spec.Devices {
		kv("dev", dev)
	}
	for _, pub := range spec.Publish {
		kv("svc_publish", pub.String())
	}
	for _, con := range spec.Consume {
		kv("svc_consume", con.String())
	}
	for _, sec := range spec.Secrets {
		kv("secret", secretTargetKey(sec))
	}
	return []byte(b.String()), nil
}

func (s *procSlot) openStream(streamName string) vfs.OpenFunc {
	return func(_ context.Context, _ uint8) (p9.Handle, error) {
		s.mu.Lock()
		purged := s.purged
		s.mu.Unlock()
		if purged {
			return nil, p9.ErrNotFound
		}
		return &procStreamHandle{
			slot:   s,
			stream: streamName,
		}, nil
	}
}

func (s *procSlot) openWait(_ context.Context, _ uint8) (p9.Handle, error) {
	s.mu.Lock()
	purged := s.purged
	s.mu.Unlock()
	if purged {
		return nil, p9.ErrNotFound
	}
	return &procWaitHandle{slot: s}, nil
}

type cloneHandle struct {
	slot      *procSlot
	idBytes   []byte
	mu        sync.Mutex
	buf       []byte
	truncNext bool
}

func (h *cloneHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	if offset >= int64(len(h.idBytes)) {
		return 0, io.EOF
	}
	return copy(p, h.idBytes[offset:]), nil
}

func (h *cloneHandle) WriteAt(_ context.Context, p []byte, offset int64) (int, error) {
	return writeSpecBuffer(&h.mu, &h.buf, &h.truncNext, h.slot, p, offset)
}

func (*cloneHandle) Close() error { return nil }

type procSpecEntry struct {
	slot *procSlot
}

func (*procSpecEntry) Name() string { return "spec" }

func (e *procSpecEntry) Stat(_ context.Context) (p9.Dir, error) {
	e.slot.mu.Lock()
	purged := e.slot.purged
	vers := e.slot.specVers
	length := uint64(len(e.slot.specRaw))
	e.slot.mu.Unlock()
	if purged {
		return p9.Dir{}, p9.ErrNotFound
	}
	return p9.Dir{
		Qid:    p9.Qid{Type: p9.QTFILE, Vers: vers, Path: e.slot.specQid},
		Mode:   0o666,
		Length: length,
		Name:   "spec",
		UID:    vfs.DefaultOwner,
		GID:    vfs.DefaultOwner,
		MUID:   vfs.DefaultOwner,
	}, nil
}

func (*procSpecEntry) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

func (e *procSpecEntry) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if mode&p9.ORCLOSE != 0 || mode&3 == p9.OEXEC {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
	e.slot.mu.Lock()
	if e.slot.purged {
		e.slot.mu.Unlock()
		return nil, p9.Qid{}, 0, p9.ErrNotFound
	}
	initBuf := append([]byte(nil), e.slot.specRaw...)
	qid := p9.Qid{Type: p9.QTFILE, Vers: e.slot.specVers, Path: e.slot.specQid}
	e.slot.mu.Unlock()

	return &procSpecHandle{
		slot:      e.slot,
		buf:       initBuf,
		truncNext: mode&p9.OTRUNC != 0,
	}, qid, 0, nil
}

type procSpecHandle struct {
	slot      *procSlot
	mu        sync.Mutex
	buf       []byte
	truncNext bool
}

func (h *procSpecHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	h.slot.mu.Lock()
	if h.slot.purged {
		h.slot.mu.Unlock()
		return 0, p9.ErrNotFound
	}
	data := h.slot.specRaw
	h.slot.mu.Unlock()

	if offset >= int64(len(data)) {
		return 0, io.EOF
	}
	return copy(p, data[offset:]), nil
}

func (h *procSpecHandle) WriteAt(_ context.Context, p []byte, offset int64) (int, error) {
	return writeSpecBuffer(&h.mu, &h.buf, &h.truncNext, h.slot, p, offset)
}

func (*procSpecHandle) Close() error { return nil }

func writeSpecBuffer(mu *sync.Mutex, buf *[]byte, truncNext *bool, slot *procSlot, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	end := offset + int64(len(p))
	if end > vfs.MaxBufferSize {
		return 0, fmt.Errorf("node: spec exceeds %d byte ceiling", vfs.MaxBufferSize)
	}

	mu.Lock()
	defer mu.Unlock()

	base := *buf
	if *truncNext || offset == 0 {
		base = nil
	}
	nextLen := len(base)
	if int(end) > nextLen {
		nextLen = int(end)
	}
	next := make([]byte, nextLen)
	copy(next, base)
	copy(next[offset:], p)

	if err := slot.setSpecBytes(next); err != nil {
		return 0, err
	}
	*buf = next
	*truncNext = false
	return len(p), nil
}

type procStreamHandle struct {
	slot   *procSlot
	stream string

	mu     sync.Mutex
	closed bool
	conn   net.Conn
}

func (h *procStreamHandle) ReadAt(ctx context.Context, p []byte, _ int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cli, err := h.slot.waitClient(ctx)
	if err != nil {
		return 0, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return 0, io.EOF
	}
	if h.conn == nil {
		conn, derr := cli.StreamConn(ctx, h.stream, false)
		if derr != nil {
			return 0, derr
		}
		h.conn = conn
	}

	_ = h.conn.SetReadDeadline(noDeadline)
	stopAbort := context.AfterFunc(ctx, func() {
		_ = h.conn.SetReadDeadline(time.Now())
	})
	n, rerr := h.conn.Read(p)
	if !stopAbort() {
		_ = h.conn.SetReadDeadline(noDeadline)
		if ctx.Err() != nil && n == 0 {
			return 0, ctx.Err()
		}
	}
	if rerr != nil && errors.Is(rerr, os.ErrDeadlineExceeded) && ctx.Err() != nil {
		return n, ctx.Err()
	}
	return n, rerr
}

func (*procStreamHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (h *procStreamHandle) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	conn := h.conn
	h.conn = nil
	h.mu.Unlock()

	if conn != nil {
		return conn.Close()
	}
	return nil
}

type procWaitHandle struct {
	slot *procSlot
	mu   sync.Mutex
	line []byte
}

func (h *procWaitHandle) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.line == nil {
		cli, err := h.slot.waitClient(ctx)
		if err != nil {
			return 0, err
		}
		ws, err := cli.Wait(ctx)
		if err != nil {
			return 0, err
		}
		h.line = []byte(ws.FormatLine() + "\n")
	}

	if offset >= int64(len(h.line)) {
		return 0, io.EOF
	}
	return copy(p, h.line[offset:]), nil
}

func (*procWaitHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (*procWaitHandle) Close() error { return nil }
