package p9

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCodecRoundTripAllMessages(t *testing.T) {
	sampleQid := Qid{Type: QTDIR, Vers: 7, Path: 0x0102030405060708}
	sampleDir := Dir{
		Type:   1,
		Dev:    2,
		Qid:    sampleQid,
		Mode:   DMDIR | 0o755,
		Atime:  1700000000,
		Mtime:  1700000100,
		Length: 4096,
		Name:   "proc",
		UID:    "dragon",
		GID:    "dragon",
		MUID:   "dragon",
	}

	cases := []struct {
		name string
		tag  uint16
		msg  Message
	}{
		{"Tversion", NoTag, &Tversion{MSize: DefaultMSize, Version: Version9P2000}},
		{"Rversion", NoTag, &Rversion{MSize: DefaultMSize, Version: Version9P2000}},
		{"Tauth", 1, &Tauth{Afid: 10, Uname: "op", Aname: ""}},
		{"Rauth", 1, &Rauth{Aqid: Qid{Type: QTAUTH, Vers: 1, Path: 99}}},
		{"Tattach", 2, &Tattach{Fid: 1, Afid: NoFid, Uname: "cpu01", Aname: "/"}},
		{"Rattach", 2, &Rattach{Qid: sampleQid}},
		{"Rerror", 3, &Rerror{Ename: "permission denied"}},
		{"Tflush", 4, &Tflush{Oldtag: 3}},
		{"Rflush", 4, &Rflush{}},
		{"Twalk", 5, &Twalk{Fid: 1, Newfid: 2, Wnames: []string{"proc", "4", "status"}}},
		{"TwalkEmpty", 6, &Twalk{Fid: 1, Newfid: 3}},
		{"Rwalk", 5, &Rwalk{Wqids: []Qid{sampleQid, {Type: QTFILE, Vers: 1, Path: 42}}}},
		{"RwalkEmpty", 6, &Rwalk{}},
		{"Topen", 7, &Topen{Fid: 2, Mode: OREAD}},
		{"Ropen", 7, &Ropen{Qid: sampleQid, IOUnit: DefaultMSize - IOHdrSize}},
		{"Tcreate", 8, &Tcreate{Fid: 2, Name: "spec", Perm: 0o644, Mode: OWRITE | OTRUNC}},
		{"Rcreate", 8, &Rcreate{Qid: Qid{Type: QTFILE, Vers: 1, Path: 55}, IOUnit: 8192}},
		{"Tread", 9, &Tread{Fid: 2, Offset: 1024, Count: 65536}},
		{"Rread", 9, &Rread{Data: []byte("node=cpu01 state=running\n")}},
		{"Twrite", 10, &Twrite{Fid: 2, Offset: 0, Data: []byte("start\n")}},
		{"Rwrite", 10, &Rwrite{Count: 6}},
		{"Tclunk", 11, &Tclunk{Fid: 2}},
		{"Rclunk", 11, &Rclunk{}},
		{"Tremove", 12, &Tremove{Fid: 2}},
		{"Rremove", 12, &Rremove{}},
		{"Tstat", 13, &Tstat{Fid: 1}},
		{"Rstat", 13, &Rstat{Stat: sampleDir}},
		{"Twstat", 14, &Twstat{Fid: 1, Stat: DontTouchDir()}},
		{"Rwstat", 14, &Rwstat{}},
	}

	var stream bytes.Buffer
	for _, tc := range cases {
		if err := WriteFrame(&stream, DefaultMSize, tc.tag, tc.msg); err != nil {
			t.Fatalf("%s WriteFrame: %v", tc.name, err)
		}
	}

	for _, tc := range cases {
		gotTag, gotMsg, err := ReadFrame(&stream, DefaultMSize)
		if err != nil {
			t.Fatalf("%s ReadFrame: %v", tc.name, err)
		}
		if gotTag != tc.tag {
			t.Fatalf("%s tag = %d, want %d", tc.name, gotTag, tc.tag)
		}
		if !reflect.DeepEqual(gotMsg, tc.msg) {
			t.Fatalf("%s mismatch:\ngot:  %#v\nwant: %#v", tc.name, gotMsg, tc.msg)
		}
	}

	if _, err := EncodeFrame(512, 1, &Rread{Data: make([]byte, 600)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	if _, _, err := DecodeFrame([]byte{4, 0, 0, 0}); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on short header, got %v", err)
	}
}

type memFS struct {
	root *memNode
}

type memNode struct {
	mu           sync.Mutex
	name         string
	qid          Qid
	mode         uint32
	data         []byte
	children     map[string]*memNode
	blockRead    bool
	readEntered  chan struct{}
	activeReads  atomic.Int32
	maxConcReads atomic.Int32
	readDelay    time.Duration
}

func newMemDir(name string, path uint64) *memNode {
	return &memNode{
		name:     name,
		qid:      Qid{Type: QTDIR, Vers: 1, Path: path},
		mode:     DMDIR | 0o755,
		children: make(map[string]*memNode),
	}
}

func newMemFile(name string, path uint64, data []byte) *memNode {
	cp := append([]byte(nil), data...)
	return &memNode{
		name: name,
		qid:  Qid{Type: QTFILE, Vers: 1, Path: path},
		mode: 0o644,
		data: cp,
	}
}

func (fs *memFS) Attach(_ context.Context, _, _ string) (Node, error) {
	return fs.root, nil
}

func (n *memNode) Stat(_ context.Context) (Dir, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var length uint64
	if n.qid.Type&QTDIR == 0 {
		length = uint64(len(n.data))
	}
	return Dir{
		Qid:    n.qid,
		Mode:   n.mode,
		Length: length,
		Name:   n.name,
		UID:    "dragon",
		GID:    "dragon",
		MUID:   "dragon",
	}, nil
}

func (n *memNode) Walk(_ context.Context, name string) (Node, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.qid.Type&QTDIR == 0 {
		return nil, ErrNotDir
	}
	child, ok := n.children[name]
	if !ok {
		return nil, ErrNotFound
	}
	return child, nil
}

func (n *memNode) Open(_ context.Context, mode uint8) (Handle, Qid, uint32, error) {
	n.mu.Lock()
	if n.qid.Type&QTDIR != 0 {
		if mode&3 != OREAD {
			n.mu.Unlock()
			return nil, Qid{}, 0, ErrPerm
		}
		entries := make([]Dir, 0, len(n.children))
		for _, ch := range n.children {
			ch.mu.Lock()
			entries = append(entries, Dir{
				Qid:    ch.qid,
				Mode:   ch.mode,
				Length: uint64(len(ch.data)),
				Name:   ch.name,
				UID:    "dragon",
				GID:    "dragon",
				MUID:   "dragon",
			})
			ch.mu.Unlock()
		}
		qid := n.qid
		n.mu.Unlock()
		dh, err := NewDirHandle(entries)
		return dh, qid, 0, err
	}
	if mode&OTRUNC != 0 {
		n.data = nil
	}
	qid := n.qid
	n.mu.Unlock()
	return &memHandle{node: n}, qid, 0, nil
}

func (n *memNode) Create(_ context.Context, name string, perm uint32, _ uint8) (Node, Handle, Qid, uint32, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.qid.Type&QTDIR == 0 {
		return nil, nil, Qid{}, 0, ErrNotDir
	}
	q := Qid{Type: QTFILE, Vers: 1, Path: uint64(len(n.children) + 1000)}
	child := &memNode{name: name, qid: q, mode: perm & 0o777}
	n.children[name] = child
	return child, &memHandle{node: child}, q, 0, nil
}

func (n *memNode) Wstat(_ context.Context, st Dir) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if st.Name != "" {
		n.name = st.Name
	}
	if st.Mode != ^uint32(0) {
		n.mode = (n.mode & DMDIR) | (st.Mode & 0o777)
	}
	return nil
}

type memHandle struct {
	node *memNode
}

func (h *memHandle) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	cur := h.node.activeReads.Add(1)
	for {
		prev := h.node.maxConcReads.Load()
		if cur <= prev || h.node.maxConcReads.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer h.node.activeReads.Add(-1)

	if h.node.blockRead {
		select {
		case h.node.readEntered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}

	if h.node.readDelay > 0 {
		select {
		case <-time.After(h.node.readDelay):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}

	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	if offset >= int64(len(h.node.data)) {
		return 0, io.EOF
	}
	n := copy(p, h.node.data[offset:])
	return n, nil
}

func (h *memHandle) WriteAt(_ context.Context, p []byte, offset int64) (int, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	end := int(offset) + len(p)
	if end > len(h.node.data) {
		grown := make([]byte, end)
		copy(grown, h.node.data)
		h.node.data = grown
	}
	copy(h.node.data[offset:], p)
	return len(p), nil
}

func (*memHandle) Close() error { return nil }

func startTestPair(t *testing.T, fs FS, srvCfg ServerConfig, cliCfg ClientConfig) (*Client, func()) {
	t.Helper()
	sConn, cConn := net.Pipe()
	srv := NewServer(fs, srvCfg)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.ServeConn(srvCtx, sConn)
	}()

	cli, err := NewClient(context.Background(), cConn, cliCfg)
	if err != nil {
		srvCancel()
		_ = sConn.Close()
		_ = cConn.Close()
		t.Fatalf("NewClient: %v", err)
	}

	cleanup := func() {
		_ = cli.Close()
		srvCancel()
		<-srvDone
	}
	return cli, cleanup
}

func TestSessionWalkReadWriteAndDeepTree(t *testing.T) {
	root := newMemDir("/", 1)
	root.children["status"] = newMemFile("status", 2, []byte("node=cpu01 state=ready\n"))
	root.children["ctl"] = newMemFile("ctl", 3, nil)

	// Build an 18-level nested path to verify >MaxWelem (16) chunked Twalk.
	cur := root
	var deepElems []string
	for i := 0; i < 18; i++ {
		seg := "d" + string(rune('a'+i))
		deepElems = append(deepElems, seg)
		next := newMemDir(seg, uint64(100+i))
		cur.children[seg] = next
		cur = next
	}
	cur.children["leaf"] = newMemFile("leaf", 999, []byte("deep-ok\n"))
	deepPath := "/" + joinSlash(append(deepElems, "leaf"))

	cli, cleanup := startTestPair(t, &memFS{root: root}, ServerConfig{}, ClientConfig{})
	defer cleanup()

	if cli.MSize() != DefaultMSize {
		t.Fatalf("negotiated MSize = %d, want %d", cli.MSize(), DefaultMSize)
	}

	dirs, err := cli.ReadDir(context.Background(), "/")
	if err != nil {
		t.Fatalf("ReadDir(/): %v", err)
	}
	if len(dirs) != 3 {
		t.Fatalf("ReadDir(/) count = %d, want 3", len(dirs))
	}

	got, err := cli.ReadFile(context.Background(), "/status")
	if err != nil {
		t.Fatalf("ReadFile(/status): %v", err)
	}
	if string(got) != "node=cpu01 state=ready\n" {
		t.Fatalf("ReadFile(/status) = %q", string(got))
	}

	if err := cli.WriteFile(context.Background(), "/ctl", []byte("claim 42 keeper01\n"), true); err != nil {
		t.Fatalf("WriteFile(/ctl): %v", err)
	}
	ctlGot, err := cli.ReadFile(context.Background(), "/ctl")
	if err != nil {
		t.Fatalf("ReadFile(/ctl): %v", err)
	}
	if string(ctlGot) != "claim 42 keeper01\n" {
		t.Fatalf("ctl content = %q", string(ctlGot))
	}

	leafGot, err := cli.ReadFile(context.Background(), deepPath)
	if err != nil {
		t.Fatalf("ReadFile(deepPath): %v", err)
	}
	if string(leafGot) != "deep-ok\n" {
		t.Fatalf("deep leaf = %q", string(leafGot))
	}

	// Create + Wstat via ClientFid.
	dirFid, err := cli.WalkPath(context.Background(), "/")
	if err != nil {
		t.Fatalf("WalkPath(/): %v", err)
	}
	if err := dirFid.Create(context.Background(), "created", 0o600, OWRITE); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := dirFid.WriteAt(context.Background(), []byte("abc"), 0); err != nil {
		t.Fatalf("WriteAt created: %v", err)
	}
	upd := DontTouchDir()
	upd.Mode = 0o640
	if err := dirFid.Wstat(context.Background(), upd); err != nil {
		t.Fatalf("Wstat: %v", err)
	}
	st, err := dirFid.Stat(context.Background())
	if err != nil {
		t.Fatalf("Stat created: %v", err)
	}
	if st.Mode != 0o640 || st.Length != 3 {
		t.Fatalf("unexpected Stat after Wstat: %+v", st)
	}
	if err := dirFid.Clunk(context.Background()); err != nil {
		t.Fatalf("Clunk: %v", err)
	}
}

func TestPipelinedRead16TagsMultiMiB(t *testing.T) {
	const blobSize = 8<<20 + 1337 // >8 MiB spanning 9 x ~1 MiB frames
	blob := make([]byte, blobSize)
	for i := range blob {
		blob[i] = byte((i*31 + i>>11) & 0xFF)
	}
	wantSum := sha256.Sum256(blob)

	root := newMemDir("/", 1)
	artifact := newMemFile("artifact.bin", 2, blob)
	artifact.readDelay = 8 * time.Millisecond
	root.children["artifact.bin"] = artifact

	cli, cleanup := startTestPair(t, &memFS{root: root}, ServerConfig{}, ClientConfig{
		MSize:          DefaultMSize,
		PipelineWindow: DefaultPipelineWindow,
	})
	defer cleanup()

	var sink bytes.Buffer
	n, err := cli.CopyFile(context.Background(), "/artifact.bin", &sink)
	if err != nil {
		t.Fatalf("CopyFile pipelined: %v", err)
	}
	if n != blobSize {
		t.Fatalf("copied %d bytes, want %d", n, blobSize)
	}
	gotSum := sha256.Sum256(sink.Bytes())
	if gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch on pipelined transfer")
	}
	if peak := artifact.maxConcReads.Load(); peak < 2 {
		t.Fatalf("expected concurrent pipelined reads >= 2, observed peak = %d", peak)
	}
}

func TestTflushCancelsBlockingReadCleanly(t *testing.T) {
	root := newMemDir("/", 1)
	events := newMemFile("events", 2, nil)
	events.blockRead = true
	events.readEntered = make(chan struct{}, 1)
	root.children["events"] = events
	root.children["status"] = newMemFile("status", 3, []byte("ok\n"))

	cli, cleanup := startTestPair(t, &memFS{root: root}, ServerConfig{}, ClientConfig{})
	defer cleanup()

	fid, err := cli.WalkPath(context.Background(), "/events")
	if err != nil {
		t.Fatalf("WalkPath(/events): %v", err)
	}
	if err := fid.Open(context.Background(), OREAD); err != nil {
		t.Fatalf("Open(/events): %v", err)
	}

	readCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, rerr := fid.ReadChunk(readCtx, 0, 4096)
		errCh <- rerr
	}()

	select {
	case <-events.readEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to enter blocking ReadAt")
	}

	cancel()

	select {
	case rerr := <-errCh:
		if !errors.Is(rerr, context.Canceled) {
			t.Fatalf("expected context.Canceled after Tflush, got %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadChunk did not unblock after context cancellation / Tflush")
	}

	if err := fid.Clunk(context.Background()); err != nil {
		t.Fatalf("Clunk(/events): %v", err)
	}

	// Verify connection multiplexing remains healthy after Tflush.
	got, err := cli.ReadFile(context.Background(), "/status")
	if err != nil {
		t.Fatalf("post-flush ReadFile(/status): %v", err)
	}
	if string(got) != "ok\n" {
		t.Fatalf("post-flush /status = %q, want %q", string(got), "ok\n")
	}
}

func TestNewClientDialContextCancelAfterReturn(t *testing.T) {
	prevProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prevProcs)

	root := newMemDir("/", 1)
	root.children["status"] = newMemFile("status", 2, []byte("keeper=keeper01 state=active\n"))
	srv := NewServer(&memFS{root: root}, ServerConfig{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				_ = srv.ServeConn(srvCtx, c)
				_ = c.Close()
			}(conn)
		}
	}()
	defer func() {
		srvCancel()
		_ = ln.Close()
		wg.Wait()
	}()

	for i := 0; i < 200; i++ {
		rawConn, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			t.Fatalf("iter %d Dial: %v", i, derr)
		}
		dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cli, cerr := NewClient(dialCtx, rawConn, ClientConfig{})
		cancel()
		if cerr != nil {
			_ = rawConn.Close()
			t.Fatalf("iter %d NewClient: %v", i, cerr)
		}
		runtime.Gosched()
		got, rerr := cli.ReadFile(context.Background(), "/status")
		_ = cli.Close()
		if rerr != nil {
			t.Fatalf("iter %d ReadFile(/status): %v", i, rerr)
		}
		if string(got) != "keeper=keeper01 state=active\n" {
			t.Fatalf("iter %d /status = %q", i, string(got))
		}
	}
}

type blackholeRWC struct {
	inner     io.ReadWriteCloser
	blackhole atomic.Bool
	closedCh  chan struct{}
	closeOnce sync.Once
}

func (b *blackholeRWC) Read(p []byte) (int, error) {
	if b.blackhole.Load() {
		<-b.closedCh
		return 0, net.ErrClosed
	}
	return b.inner.Read(p)
}

func (b *blackholeRWC) Write(p []byte) (int, error) {
	if b.blackhole.Load() {
		select {
		case <-b.closedCh:
			return 0, net.ErrClosed
		default:
			return len(p), nil
		}
	}
	return b.inner.Write(p)
}

func (b *blackholeRWC) Close() error {
	b.closeOnce.Do(func() {
		close(b.closedCh)
	})
	return b.inner.Close()
}

func TestFlushTimeoutClosesBlackholedSession(t *testing.T) {
	root := newMemDir("/", 1)
	root.children["status"] = newMemFile("status", 2, []byte("ok\n"))
	sConn, cConn := net.Pipe()
	srv := NewServer(&memFS{root: root}, ServerConfig{})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.ServeConn(srvCtx, sConn)
	}()
	defer func() {
		srvCancel()
		_ = sConn.Close()
		<-srvDone
	}()

	bh := &blackholeRWC{inner: cConn, closedCh: make(chan struct{})}
	cli, err := NewClient(context.Background(), bh, ClientConfig{
		FlushTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if _, err := cli.ReadFile(context.Background(), "/status"); err != nil {
		t.Fatalf("initial ReadFile: %v", err)
	}

	bh.blackhole.Store(true)
	start := time.Now()
	rpcCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, err = cli.ReadFile(rpcCtx, "/status")
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on blackholed peer, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("blackholed ReadFile took %s, expected bounded flush timeout", elapsed)
	}
}

func joinSlash(parts []string) string {
	var b bytes.Buffer
	for i, p := range parts {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(p)
	}
	return b.String()
}
