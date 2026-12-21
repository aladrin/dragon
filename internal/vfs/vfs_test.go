package vfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
)

func startVFSPair(t *testing.T, fs p9.FS, aname string) (*p9.Client, func()) {
	t.Helper()
	sConn, cConn := net.Pipe()
	srv := p9.NewServer(fs, p9.ServerConfig{})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.ServeConn(srvCtx, sConn)
	}()

	cli, err := p9.NewClient(context.Background(), cConn, p9.ClientConfig{
		Aname: aname,
	})
	if err != nil {
		srvCancel()
		_ = sConn.Close()
		_ = cConn.Close()
		t.Fatalf("p9.NewClient(%q): %v", aname, err)
	}

	cleanup := func() {
		_ = cli.Close()
		srvCancel()
		<-srvDone
	}
	return cli, cleanup
}

func TestRingWraparoundAndOverrun(t *testing.T) {
	def := NewRing(0)
	if def.Cap() != DefaultRingSize {
		t.Fatalf("NewRing(0).Cap() = %d, want %d", def.Cap(), DefaultRingSize)
	}

	// Verify wraparound past 256 KiB retains the exact trailing 256 KiB window.
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 1024) // 16 KiB
	for i := 0; i < 20; i++ {                               // 320 KiB total
		tag := fmt.Sprintf("[%02d]", i)
		copy(chunk[:4], tag)
		if _, err := def.Write(chunk); err != nil {
			t.Fatalf("def.Write(%d): %v", i, err)
		}
	}
	if def.Head() != 320<<10 {
		t.Fatalf("Head() = %d, want %d", def.Head(), 320<<10)
	}
	if def.Oldest() != 64<<10 {
		t.Fatalf("Oldest() = %d, want %d", def.Oldest(), 64<<10)
	}
	if def.Buffered() != DefaultRingSize {
		t.Fatalf("Buffered() = %d, want %d", def.Buffered(), DefaultRingSize)
	}
	snap := def.Snapshot()
	if len(snap) != DefaultRingSize || string(snap[:4]) != "[04]" {
		t.Fatalf("unexpected 256 KiB wrap snapshot header %q (len=%d)", snap[:4], len(snap))
	}

	// Verify single oversized write (> capacity) keeps trailing capacity bytes.
	small := NewRing(8)
	if n, err := small.Write([]byte("0123456789ABCDEF")); err != nil || n != 16 {
		t.Fatalf("oversized Write = (%d, %v), want (16, nil)", n, err)
	}
	if got := string(small.Snapshot()); got != "89ABCDEF" {
		t.Fatalf("small.Snapshot() = %q, want %q", got, "89ABCDEF")
	}

	if err := small.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if !small.Closed() {
		t.Fatal("expected Closed() == true")
	}
	if _, err := small.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
}

func TestStreamReplayLiveAndTflush(t *testing.T) {
	stdoutRing := NewRing(32)
	_ = stdoutRing.WriteLine("boot-1")
	_ = stdoutRing.WriteLine("boot-2")

	eventsRing := NewRing(DefaultRingSize)
	_ = eventsRing.WriteLine("before-open")

	root := NewDir("/",
		NewStreamFile("stdout", stdoutRing, StreamReplay),
		NewStreamFile("events", eventsRing, StreamLive),
		NewStaticString("ping", "pong\n"),
	)
	cli, cleanup := startVFSPair(t, NewTree(root), "/")
	defer cleanup()

	// 1. Open stdout in StreamReplay mode, then overrun its 32-byte ring before reading
	//    to verify slow-reader cursor advancement without blocking writers.
	outFid, err := cli.WalkPath(context.Background(), "/stdout")
	if err != nil {
		t.Fatalf("WalkPath(/stdout): %v", err)
	}
	if err := outFid.Open(context.Background(), p9.OREAD); err != nil {
		t.Fatalf("Open(/stdout): %v", err)
	}

	// Push >32 bytes so cursor 0 is overrun and fast-forwarded to oldest retained bytes.
	if _, err := stdoutRing.Write([]byte("abcdefghijklmnopqrstuvwxyz0123456789")); err != nil {
		t.Fatalf("stdoutRing overrun write: %v", err)
	}
	_ = stdoutRing.Close()

	var replayBuf bytes.Buffer
	for {
		part, rerr := outFid.ReadChunk(context.Background(), 0, 16)
		if rerr != nil {
			t.Fatalf("ReadChunk(/stdout): %v", rerr)
		}
		if len(part) == 0 {
			break
		}
		replayBuf.Write(part)
	}
	if err := outFid.Clunk(context.Background()); err != nil {
		t.Fatalf("Clunk(/stdout): %v", err)
	}
	if got := replayBuf.String(); got != "efghijklmnopqrstuvwxyz0123456789" {
		t.Fatalf("overrun replay = %q, want trailing 32 bytes", got)
	}

	// 2. Open events in StreamLive mode: "before-open" must not be replayed, live
	//    writes must wake a blocked Tread, and Tflush must cancel a subsequent blocked Tread.
	evFid, err := cli.WalkPath(context.Background(), "/events")
	if err != nil {
		t.Fatalf("WalkPath(/events): %v", err)
	}
	if err := evFid.Open(context.Background(), p9.OREAD); err != nil {
		t.Fatalf("Open(/events): %v", err)
	}

	type readRes struct {
		data []byte
		err  error
	}
	liveCh := make(chan readRes, 1)
	go func() {
		b, rerr := evFid.ReadChunk(context.Background(), 0, 4096)
		liveCh <- readRes{data: b, err: rerr}
	}()

	time.Sleep(15 * time.Millisecond)
	if err := eventsRing.WriteLine("proc=1 state=running"); err != nil {
		t.Fatalf("eventsRing.WriteLine: %v", err)
	}

	select {
	case res := <-liveCh:
		if res.err != nil {
			t.Fatalf("live ReadChunk error: %v", res.err)
		}
		if string(res.data) != "proc=1 state=running\n" {
			t.Fatalf("live ReadChunk = %q", string(res.data))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live stream event")
	}

	// Now block on the next event and cancel via context -> Tflush.
	flushCtx, flushCancel := context.WithCancel(context.Background())
	flushCh := make(chan error, 1)
	go func() {
		_, rerr := evFid.ReadChunk(flushCtx, 0, 4096)
		flushCh <- rerr
	}()

	time.Sleep(15 * time.Millisecond)
	flushCancel()

	select {
	case rerr := <-flushCh:
		if !errors.Is(rerr, context.Canceled) {
			t.Fatalf("expected context.Canceled after Tflush, got %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked StreamFile read did not unblock on Tflush")
	}

	if err := evFid.Clunk(context.Background()); err != nil {
		t.Fatalf("Clunk(/events): %v", err)
	}

	// Confirm the multiplexed 9P session remains usable after Tflush.
	ping, err := cli.ReadFile(context.Background(), "/ping")
	if err != nil || string(ping) != "pong\n" {
		t.Fatalf("post-flush ReadFile(/ping) = (%q, %v)", string(ping), err)
	}
}

func TestDragonFSTreeCtlSnapshotBufferAndClone(t *testing.T) {
	var stateMu sync.Mutex
	var epoch uint64 = 10
	keeper := "keeper01"

	events := NewRing(DefaultRingSize)
	procDir := NewDir("proc")
	var procSeq atomic.Uint64

	statusFile := NewSnapshotString("status", func(_ context.Context) (string, error) {
		stateMu.Lock()
		defer stateMu.Unlock()
		return fmt.Sprintf("node=cpu01 epoch=%d keeper=%s\n", epoch, keeper), nil
	})

	ctlFile := NewLineCtlFile("ctl", func(_ context.Context, line string) error {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "claim" {
			nextEpoch, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return fmt.Errorf("bad epoch %q", fields[1])
			}
			stateMu.Lock()
			if nextEpoch <= epoch {
				cur := epoch
				stateMu.Unlock()
				return fmt.Errorf("stale epoch %d <= %d", nextEpoch, cur)
			}
			epoch = nextEpoch
			keeper = fields[2]
			stateMu.Unlock()
			_ = events.WriteLine(fmt.Sprintf("claimed epoch=%d keeper=%s", nextEpoch, fields[2]))
			return nil
		}
		return fmt.Errorf("unknown ctl command %q", line)
	})

	cloneFile := NewOpenFile("clone", 0o444, func(_ context.Context, _ uint8) (p9.Handle, error) {
		id := strconv.FormatUint(procSeq.Add(1), 10)
		spec := NewBufferFile("spec", 0o644, []byte("name = unset\n"), func(_ context.Context, next []byte) error {
			if !strings.Contains(string(next), "name =") {
				return errors.New("spec missing 'name =' key")
			}
			return nil
		})
		pdir := NewDir(id,
			spec,
			NewSnapshotString("status", func(_ context.Context) (string, error) {
				return fmt.Sprintf("id=%s spec_bytes=%d\n", id, len(spec.Bytes())), nil
			}),
		)
		if err := procDir.Add(pdir); err != nil {
			return nil, err
		}
		return NewBytesHandle([]byte(id + "\n")), nil
	})
	if err := procDir.Add(cloneFile); err != nil {
		t.Fatalf("procDir.Add(clone): %v", err)
	}

	svcDir := NewDir("svc")
	svcDir.SetDynamic(func(_ context.Context) ([]Entry, error) {
		return []Entry{
			NewStaticString("postgres", "unix /run/dragon/svc/pg pid 412\n"),
		}, nil
	})

	root := NewDir("/",
		NewStaticString("version", "dragonfs/1\n"),
		statusFile,
		ctlFile,
		NewStreamFile("events", events, StreamReplay),
		procDir,
		svcDir,
	)
	// Alias version under /release via Put to exercise namedNode wrapping.
	vNode, _ := root.Lookup("version")
	if err := root.Put("release", vNode); err != nil {
		t.Fatalf("root.Put(release): %v", err)
	}

	tree := NewTree(root)
	cli, cleanup := startVFSPair(t, tree, "/")
	defer cleanup()

	// Verify sorted root directory listing.
	entries, err := cli.ReadDir(context.Background(), "/")
	if err != nil {
		t.Fatalf("ReadDir(/): %v", err)
	}
	wantNames := []string{"ctl", "events", "proc", "release", "status", "svc", "version"}
	if len(entries) != len(wantNames) {
		t.Fatalf("root entries = %d, want %d", len(entries), len(wantNames))
	}
	for i, want := range wantNames {
		if entries[i].Name != want {
			t.Fatalf("entries[%d].Name = %q, want %q", i, entries[i].Name, want)
		}
	}

	// Verify SnapshotFile reports Length 0 in Stat and pins snapshot per Open fid.
	stStat, err := cli.StatPath(context.Background(), "/status")
	if err != nil {
		t.Fatalf("StatPath(/status): %v", err)
	}
	if stStat.Length != 0 {
		t.Fatalf("/status Stat.Length = %d, want 0", stStat.Length)
	}

	snapFid, err := cli.WalkPath(context.Background(), "/status")
	if err != nil {
		t.Fatalf("WalkPath(/status): %v", err)
	}
	if err := snapFid.Open(context.Background(), p9.OREAD); err != nil {
		t.Fatalf("Open(/status): %v", err)
	}

	// Mutate state via synchronous /ctl write while snapFid is already open.
	if err := cli.WriteFile(context.Background(), "/ctl", []byte("# comment\nclaim 42 keeper02\n"), false); err != nil {
		t.Fatalf("WriteFile(/ctl claim 42): %v", err)
	}

	// Stale claim must return a 9P Rerror (*p9.ServerError).
	err = cli.WriteFile(context.Background(), "/ctl", []byte("claim 12 keeper01\n"), false)
	var srvErr *p9.ServerError
	if !errors.As(err, &srvErr) || !strings.Contains(srvErr.Ename, "stale epoch") {
		t.Fatalf("stale /ctl write err = %v, want *p9.ServerError containing 'stale epoch'", err)
	}

	// Earlier open fid must still read the pinned epoch=10 snapshot without tearing.
	pinnedChunk, err := snapFid.ReadChunk(context.Background(), 0, 1024)
	if err != nil {
		t.Fatalf("snapFid.ReadChunk: %v", err)
	}
	_ = snapFid.Clunk(context.Background())
	if string(pinnedChunk) != "node=cpu01 epoch=10 keeper=keeper01\n" {
		t.Fatalf("pinned snapshot = %q", string(pinnedChunk))
	}

	// Fresh read of /status reflects epoch=42.
	liveStatus, err := cli.ReadFile(context.Background(), "/status")
	if err != nil || string(liveStatus) != "node=cpu01 epoch=42 keeper=keeper02\n" {
		t.Fatalf("fresh /status = (%q, %v)", string(liveStatus), err)
	}

	// Allocate /proc/1 via /proc/clone and exercise BufferFile transactional validation.
	idBytes, err := cli.ReadFile(context.Background(), "/proc/clone")
	if err != nil || strings.TrimSpace(string(idBytes)) != "1" {
		t.Fatalf("ReadFile(/proc/clone) = (%q, %v), want \"1\\n\"", string(idBytes), err)
	}

	if err := cli.WriteFile(context.Background(), "/proc/1/spec", []byte("exec = /bin/true\n"), true); !errors.As(err, &srvErr) {
		t.Fatalf("invalid spec write err = %v, want *p9.ServerError", err)
	}
	// Rejected OTRUNC write must leave prior valid contents intact.
	origSpec, err := cli.ReadFile(context.Background(), "/proc/1/spec")
	if err != nil || string(origSpec) != "name = unset\n" {
		t.Fatalf("spec after rejected write = (%q, %v), want \"name = unset\\n\"", string(origSpec), err)
	}

	newSpec := "name = web\nexec = /bin/webd\n"
	if err := cli.WriteFile(context.Background(), "/proc/1/spec", []byte(newSpec), true); err != nil {
		t.Fatalf("valid spec write: %v", err)
	}
	readSpec, err := cli.ReadFile(context.Background(), "/proc/1/spec")
	if err != nil || !bytes.Equal(readSpec, []byte(newSpec)) {
		t.Fatalf("updated spec = (%q, %v)", string(readSpec), err)
	}

	// Dynamic /svc child, ".." parent walk, Remove, and subpath Attach.
	pgMeta, err := cli.ReadFile(context.Background(), "/proc/1/../../svc/postgres")
	if err != nil || !strings.HasPrefix(string(pgMeta), "unix /run/dragon/svc/pg") {
		t.Fatalf("ReadFile(/svc/postgres) = (%q, %v)", string(pgMeta), err)
	}

	if !root.Remove("release") {
		t.Fatal("expected root.Remove(release) == true")
	}
	if _, err := cli.StatPath(context.Background(), "/release"); err == nil {
		t.Fatal("expected StatPath(/release) to fail after Remove")
	}

	subCli, subCleanup := startVFSPair(t, tree, "/proc")
	defer subCleanup()
	procStatus, err := subCli.ReadFile(context.Background(), "/1/status")
	if err != nil || !strings.Contains(string(procStatus), "id=1") {
		t.Fatalf("subpath attach ReadFile(/1/status) = (%q, %v)", string(procStatus), err)
	}
}

func TestConcurrentRingWritersAndStreamReadersRace(t *testing.T) {
	ring := NewRing(4096)
	root := NewDir("/", NewStreamFile("log", ring, StreamReplay))
	cli, cleanup := startVFSPair(t, NewTree(root), "/")
	defer cleanup()

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = ring.WriteLine("w=" + strconv.Itoa(id) + " seq=" + strconv.Itoa(i))
			}
		}(w)
	}

	var readers sync.WaitGroup
	for r := 0; r < 3; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			fid, err := cli.WalkPath(context.Background(), "/log")
			if err != nil {
				t.Errorf("WalkPath(/log): %v", err)
				return
			}
			defer func() { _ = fid.Clunk(context.Background()) }()
			if err := fid.Open(context.Background(), p9.OREAD); err != nil {
				t.Errorf("Open(/log): %v", err)
				return
			}
			total := 0
			for {
				b, rerr := fid.ReadChunk(context.Background(), 0, 512)
				if rerr != nil {
					t.Errorf("ReadChunk(/log): %v", rerr)
					return
				}
				if len(b) == 0 {
					break
				}
				total += len(b)
			}
			if total == 0 {
				t.Errorf("expected non-empty stream read")
			}
		}()
	}

	wg.Wait()
	_ = ring.Close()
	readers.Wait()
}
