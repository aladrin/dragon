package cpu

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
)

const testCPUWorkerArg = "__dragon_cpu_worker__"

func TestMain(m *testing.M) {
	if sandbox.MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == "shim" {
		os.Exit(shim.RunDaemon(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == testCPUWorkerArg {
		os.Exit(runCPUTestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runCPUTestWorker(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "serve":
		fd3 := os.NewFile(3, "secret-fd3")
		fdBytes, err := io.ReadAll(fd3)
		_ = fd3.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fd:3: %v\n", err)
			return 1
		}
		memBytes, err := os.ReadFile(filepath.Join("run", "secrets", "db.key"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read mem secret: %v\n", err)
			return 1
		}

		sigCh := make(chan os.Signal, 4)
		signal.Notify(sigCh, syscall.SIGUSR1, syscall.SIGTERM)

		sockRel := filepath.Join("svc", "listen", "cpu.sock")
		_ = os.Remove(sockRel)
		ln, err := net.Listen("unix", sockRel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen %s: %v\n", sockRel, err)
			return 1
		}
		defer func() { _ = ln.Close() }()

		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		fmt.Printf("CPU_BOOT pid=%d fd3=%s mem=%s\n", os.Getpid(), string(fdBytes), string(memBytes))
		for sig := range sigCh {
			switch sig {
			case syscall.SIGUSR1:
				fmt.Println("CPU_USR1")
			case syscall.SIGTERM:
				fmt.Println("CPU_TERM")
				return 0
			}
		}
		return 0

	case "fail-boot":
		fmt.Fprintln(os.Stderr, "probing devices")
		fmt.Fprintln(os.Stderr, "fatal: cannot bind rdma device")
		return 4

	default:
		return 2
	}
}

func setupCPUTestDirs(t *testing.T) (procDir, runDir, storeDir, srcRoot string) {
	t.Helper()
	base, err := os.MkdirTemp("", "drg-u-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	procDir = filepath.Join(base, "p")
	runDir = filepath.Join(base, "r")
	storeDir = filepath.Join(base, "st")
	srcRoot = filepath.Join(base, "root")

	t.Cleanup(func() {
		if leftover, derr := shim.Discover(context.Background(), procDir); derr == nil {
			for _, cli := range leftover {
				_ = cli.Purge(context.Background())
			}
		}
		_ = os.RemoveAll(base)
	})

	if err := os.MkdirAll(filepath.Join(srcRoot, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	if err := os.Symlink(exe, filepath.Join(srcRoot, "bin", "worker")); err != nil {
		t.Fatalf("Symlink worker: %v", err)
	}
	return procDir, runDir, storeDir, srcRoot
}

func dialNodeP9(t *testing.T, ctx context.Context, node *Node) (*p9.Client, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := p9.NewServer(node.Tree(), p9.ServerConfig{})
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

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		srvCancel()
		_ = ln.Close()
		wg.Wait()
		t.Fatalf("Dial: %v", err)
	}
	cli, err := p9.NewClient(ctx, rawConn, p9.ClientConfig{Uname: "keeper01"})
	if err != nil {
		_ = rawConn.Close()
		srvCancel()
		_ = ln.Close()
		wg.Wait()
		t.Fatalf("NewClient: %v", err)
	}

	cleanup := func() {
		_ = cli.Close()
		_ = ln.Close()
		srvCancel()
		wg.Wait()
	}
	return cli, cleanup
}

func TestHostMetricsAndNodeStatusFencing(t *testing.T) {
	hm := ReadHostMetrics()
	if hm.Load1 < 0 {
		t.Fatalf("negative Load1: %f", hm.Load1)
	}
	if runtime.GOOS == "linux" && hm.MemTotalMB == 0 {
		t.Fatalf("expected non-zero MemTotalMB on linux, got %+v", hm)
	}

	procDir, runDir, storeDir, _ := setupCPUTestDirs(t)
	node, err := NewNode(Config{
		NodeID:      "cpu01",
		ProcDir:     procDir,
		RunDir:      runDir,
		StoreDir:    storeDir,
		SandboxMode: sandbox.ModeHost,
		MetricsFn: func() HostMetrics {
			return HostMetrics{Load1: 0.42, MemUsedMB: 4096, MemTotalMB: 32768}
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, closeP9 := dialNodeP9(t, ctx, node)
	defer closeP9()

	rawStatus, err := cli.ReadFile(ctx, "/status")
	if err != nil {
		t.Fatalf("ReadFile(/status): %v", err)
	}
	st, err := ParseNodeStatus(string(rawStatus))
	if err != nil {
		t.Fatalf("ParseNodeStatus(%q): %v", string(rawStatus), err)
	}
	if st.Node != "cpu01" || st.OS != runtime.GOOS || st.Arch != runtime.GOARCH ||
		st.Epoch != 0 || st.Keeper != "none" || st.MemUsedMB != 4096 || st.MemTotalMB != 32768 || st.Procs != 0 {
		t.Fatalf("unexpected /status: %+v", st)
	}

	if err := cli.WriteFile(ctx, "/ctl", []byte("claim 7 keeper01\n"), false); err != nil {
		t.Fatalf("claim 7 failed: %v", err)
	}
	if err := cli.WriteFile(ctx, "/ctl", []byte("claim 7 keeper02\n"), false); err == nil || !strings.Contains(err.Error(), "stale claim epoch") {
		t.Fatalf("expected stale claim Rerror, got %v", err)
	}

	rawStatus2, err := cli.ReadFile(ctx, "/status")
	if err != nil {
		t.Fatalf("ReadFile(/status) post-claim: %v", err)
	}
	st2, err := ParseNodeStatus(string(rawStatus2))
	if err != nil || st2.Epoch != 7 || st2.Keeper != "keeper01" {
		t.Fatalf("post-claim status = (%+v, %v)", st2, err)
	}
}

func TestProcCloneTflushAndHitlessAdopt(t *testing.T) {
	procDir, runDir, storeDir, srcRoot := setupCPUTestDirs(t)

	cfg := Config{
		NodeID:      "cpu01",
		ProcDir:     procDir,
		RunDir:      runDir,
		StoreDir:    storeDir,
		SandboxMode: sandbox.ModeHost,
		StopGrace:   2 * time.Second,
	}
	node1, err := NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode(1): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	cli1, closeP91 := dialNodeP9(t, ctx, node1)

	// 1. Open /proc/clone once (ORDWR), read allocated ID, and write jobfile(5) spec directly to clone fid.
	cloneFid, err := cli1.WalkPath(ctx, "/proc/clone")
	if err != nil {
		t.Fatalf("WalkPath(/proc/clone): %v", err)
	}
	if err := cloneFid.Open(ctx, p9.ORDWR); err != nil {
		t.Fatalf("Open(/proc/clone): %v", err)
	}
	idBytes, err := cloneFid.ReadChunk(ctx, 0, 64)
	if err != nil {
		t.Fatalf("ReadChunk(/proc/clone): %v", err)
	}
	if gotID := strings.TrimSpace(string(idBytes)); gotID != "1" {
		t.Fatalf("allocated clone ID = %q, want \"1\"", gotID)
	}

	specText := strings.Join([]string{
		"name = svcapp",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testCPUWorkerArg + ` serve"`,
		"mem_max = 128M",
		"publish = svcapp:unix:/svc/listen/cpu.sock",
		"secret = secrets/svc.sops.yaml:fd -> fd:3",
		"secret = secrets/svc.sops.yaml:db -> mem:/run/secrets/db.key",
		"ready = unix:/svc/listen/cpu.sock 3s",
	}, "\n")
	if _, err := cloneFid.WriteAt(ctx, []byte(specText), 0); err != nil {
		t.Fatalf("WriteAt(/proc/clone): %v", err)
	}
	_ = cloneFid.Clunk(ctx)

	// 2. Verify platform mismatch rejection on a second slot, then purge slot 2.
	slot2Raw, err := cli1.ReadFile(ctx, "/proc/clone")
	if err != nil || strings.TrimSpace(string(slot2Raw)) != "2" {
		t.Fatalf("second /proc/clone = (%q, %v), want 2", string(slot2Raw), err)
	}
	otherOS := "openbsd"
	if runtime.GOOS == "openbsd" {
		otherOS = "linux"
	}
	badPlatformSpec := strings.Join([]string{
		"name = wrongos",
		"os = " + otherOS,
		"root = " + srcRoot,
		"exec = /bin/worker",
	}, "\n")
	if err := cli1.WriteFile(ctx, "/proc/2/spec", []byte(badPlatformSpec), true); err == nil || !strings.Contains(err.Error(), "platform constraints") {
		t.Fatalf("expected platform mismatch Rerror, got %v", err)
	}
	if err := cli1.WriteFile(ctx, "/proc/2/ctl", []byte("purge\n"), false); err != nil {
		t.Fatalf("purge slot 2: %v", err)
	}

	// 3. Stage RAM-only secrets and synchronously start /proc/1.
	ctlInit := strings.Join([]string{
		"job svcapp.0",
		"secret fd:3 " + base64.StdEncoding.EncodeToString([]byte("fd3-val")),
		"secret mem:/run/secrets/db.key " + base64.StdEncoding.EncodeToString([]byte("mem-val")),
		"start",
		"",
	}, "\n")
	if err := cli1.WriteFile(ctx, "/proc/1/ctl", []byte(ctlInit), false); err != nil {
		t.Fatalf("start /proc/1: %v", err)
	}

	rawProcSt, err := cli1.ReadFile(ctx, "/proc/1/status")
	if err != nil {
		t.Fatalf("ReadFile(/proc/1/status): %v", err)
	}
	procSt, err := shim.ParseStatusLine(string(rawProcSt))
	if err != nil || procSt.State != shim.StateRunning || procSt.PID <= 0 || procSt.Job != "svcapp.0" {
		t.Fatalf("running status = (%+v, %v)", procSt, err)
	}
	origPID := procSt.PID

	// 4. Test 9P Tflush cancellation on blocked /proc/1/stdout and /proc/1/wait handles.
	outFid, err := cli1.WalkPath(ctx, "/proc/1/stdout")
	if err != nil {
		t.Fatalf("WalkPath(/proc/1/stdout): %v", err)
	}
	if err := outFid.Open(ctx, p9.OREAD); err != nil {
		t.Fatalf("Open(/proc/1/stdout): %v", err)
	}
	firstChunk, err := outFid.ReadChunk(ctx, 0, 4096)
	if err != nil || !strings.Contains(string(firstChunk), "CPU_BOOT") {
		t.Fatalf("initial stdout ReadChunk = (%q, %v)", string(firstChunk), err)
	}

	flushOutCtx, cancelOut := context.WithTimeout(ctx, 80*time.Millisecond)
	_, err = outFid.ReadChunk(flushOutCtx, 0, 4096)
	cancelOut()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded after stdout Tflush, got %v", err)
	}

	waitFid, err := cli1.WalkPath(ctx, "/proc/1/wait")
	if err != nil {
		t.Fatalf("WalkPath(/proc/1/wait): %v", err)
	}
	if err := waitFid.Open(ctx, p9.OREAD); err != nil {
		t.Fatalf("Open(/proc/1/wait): %v", err)
	}
	flushWaitCtx, cancelWait := context.WithTimeout(ctx, 80*time.Millisecond)
	_, err = waitFid.ReadChunk(flushWaitCtx, 0, 256)
	cancelWait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded after wait Tflush, got %v", err)
	}
	_ = waitFid.Clunk(ctx)

	// Prove the connection and open stdout fid remain healthy after Tflush.
	if err := cli1.WriteFile(ctx, "/proc/1/ctl", []byte("signal USR1\n"), false); err != nil {
		t.Fatalf("signal USR1: %v", err)
	}
	usrChunk, err := outFid.ReadChunk(ctx, 0, 4096)
	if err != nil || !strings.Contains(string(usrChunk), "CPU_USR1\n") {
		t.Fatalf("post-Tflush stdout ReadChunk = (%q, %v)", string(usrChunk), err)
	}
	_ = outFid.Clunk(ctx)

	// 5. Simulate hitless `dragon cpu` restart: shut down node1 and adopt into node2.
	closeP91()
	if err := node1.Close(); err != nil {
		t.Fatalf("node1.Close: %v", err)
	}
	if err := syscall.Kill(origPID, 0); err != nil {
		t.Fatalf("workload PID %d died when node1 closed: %v", origPID, err)
	}

	node2, err := NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode(2): %v", err)
	}
	defer func() { _ = node2.Close() }()

	adopted, err := node2.Adopt(ctx)
	if err != nil || adopted != 1 {
		t.Fatalf("node2.Adopt = (%d, %v), want (1, nil)", adopted, err)
	}

	cli2, closeP92 := dialNodeP9(t, ctx, node2)
	defer closeP92()

	// Next /proc/clone on node2 must advance past adopted ID "1" to "2".
	nextIDRaw, err := cli2.ReadFile(ctx, "/proc/clone")
	if err != nil || strings.TrimSpace(string(nextIDRaw)) != "2" {
		t.Fatalf("post-adopt /proc/clone = (%q, %v), want \"2\"", string(nextIDRaw), err)
	}
	_ = cli2.WriteFile(ctx, "/proc/2/ctl", []byte("purge\n"), false)

	adoptedStRaw, err := cli2.ReadFile(ctx, "/proc/1/status")
	if err != nil {
		t.Fatalf("ReadFile(/proc/1/status) on node2: %v", err)
	}
	adoptedSt, err := shim.ParseStatusLine(string(adoptedStRaw))
	if err != nil || adoptedSt.PID != origPID || adoptedSt.State != shim.StateRunning {
		t.Fatalf("node2 /proc/1/status = (%+v, %v), want PID=%d running", adoptedSt, err, origPID)
	}

	if err := cli2.WriteFile(ctx, "/proc/1/ctl", []byte("stop\n"), false); err != nil {
		t.Fatalf("stop /proc/1 on node2: %v", err)
	}
	waitRaw, err := cli2.ReadFile(ctx, "/proc/1/wait")
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(waitRaw)), "1 0 ") {
		t.Fatalf("ReadFile(/proc/1/wait) = (%q, %v)", string(waitRaw), err)
	}
	fullOut, err := cli2.ReadFile(ctx, "/proc/1/stdout")
	if err != nil {
		t.Fatalf("ReadFile(/proc/1/stdout): %v", err)
	}
	for _, want := range []string{
		fmt.Sprintf("CPU_BOOT pid=%d fd3=fd3-val mem=mem-val\n", origPID),
		"CPU_USR1\n",
		"CPU_TERM\n",
	} {
		if !strings.Contains(string(fullOut), want) {
			t.Fatalf("replayed /proc/1/stdout missing %q:\n%s", want, string(fullOut))
		}
	}

	if err := cli2.WriteFile(ctx, "/proc/1/ctl", []byte("purge\n"), false); err != nil {
		t.Fatalf("purge /proc/1: %v", err)
	}
}

func TestProcStartupFailurePropagatesRerror(t *testing.T) {
	procDir, runDir, storeDir, srcRoot := setupCPUTestDirs(t)

	node, err := NewNode(Config{
		NodeID:      "cpu01",
		ProcDir:     procDir,
		RunDir:      runDir,
		StoreDir:    storeDir,
		SandboxMode: sandbox.ModeHost,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	cli, closeP9 := dialNodeP9(t, ctx, node)
	defer closeP9()

	idRaw, err := cli.ReadFile(ctx, "/proc/clone")
	if err != nil || strings.TrimSpace(string(idRaw)) != "1" {
		t.Fatalf("ReadFile(/proc/clone) = (%q, %v)", string(idRaw), err)
	}
	specText := strings.Join([]string{
		"name = badrdma",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testCPUWorkerArg + ` fail-boot"`,
		"restart = never",
		"ready = delay:1s",
	}, "\n")
	if err := cli.WriteFile(ctx, "/proc/1/spec", []byte(specText), true); err != nil {
		t.Fatalf("WriteFile(/proc/1/spec): %v", err)
	}

	err = cli.WriteFile(ctx, "/proc/1/ctl", []byte("start\n"), false)
	if err == nil {
		t.Fatal("expected start Rerror on early worker exit")
	}
	const want = "1: exited 4: fatal: cannot bind rdma device"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("start Rerror = %q, want substring %q", err.Error(), want)
	}

	_ = cli.WriteFile(ctx, "/proc/1/ctl", []byte("purge\n"), false)
}
