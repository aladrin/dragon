package node

import (
	"bytes"
	"context"
	"crypto/tls"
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
	"github.com/aladrin/dragon/internal/store"
	"github.com/aladrin/dragon/internal/svc"
	"github.com/aladrin/dragon/internal/transport"
)

const testNodeWorkerArg = "__dragon_node_worker__"

func TestMain(m *testing.M) {
	if sandbox.MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == "shim" {
		os.Exit(shim.RunDaemon(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == testNodeWorkerArg {
		os.Exit(runNodeTestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runNodeTestWorker(args []string) int {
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

		sockRel := filepath.Join("svc", "listen", "node.sock")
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

		fmt.Printf("NODE_BOOT pid=%d fd3=%s mem=%s\n", os.Getpid(), string(fdBytes), string(memBytes))
		for sig := range sigCh {
			switch sig {
			case syscall.SIGUSR1:
				fmt.Println("NODE_USR1")
			case syscall.SIGTERM:
				fmt.Println("NODE_TERM")
				return 0
			}
		}
		return 0

	case "svc-provider":
		banner, err := os.ReadFile(filepath.Join("etc", "banner.txt"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read banner: %v\n", err)
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)

		sockRel := filepath.Join("svc", "listen", "echo.sock")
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
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					req, rerr := io.ReadAll(conn)
					if rerr != nil {
						return
					}
					_, _ = fmt.Fprintf(conn, "%s:%s", strings.TrimSpace(string(banner)), strings.ToUpper(string(req)))
				}(c)
			}
		}()

		<-sigCh
		return 0

	case "svc-consumer":
		conn, err := net.DialTimeout("unix", filepath.Join("svc", "echo"), 3*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial svc/echo: %v\n", err)
			return 1
		}
		defer func() { _ = conn.Close() }()

		if _, err := io.WriteString(conn, "plan9-stream-splice"); err != nil {
			fmt.Fprintf(os.Stderr, "write svc/echo: %v\n", err)
			return 1
		}
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		reply, err := io.ReadAll(conn)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read svc/echo: %v\n", err)
			return 1
		}
		fmt.Printf("CONSUMER_GOT=%s\n", string(reply))
		return 0

	case "fail-boot":
		fmt.Fprintln(os.Stderr, "probing devices")
		fmt.Fprintln(os.Stderr, "fatal: cannot bind rdma device")
		return 4

	default:
		return 2
	}
}

func setupNodeTestDirs(t *testing.T) (procDir, runDir, storeDir, srcRoot string) {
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
		_ = store.RemoveTree(storeDir)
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
	if hm.CPUs <= 0 {
		t.Fatalf("expected positive CPUs, got %d", hm.CPUs)
	}
	if hm.Load1 < 0 {
		t.Fatalf("negative Load1: %f", hm.Load1)
	}
	if runtime.GOOS == "linux" && hm.MemTotalMB == 0 {
		t.Fatalf("expected non-zero MemTotalMB on linux, got %+v", hm)
	}

	procDir, runDir, storeDir, _ := setupNodeTestDirs(t)
	node, err := NewNode(Config{
		NodeID:      "node0001",
		ProcDir:     procDir,
		RunDir:      runDir,
		StoreDir:    storeDir,
		SandboxMode: sandbox.ModeHost,
		MetricsFn: func() HostMetrics {
			return HostMetrics{CPUs: 40, Load1: 0.42, MemUsedMB: 4096, MemTotalMB: 32768}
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
	if !strings.Contains(string(rawStatus), "cpus=40 ") {
		t.Fatalf("expected cpus=40 in /status %q", string(rawStatus))
	}
	st, err := ParseNodeStatus(string(rawStatus))
	if err != nil {
		t.Fatalf("ParseNodeStatus(%q): %v", string(rawStatus), err)
	}
	if st.Node != "node0001" || st.OS != runtime.GOOS || st.Arch != runtime.GOARCH || st.CPUs != 40 ||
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
	procDir, runDir, storeDir, srcRoot := setupNodeTestDirs(t)

	cfg := Config{
		NodeID:      "node0001",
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
		`exec = "/bin/worker ` + testNodeWorkerArg + ` serve"`,
		"mem_max = 128M",
		"publish = svcapp:unix:/svc/listen/node.sock",
		"secret = secrets/svc.sops.yaml:fd -> fd:3",
		"secret = secrets/svc.sops.yaml:db -> mem:/run/secrets/db.key",
		"ready = unix:/svc/listen/node.sock 3s",
	}, "\n")
	if _, err := cloneFid.WriteAt(ctx, []byte(specText), 0); err != nil {
		t.Fatalf("WriteAt(/proc/clone): %v", err)
	}
	_ = cloneFid.Clunk(ctx)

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

	// Verify /svc/svcapp is live over 9P and disappears after stop.
	svcRaw, err := cli1.ReadFile(ctx, "/svc/svcapp")
	if err != nil {
		t.Fatalf("ReadFile(/svc/svcapp): %v", err)
	}
	eps, err := svc.ParseEndpoints(string(svcRaw))
	if err != nil || len(eps) != 1 || eps[0].PID != origPID {
		t.Fatalf("/svc/svcapp endpoints = (%+v, %v), want PID %d", eps, err, origPID)
	}

	outFid, err := cli1.WalkPath(ctx, "/proc/1/stdout")
	if err != nil {
		t.Fatalf("WalkPath(/proc/1/stdout): %v", err)
	}
	if err := outFid.Open(ctx, p9.OREAD); err != nil {
		t.Fatalf("Open(/proc/1/stdout): %v", err)
	}
	firstChunk, err := outFid.ReadChunk(ctx, 0, 4096)
	if err != nil || !strings.Contains(string(firstChunk), "NODE_BOOT") {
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

	if err := cli1.WriteFile(ctx, "/proc/1/ctl", []byte("signal USR1\n"), false); err != nil {
		t.Fatalf("signal USR1: %v", err)
	}
	usrChunk, err := outFid.ReadChunk(ctx, 0, 4096)
	if err != nil || !strings.Contains(string(usrChunk), "NODE_USR1\n") {
		t.Fatalf("post-Tflush stdout ReadChunk = (%q, %v)", string(usrChunk), err)
	}
	_ = outFid.Clunk(ctx)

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

	// Verify /svc/svcapp was re-published automatically during hitless Adopt.
	svcAdoptedRaw, err := cli2.ReadFile(ctx, "/svc/svcapp")
	if err != nil {
		t.Fatalf("ReadFile(/svc/svcapp) post-adopt: %v", err)
	}
	adoptedEps, err := svc.ParseEndpoints(string(svcAdoptedRaw))
	if err != nil || len(adoptedEps) != 1 || adoptedEps[0].PID != origPID {
		t.Fatalf("post-adopt /svc/svcapp = (%+v, %v)", adoptedEps, err)
	}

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
	if _, err := cli2.ReadFile(ctx, "/svc/svcapp"); err == nil {
		t.Fatal("expected /svc/svcapp to unpublish after stop")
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
		fmt.Sprintf("NODE_BOOT pid=%d fd3=fd3-val mem=mem-val\n", origPID),
		"NODE_USR1\n",
		"NODE_TERM\n",
	} {
		if !strings.Contains(string(fullOut), want) {
			t.Fatalf("replayed /proc/1/stdout missing %q:\n%s", want, string(fullOut))
		}
	}

	if err := cli2.WriteFile(ctx, "/proc/1/ctl", []byte("purge\n"), false); err != nil {
		t.Fatalf("purge /proc/1: %v", err)
	}
}

func TestTwoNodeStorePullOnMissAndCrossNodeSVCSplice(t *testing.T) {
	pkiDir := t.TempDir()
	caCert := filepath.Join(pkiDir, "ca.crt")
	caKey := filepath.Join(pkiDir, "ca.key")
	if _, err := transport.InitCA(transport.CAInitConfig{
		CommonName: "dragon-phase3-ca",
		CertPath:   caCert,
		KeyPath:    caKey,
	}); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	makeNodeTLS := func(id string) (*tls.Config, *tls.Config) {
		cert := filepath.Join(pkiDir, id+".crt")
		key := filepath.Join(pkiDir, id+".key")
		if _, err := transport.SignNode(transport.SignConfig{
			CACertPath: caCert,
			CAKeyPath:  caKey,
			Identity:   id,
			Hosts:      []string{"127.0.0.1", "localhost"},
			CertPath:   cert,
			KeyPath:    key,
		}); err != nil {
			t.Fatalf("SignNode(%s): %v", id, err)
		}
		sTLS, err := transport.LoadServerTLS(transport.TLSFiles{CACertPath: caCert, CertPath: cert, KeyPath: key})
		if err != nil {
			t.Fatalf("LoadServerTLS(%s): %v", id, err)
		}
		cTLS, err := transport.LoadClientTLS(transport.TLSFiles{CACertPath: caCert, CertPath: cert, KeyPath: key})
		if err != nil {
			t.Fatalf("LoadClientTLS(%s): %v", id, err)
		}
		return sTLS, cTLS
	}

	srvTLS1, cliTLS1 := makeNodeTLS("node0001")
	srvTLS2, cliTLS2 := makeNodeTLS("node0002")

	opCert := filepath.Join(pkiDir, "op01.crt")
	opKey := filepath.Join(pkiDir, "op01.key")
	if _, err := transport.SignClient(transport.SignConfig{
		CACertPath: caCert,
		CAKeyPath:  caKey,
		Identity:   "op01",
		CertPath:   opCert,
		KeyPath:    opKey,
	}); err != nil {
		t.Fatalf("SignClient: %v", err)
	}
	opTLS, err := transport.LoadClientTLS(transport.TLSFiles{CACertPath: caCert, CertPath: opCert, KeyPath: opKey})
	if err != nil {
		t.Fatalf("LoadClientTLS(op01): %v", err)
	}

	proc1, run1, store1, _ := setupNodeTestDirs(t)
	proc2, run2, store2, _ := setupNodeTestDirs(t)

	// Build a real self-contained artifact directory containing the compiled test executable
	// (copied so /store/<sha256> contains an actual regular executable + relative symlink).
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("ReadFile(exe): %v", err)
	}

	artSrc := t.TempDir()
	for _, sub := range []string{"bin", "etc"} {
		if err := os.MkdirAll(filepath.Join(artSrc, sub), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(artSrc, "bin", "worker.bin"), exeBytes, 0o755); err != nil {
		t.Fatalf("WriteFile worker.bin: %v", err)
	}
	if err := os.Symlink("worker.bin", filepath.Join(artSrc, "bin", "worker")); err != nil {
		t.Fatalf("Symlink worker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(artSrc, "etc", "banner.txt"), []byte("FROM-NODE0002-STORE\n"), 0o644); err != nil {
		t.Fatalf("WriteFile banner.txt: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	node2, err := NewNode(Config{
		NodeID:      "node0002",
		ProcDir:     proc2,
		RunDir:      run2,
		StoreDir:    store2,
		SandboxMode: sandbox.ModeHost,
		ClientTLS:   cliTLS2,
	})
	if err != nil {
		t.Fatalf("NewNode(node0002): %v", err)
	}
	defer func() { _ = node2.Close() }()

	// Pack artifact ONLY into node0002's store; node0001 starts with an empty store!
	hash, err := node2.Store().Pack(ctx, artSrc)
	if err != nil {
		t.Fatalf("node2.Store.Pack: %v", err)
	}

	node1, err := NewNode(Config{
		NodeID:      "node0001",
		ProcDir:     proc1,
		RunDir:      run1,
		StoreDir:    store1,
		SandboxMode: sandbox.ModeHost,
		ClientTLS:   cliTLS1,
	})
	if err != nil {
		t.Fatalf("NewNode(node0001): %v", err)
	}
	defer func() { _ = node1.Close() }()

	if node1.Store().Has(hash) {
		t.Fatal("node0001 store must start empty before pull-on-miss")
	}

	startMTLSNode := func(n *Node, srvTLS *tls.Config) (string, func()) {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatalf("Listen: %v", lerr)
		}
		n.SetSelfAddrs(ln.Addr().String())
		muxSrv, serr := transport.NewServer(transport.ServerConfig{
			TLS:       srvTLS,
			P9:        p9.NewServer(n.Tree(), p9.ServerConfig{}),
			SVCDialer: n.SVCDialer(),
		})
		if serr != nil {
			_ = ln.Close()
			t.Fatalf("transport.NewServer: %v", serr)
		}
		sCtx, sCancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = muxSrv.Serve(sCtx, ln)
			close(done)
		}()
		return ln.Addr().String(), func() {
			sCancel()
			_ = ln.Close()
			<-done
		}
	}

	addr2, stop2 := startMTLSNode(node2, srvTLS2)
	defer stop2()
	addr1, stop1 := startMTLSNode(node1, srvTLS1)
	defer stop1()

	p9Node2, _, err := transport.Dial9P(ctx, addr2, opTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(node0002): %v", err)
	}
	defer func() { _ = p9Node2.Close() }()

	p9Node1, _, err := transport.Dial9P(ctx, addr1, opTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(node0001): %v", err)
	}
	defer func() { _ = p9Node1.Close() }()

	// 1. Start echo.v1 provider on node0002 from /store/<hash>.
	if _, err := p9Node2.ReadFile(ctx, "/proc/clone"); err != nil {
		t.Fatalf("node0002 /proc/clone: %v", err)
	}
	providerSpec := strings.Join([]string{
		"name = echo-provider",
		"root = /store/" + hash,
		`exec = "/bin/worker ` + testNodeWorkerArg + ` svc-provider"`,
		"publish = echo.v1:unix:/svc/listen/echo.sock",
		"ready = unix:/svc/listen/echo.sock 4s",
	}, "\n")
	if err := p9Node2.WriteFile(ctx, "/proc/1/spec", []byte(providerSpec), true); err != nil {
		t.Fatalf("node0002 write spec: %v", err)
	}
	if err := p9Node2.WriteFile(ctx, "/proc/1/ctl", []byte("start\n"), false); err != nil {
		t.Fatalf("node0002 start provider: %v", err)
	}

	svc2Raw, err := p9Node2.ReadFile(ctx, "/svc/echo.v1")
	if err != nil || !strings.Contains(string(svc2Raw), "unix ") {
		t.Fatalf("node0002 /svc/echo.v1 = (%q, %v)", string(svc2Raw), err)
	}

	// 2. Point node0001's upstream /store and echo.v1 /svc route at node0002 via /ctl.
	ctlCmds := fmt.Sprintf("store %s\nroute echo.v1 %s\n", addr2, addr2)
	if err := p9Node1.WriteFile(ctx, "/ctl", []byte(ctlCmds), false); err != nil {
		t.Fatalf("node0001 /ctl store+route: %v", err)
	}

	// 3. Allocate and start consumer on node0001 referencing missing /store/<hash> and consuming echo.v1.
	if _, err := p9Node1.ReadFile(ctx, "/proc/clone"); err != nil {
		t.Fatalf("node0001 /proc/clone: %v", err)
	}
	consumerSpec := strings.Join([]string{
		"name = echo-consumer",
		"root = /store/" + hash,
		`exec = "/bin/worker ` + testNodeWorkerArg + ` svc-consumer"`,
		"restart = never",
		"consume = echo.v1:unix:/svc/echo",
	}, "\n")
	if err := p9Node1.WriteFile(ctx, "/proc/1/spec", []byte(consumerSpec), true); err != nil {
		t.Fatalf("node0001 write consumer spec: %v", err)
	}
	if err := p9Node1.WriteFile(ctx, "/proc/1/ctl", []byte("start\n"), false); err != nil {
		t.Fatalf("node0001 start consumer (with pipelined /store pull): %v", err)
	}

	waitBytes, err := p9Node1.ReadFile(ctx, "/proc/1/wait")
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(waitBytes)), "1 0 ") {
		stderrBytes, _ := p9Node1.ReadFile(ctx, "/proc/1/stderr")
		t.Fatalf("node0001 consumer wait = (%q, %v), stderr=%q", string(waitBytes), err, string(stderrBytes))
	}

	// Verify /store/<hash> was pulled and passes Merkle SHA-256 verification on node0001.
	if err := node1.Store().Verify(hash); err != nil {
		t.Fatalf("node1.Store.Verify(%s): %v", hash, err)
	}

	outBytes, err := p9Node1.ReadFile(ctx, "/proc/1/stdout")
	if err != nil {
		t.Fatalf("node0001 ReadFile(/proc/1/stdout): %v", err)
	}
	const wantLine = "CONSUMER_GOT=FROM-NODE0002-STORE:PLAN9-STREAM-SPLICE\n"
	if !bytes.Contains(outBytes, []byte(wantLine)) {
		t.Fatalf("node0001 consumer stdout = %q, want %q", string(outBytes), wantLine)
	}

	_ = p9Node1.WriteFile(ctx, "/proc/1/ctl", []byte("purge\n"), false)
	_ = p9Node2.WriteFile(ctx, "/proc/1/ctl", []byte("purge\n"), false)
}

func TestProcStartupFailurePropagatesRerror(t *testing.T) {
	procDir, runDir, storeDir, srcRoot := setupNodeTestDirs(t)

	node, err := NewNode(Config{
		NodeID:      "node0001",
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
		`exec = "/bin/worker ` + testNodeWorkerArg + ` fail-boot"`,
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
