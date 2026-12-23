package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aladrin/dragon"
	"github.com/aladrin/dragon/internal/node"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/store"
)

const testCLIWorkerArg = "__dragon_cli_worker__"

func TestMain(m *testing.M) {
	if sandbox.MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == "shim" {
		os.Exit(runShim(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == testCLIWorkerArg {
		os.Exit(runCLITestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runCLITestWorker(extra []string) int {
	if len(extra) > 0 {
		return runFleetTestWorker(extra)
	}

	fd3 := os.NewFile(3, "secret-fd3")
	secBytes, err := io.ReadAll(fd3)
	_ = fd3.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read fd3: %v\n", err)
		return 1
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGUSR1, syscall.SIGTERM)

	sockRel := filepath.Join("svc", "listen", "cli.sock")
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

	fmt.Printf("CLI_BOOT pid=%d secret=%s\n", os.Getpid(), string(secBytes))
	for sig := range sigCh {
		switch sig {
		case syscall.SIGUSR1:
			fmt.Println("CLI_USR1")
		case syscall.SIGTERM:
			fmt.Println("CLI_TERM")
			return 0
		}
	}
	return 0
}

func TestCLIDispatch(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if got := strings.TrimSpace(out.String()); got != dragon.VersionBanner() {
		t.Fatalf("version output = %q, want %q", got, dragon.VersionBanner())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "dragon node") || !strings.Contains(out.String(), "dragon keeper") {
		t.Fatalf("help output missing expected usage text: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"node", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("node -h exit = %d, want 0", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"keeper", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("keeper -h exit = %d, want 0", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"mount", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("mount -h exit = %d, want 0", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"mount"}, &out, &errOut); code != 2 {
		t.Fatalf("mount missing-arg exit = %d, want 2", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"store", "gc", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("store gc -h exit = %d, want 0", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"store"}, &out, &errOut); code != 2 {
		t.Fatalf("store missing-subcommand exit = %d, want 2", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"shim"}, &out, &errOut); code != 2 {
		t.Fatalf("shim missing-arg exit = %d, want 2", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"shim", "1"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "empty bootstrap config") {
		t.Fatalf("shim empty-stdin = (%d, %q), want exit 1 with empty bootstrap config", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("no-args exit = %d, want 2", code)
	}
}

type syncBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newSyncBuffer() *syncBuffer {
	return &syncBuffer{notify: make(chan struct{})}
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	ch := b.notify
	b.notify = make(chan struct{})
	b.mu.Unlock()
	close(ch)
	return n, err
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	s := b.buf.String()
	b.mu.Unlock()
	return s
}

func (b *syncBuffer) waitContains(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		b.mu.Lock()
		cur := b.buf.String()
		ch := b.notify
		b.mu.Unlock()
		if strings.Contains(cur, substr) {
			return cur
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for %q in output %q", substr, cur)
		}
		select {
		case <-ch:
		case <-time.After(rem):
		}
	}
}

func TestEndToEndCLIOverMTLS(t *testing.T) {
	pkiDir := t.TempDir()

	// Short runtime base path keeps UNIX domain control socket paths under 100 bytes.
	rtBase, err := os.MkdirTemp("", "drg-c-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = store.RemoveTree(filepath.Join(rtBase, "st"))
		_ = os.RemoveAll(rtBase)
	})

	procDir := filepath.Join(rtBase, "p")
	runDir := filepath.Join(rtBase, "r")
	storeDir := filepath.Join(rtBase, "st")
	srcRoot := filepath.Join(rtBase, "root")
	if err := os.MkdirAll(filepath.Join(srcRoot, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll srcRoot: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("ReadFile exe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcRoot, "bin", "worker.bin"), exeBytes, 0o755); err != nil {
		t.Fatalf("WriteFile worker.bin: %v", err)
	}
	if err := os.Symlink("worker.bin", filepath.Join(srcRoot, "bin", "worker")); err != nil {
		t.Fatalf("Symlink worker: %v", err)
	}

	// Pack artifact into /store/<sha256> via `dragon store pack`, plus an unused artifact for `store gc`.
	var packOut, packErr bytes.Buffer
	if code := run([]string{"store", "pack", "-store-dir", storeDir, srcRoot}, &packOut, &packErr); code != 0 {
		t.Fatalf("dragon store pack failed (%d): %s", code, packErr.String())
	}
	storeRef := strings.TrimSpace(packOut.String())
	if !strings.HasPrefix(storeRef, "/store/") {
		t.Fatalf("unexpected store pack output %q", storeRef)
	}

	unusedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(unusedDir, "unused.txt"), []byte("prune-me\n"), 0o644); err != nil {
		t.Fatalf("WriteFile unused: %v", err)
	}
	packOut.Reset()
	packErr.Reset()
	if code := run([]string{"store", "pack", "-store-dir", storeDir, unusedDir}, &packOut, &packErr); code != 0 {
		t.Fatalf("pack unused failed (%d): %s", code, packErr.String())
	}
	unusedRef := strings.TrimSpace(packOut.String())

	packOut.Reset()
	packErr.Reset()
	if code := run([]string{"store", "verify", "-store-dir", storeDir, storeRef}, &packOut, &packErr); code != 0 {
		t.Fatalf("dragon store verify failed (%d): %s", code, packErr.String())
	}

	// 1. Provision Ed25519 Root CA, node0001 node cert, and op01 operator cert via `dragon ca`.
	for _, argv := range [][]string{
		{"ca", "init", "-dir", pkiDir, "-cn", "dragon-e2e-ca"},
		{"ca", "sign-node", "-dir", pkiDir, "-hosts", "127.0.0.1,localhost", "node0001"},
		{"ca", "sign-client", "-dir", pkiDir, "op01"},
	} {
		var out, errOut bytes.Buffer
		if code := run(argv, &out, &errOut); code != 0 {
			t.Fatalf("dragon %v failed (code=%d): %s", argv, code, errOut.String())
		}
	}

	caCert := filepath.Join(pkiDir, "ca.crt")
	nodeCert := filepath.Join(pkiDir, "node0001.crt")
	nodeKey := filepath.Join(pkiDir, "node0001.key")
	opCert := filepath.Join(pkiDir, "op01.crt")
	opKey := filepath.Join(pkiDir, "op01.key")

	// 2. Write node.conf and provide a helper to launch/stop `dragon node`.
	confPath := filepath.Join(pkiDir, "node.conf")
	confBody := strings.Join([]string{
		"# dragon node test config",
		"listen = 127.0.0.1:0",
		"node = node0001",
		"ca = " + caCert,
		"cert = " + nodeCert,
		"key = " + nodeKey,
		"proc_dir = " + procDir,
		"run_dir = " + runDir,
		"store_dir = " + storeDir,
		"sandbox_mode = host",
		"",
	}, "\n")
	if err := os.WriteFile(confPath, []byte(confBody), 0o600); err != nil {
		t.Fatalf("write node.conf: %v", err)
	}

	startNode := func() (addr, readyLine string, stopFn func()) {
		t.Helper()
		nodeCtx, nodeCancel := context.WithCancel(context.Background())
		nodeOut := newSyncBuffer()
		nodeErr := newSyncBuffer()
		nodeDone := make(chan int, 1)
		go func() {
			nodeDone <- runContext(nodeCtx, []string{"node", "-config", confPath}, nil, nodeOut, nodeErr)
		}()
		stop := func() {
			nodeCancel()
			select {
			case code := <-nodeDone:
				if code != 0 {
					t.Fatalf("dragon node exit = %d, stderr = %s", code, nodeErr.String())
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for dragon node shutdown")
			}
		}
		line := nodeOut.waitContains(t, "state=ready", 3*time.Second)
		for _, field := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(field, "addr="); ok {
				addr = v
				break
			}
		}
		if addr == "" {
			stop()
			t.Fatalf("failed to extract addr= from node readiness banner %q", line)
		}
		return addr, line, stop
	}

	addr, _, stopNode1 := startNode()
	node1Stopped := false
	defer func() {
		if !node1Stopped {
			stopNode1()
		}
		if leftover, derr := shim.Discover(context.Background(), procDir); derr == nil {
			for _, cli := range leftover {
				_ = cli.Purge(context.Background())
			}
		}
	}()

	cliFlags := func(targetAddr string) []string {
		return []string{"-addr", targetAddr, "-ca", caCert, "-cert", opCert, "-key", opKey}
	}
	execCLIAt := func(targetAddr, sub string, stdinText string, extra ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		argv := append([]string{sub}, cliFlags(targetAddr)...)
		argv = append(argv, extra...)
		code := runContext(context.Background(), argv, strings.NewReader(stdinText), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// 3. Verify `dragon mount -backend unix` bridges raw 9P2000 over mTLS cleanly.
	mountSock := filepath.Join(rtBase, "mnt.sock")
	mntCtx, mntCancel := context.WithCancel(context.Background())
	mntOut := newSyncBuffer()
	mntErr := newSyncBuffer()
	mntDone := make(chan int, 1)
	mntArgv := append([]string{"mount"}, cliFlags(addr)...)
	mntArgv = append([]string(nil), append(mntArgv, "-backend", "unix", mountSock)...)
	go func() {
		mntDone <- runContext(mntCtx, mntArgv, nil, mntOut, mntErr)
	}()
	mntOut.waitContains(t, "state=mounted", 3*time.Second)

	uConn, err := net.Dial("unix", mountSock)
	if err != nil {
		mntCancel()
		t.Fatalf("Dial mountSock: %v", err)
	}
	uCli, err := p9.NewClient(context.Background(), uConn, p9.ClientConfig{})
	if err != nil {
		_ = uConn.Close()
		mntCancel()
		t.Fatalf("p9.NewClient(mountSock): %v", err)
	}
	mntStBytes, err := uCli.ReadFile(context.Background(), "/status")
	_ = uCli.Close()
	if err != nil || !strings.Contains(string(mntStBytes), "node=node0001") {
		mntCancel()
		t.Fatalf("mountSock ReadFile(/status) = (%q, %v)", string(mntStBytes), err)
	}
	mntCancel()
	if mCode := <-mntDone; mCode != 0 {
		t.Fatalf("dragon mount exit = %d, err = %s", mCode, mntErr.String())
	}

	// 4. Verify `dragon ls` on `/` and `/store/<sha256>/bin`.
	code, out, errStr := execCLIAt(addr, "ls", "", "/")
	if code != 0 {
		t.Fatalf("dragon ls / failed (%d): %s", code, errStr)
	}
	if got := strings.Fields(out); strings.Join(got, ",") != "ctl,events,proc,status,store,svc" {
		t.Fatalf("dragon ls / = %q", out)
	}

	code, out, errStr = execCLIAt(addr, "ls", "", "-l", storeRef+"/bin")
	if code != 0 || !strings.Contains(out, "lrwxrwxrwx") || !strings.Contains(out, "-r-xr-xr-x") {
		t.Fatalf("dragon ls -l %s/bin failed (%d): out=%q err=%q", storeRef, code, out, errStr)
	}

	// 5. Verify `dragon stat /status /ctl`, `cat /status`, and `tail -n 1 /status`.
	code, out, errStr = execCLIAt(addr, "stat", "", "/status", "/ctl")
	if code != 0 || !strings.Contains(out, "path=/status") || !strings.Contains(out, "path=/ctl") {
		t.Fatalf("dragon stat failed (%d): out=%q err=%q", code, out, errStr)
	}

	code, out, errStr = execCLIAt(addr, "cat", "", "/status")
	if code != 0 {
		t.Fatalf("dragon cat /status failed (%d): %s", code, errStr)
	}
	nodeSt, err := node.ParseNodeStatus(out)
	if err != nil || nodeSt.Node != "node0001" || nodeSt.CPUs <= 0 || nodeSt.Epoch != 0 || nodeSt.Keeper != "none" || nodeSt.Procs != 0 {
		t.Fatalf("ParseNodeStatus(%q) = (%+v, %v)", out, nodeSt, err)
	}

	code, out, errStr = execCLIAt(addr, "tail", "", "-n", "1", "/status")
	if code != 0 || strings.Count(out, "\n") != 1 {
		t.Fatalf("dragon tail -n 1 /status failed (%d): out=%q err=%q", code, out, errStr)
	}

	// 6. Verify synchronous `dragon write /ctl` and stale-epoch Rerror propagation.
	code, _, errStr = execCLIAt(addr, "write", "", "/ctl", "claim", "1", "keeper01")
	if code != 0 {
		t.Fatalf("dragon write claim 1 failed (%d): %s", code, errStr)
	}

	code, _, errStr = execCLIAt(addr, "write", "", "/ctl", "claim", "1", "keeper01")
	if code == 0 || !strings.Contains(errStr, "stale claim epoch") {
		t.Fatalf("expected stale claim to fail with Rerror, got code=%d err=%q", code, errStr)
	}

	// 7. Verify `dragon tail -f /events` replays history, tails live writes, and exits 0 via 9P Tflush.
	tailCtx, tailCancel := context.WithCancel(context.Background())
	tailOut := newSyncBuffer()
	tailErr := newSyncBuffer()
	tailDone := make(chan int, 1)
	tailArgv := append([]string{"tail"}, cliFlags(addr)...)
	tailArgv = append(tailArgv, "-f", "-n", "10", "/events")
	go func() {
		tailDone <- runContext(tailCtx, tailArgv, nil, tailOut, tailErr)
	}()

	tailOut.waitContains(t, "event=boot node=node0001", 3*time.Second)
	tailOut.waitContains(t, "event=claim node=node0001 epoch=1 keeper=keeper01 peer=op01", 3*time.Second)

	code, _, errStr = execCLIAt(addr, "write", "claim 2 keeper02\n", "/ctl", "-")
	if code != 0 {
		tailCancel()
		t.Fatalf("dragon write stdin claim 2 failed (%d): %s", code, errStr)
	}
	tailOut.waitContains(t, "event=claim node=node0001 epoch=2 keeper=keeper02 peer=op01", 3*time.Second)

	tailCancel()
	select {
	case tCode := <-tailDone:
		if tCode != 0 {
			t.Fatalf("dragon tail -f exit = %d, stderr = %s", tCode, tailErr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for dragon tail -f Tflush shutdown")
	}

	// 8. Allocate /proc/1 via /proc/clone, load jobfile(5) referencing /store/<sha256>, stage RAM secret, and start workload.
	code, out, errStr = execCLIAt(addr, "cat", "", "/proc/clone")
	if code != 0 || strings.TrimSpace(out) != "1" {
		t.Fatalf("dragon cat /proc/clone = (%d, %q, %q), want id 1", code, out, errStr)
	}

	specBody := strings.Join([]string{
		"name = cliapp",
		"root = " + storeRef,
		`exec = "/bin/worker ` + testCLIWorkerArg + `"`,
		"mem_max = 64M",
		"publish = cliapp:unix:/svc/listen/cli.sock",
		"secret = secrets/cli.sops.yaml:token -> fd:3",
		"ready = unix:/svc/listen/cli.sock 3s",
		"",
	}, "\n")
	if code, _, errStr = execCLIAt(addr, "write", specBody, "/proc/1/spec", "-"); code != 0 {
		t.Fatalf("write /proc/1/spec failed (%d): %s", code, errStr)
	}

	secB64 := base64.StdEncoding.EncodeToString([]byte("mtls-ram-secret"))
	if code, _, errStr = execCLIAt(addr, "write", "", "/proc/1/ctl", "secret", "fd:3", secB64); code != 0 {
		t.Fatalf("stage /proc/1/ctl secret failed (%d): %s", code, errStr)
	}
	if code, _, errStr = execCLIAt(addr, "write", "", "/proc/1/ctl", "start"); code != 0 {
		t.Fatalf("start /proc/1/ctl failed (%d): %s", code, errStr)
	}

	// Verify `dragon store gc` prunes unusedRef while protecting live storeRef referenced by /proc/1!
	var gcOut, gcErr bytes.Buffer
	if code := run([]string{
		"store", "gc",
		"-store-dir", storeDir,
		"-proc-dir", procDir,
		"-jobs-dir", filepath.Join(rtBase, "no-jobs"),
		"-grace", "0s",
	}, &gcOut, &gcErr); code != 0 {
		t.Fatalf("dragon store gc failed (%d): %s", code, gcErr.String())
	}
	if strings.TrimSpace(gcOut.String()) != unusedRef {
		t.Fatalf("dragon store gc output = %q, want %q", gcOut.String(), unusedRef)
	}
	packOut.Reset()
	packErr.Reset()
	if code := run([]string{"store", "ls", "-store-dir", storeDir}, &packOut, &packErr); code != 0 || strings.TrimSpace(packOut.String()) != storeRef {
		t.Fatalf("post-gc store ls = (%d, %q, %q), want %q", code, packOut.String(), packErr.String(), storeRef)
	}

	code, out, errStr = execCLIAt(addr, "cat", "", "/svc/cliapp")
	if code != 0 || !strings.Contains(out, "unix ") {
		t.Fatalf("cat /svc/cliapp = (%d, %q, %q)", code, out, errStr)
	}

	code, out, errStr = execCLIAt(addr, "cat", "", "/proc/1/status")
	if code != 0 {
		t.Fatalf("cat /proc/1/status failed (%d): %s", code, errStr)
	}
	procSt, err := shim.ParseStatusLine(out)
	if err != nil || procSt.State != shim.StateRunning || procSt.PID <= 0 {
		t.Fatalf("running /proc/1/status = (%+v, %v)", procSt, err)
	}
	origPID := procSt.PID

	// 9. Hitless `dragon node` restart: stop node daemon #1, verify workload PID stays alive,
	//    start node daemon #2, and confirm /proc/1 and /svc/cliapp are re-adopted with identical PID.
	stopNode1()
	node1Stopped = true

	if err := syscall.Kill(origPID, 0); err != nil {
		t.Fatalf("workload PID %d died during dragon node restart: %v", origPID, err)
	}

	addr2, ready2, stopNode2 := startNode()
	defer stopNode2()
	if !strings.Contains(ready2, "adopted=1") {
		t.Fatalf("second dragon node banner missing adopted=1: %q", ready2)
	}

	code, out, errStr = execCLIAt(addr2, "cat", "", "/svc/cliapp")
	if code != 0 || !strings.Contains(out, fmt.Sprintf("pid %d", origPID)) {
		t.Fatalf("re-adopted /svc/cliapp = (%d, %q, %q)", code, out, errStr)
	}

	code, out, errStr = execCLIAt(addr2, "cat", "", "/proc/1/status")
	if code != 0 {
		t.Fatalf("re-adopted cat /proc/1/status failed (%d): %s", code, errStr)
	}
	adoptedSt, err := shim.ParseStatusLine(out)
	if err != nil || adoptedSt.PID != origPID || adoptedSt.State != shim.StateRunning {
		t.Fatalf("re-adopted status = (%+v, %v), want PID=%d running", adoptedSt, err, origPID)
	}

	if code, _, errStr = execCLIAt(addr2, "write", "", "/proc/1/ctl", "signal", "USR1"); code != 0 {
		t.Fatalf("signal USR1 failed (%d): %s", code, errStr)
	}
	time.Sleep(50 * time.Millisecond)

	if code, _, errStr = execCLIAt(addr2, "write", "", "/proc/1/ctl", "stop"); code != 0 {
		t.Fatalf("stop /proc/1/ctl failed (%d): %s", code, errStr)
	}

	code, out, errStr = execCLIAt(addr2, "cat", "", "/proc/1/wait")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "1 0 ") {
		t.Fatalf("cat /proc/1/wait = (%d, %q, %q), want '1 0 ...'", code, out, errStr)
	}

	code, out, errStr = execCLIAt(addr2, "cat", "", "/proc/1/stdout")
	if code != 0 {
		t.Fatalf("cat /proc/1/stdout failed (%d): %s", code, errStr)
	}
	for _, want := range []string{
		fmt.Sprintf("CLI_BOOT pid=%d secret=mtls-ram-secret\n", origPID),
		"CLI_USR1\n",
		"CLI_TERM\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("/proc/1/stdout missing %q:\n%s", want, out)
		}
	}

	if code, _, errStr = execCLIAt(addr2, "write", "", "/proc/1/ctl", "purge"); code != 0 {
		t.Fatalf("purge /proc/1/ctl failed (%d): %s", code, errStr)
	}

	code, out, errStr = execCLIAt(addr2, "cat", "", "/status")
	if code != 0 {
		t.Fatalf("post-purge /status failed (%d): %s", code, errStr)
	}
	finalNodeSt, err := node.ParseNodeStatus(out)
	if err != nil || finalNodeSt.Procs != 0 {
		t.Fatalf("post-purge ParseNodeStatus(%q) = (%+v, %v), want Procs=0", out, finalNodeSt, err)
	}
}
