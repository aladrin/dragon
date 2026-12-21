package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aladrin/dragon"
)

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
	if !strings.Contains(out.String(), "dragon keeper") {
		t.Fatalf("help output missing expected usage text: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"keeper"}, &out, &errOut); code != 1 {
		t.Fatalf("stub command exit = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "not yet implemented") {
		t.Fatalf("stub stderr = %q, want not yet implemented", errOut.String())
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

	// 1. Provision Ed25519 Root CA, cpu01 node cert, and op01 operator cert via `dragon ca`.
	for _, argv := range [][]string{
		{"ca", "init", "-dir", pkiDir, "-cn", "dragon-e2e-ca"},
		{"ca", "sign-node", "-dir", pkiDir, "-hosts", "127.0.0.1,localhost", "cpu01"},
		{"ca", "sign-client", "-dir", pkiDir, "op01"},
	} {
		var out, errOut bytes.Buffer
		if code := run(argv, &out, &errOut); code != 0 {
			t.Fatalf("dragon %v failed (code=%d): %s", argv, code, errOut.String())
		}
	}

	caCert := filepath.Join(pkiDir, "ca.crt")
	nodeCert := filepath.Join(pkiDir, "cpu01.crt")
	nodeKey := filepath.Join(pkiDir, "cpu01.key")
	opCert := filepath.Join(pkiDir, "op01.crt")
	opKey := filepath.Join(pkiDir, "op01.key")

	// 2. Write a cpu.conf file and launch `dragon cpu` on an ephemeral loopback port.
	confPath := filepath.Join(pkiDir, "cpu.conf")
	confBody := strings.Join([]string{
		"# dragon cpu test config",
		"listen = 127.0.0.1:0",
		"node = cpu01",
		"ca = " + caCert,
		"cert = " + nodeCert,
		"key = " + nodeKey,
		"",
	}, "\n")
	if err := os.WriteFile(confPath, []byte(confBody), 0o600); err != nil {
		t.Fatalf("write cpu.conf: %v", err)
	}

	cpuCtx, cpuCancel := context.WithCancel(context.Background())
	cpuOut := newSyncBuffer()
	cpuErr := newSyncBuffer()
	cpuDone := make(chan int, 1)
	go func() {
		cpuDone <- runContext(cpuCtx, []string{"cpu", "-config", confPath}, nil, cpuOut, cpuErr)
	}()
	defer func() {
		cpuCancel()
		select {
		case code := <-cpuDone:
			if code != 0 {
				t.Fatalf("dragon cpu exit = %d, stderr = %s", code, cpuErr.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for dragon cpu shutdown")
		}
	}()

	readyLine := cpuOut.waitContains(t, "state=ready", 3*time.Second)
	var addr string
	for _, field := range strings.Fields(readyLine) {
		if v, ok := strings.CutPrefix(field, "addr="); ok {
			addr = v
			break
		}
	}
	if addr == "" {
		t.Fatalf("failed to extract addr= from cpu readiness banner %q", readyLine)
	}

	cliFlags := []string{"-addr", addr, "-ca", caCert, "-cert", opCert, "-key", opKey}
	execCLI := func(sub string, extra ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		argv := append([]string{sub}, cliFlags...)
		argv = append(argv, extra...)
		code := run(argv, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// 3. Verify `dragon ls` and `dragon ls -l /`.
	code, out, errStr := execCLI("ls", "/")
	if code != 0 {
		t.Fatalf("dragon ls / failed (%d): %s", code, errStr)
	}
	if got := strings.Fields(out); strings.Join(got, ",") != "ctl,events,proc,status,store,svc" {
		t.Fatalf("dragon ls / = %q", out)
	}

	code, out, errStr = execCLI("ls", "-l", "/")
	if code != 0 || !strings.Contains(out, "dr-xr-xr-x") || !strings.Contains(out, "--w--w--w-") {
		t.Fatalf("dragon ls -l / failed (%d): out=%q err=%q", code, out, errStr)
	}

	// 4. Verify `dragon stat /status /ctl`.
	code, out, errStr = execCLI("stat", "/status", "/ctl")
	if code != 0 || !strings.Contains(out, "path=/status") || !strings.Contains(out, "path=/ctl") {
		t.Fatalf("dragon stat failed (%d): out=%q err=%q", code, out, errStr)
	}

	// 5. Verify `dragon cat /status` and non-follow `dragon tail -n 2 /status`.
	code, out, errStr = execCLI("cat", "/status")
	if code != 0 || !strings.Contains(out, "node=cpu01\n") || !strings.Contains(out, "epoch=0\nkeeper=none\n") {
		t.Fatalf("dragon cat /status failed (%d): out=%q err=%q", code, out, errStr)
	}

	code, out, errStr = execCLI("tail", "-n", "2", "/status")
	if code != 0 || strings.Count(out, "\n") != 2 {
		t.Fatalf("dragon tail -n 2 /status failed (%d): out=%q err=%q", code, out, errStr)
	}

	// 6. Verify synchronous `dragon write /ctl` and stale-epoch Rerror propagation.
	code, _, errStr = execCLI("write", "/ctl", "claim", "1", "keeper01")
	if code != 0 {
		t.Fatalf("dragon write claim 1 failed (%d): %s", code, errStr)
	}

	code, _, errStr = execCLI("write", "/ctl", "claim", "1", "keeper01")
	if code == 0 || !strings.Contains(errStr, "stale claim epoch") {
		t.Fatalf("expected stale claim to fail with Rerror, got code=%d err=%q", code, errStr)
	}

	// 7. Verify `dragon tail -f /events` replays history, tails live writes from stdin,
	//    and exits 0 cleanly via 9P Tflush when canceled.
	tailCtx, tailCancel := context.WithCancel(context.Background())
	tailOut := newSyncBuffer()
	tailErr := newSyncBuffer()
	tailDone := make(chan int, 1)
	tailArgv := append([]string{"tail"}, cliFlags...)
	tailArgv = append(tailArgv, "-f", "-n", "10", "/events")
	go func() {
		tailDone <- runContext(tailCtx, tailArgv, nil, tailOut, tailErr)
	}()

	tailOut.waitContains(t, "event=boot node=cpu01", 3*time.Second)
	tailOut.waitContains(t, "event=claim node=cpu01 epoch=1 keeper=keeper01 peer=op01", 3*time.Second)

	// Issue a second claim via stdin (`-`) while `dragon tail -f` is blocked at live tip.
	var wOut, wErr bytes.Buffer
	writeArgv := append([]string{"write"}, cliFlags...)
	writeArgv = append(writeArgv, "/ctl", "-")
	if wCode := runContext(context.Background(), writeArgv, strings.NewReader("claim 2 keeper02\n"), &wOut, &wErr); wCode != 0 {
		tailCancel()
		t.Fatalf("dragon write stdin claim 2 failed (%d): %s", wCode, wErr.String())
	}

	tailOut.waitContains(t, "event=claim node=cpu01 epoch=2 keeper=keeper02 peer=op01", 3*time.Second)

	tailCancel()
	select {
	case tCode := <-tailDone:
		if tCode != 0 {
			t.Fatalf("dragon tail -f exit = %d, stderr = %s", tCode, tailErr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for dragon tail -f Tflush shutdown")
	}

	code, out, errStr = execCLI("cat", "/status")
	if code != 0 || !strings.Contains(out, "epoch=2\nkeeper=keeper02\n") {
		t.Fatalf("post-claim /status = (%d, %q, %q)", code, out, errStr)
	}
}
