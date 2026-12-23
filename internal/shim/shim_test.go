package shim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/sandbox"
)

const testShimWorkerArg = "__dragon_shim_worker__"

func TestMain(m *testing.M) {
	if sandbox.MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == "shim" {
		os.Exit(RunDaemon(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == testShimWorkerArg {
		os.Exit(runShimTestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runShimTestWorker(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "daemon":
		fd3File := os.NewFile(3, "secret-fd3")
		fd3Bytes, err := io.ReadAll(fd3File)
		_ = fd3File.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fd:3: %v\n", err)
			return 1
		}
		memBytes, err := os.ReadFile(filepath.Join("run", "secrets", "api.key"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read mem secret: %v\n", err)
			return 1
		}

		sigCh := make(chan os.Signal, 4)
		signal.Notify(sigCh, syscall.SIGUSR1, syscall.SIGTERM)

		sockRel := filepath.Join("svc", "listen", "app.sock")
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

		fmt.Printf("BOOT pid=%d fd3=%s mem=%s\n", os.Getpid(), string(fd3Bytes), string(memBytes))

		for sig := range sigCh {
			switch sig {
			case syscall.SIGUSR1:
				fmt.Println("GOT_USR1")
			case syscall.SIGTERM:
				fmt.Println("GOT_TERM")
				return 0
			}
		}
		return 0

	case "fail-boot":
		fmt.Fprintln(os.Stderr, "init warning: checking config")
		fmt.Fprintln(os.Stderr, "fatal: missing upstream database socket")
		return 3

	case "flaky":
		marker := filepath.Join("tmp", "first-attempt.done")
		sockRel := filepath.Join("svc", "listen", "flaky.sock")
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

		if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
			_ = os.WriteFile(marker, []byte("1"), 0o600)
			fmt.Println("ATTEMPT=1")
			time.Sleep(80 * time.Millisecond)
			fmt.Fprintln(os.Stderr, "worker crashed on attempt 1")
			return 7
		}

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)
		fmt.Println("ATTEMPT=2")
		<-sigCh
		return 0

	default:
		return 2
	}
}

func shortScratchDir(t *testing.T) (baseDir, procDir, runDir, srcRoot string) {
	t.Helper()
	base, err := os.MkdirTemp("", "drg-s-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	procDir = filepath.Join(base, "p")
	runDir = filepath.Join(base, "r")
	srcRoot = filepath.Join(base, "s")
	if err := os.MkdirAll(filepath.Join(srcRoot, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll srcRoot: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	if err := os.Symlink(exe, filepath.Join(srcRoot, "bin", "worker")); err != nil {
		t.Fatalf("Symlink worker: %v", err)
	}
	return base, procDir, runDir, srcRoot
}

func TestHitlessDaemonRestartSecretsAndStreams(t *testing.T) {
	_, procDir, runDir, srcRoot := shortScratchDir(t)

	// Plant a stale ECONNREFUSED UNIX socket to verify Discover prunes dead shims.
	deadSlot := filepath.Join(procDir, "dead-99")
	if err := os.MkdirAll(deadSlot, 0o700); err != nil {
		t.Fatalf("MkdirAll deadSlot: %v", err)
	}
	deadSock := filepath.Join(deadSlot, "ctl")
	deadLn, err := net.Listen("unix", deadSock)
	if err != nil {
		t.Fatalf("Listen deadSock: %v", err)
	}
	if ul, ok := deadLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = deadLn.Close()

	specText := strings.Join([]string{
		"name = web",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testShimWorkerArg + ` daemon"`,
		"mem_max = 128M",
		"publish = web:unix:/svc/listen/app.sock",
		"secret = secrets/web.sops.yaml:tok -> fd:3",
		"secret = secrets/web.sops.yaml:key -> mem:/run/secrets/api.key",
		"ready = unix:/svc/listen/app.sock 3s",
	}, "\n")
	parsed, err := jobfile.ParseString(specText)
	if err != nil {
		t.Fatalf("ParseString: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, err := Spawn(ctx, SpawnOptions{
		Config: BootstrapConfig{
			ID:        "1",
			JobName:   "web.0",
			SpecText:  specText,
			Mode:      sandbox.ModeHost,
			ProcDir:   procDir,
			RunDir:    runDir,
			StopGrace: 2 * time.Second,
			Secrets: EncodeSecrets([]sandbox.SecretPayload{
				{Mount: parsed.Secrets[0], Data: []byte("fd3-token")},
				{Mount: parsed.Secrets[1], Data: []byte("ram-api-key")},
			}),
		},
	})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.Purge(context.Background())
	})

	allocSt, err := cli.Status(ctx)
	if err != nil || allocSt.State != StateAlloc || allocSt.Job != "web.0" || allocSt.MaxMemMB != 128 {
		t.Fatalf("initial Status = (%+v, %v)", allocSt, err)
	}

	runSt, err := cli.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if runSt.State != StateRunning || runSt.PID <= 0 {
		t.Fatalf("running Status = %+v", runSt)
	}
	origPID := runSt.PID

	nsBytes, err := cli.NS(ctx)
	if err != nil || !strings.Contains(string(nsBytes), "svc_publish=web:unix:/svc/listen/app.sock\n") {
		t.Fatalf("NS = (%q, %v)", string(nsBytes), err)
	}
	specBytes, err := cli.Spec(ctx)
	if err != nil || !strings.Contains(string(specBytes), "name = web\n") {
		t.Fatalf("Spec = (%q, %v)", string(specBytes), err)
	}

	// Simulate `dragon node` stopping and restarting: drop cli and re-discover from procDir.
	cli = nil
	if err := syscall.Kill(origPID, 0); err != nil {
		t.Fatalf("workload PID %d died when client disconnected: %v", origPID, err)
	}

	adopted, err := Discover(ctx, procDir)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if _, err := os.Stat(deadSlot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale dead-99 slot to be pruned, stat err=%v", err)
	}
	if len(adopted) != 1 || adopted[0].ID() != "1" {
		t.Fatalf("Discover returned %d clients, want 1 with ID=1", len(adopted))
	}
	reattached := adopted[0]
	cli = reattached

	postSt, err := reattached.Status(ctx)
	if err != nil || postSt.PID != origPID || postSt.State != StateRunning {
		t.Fatalf("re-adopted Status = (%+v, %v), want PID=%d running", postSt, err, origPID)
	}

	// Open a live replay stdout stream, deliver SIGUSR1, then Stop and verify clean EOF.
	outStream, err := reattached.Stream(ctx, StreamStdout, false)
	if err != nil {
		t.Fatalf("Stream(stdout): %v", err)
	}
	defer func() { _ = outStream.Close() }()

	if err := reattached.Signal(ctx, "USR1"); err != nil {
		t.Fatalf("Signal(USR1): %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap, serr := reattached.Snapshot(ctx, StreamStdout)
		if serr == nil && strings.Contains(string(snap), "GOT_USR1\n") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := reattached.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	ws, err := reattached.Wait(ctx)
	if err != nil || ws.ID != "1" || ws.ExitCode != 0 {
		t.Fatalf("Wait = (%+v, %v), want exit 0", ws, err)
	}

	allStdout, err := io.ReadAll(outStream)
	if err != nil {
		t.Fatalf("ReadAll(stdout stream): %v", err)
	}
	gotOut := string(allStdout)
	wantBoot := fmt.Sprintf("BOOT pid=%d fd3=fd3-token mem=ram-api-key\n", origPID)
	for _, want := range []string{wantBoot, "GOT_USR1\n", "GOT_TERM\n"} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("stdout stream missing %q:\n%s", want, gotOut)
		}
	}

	if err := reattached.Purge(ctx); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := os.Stat(reattached.SocketPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ctl socket to be removed after Purge, err=%v", err)
	}
}

func TestStartupFailureReportsLastStderrLine(t *testing.T) {
	_, procDir, runDir, srcRoot := shortScratchDir(t)

	specText := strings.Join([]string{
		"name = badapp",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testShimWorkerArg + ` fail-boot"`,
		"restart = never",
		"ready = delay:1s",
	}, "\n")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := Spawn(ctx, SpawnOptions{
		Config: BootstrapConfig{
			ID:       "2",
			JobName:  "badapp.0",
			SpecText: specText,
			Mode:     sandbox.ModeHost,
			ProcDir:  procDir,
			RunDir:   runDir,
		},
	})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer func() { _ = cli.Purge(context.Background()) }()

	_, err = cli.Start(ctx)
	if err == nil {
		t.Fatal("expected Start to fail when process exits before readiness")
	}
	const wantErr = "2: exited 3: fatal: missing upstream database socket"
	if err.Error() != wantErr {
		t.Fatalf("Start error = %q, want %q", err.Error(), wantErr)
	}

	st, err := cli.Status(ctx)
	if err != nil || st.State != StateFailed || st.ExitCode != 3 {
		t.Fatalf("failed Status = (%+v, %v)", st, err)
	}
	ws, err := cli.Wait(ctx)
	if err != nil || ws.ExitCode != 3 {
		t.Fatalf("Wait = (%+v, %v)", ws, err)
	}
}

func TestOnFailureRestartAndBackoff(t *testing.T) {
	_, procDir, runDir, srcRoot := shortScratchDir(t)

	specText := strings.Join([]string{
		"name = flaky",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testShimWorkerArg + ` flaky"`,
		"restart = on-failure",
		"backoff = 50ms",
		"ready = unix:/svc/listen/flaky.sock 2s",
	}, "\n")

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cli, err := Spawn(ctx, SpawnOptions{
		Config: BootstrapConfig{
			ID:        "3",
			JobName:   "flaky.0",
			SpecText:  specText,
			Mode:      sandbox.ModeHost,
			ProcDir:   procDir,
			RunDir:    runDir,
			StopGrace: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer func() { _ = cli.Purge(context.Background()) }()

	if _, err := cli.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	var recovered bool
	for time.Now().Before(deadline) {
		st, serr := cli.Status(ctx)
		snap, oerr := cli.Snapshot(ctx, StreamStdout)
		if serr == nil && oerr == nil &&
			st.Restarts == 1 && st.State == StateRunning &&
			strings.Contains(string(snap), "ATTEMPT=2\n") {
			recovered = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recovered {
		st, _ := cli.Status(ctx)
		out, _ := cli.Snapshot(ctx, StreamStdout)
		errOut, _ := cli.Snapshot(ctx, StreamStderr)
		t.Fatalf("flaky worker did not recover: status=%+v stdout=%q stderr=%q", st, string(out), string(errOut))
	}

	if err := cli.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}
