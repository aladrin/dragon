package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
)

const testWorkerArg = "__dragon_test_worker__"

func TestMain(m *testing.M) {
	if MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == testWorkerArg {
		os.Exit(runTestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runTestWorker(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "inspect":
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "getwd: %v\n", err)
			return 1
		}
		secRel := filepath.Join("..", "run", "secrets", "tls.key")
		linfo, err := os.Lstat(secRel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lstat secret: %v\n", err)
			return 1
		}
		isFIFO := linfo.Mode()&os.ModeNamedPipe != 0
		secBytes, err := os.ReadFile(secRel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read secret: %v\n", err)
			return 1
		}
		svcInfo, svcErr := os.Stat(filepath.Join("..", "svc", "listen"))
		hasSVC := svcErr == nil && svcInfo.IsDir()

		fmt.Printf("cwd_base=%s\n", filepath.Base(cwd))
		fmt.Printf("mem_fifo=%v\n", isFIFO)
		fmt.Printf("mem_val=%s\n", string(secBytes))
		fmt.Printf("env_app=%s\n", os.Getenv("APP_ENV"))
		fmt.Printf("env_leak=%v\n", os.Getenv("DRAGON_HOST_SECRET_LEAK") != "")
		fmt.Printf("svc_dir=%v\n", hasSVC)
		return 0

	case "spawn-tree":
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "executable: %v\n", err)
			return 1
		}
		child := exec.Command(exe, testWorkerArg, "sleep")
		if err := child.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "spawn grandchild: %v\n", err)
			return 1
		}
		fmt.Printf("READY %d %d\n", os.Getpid(), child.Process.Pid)
		time.Sleep(30 * time.Second)
		return 0

	case "sleep":
		time.Sleep(30 * time.Second)
		return 0

	default:
		return 2
	}
}

func TestCgroupV2LifecycleAndHPCKnobs(t *testing.T) {
	cgRoot := filepath.Join(t.TempDir(), "cgroup-dragon")

	cgPath, err := ApplyCgroup(cgRoot, "proc-42", CgroupSpec{
		MemMax:   128 << 30,
		CPUMax:   200,
		PidsMax:  1024,
		CPUSet:   "0-15",
		NUMAMems: "0,2-3",
	})
	if err != nil {
		t.Fatalf("ApplyCgroup: %v", err)
	}

	checkFile := func(path, want string) {
		t.Helper()
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Fatalf("ReadFile(%s): %v", path, rerr)
		}
		if got := strings.TrimSpace(string(raw)); got != want {
			t.Fatalf("%s = %q, want %q", filepath.Base(path), got, want)
		}
	}

	checkFile(filepath.Join(cgRoot, "cgroup.subtree_control"), "+memory +cpu +pids +cpuset")
	checkFile(filepath.Join(cgPath, "memory.max"), strconv.FormatUint(128<<30, 10))
	checkFile(filepath.Join(cgPath, "cpu.max"), "200000 100000")
	checkFile(filepath.Join(cgPath, "pids.max"), "1024")
	checkFile(filepath.Join(cgPath, "cpuset.cpus"), "0-15")
	checkFile(filepath.Join(cgPath, "cpuset.mems"), "0,2-3")

	if err := AttachCgroupPID(cgPath, 18492); err != nil {
		t.Fatalf("AttachCgroupPID: %v", err)
	}
	checkFile(filepath.Join(cgPath, "cgroup.procs"), "18492")

	if err := os.WriteFile(filepath.Join(cgPath, "memory.current"), []byte("25165824\n"), 0o644); err != nil {
		t.Fatalf("write mock memory.current: %v", err)
	}
	memCur, err := ReadCgroupMemoryCurrent(cgPath)
	if err != nil || memCur != 25165824 {
		t.Fatalf("ReadCgroupMemoryCurrent = (%d, %v), want (25165824, nil)", memCur, err)
	}

	if err := DestroyCgroup(cgPath); err != nil {
		t.Fatalf("DestroyCgroup: %v", err)
	}
	if _, err := os.Stat(cgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cgroup directory %s to be removed, err=%v", cgPath, err)
	}
}

type mockGEFSStager struct {
	CopyROStager
	staged int
}

func (m *mockGEFSStager) Name() string { return "gefs-test" }

func (m *mockGEFSStager) Stage(ctx context.Context, src, dst string) error {
	m.staged++
	return m.CopyROStager.Stage(ctx, src, dst)
}

func TestRootStagerReadOnlyAndCustomGEFSRegistration(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	for _, d := range []string{"bin", "etc"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "bin", "app"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write bin/app: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "etc", "app.conf"), []byte("port=8080\n"), 0o644); err != nil {
		t.Fatalf("write etc/app.conf: %v", err)
	}
	if err := os.Symlink("app", filepath.Join(src, "bin", "current")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	stager, err := LookupStager("ffs2")
	if err != nil {
		t.Fatalf("LookupStager(ffs2): %v", err)
	}

	dst := filepath.Join(t.TempDir(), "dst")
	if err := stager.Stage(context.Background(), src, dst); err != nil {
		t.Fatalf("Stage: %v", err)
	}

	binSt, err := os.Stat(filepath.Join(dst, "bin", "app"))
	if err != nil || binSt.Mode().Perm() != 0o555 {
		t.Fatalf("bin/app mode = %v (err=%v), want 0555", binSt.Mode().Perm(), err)
	}
	confSt, err := os.Stat(filepath.Join(dst, "etc", "app.conf"))
	if err != nil || confSt.Mode().Perm() != 0o444 {
		t.Fatalf("etc/app.conf mode = %v (err=%v), want 0444", confSt.Mode().Perm(), err)
	}
	etcSt, err := os.Stat(filepath.Join(dst, "etc"))
	if err != nil || etcSt.Mode().Perm() != 0o555 {
		t.Fatalf("etc dir mode = %v (err=%v), want 0555", etcSt.Mode().Perm(), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dst, "bin", "current"))
	if err != nil || linkTarget != "app" {
		t.Fatalf("symlink target = (%q, %v), want (\"app\", nil)", linkTarget, err)
	}
	for _, anchor := range []string{"dev", "svc/listen", "run/secrets", "tmp"} {
		st, aerr := os.Stat(filepath.Join(dst, anchor))
		if aerr != nil || !st.IsDir() {
			t.Fatalf("anchor %s missing: %v", anchor, aerr)
		}
	}

	if err := stager.Unstage(dst); err != nil {
		t.Fatalf("Unstage: %v", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected dst %s to be removed, err=%v", dst, err)
	}

	gefs := &mockGEFSStager{}
	RegisterStager(gefs)
	gotStager, err := LookupStager("gefs-test")
	if err != nil || gotStager.Name() != "gefs-test" {
		t.Fatalf("LookupStager(gefs-test) = (%v, %v)", gotStager, err)
	}

	spec, err := jobfile.ParseString(strings.Join([]string{
		"name = web",
		"root = " + src,
		"exec = /bin/app",
	}, "\n"))
	if err != nil {
		t.Fatalf("ParseString: %v", err)
	}
	prep, err := NewDriver().Prepare(context.Background(), PrepareConfig{
		ID:     "7",
		Spec:   spec,
		Mode:   ModeHost,
		RunDir: t.TempDir(),
		Stager: "gefs-test",
	})
	if err != nil {
		t.Fatalf("Prepare(gefs-test): %v", err)
	}
	defer func() { _ = prep.Close() }()

	if gefs.staged != 1 || !strings.Contains(prep.NSManifest(), "stager=gefs-test\n") {
		t.Fatalf("gefs stager count=%d, ns:\n%s", gefs.staged, prep.NSManifest())
	}
}

func TestNSManifestAndStoreRootResolution(t *testing.T) {
	storeDir := t.TempDir()
	const hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	storeTree := filepath.Join(storeDir, hash)
	if err := os.MkdirAll(filepath.Join(storeTree, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	roSrc := t.TempDir()

	lines := []string{
		"name = web",
		"root = /store/" + hash,
		"exec = /bin/webd",
		"mem_max = 256M",
		"nofile = 2048",
		"bind_ro = " + roSrc + ":/data",
		"publish = web:unix:/svc/listen/http",
		"consume = db:unix:/svc/postgres",
		"secret = secrets/web.sops.yaml:k1 -> fd:3",
		"secret = secrets/web.sops.yaml:k2 -> mem:/run/secrets/tls.key",
	}
	if runtime.GOOS == "linux" {
		lines = append(lines,
			"cpuset = 0-3",
			"numa_mems = 0",
			"memlock = unlimited",
			"dev = /dev/null",
		)
	}

	spec, err := jobfile.ParseString(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatalf("ParseString: %v", err)
	}

	prep, err := NewDriver().Prepare(context.Background(), PrepareConfig{
		ID:       "12",
		Spec:     spec,
		Mode:     ModeHost,
		StoreDir: storeDir,
		RunDir:   t.TempDir(),
		Secrets: []SecretPayload{
			{Mount: spec.Secrets[0], Data: []byte("TOP-SECRET-VALUE-1")},
			{Mount: spec.Secrets[1], Data: []byte("TOP-SECRET-VALUE-2")},
		},
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer func() { _ = prep.Close() }()

	ns := prep.NSManifest()
	for _, want := range []string{
		"id=12\n",
		"job=web\n",
		"mode=host\n",
		"net=isolated\n",
		"svc_publish=web:unix:/svc/listen/http\n",
		"svc_consume=db:unix:/svc/postgres\n",
		"secret=fd:3\n",
		"secret=mem:/run/secrets/tls.key\n",
	} {
		if !strings.Contains(ns, want) {
			t.Fatalf("NSManifest missing %q:\n%s", want, ns)
		}
	}
	if strings.Contains(ns, "TOP-SECRET-VALUE") {
		t.Fatalf("NSManifest leaked secret value:\n%s", ns)
	}

	sockPath, err := prep.ResolveSandboxPath("/svc/listen/http")
	if err != nil || !strings.HasPrefix(sockPath, prep.RootPath()) {
		t.Fatalf("ResolveSandboxPath = (%q, %v)", sockPath, err)
	}
	if _, err := prep.ResolveSandboxPath("relative/path"); err == nil {
		t.Fatal("expected relative sandbox path to be rejected")
	}
}

func TestTrampolineNonContiguousFDSecrets(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh unavailable")
	}
	srcRoot := t.TempDir()

	// Verify fd:3 and fd:5 receive their exact payloads while unallocated gap fd:4 is closed.
	script := `if (: <&4) 2>/dev/null; then s4=open; else s4=closed; fi; v3=$(cat <&3); v5=$(cat <&5); printf "fd3=%s\nfd4=%s\nfd5=%s\n" "$v3" "$s4" "$v5"`
	spec := &jobfile.Spec{
		Name:     "fdtest",
		Root:     srcRoot,
		Exec:     []string{"/bin/sh", "-c", script},
		Workdir:  "/",
		Replicas: 1,
		Spread:   jobfile.SpreadSpec{Mode: jobfile.SpreadHost},
		Restart:  jobfile.RestartNever,
		Backoff:  time.Second,
		Secrets: []jobfile.SecretMount{
			{SourceFile: "s.yaml", Key: "a", Kind: jobfile.SecretFD, FD: 3},
			{SourceFile: "s.yaml", Key: "b", Kind: jobfile.SecretFD, FD: 5},
		},
	}

	prep, err := NewDriver().Prepare(context.Background(), PrepareConfig{
		ID:     "fd-gap",
		Spec:   spec,
		Mode:   ModeHost,
		RunDir: t.TempDir(),
		Secrets: []SecretPayload{
			{Mount: spec.Secrets[0], Data: []byte("alpha-fd3")},
			{Mount: spec.Secrets[1], Data: []byte("omega-fd5")},
		},
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer func() { _ = prep.Close() }()

	var stdout, stderr bytes.Buffer
	proc, err := prep.Start(context.Background(), StartConfig{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := proc.Wait(ctx)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Wait = (%+v, %v), stderr=%q", res, err, stderr.String())
	}

	want := "fd3=alpha-fd3\nfd4=closed\nfd5=omega-fd5\n"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestTrampolineMemFIFOSecretsEnvScrubAndKillTree(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}

	srcRoot := t.TempDir()
	for _, dir := range []string{"bin", "app"} {
		if err := os.MkdirAll(filepath.Join(srcRoot, dir), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	if err := os.Symlink(exe, filepath.Join(srcRoot, "bin", "worker")); err != nil {
		t.Fatalf("Symlink worker: %v", err)
	}

	t.Setenv("DRAGON_HOST_SECRET_LEAK", "must-not-cross-into-sandbox")

	spec, err := jobfile.ParseString(strings.Join([]string{
		"name = worker-inspect",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testWorkerArg + ` inspect"`,
		"workdir = /app",
		"env = APP_ENV=production",
		"nofile = 1024",
		"publish = web:unix:/svc/listen/http",
		"secret = secrets/app.sops.yaml:tls -> mem:/run/secrets/tls.key",
	}, "\n"))
	if err != nil {
		t.Fatalf("ParseString: %v", err)
	}

	runDir := t.TempDir()
	prep, err := NewDriver().Prepare(context.Background(), PrepareConfig{
		ID:     "proc-inspect",
		Spec:   spec,
		Mode:   ModeHost,
		RunDir: runDir,
		Secrets: []SecretPayload{
			{Mount: spec.Secrets[0], Data: []byte("ephemeral-ram-only-key")},
		},
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	var stdout, stderr bytes.Buffer
	proc, err := prep.Start(context.Background(), StartConfig{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		_ = prep.Close()
		t.Fatalf("Start: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := proc.Wait(ctx)
	if err != nil || res.ExitCode != 0 {
		_ = prep.Close()
		t.Fatalf("Wait = (%+v, %v), stderr=%q", res, err, stderr.String())
	}

	wantOut := strings.Join([]string{
		"cwd_base=app",
		"mem_fifo=true",
		"mem_val=ephemeral-ram-only-key",
		"env_app=production",
		"env_leak=false",
		"svc_dir=true",
		"",
	}, "\n")
	if stdout.String() != wantOut {
		_ = prep.Close()
		t.Fatalf("worker stdout =\n%s\nwant:\n%s", stdout.String(), wantOut)
	}

	if err := prep.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "proc-inspect")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime dir to be removed after Close, err=%v", err)
	}

	// Verify KillTree terminates both session leader and spawned child processes.
	treeSpec, err := jobfile.ParseString(strings.Join([]string{
		"name = worker-tree",
		"root = " + srcRoot,
		`exec = "/bin/worker ` + testWorkerArg + ` spawn-tree"`,
	}, "\n"))
	if err != nil {
		t.Fatalf("ParseString(tree): %v", err)
	}

	treePrep, err := NewDriver().Prepare(context.Background(), PrepareConfig{
		ID:     "proc-tree",
		Spec:   treeSpec,
		Mode:   ModeHost,
		RunDir: runDir,
	})
	if err != nil {
		t.Fatalf("Prepare(tree): %v", err)
	}
	defer func() { _ = treePrep.Close() }()

	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = outR.Close() }()

	treeProc, err := treePrep.Start(context.Background(), StartConfig{
		Stdout: outW,
		Stderr: os.Stderr,
	})
	_ = outW.Close()
	if err != nil {
		t.Fatalf("Start(tree): %v", err)
	}

	lineBuf := make([]byte, 128)
	n, err := outR.Read(lineBuf)
	if err != nil {
		_ = treeProc.KillTree()
		t.Fatalf("read READY line: %v", err)
	}
	fields := strings.Fields(string(lineBuf[:n]))
	if len(fields) != 3 || fields[0] != "READY" {
		_ = treeProc.KillTree()
		t.Fatalf("unexpected tree banner %q", string(lineBuf[:n]))
	}
	grandchildPID, err := strconv.Atoi(fields[2])
	if err != nil || grandchildPID <= 0 {
		_ = treeProc.KillTree()
		t.Fatalf("invalid grandchild PID in %q", string(lineBuf[:n]))
	}

	if err := treeProc.KillTree(); err != nil {
		t.Fatalf("KillTree: %v", err)
	}
	killRes, err := treeProc.Wait(ctx)
	if err != nil || killRes.Signal != syscall.SIGKILL {
		t.Fatalf("Wait after KillTree = (%+v, %v), want SIGKILL", killRes, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if kerr := syscall.Kill(grandchildPID, 0); errors.Is(kerr, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("grandchild PID %d still alive after KillTree", grandchildPID)
}
