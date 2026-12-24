package keeper

import (
	"context"
	"crypto/tls"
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
	"github.com/aladrin/dragon/internal/node"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/secrets"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/store"
	"github.com/aladrin/dragon/internal/transport"
)

const testKeeperWorkerArg = "__dragon_keeper_worker__"

func TestMain(m *testing.M) {
	if sandbox.MaybeRunInit() {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == "shim" {
		os.Exit(shim.RunDaemon(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == testKeeperWorkerArg {
		os.Exit(runKeeperTestWorker(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runKeeperTestWorker(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "db-provider":
		fd3 := os.NewFile(3, "db-secret")
		secBytes, err := io.ReadAll(fd3)
		_ = fd3.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fd:3: %v\n", err)
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)

		fmt.Printf("DB_READY secret=%s\n", string(secBytes))

		sockRel := filepath.Join("svc", "listen", "pg.sock")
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
					_, _ = fmt.Fprintf(conn, "DB[%s]:%s", string(secBytes), strings.ToUpper(string(req)))
				}(c)
			}
		}()

		<-sigCh
		return 0

	case "web-consumer":
		memSecret, err := os.ReadFile(filepath.Join("run", "secrets", "api.key"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read mem secret: %v\n", err)
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)

		conn, err := net.DialTimeout("unix", filepath.Join("svc", "postgres"), 3*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial /svc/postgres: %v\n", err)
			return 1
		}
		_, _ = io.WriteString(conn, "ping")
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		reply, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read /svc/postgres: %v\n", err)
			return 1
		}

		fmt.Printf("WEB_READY api=%s db=%s\n", string(memSecret), string(reply))

		sockRel := filepath.Join("svc", "listen", "http.sock")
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

		<-sigCh
		return 0

	default:
		return 2
	}
}

type testClusterHarness struct {
	pkiDir string
	caCert string
	caKey  string
	opTLS  *tls.Config

	nodes     []*node.Node
	nodeAddrs []string
	targets   []NodeTarget
}

func (h *testClusterHarness) signNodePair(t *testing.T, id string) (*tls.Config, *tls.Config) {
	t.Helper()
	cert := filepath.Join(h.pkiDir, id+".crt")
	key := filepath.Join(h.pkiDir, id+".key")
	if _, err := os.Stat(cert); errors.Is(err, os.ErrNotExist) {
		if _, err := transport.SignNode(transport.SignConfig{
			CACertPath: h.caCert,
			CAKeyPath:  h.caKey,
			Identity:   id,
			Hosts:      []string{"127.0.0.1", "localhost"},
			CertPath:   cert,
			KeyPath:    key,
		}); err != nil {
			t.Fatalf("SignNode(%s): %v", id, err)
		}
	}
	sTLS, err := transport.LoadServerTLS(transport.TLSFiles{CACertPath: h.caCert, CertPath: cert, KeyPath: key})
	if err != nil {
		t.Fatalf("LoadServerTLS(%s): %v", id, err)
	}
	cTLS, err := transport.LoadClientTLS(transport.TLSFiles{CACertPath: h.caCert, CertPath: cert, KeyPath: key})
	if err != nil {
		t.Fatalf("LoadClientTLS(%s): %v", id, err)
	}
	return sTLS, cTLS
}

func setupTestCluster(t *testing.T, nodeNames ...string) *testClusterHarness {
	t.Helper()
	pkiDir := t.TempDir()
	caCert := filepath.Join(pkiDir, "ca.crt")
	caKey := filepath.Join(pkiDir, "ca.key")
	if _, err := transport.InitCA(transport.CAInitConfig{
		CommonName: "dragon-keeper-test-ca",
		CertPath:   caCert,
		KeyPath:    caKey,
	}); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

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

	h := &testClusterHarness{
		pkiDir: pkiDir,
		caCert: caCert,
		caKey:  caKey,
		opTLS:  opTLS,
	}

	for _, name := range nodeNames {
		rtBase, err := os.MkdirTemp("", "drg-kn-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		procDir := filepath.Join(rtBase, "p")
		runDir := filepath.Join(rtBase, "r")
		storeDir := filepath.Join(rtBase, "st")

		sTLS, cTLS := h.signNodePair(t, name)
		n, err := node.NewNode(node.Config{
			NodeID:      name,
			ProcDir:     procDir,
			RunDir:      runDir,
			StoreDir:    storeDir,
			SandboxMode: sandbox.ModeHost,
			ClientTLS:   cTLS,
			MetricsFn: func() node.HostMetrics {
				return node.HostMetrics{CPUs: 4, Load1: 0.10, MemUsedMB: 1024, MemTotalMB: 16384}
			},
		})
		if err != nil {
			t.Fatalf("node.NewNode(%s): %v", name, err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen(%s): %v", name, err)
		}
		n.SetSelfAddrs(ln.Addr().String())
		muxSrv, err := transport.NewServer(transport.ServerConfig{
			TLS:       sTLS,
			P9:        p9.NewServer(n.Tree(), p9.ServerConfig{}),
			SVCDialer: n.SVCDialer(),
		})
		if err != nil {
			t.Fatalf("transport.NewServer(%s): %v", name, err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = muxSrv.Serve(srvCtx, ln)
			close(done)
		}()

		pDir := procDir
		sDir := storeDir
		rBase := rtBase
		nRef := n
		t.Cleanup(func() {
			srvCancel()
			_ = ln.Close()
			<-done
			_ = nRef.PurgeAll(context.Background())
			_ = nRef.Close()
			if leftover, derr := shim.Discover(context.Background(), pDir); derr == nil {
				for _, cli := range leftover {
					_ = cli.Purge(context.Background())
				}
			}
			_ = store.RemoveTree(sDir)
			_ = os.RemoveAll(rBase)
		})

		h.nodes = append(h.nodes, n)
		h.nodeAddrs = append(h.nodeAddrs, ln.Addr().String())
		h.targets = append(h.targets, NodeTarget{Name: name, Addr: ln.Addr().String()})
	}
	return h
}

func startKeeperServer(t *testing.T, h *testClusterHarness, keeperID string, cfg Config) (*Keeper, string, func()) {
	t.Helper()
	sTLS, cTLS := h.signNodePair(t, keeperID)
	cfg.KeeperID = keeperID
	cfg.ClientTLS = cTLS

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(keeper): %v", err)
	}
	cfg.AdvertiseAddr = ln.Addr().String()

	kp, err := New(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("keeper.New: %v", err)
	}

	muxSrv, err := transport.NewServer(transport.ServerConfig{
		TLS: sTLS,
		P9:  p9.NewServer(kp.Tree(), p9.ServerConfig{}),
	})
	if err != nil {
		_ = ln.Close()
		_ = kp.Close()
		t.Fatalf("transport.NewServer(keeper): %v", err)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = muxSrv.Serve(srvCtx, ln)
		close(done)
	}()

	stop := func() {
		srvCancel()
		_ = ln.Close()
		<-done
		_ = kp.Close()
	}
	return kp, ln.Addr().String(), stop
}

func TestSelectTargetNodeNormalizesLoadByCPUs(t *testing.T) {
	mnSmall := newManagedNode(NodeTarget{Name: "node0001", Addr: "127.0.0.1:5641"})
	mnBig := newManagedNode(NodeTarget{Name: "node0002", Addr: "127.0.0.1:5642"})
	snap := &clusterSnapshot{
		nodes: []*nodeSnapshot{
			{
				node:   mnSmall,
				status: node.NodeStatus{Node: "node0001", OS: "linux", Arch: "amd64", CPUs: 2, Load: 1.50, MemTotalMB: 16384},
			},
			{
				node:   mnBig,
				status: node.NodeStatus{Node: "node0002", OS: "linux", Arch: "amd64", CPUs: 16, Load: 4.00, MemTotalMB: 65536},
			},
		},
	}
	spec := &jobfile.Spec{
		Name:     "solver",
		OS:       []string{"linux"},
		Arch:     []string{"amd64"},
		Replicas: 1,
		Spread:   jobfile.SpreadSpec{Mode: jobfile.SpreadNode},
	}
	chosen, err := selectTargetNode(snap, spec, map[string]int{}, map[string]int{})
	if err != nil {
		t.Fatalf("selectTargetNode: %v", err)
	}
	if chosen.node.target.Name != "node0002" {
		t.Fatalf("chosen node = %s, want node0002 (0.25 load/core < 0.75 load/core)", chosen.node.target.Name)
	}
}

func TestKeeperRolloutSecretsStorePullSVCSpliceDrainAndFencing(t *testing.T) {
	cluster := setupTestCluster(t, "node0001", "node0002")

	jobsDir := filepath.Join(t.TempDir(), "jobs")
	secDir := filepath.Join(jobsDir, "secrets")
	keeperStoreDir := filepath.Join(t.TempDir(), "keeper-store")
	t.Cleanup(func() { _ = store.RemoveTree(keeperStoreDir) })

	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(secDir): %v", err)
	}

	ageID, err := secrets.GenerateAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateAgeIdentity: %v", err)
	}
	defer ageID.Zero()
	if !ageID.IsPostQuantum() {
		t.Fatal("expected default GenerateAgeIdentity to produce hybrid post-quantum key")
	}

	ageKeyFile := filepath.Join(t.TempDir(), "age.key")
	if err := os.WriteFile(ageKeyFile, []byte(ageID.EncodeString()+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile ageKeyFile: %v", err)
	}
	rcpt, err := secrets.ParseAgeRecipient(ageID.Recipient())
	if err != nil {
		t.Fatalf("ParseAgeRecipient: %v", err)
	}
	dbSecCT, err := secrets.EncryptAge([]byte("pg-master-key"), []*secrets.AgeRecipient{rcpt}, true)
	if err != nil {
		t.Fatalf("EncryptAge db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "db.age"), dbSecCT, 0o600); err != nil {
		t.Fatalf("WriteFile db.age: %v", err)
	}
	webSecCT, err := secrets.EncryptAge([]byte("web-api-token"), []*secrets.AgeRecipient{rcpt}, false)
	if err != nil {
		t.Fatalf("EncryptAge web: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "web.age"), webSecCT, 0o600); err != nil {
		t.Fatalf("WriteFile web.age: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("ReadFile(exe): %v", err)
	}
	artSrc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(artSrc, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll artSrc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(artSrc, "bin", "worker"), exeBytes, 0o755); err != nil {
		t.Fatalf("WriteFile worker: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	keeperStore := store.New(keeperStoreDir)
	hash, err := keeperStore.Pack(ctx, artSrc)
	if err != nil {
		t.Fatalf("keeperStore.Pack: %v", err)
	}

	pgJob := strings.Join([]string{
		"name = postgres",
		"root = /store/" + hash,
		`exec = "/bin/worker ` + testKeeperWorkerArg + ` db-provider"`,
		"replicas = 1",
		"spread = pin:node0002",
		"publish = postgres:unix:/svc/listen/pg.sock",
		"secret = secrets/db.age:raw -> fd:3",
		"ready = unix:/svc/listen/pg.sock 4s",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(jobsDir, "postgres.job"), []byte(pgJob), 0o644); err != nil {
		t.Fatalf("WriteFile postgres.job: %v", err)
	}

	webJob := strings.Join([]string{
		"name = web",
		"root = /store/" + hash,
		`exec = "/bin/worker ` + testKeeperWorkerArg + ` web-consumer"`,
		"replicas = 2",
		"spread = node",
		"publish = web:unix:/svc/listen/http.sock",
		"consume = postgres:unix:/svc/postgres",
		"secret = secrets/web.age:raw -> mem:/run/secrets/api.key",
		"ready = unix:/svc/listen/http.sock 4s",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(jobsDir, "web.job"), []byte(webJob), 0o644); err != nil {
		t.Fatalf("WriteFile web.job: %v", err)
	}

	kp1, kp1Addr, stopKP1 := startKeeperServer(t, cluster, "keeper01", Config{
		JobsDir:           jobsDir,
		SecretsDir:        jobsDir,
		AgeKeyFile:        ageKeyFile,
		StoreDir:          keeperStoreDir,
		Nodes:             cluster.targets,
		ReconcileInterval: 150 * time.Millisecond,
	})
	kp1Stopped := false
	defer func() {
		if !kp1Stopped {
			stopKP1()
		}
	}()

	if err := kp1.Start(ctx); err != nil {
		t.Fatalf("kp1.Start: %v", err)
	}

	opCli, _, err := transport.Dial9P(ctx, kp1Addr, cluster.opTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(keeper01): %v", err)
	}
	defer func() { _ = opCli.Close() }()

	node1StRaw, err := opCli.ReadFile(ctx, "/nodes/node0001/status")
	if err != nil {
		t.Fatalf("ReadFile(/nodes/node0001/status): %v", err)
	}
	node1St, err := node.ParseNodeStatus(string(node1StRaw))
	if err != nil || node1St.CPUs != 4 || node1St.Epoch != 1 || node1St.Keeper != "keeper01" {
		t.Fatalf("node0001 status = (%+v, %v)", node1St, err)
	}

	if err := opCli.WriteFile(ctx, "/jobs/postgres/ctl", []byte("apply\n"), false); err != nil {
		t.Fatalf("apply postgres: %v", err)
	}
	if err := opCli.WriteFile(ctx, "/jobs/web/ctl", []byte("apply\n"), false); err != nil {
		t.Fatalf("apply web: %v", err)
	}

	for i, n := range cluster.nodes {
		if err := n.Store().Verify(hash); err != nil {
			t.Fatalf("nodes[%d] store verify failed: %v", i, err)
		}
	}

	for _, repPath := range []string{"/jobs/web/0/stdout", "/jobs/web/1/stdout"} {
		fid, werr := opCli.WalkPath(ctx, repPath)
		if werr != nil {
			t.Fatalf("WalkPath(%s): %v", repPath, werr)
		}
		if oerr := fid.Open(ctx, p9.OREAD); oerr != nil {
			t.Fatalf("Open(%s): %v", repPath, oerr)
		}
		chunk, rerr := fid.ReadChunk(ctx, 0, 4096)
		if rerr != nil {
			t.Fatalf("ReadChunk(%s): %v", repPath, rerr)
		}
		const wantOut = "WEB_READY api=web-api-token db=DB[pg-master-key]:PING\n"
		if !strings.Contains(string(chunk), wantOut) {
			t.Fatalf("%s = %q, want %q", repPath, string(chunk), wantOut)
		}
		tCtx, tCancel := context.WithTimeout(ctx, 75*time.Millisecond)
		_, rerr = fid.ReadChunk(tCtx, 0, 4096)
		tCancel()
		if !errors.Is(rerr, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded on Tflush across keeper proxy, got %v", rerr)
		}
		_ = fid.Clunk(ctx)
	}

	svcWebRaw, err := opCli.ReadFile(ctx, "/svc/web")
	if err != nil || !strings.Contains(string(svcWebRaw), "node0001:") || !strings.Contains(string(svcWebRaw), "node0002:") {
		t.Fatalf("/svc/web = (%q, %v), want both node0001 and node0002", string(svcWebRaw), err)
	}

	if err := opCli.WriteFile(ctx, "/jobs/web/ctl", []byte("scale 1\n"), false); err != nil {
		t.Fatalf("scale web 1: %v", err)
	}
	webStBeforeDrain, err := opCli.ReadFile(ctx, "/jobs/web/status")
	if err != nil {
		t.Fatalf("ReadFile(/jobs/web/status): %v", err)
	}
	drainTarget := "node0001"
	otherNode := "node0002"
	if strings.Contains(string(webStBeforeDrain), "0:node0002/") {
		drainTarget = "node0002"
		otherNode = "node0001"
		unpinnedPG := strings.Replace(pgJob, "spread = pin:node0002", "spread = node", 1)
		if err := opCli.WriteFile(ctx, "/jobs/postgres/spec", []byte(unpinnedPG), true); err != nil {
			t.Fatalf("unpin postgres: %v", err)
		}
	}
	if err := opCli.WriteFile(ctx, "/ctl", []byte("drain "+drainTarget+"\n"), false); err != nil {
		t.Fatalf("drain %s: %v", drainTarget, err)
	}
	webStAfterDrain, err := opCli.ReadFile(ctx, "/jobs/web/status")
	if err != nil || !strings.Contains(string(webStAfterDrain), "0:"+otherNode+"/") {
		t.Fatalf("after draining %s, /jobs/web/status = %q, want migration to %s",
			drainTarget, string(webStAfterDrain), otherNode)
	}
	if err := opCli.WriteFile(ctx, "/ctl", []byte("undrain "+drainTarget+"\n"), false); err != nil {
		t.Fatalf("undrain %s: %v", drainTarget, err)
	}

	_ = opCli.Close()
	stopKP1()
	kp1Stopped = true

	kp2, kp2Addr, stopKP2 := startKeeperServer(t, cluster, "keeper01", Config{
		JobsDir:           jobsDir,
		SecretsDir:        jobsDir,
		AgeKeyFile:        ageKeyFile,
		StoreDir:          keeperStoreDir,
		Nodes:             cluster.targets,
		ReconcileInterval: 150 * time.Millisecond,
	})
	defer stopKP2()
	if err := kp2.Start(ctx); err != nil {
		t.Fatalf("kp2.Start: %v", err)
	}

	opCli2, _, err := transport.Dial9P(ctx, kp2Addr, cluster.opTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(kp2): %v", err)
	}
	defer func() { _ = opCli2.Close() }()

	kp2StRaw, err := opCli2.ReadFile(ctx, "/status")
	if err != nil {
		t.Fatalf("ReadFile(kp2 /status): %v", err)
	}
	kp2St, err := ParseKeeperStatus(string(kp2StRaw))
	if err != nil || kp2St.Epoch != 2 || kp2St.State != "active" || kp2St.JobsHealthy != 2 {
		t.Fatalf("restarted keeper /status = (%+v, %v), want epoch=2 active healthy=2", kp2St, err)
	}

	kp3, _, stopKP3 := startKeeperServer(t, cluster, "keeper02", Config{
		JobsDir:           jobsDir,
		SecretsDir:        jobsDir,
		AgeKeyFile:        ageKeyFile,
		StoreDir:          keeperStoreDir,
		Nodes:             cluster.targets,
		ReconcileInterval: 5 * time.Second,
	})
	defer stopKP3()
	if err := kp3.Start(ctx); err != nil {
		t.Fatalf("kp3.Start: %v", err)
	}

	if err := opCli2.WriteFile(ctx, "/ctl", []byte("reconcile\n"), false); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("expected superseded keeper to self-fence, got err=%v", err)
	}
	fencedSt := kp2.Status(ctx)
	if fencedSt.State != "fenced" {
		t.Fatalf("superseded keeper state = %q, want fenced", fencedSt.State)
	}
}
