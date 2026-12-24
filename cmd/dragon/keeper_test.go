package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

	"github.com/aladrin/dragon/internal/keeper"
	"github.com/aladrin/dragon/internal/secrets"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/store"
)

func runFleetTestWorker(args []string) int {
	switch args[0] {
	case "fleet-db":
		fd3 := os.NewFile(3, "sops-db-key")
		sec, err := io.ReadAll(fd3)
		_ = fd3.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fd3: %v\n", err)
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)

		fmt.Printf("FLEET_DB_UP key=%s\n", string(sec))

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
					req, _ := io.ReadAll(conn)
					_, _ = fmt.Fprintf(conn, "PG(%s)->%s", string(sec), strings.ToUpper(string(req)))
				}(c)
			}
		}()

		<-sigCh
		return 0

	case "fleet-web":
		tlsKey, err := os.ReadFile(filepath.Join("run", "secrets", "tls.key"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read tls.key: %v\n", err)
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGTERM)

		conn, err := net.DialTimeout("unix", filepath.Join("svc", "postgres"), 3*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial /svc/postgres: %v\n", err)
			return 1
		}
		_, _ = io.WriteString(conn, "select 1")
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		reply, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read /svc/postgres: %v\n", err)
			return 1
		}

		fmt.Printf("FLEET_WEB_UP tls=%s db=%s\n", string(tlsKey), string(reply))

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

func buildRuntimeSOPSDoc(t *testing.T, rcpt *secrets.AgeRecipient, rcptStr string, kv map[string]string) []byte {
	t.Helper()
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		t.Fatalf("rand dek: %v", err)
	}
	armoredDEK, err := secrets.EncryptAge(dek, []*secrets.AgeRecipient{rcpt}, true)
	if err != nil {
		t.Fatalf("EncryptAge dek: %v", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	doc := make(map[string]any, len(kv)+1)
	sopsPrefix := "ENC[AES256" + "_GCM,"
	for k, plain := range kv {
		iv := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			t.Fatalf("rand iv: %v", err)
		}
		gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
		if err != nil {
			t.Fatalf("NewGCMWithNonceSize: %v", err)
		}
		sealed := gcm.Seal(nil, iv, []byte(plain), []byte(k+":"))
		ct := sealed[:len(sealed)-16]
		tag := sealed[len(sealed)-16:]
		doc[k] = fmt.Sprintf("%sdata:%s,iv:%s,tag:%s,type:str]",
			sopsPrefix,
			base64.StdEncoding.EncodeToString(ct),
			base64.StdEncoding.EncodeToString(iv),
			base64.StdEncoding.EncodeToString(tag),
		)
	}
	doc["sops"] = map[string]any{
		"age": []any{
			map[string]any{
				"recipient": rcptStr,
				"enc":       string(armoredDEK),
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent: %v", err)
	}
	return raw
}

func TestEndToEndKeeperFleetCLI(t *testing.T) {
	pkiDir := t.TempDir()
	jobsDir := filepath.Join(t.TempDir(), "jobs")
	secDir := filepath.Join(jobsDir, "secrets")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatalf("MkdirAll secDir: %v", err)
	}

	keeperStoreDir := filepath.Join(t.TempDir(), "keeper-store")
	t.Cleanup(func() { _ = store.RemoveTree(keeperStoreDir) })

	// 1. Bootstrap cluster PKI (`ca`, `keeper01`, `node0001`, `node0002`, `op01`).
	for _, argv := range [][]string{
		{"ca", "init", "-dir", pkiDir, "-cn", "dragon-fleet-ca"},
		{"ca", "sign-node", "-dir", pkiDir, "-hosts", "127.0.0.1,localhost", "keeper01"},
		{"ca", "sign-node", "-dir", pkiDir, "-hosts", "127.0.0.1,localhost", "node0001"},
		{"ca", "sign-node", "-dir", pkiDir, "-hosts", "127.0.0.1,localhost", "node0002"},
		{"ca", "sign-client", "-dir", pkiDir, "op01"},
	} {
		var out, errOut bytes.Buffer
		if code := run(argv, &out, &errOut); code != 0 {
			t.Fatalf("dragon %v failed (%d): %s", argv, code, errOut.String())
		}
	}
	caCert := filepath.Join(pkiDir, "ca.crt")
	opCert := filepath.Join(pkiDir, "op01.crt")
	opKey := filepath.Join(pkiDir, "op01.key")

	// 2. Pack executable into keeper's /store/<sha256> using `dragon store pack`.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("ReadFile exe: %v", err)
	}
	artSrc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(artSrc, "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(artSrc, "bin", "worker"), exeBytes, 0o755); err != nil {
		t.Fatalf("WriteFile worker: %v", err)
	}
	var packOut, packErr bytes.Buffer
	if code := run([]string{"store", "pack", "-store-dir", keeperStoreDir, artSrc}, &packOut, &packErr); code != 0 {
		t.Fatalf("store pack failed (%d): %s", code, packErr.String())
	}
	storeRef := strings.TrimSpace(packOut.String())

	// 3. Provision hybrid post-quantum factotum age identity via `dragon ca age-keygen`
	//    + SOPS v3 AES256_GCM file on keeper ONLY.
	ageKeyPath := filepath.Join(t.TempDir(), "keeper-age.txt")
	var ageOut, ageErr bytes.Buffer
	if code := run([]string{"ca", "age-keygen", "-out", ageKeyPath}, &ageOut, &ageErr); code != 0 {
		t.Fatalf("dragon ca age-keygen failed (%d): %s", code, ageErr.String())
	}
	if !strings.Contains(ageOut.String(), "kem=mlkem768x25519") {
		t.Fatalf("expected mlkem768x25519 age-keygen output, got %q", ageOut.String())
	}
	if code := run([]string{"ca", "age-keygen", "-out", ageKeyPath}, &ageOut, &ageErr); code == 0 {
		t.Fatal("expected dragon ca age-keygen without -force to reject existing file")
	}
	loadedIDs, err := secrets.LoadAgeIdentitiesFile(ageKeyPath)
	if err != nil || len(loadedIDs) != 1 || !loadedIDs[0].IsPostQuantum() {
		t.Fatalf("LoadAgeIdentitiesFile = (%v, %v)", loadedIDs, err)
	}
	ageID := loadedIDs[0]
	defer ageID.Zero()

	rcpt, err := secrets.ParseAgeRecipient(ageID.Recipient())
	if err != nil {
		t.Fatalf("ParseAgeRecipient: %v", err)
	}
	sopsBytes := buildRuntimeSOPSDoc(t, rcpt, ageID.Recipient(), map[string]string{
		"db_key":  "sops-pg-secret",
		"tls_key": "sops-tls-pem",
	})
	if err := os.WriteFile(filepath.Join(secDir, "fleet.sops.json"), sopsBytes, 0o600); err != nil {
		t.Fatalf("WriteFile fleet.sops.json: %v", err)
	}

	// 4. Write postgres.job and web.job to keeper's /etc/dragon/jobs directory.
	pgSpec := strings.Join([]string{
		"name = postgres",
		"root = " + storeRef,
		`exec = "/bin/worker ` + testCLIWorkerArg + ` fleet-db"`,
		"replicas = 1",
		"spread = pin:node0001",
		"publish = postgres:unix:/svc/listen/pg.sock",
		"secret = secrets/fleet.sops.json:db_key -> fd:3",
		"ready = unix:/svc/listen/pg.sock 4s",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(jobsDir, "postgres.job"), []byte(pgSpec), 0o644); err != nil {
		t.Fatalf("WriteFile postgres.job: %v", err)
	}

	webSpec := strings.Join([]string{
		"name = web",
		"root = " + storeRef,
		`exec = "/bin/worker ` + testCLIWorkerArg + ` fleet-web"`,
		"replicas = 1",
		"spread = pin:node0002",
		"publish = web:unix:/svc/listen/http.sock",
		"consume = postgres:unix:/svc/postgres",
		"secret = secrets/fleet.sops.json:tls_key -> mem:/run/secrets/tls.key",
		"ready = unix:/svc/listen/http.sock 4s",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(jobsDir, "web.job"), []byte(webSpec), 0o644); err != nil {
		t.Fatalf("WriteFile web.job: %v", err)
	}

	// 5. Launch `dragon node` daemons for node0001 and node0002 (both starting with empty /store!).
	launchNodeDaemon := func(nodeName string) (string, func()) {
		rtBase, merr := os.MkdirTemp("", "drg-fc-*")
		if merr != nil {
			t.Fatalf("MkdirTemp: %v", merr)
		}
		procDir := filepath.Join(rtBase, "p")
		runDir := filepath.Join(rtBase, "r")
		stDir := filepath.Join(rtBase, "st")

		nodeCtx, nodeCancel := context.WithCancel(context.Background())
		nodeOut := newSyncBuffer()
		nodeErr := newSyncBuffer()
		done := make(chan int, 1)
		go func() {
			done <- runContext(nodeCtx, []string{
				"node",
				"-listen", "127.0.0.1:0",
				"-node", nodeName,
				"-ca", caCert,
				"-cert", filepath.Join(pkiDir, nodeName+".crt"),
				"-key", filepath.Join(pkiDir, nodeName+".key"),
				"-proc-dir", procDir,
				"-run-dir", runDir,
				"-store-dir", stDir,
				"-sandbox-mode", "host",
			}, nil, nodeOut, nodeErr)
		}()

		line := nodeOut.waitContains(t, "state=ready", 4*time.Second)
		var addr string
		for _, tok := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(tok, "addr="); ok {
				addr = v
				break
			}
		}
		cleanup := func() {
			nodeCancel()
			<-done
			if leftover, derr := shim.Discover(context.Background(), procDir); derr == nil {
				for _, cli := range leftover {
					_ = cli.Purge(context.Background())
				}
			}
			_ = store.RemoveTree(stDir)
			_ = os.RemoveAll(rtBase)
		}
		return addr, cleanup
	}

	node1Addr, stopNode1 := launchNodeDaemon("node0001")
	defer stopNode1()
	node2Addr, stopNode2 := launchNodeDaemon("node0002")
	defer stopNode2()

	// 6. Write keeper.conf with repeated `node = ...` lines and launch `dragon keeper`.
	keeperConf := filepath.Join(pkiDir, "keeper.conf")
	keeperConfBody := strings.Join([]string{
		"listen = 127.0.0.1:0",
		"keeper = keeper01",
		"ca = " + caCert,
		"cert = " + filepath.Join(pkiDir, "keeper01.crt"),
		"key = " + filepath.Join(pkiDir, "keeper01.key"),
		"jobs_dir = " + jobsDir,
		"age_key = " + ageKeyPath,
		"store_dir = " + keeperStoreDir,
		"reconcile_interval = 250ms",
		"node = node0001=" + node1Addr,
		"node = node0002=" + node2Addr,
		"",
	}, "\n")
	if err := os.WriteFile(keeperConf, []byte(keeperConfBody), 0o600); err != nil {
		t.Fatalf("WriteFile keeper.conf: %v", err)
	}

	kpCtx, kpCancel := context.WithCancel(context.Background())
	kpOut := newSyncBuffer()
	kpErr := newSyncBuffer()
	kpDone := make(chan int, 1)
	go func() {
		kpDone <- runContext(kpCtx, []string{"keeper", "-config", keeperConf}, nil, kpOut, kpErr)
	}()
	defer func() {
		kpCancel()
		select {
		case code := <-kpDone:
			if code != 0 {
				t.Fatalf("dragon keeper exit = %d, stderr = %s", code, kpErr.String())
			}
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for dragon keeper shutdown")
		}
	}()

	kpLine := kpOut.waitContains(t, "state=ready", 5*time.Second)
	var kpAddr string
	for _, tok := range strings.Fields(kpLine) {
		if v, ok := strings.CutPrefix(tok, "addr="); ok {
			kpAddr = v
			break
		}
	}
	if kpAddr == "" {
		t.Fatalf("missing addr= in keeper banner %q", kpLine)
	}

	execKeeperCLI := func(sub, stdinText string, extra ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		argv := append([]string{sub, "-addr", kpAddr, "-ca", caCert, "-cert", opCert, "-key", opKey}, extra...)
		code := runContext(context.Background(), argv, strings.NewReader(stdinText), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// 7. Inspect keeper root, /nodes, and /status via `dragon ls` and `dragon cat`.
	code, out, errStr := execKeeperCLI("ls", "", "/")
	if code != 0 || strings.Join(strings.Fields(out), ",") != "ctl,events,jobs,nodes,status,store,svc" {
		t.Fatalf("dragon ls / on keeper = (%d, %q, %q)", code, out, errStr)
	}
	code, out, errStr = execKeeperCLI("ls", "", "/nodes")
	if code != 0 || strings.Join(strings.Fields(out), ",") != "node0001,node0002" {
		t.Fatalf("dragon ls /nodes = (%d, %q, %q)", code, out, errStr)
	}

	// 8. Roll out postgres on node0001 and web on node0002 via synchronous `dragon write /jobs/<name>/ctl apply`.
	if code, _, errStr = execKeeperCLI("write", "", "/jobs/postgres/ctl", "apply"); code != 0 {
		t.Fatalf("apply postgres failed (%d): %s", code, errStr)
	}
	if code, _, errStr = execKeeperCLI("write", "", "/jobs/web/ctl", "apply"); code != 0 {
		t.Fatalf("apply web failed (%d): %s", code, errStr)
	}

	code, out, errStr = execKeeperCLI("cat", "", "/status")
	if code != 0 {
		t.Fatalf("cat keeper /status failed (%d): %s", code, errStr)
	}
	kst, err := keeper.ParseKeeperStatus(out)
	if err != nil || kst.Epoch != 1 || kst.NodesUp != 2 || kst.JobsHealthy != 2 || kst.ReplicasRunning != 2 {
		t.Fatalf("keeper /status = (%+v, %v)", kst, err)
	}

	// Read web.0's stdout and fleet /events via non-follow `dragon tail`!
	code, out, errStr = execKeeperCLI("tail", "", "-n", "1", "/jobs/web/0/stdout")
	if code != 0 {
		t.Fatalf("tail /jobs/web/0/stdout failed (%d): %s", code, errStr)
	}
	const wantWebLine = "FLEET_WEB_UP tls=sops-tls-pem db=PG(sops-pg-secret)->SELECT 1"
	if strings.TrimSpace(out) != wantWebLine {
		t.Fatalf("/jobs/web/0/stdout = %q, want %q", strings.TrimSpace(out), wantWebLine)
	}

	code, out, errStr = execKeeperCLI("tail", "", "-n", "5", "/events")
	if code != 0 || !strings.Contains(out, "keeper=keeper01") {
		t.Fatalf("tail -n 5 /events = (%d, %q, %q)", code, out, errStr)
	}

	// Cleanly stop both fleet jobs via `dragon write /jobs/<name>/ctl stop`.
	if code, _, errStr = execKeeperCLI("write", "", "/jobs/web/ctl", "stop"); code != 0 {
		t.Fatalf("stop web failed (%d): %s", code, errStr)
	}
	if code, _, errStr = execKeeperCLI("write", "", "/jobs/postgres/ctl", "stop"); code != 0 {
		t.Fatalf("stop postgres failed (%d): %s", code, errStr)
	}
}
