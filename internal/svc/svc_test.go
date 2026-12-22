package svc

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "drg-s-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// startHalfCloseUpperUnix binds a UNIX domain server that reads until the client
// sends SHUT_WR (EOF), writes back "<tag>:<UPPER>", and closes.
func startHalfCloseUpperUnix(t *testing.T, sockPath, tag string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix %s: %v", sockPath, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				raw, rerr := io.ReadAll(conn)
				if rerr != nil {
					return
				}
				_, _ = io.WriteString(conn, tag+":")
				_, _ = conn.Write(bytes.ToUpper(raw))
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
		_ = os.Remove(sockPath)
	})
}

func roundTripUnixHalfClose(t *testing.T, sockPath, payload string) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial unix %s: %v", sockPath, err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatalf("conn type = %T, want *net.UnixConn", conn)
	}
	if err := uc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return string(reply)
}

func TestDynamicVFSPublishUpdateAndUnpublish(t *testing.T) {
	reg := NewRegistry(Config{})
	defer func() { _ = reg.Close() }()

	svcDir := vfs.NewDir("svc")
	reg.BindDir(svcDir)
	tree := vfs.NewTree(vfs.NewDir("/", svcDir))

	ctx := context.Background()

	rootNode, err := tree.Attach(ctx, "op01", "/svc")
	if err != nil {
		t.Fatalf("Attach(/svc): %v", err)
	}
	if _, err := rootNode.Walk(ctx, "postgres"); err == nil {
		t.Fatal("expected Walk(/svc/postgres) to fail before publish")
	}

	if err := reg.Publish(Endpoint{
		ProcID:  "2",
		Service: "postgres",
		Proto:   "unix",
		Target:  "/var/dragon/run/2/root/svc/listen/pg",
		PID:     412,
	}); err != nil {
		t.Fatalf("Publish(2): %v", err)
	}
	if err := reg.Publish(Endpoint{
		ProcID:  "1",
		Service: "postgres",
		Proto:   "unix",
		Target:  "/var/dragon/run/1/root/svc/listen/pg",
		PID:     310,
	}); err != nil {
		t.Fatalf("Publish(1): %v", err)
	}

	pgNode, err := rootNode.Walk(ctx, "postgres")
	if err != nil {
		t.Fatalf("Walk(/svc/postgres): %v", err)
	}
	h, _, _, err := pgNode.Open(ctx, p9.OREAD)
	if err != nil {
		t.Fatalf("Open(/svc/postgres): %v", err)
	}
	buf := make([]byte, 512)
	n, _ := h.ReadAt(ctx, buf, 0)
	_ = h.Close()

	eps, err := ParseEndpoints(string(buf[:n]))
	if err != nil || len(eps) != 2 {
		t.Fatalf("ParseEndpoints(%q) = (%+v, %v)", string(buf[:n]), eps, err)
	}
	if eps[0].PID != 310 || eps[1].PID != 412 {
		t.Fatalf("expected deterministic ProcID sort order (310 then 412), got %+v", eps)
	}

	reg.UpdateProcPID("1", 999)
	if got := reg.LocalEndpoints("postgres")[0].PID; got != 999 {
		t.Fatalf("updated PID = %d, want 999", got)
	}

	reg.UnpublishProc("1")
	reg.UnpublishProc("2")
	if _, err := rootNode.Walk(ctx, "postgres"); err == nil {
		t.Fatal("expected /svc/postgres to vanish after all local replicas unpublish")
	}
}

func TestLocalShortCircuitAndTwoNodeMTLSSplicing(t *testing.T) {
	base := shortTempDir(t)

	pkiDir := t.TempDir()
	caCert := filepath.Join(pkiDir, "ca.crt")
	caKey := filepath.Join(pkiDir, "ca.key")
	if _, err := transport.InitCA(transport.CAInitConfig{
		CommonName: "dragon-svc-ca",
		CertPath:   caCert,
		KeyPath:    caKey,
	}); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	signNodeTLS := func(id string) (*tls.Config, *tls.Config) {
		certPath := filepath.Join(pkiDir, id+".crt")
		keyPath := filepath.Join(pkiDir, id+".key")
		if _, err := transport.SignNode(transport.SignConfig{
			CACertPath: caCert,
			CAKeyPath:  caKey,
			Identity:   id,
			Hosts:      []string{"127.0.0.1", "localhost"},
			CertPath:   certPath,
			KeyPath:    keyPath,
		}); err != nil {
			t.Fatalf("SignNode(%s): %v", id, err)
		}
		srvTLS, err := transport.LoadServerTLS(transport.TLSFiles{
			CACertPath: caCert,
			CertPath:   certPath,
			KeyPath:    keyPath,
		})
		if err != nil {
			t.Fatalf("LoadServerTLS(%s): %v", id, err)
		}
		cliTLS, err := transport.LoadClientTLS(transport.TLSFiles{
			CACertPath: caCert,
			CertPath:   certPath,
			KeyPath:    keyPath,
		})
		if err != nil {
			t.Fatalf("LoadClientTLS(%s): %v", id, err)
		}
		return srvTLS, cliTLS
	}

	srvTLS1, cliTLS1 := signNodeTLS("cpu01")
	srvTLS2, cliTLS2 := signNodeTLS("cpu02")

	reg1 := NewRegistry(Config{ClientTLS: cliTLS1, DialTimeout: 2 * time.Second})
	defer func() { _ = reg1.Close() }()
	reg2 := NewRegistry(Config{ClientTLS: cliTLS2, DialTimeout: 2 * time.Second})
	defer func() { _ = reg2.Close() }()

	startNode := func(srvTLS *tls.Config, reg *Registry) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp: %v", err)
		}
		srv, err := transport.NewServer(transport.ServerConfig{
			TLS:       srvTLS,
			SVCDialer: reg.DialLocal,
		})
		if err != nil {
			_ = ln.Close()
			t.Fatalf("transport.NewServer: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = srv.Serve(ctx, ln)
			close(done)
		}()
		reg.SetSelfAddrs(ln.Addr().String())
		return ln.Addr().String(), func() {
			cancel()
			_ = ln.Close()
			<-done
		}
	}

	addr1, stop1 := startNode(srvTLS1, reg1)
	defer stop1()
	addr2, stop2 := startNode(srvTLS2, reg2)
	defer stop2()

	cpu2ProviderSock := filepath.Join(base, "p2.sock")
	startHalfCloseUpperUnix(t, cpu2ProviderSock, "CPU02")
	if err := reg2.Publish(Endpoint{
		ProcID:  "1",
		Service: "postgres",
		Proto:   "unix",
		Target:  cpu2ProviderSock,
		PID:     2001,
	}); err != nil {
		t.Fatalf("reg2.Publish: %v", err)
	}

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dead Listen: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	if err := reg1.SetRoute("postgres", []string{addr1, deadAddr, addr2}); err != nil {
		t.Fatalf("reg1.SetRoute: %v", err)
	}

	consumerSock := filepath.Join(base, "c1", "svc", "postgres")
	if err := reg1.BindConsumers("10", []ConsumerBind{{
		Service:    "postgres",
		Proto:      "unix",
		ListenAddr: consumerSock,
		SocketUID:  -1,
		SocketGID:  -1,
	}}); err != nil {
		t.Fatalf("reg1.BindConsumers: %v", err)
	}

	for i := 0; i < 3; i++ {
		got := roundTripUnixHalfClose(t, consumerSock, "select current_timestamp;")
		if want := "CPU02:SELECT CURRENT_TIMESTAMP;"; got != want {
			t.Fatalf("cross-node splice[%d] = %q, want %q", i, got, want)
		}
	}

	cpu1ProviderSock := filepath.Join(base, "p1.sock")
	startHalfCloseUpperUnix(t, cpu1ProviderSock, "CPU01-LOCAL")
	if err := reg1.Publish(Endpoint{
		ProcID:  "11",
		Service: "postgres",
		Proto:   "unix",
		Target:  cpu1ProviderSock,
		PID:     1011,
	}); err != nil {
		t.Fatalf("reg1.Publish: %v", err)
	}

	gotLocal := roundTripUnixHalfClose(t, consumerSock, "local short circuit")
	if want := "CPU01-LOCAL:LOCAL SHORT CIRCUIT"; gotLocal != want {
		t.Fatalf("local short-circuit = %q, want %q", gotLocal, want)
	}

	reg1.UnpublishProc("11")
	gotFallback := roundTripUnixHalfClose(t, consumerSock, "failback to cpu02")
	if want := "CPU02:FAILBACK TO CPU02"; gotFallback != want {
		t.Fatalf("remote fallback = %q, want %q", gotFallback, want)
	}

	reg1.UnbindConsumers("10")
	if _, err := os.Lstat(consumerSock); !os.IsNotExist(err) {
		t.Fatalf("expected consumer socket %s to be unlinked, stat err=%v", consumerSock, err)
	}
	if !strings.Contains(strings.Join(reg2.LocalServices(), ","), "postgres") {
		t.Fatalf("expected cpu02 LocalServices to still contain postgres")
	}
}
