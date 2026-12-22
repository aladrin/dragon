package mount

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

func TestUnixGatewayBridgesMultipleRaw9PSessionsOverMTLS(t *testing.T) {
	pkiDir := t.TempDir()
	caCert := filepath.Join(pkiDir, "ca.crt")
	caKey := filepath.Join(pkiDir, "ca.key")
	if _, err := transport.InitCA(transport.CAInitConfig{
		CommonName: "dragon-mount-ca",
		CertPath:   caCert,
		KeyPath:    caKey,
	}); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	nodeCert := filepath.Join(pkiDir, "keeper01.crt")
	nodeKey := filepath.Join(pkiDir, "keeper01.key")
	if _, err := transport.SignNode(transport.SignConfig{
		CACertPath: caCert,
		CAKeyPath:  caKey,
		Identity:   "keeper01",
		Hosts:      []string{"127.0.0.1", "localhost"},
		CertPath:   nodeCert,
		KeyPath:    nodeKey,
	}); err != nil {
		t.Fatalf("SignNode: %v", err)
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

	srvTLS, err := transport.LoadServerTLS(transport.TLSFiles{
		CACertPath: caCert,
		CertPath:   nodeCert,
		KeyPath:    nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	cliTLS, err := transport.LoadClientTLS(transport.TLSFiles{
		CACertPath: caCert,
		CertPath:   opCert,
		KeyPath:    opKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}

	var ctlHits atomic.Int32
	root := vfs.NewDir("/",
		vfs.NewStaticString("status", "keeper=keeper01 state=active\n"),
		vfs.NewLineCtlFile("ctl", func(_ context.Context, line string) error {
			if line == "reconcile" {
				ctlHits.Add(1)
			}
			return nil
		}),
	)
	muxSrv, err := transport.NewServer(transport.ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(vfs.NewTree(root), p9.ServerConfig{}),
	})
	if err != nil {
		t.Fatalf("transport.NewServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		_ = muxSrv.Serve(srvCtx, ln)
		close(srvDone)
	}()
	defer func() {
		srvCancel()
		_ = ln.Close()
		<-srvDone
	}()

	sockDir, err := os.MkdirTemp("", "drg-m-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "9p.sock")

	runCtx, runCancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	runErr := make(chan error, 1)
	go func() {
		runErr <- Run(runCtx, Config{
			Backend: BackendUnix,
			Addr:    ln.Addr().String(),
			TLS:     cliTLS,
			Target:  sockPath,
			OnReady: func(b Backend, target string) {
				if b == BackendUnix && target == sockPath {
					close(ready)
				}
			},
		})
	}()

	select {
	case <-ready:
	case err := <-runErr:
		t.Fatalf("Run exited early: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for BackendUnix gateway readiness")
	}

	info, err := os.Lstat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket stat = (%v, %v), want 0600 socket", info, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const workers = 8
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			uConn, derr := net.Dial("unix", sockPath)
			if derr != nil {
				errs[idx] = derr
				return
			}
			cli, cerr := p9.NewClient(ctx, uConn, p9.ClientConfig{})
			if cerr != nil {
				_ = uConn.Close()
				errs[idx] = cerr
				return
			}
			defer func() { _ = cli.Close() }()

			raw, rerr := cli.ReadFile(ctx, "/status")
			if rerr != nil {
				errs[idx] = rerr
				return
			}
			if !strings.Contains(string(raw), "keeper=keeper01") {
				errs[idx] = os.ErrInvalid
				return
			}
			errs[idx] = cli.WriteFile(ctx, "/ctl", []byte("reconcile\n"), false)
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("gateway client[%d] failed: %v", i, err)
		}
	}
	if got := ctlHits.Load(); got != workers {
		t.Fatalf("ctlHits = %d, want %d", got, workers)
	}

	runCancel()
	if err := <-runErr; err != nil {
		t.Fatalf("Run shutdown error: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected gateway socket to be unlinked on shutdown, err=%v", err)
	}
}
