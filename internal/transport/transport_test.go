package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/vfs"
)

type testPKI struct {
	dir        string
	caCert     string
	caKey      string
	nodeCert   string
	nodeKey    string
	clientCert string
	clientKey  string
}

func setupTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	pki := testPKI{
		dir:        dir,
		caCert:     filepath.Join(dir, "ca.crt"),
		caKey:      filepath.Join(dir, "ca.key"),
		nodeCert:   filepath.Join(dir, "cpu01.crt"),
		nodeKey:    filepath.Join(dir, "cpu01.key"),
		clientCert: filepath.Join(dir, "op01.crt"),
		clientKey:  filepath.Join(dir, "op01.key"),
	}

	if _, err := InitCA(CAInitConfig{
		CommonName: "dragon-test-ca",
		CertPath:   pki.caCert,
		KeyPath:    pki.caKey,
	}); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	// Verify overwrite protection when Force is false.
	if _, err := InitCA(CAInitConfig{
		CertPath: pki.caCert,
		KeyPath:  pki.caKey,
	}); err == nil {
		t.Fatal("expected InitCA without Force to reject existing CA files")
	}

	if _, err := SignNode(SignConfig{
		CACertPath: pki.caCert,
		CAKeyPath:  pki.caKey,
		Identity:   "cpu01",
		Hosts:      []string{"127.0.0.1", "localhost"},
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	}); err != nil {
		t.Fatalf("SignNode: %v", err)
	}

	if _, err := SignClient(SignConfig{
		CACertPath: pki.caCert,
		CAKeyPath:  pki.caKey,
		Identity:   "op01",
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	}); err != nil {
		t.Fatalf("SignClient: %v", err)
	}

	for _, keyFile := range []string{pki.caKey, pki.nodeKey, pki.clientKey} {
		st, err := os.Stat(keyFile)
		if err != nil {
			t.Fatalf("stat %s: %v", keyFile, err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", keyFile, perm)
		}
	}
	return pki
}

func startTestServer(t *testing.T, cfg ServerConfig) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()

	cleanup := func() {
		cancel()
		_ = ln.Close()
		<-done
	}
	return ln.Addr().String(), cleanup
}

func TestPKIRoleSeparationAndUntrustedRejection(t *testing.T) {
	pki := setupTestPKI(t)

	// Operator client certificates must not be loadable as cluster server certificates.
	if _, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	}); err == nil {
		t.Fatal("expected LoadServerTLS to reject RoleClient certificate")
	}

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}

	tree := vfs.NewTree(vfs.NewDir("/", vfs.NewStaticString("status", "ok\n")))
	addr, cleanup := startTestServer(t, ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
	})
	defer cleanup()

	// Build an unrelated rogue CA + client certificate.
	rogue := setupTestPKI(t)

	// 1. Rogue client cert presenting against legitimate CA must fail mTLS.
	rogueClientTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   rogue.clientCert,
		KeyPath:    rogue.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS(rogue client): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if cli, _, err := Dial9P(ctx, addr, rogueClientTLS, p9.ClientConfig{}); err == nil {
		_ = cli.Close()
		t.Fatal("expected Dial9P with untrusted client certificate to fail")
	}

	// 2. Client trusting only rogue CA must reject legitimate server certificate.
	wrongRootTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: rogue.caCert,
		CertPath:   rogue.clientCert,
		KeyPath:    rogue.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS(wrong root): %v", err)
	}
	if cli, _, err := Dial9P(ctx, addr, wrongRootTLS, p9.ClientConfig{}); err == nil {
		_ = cli.Close()
		t.Fatal("expected Dial9P trusting wrong Root CA to fail")
	}
}

func TestMux9P2000AndPeerIdentityPropagation(t *testing.T) {
	pki := setupTestPKI(t)

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}

	whoami := vfs.NewSnapshotString("whoami", func(ctx context.Context) (string, error) {
		peer, ok := PeerFromContext(ctx)
		if !ok {
			return "", errors.New("missing peer context")
		}
		return fmt.Sprintf("id=%s role=%s\n", peer.Identity, peer.Role), nil
	})
	tree := vfs.NewTree(vfs.NewDir("/", whoami))

	addr, cleanup := startTestServer(t, ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
	})
	defer cleanup()

	// Operator client connection (RoleClient).
	opTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS(op01): %v", err)
	}

	cli, srvPeer, err := Dial9P(context.Background(), addr, opTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(op01): %v", err)
	}
	defer func() { _ = cli.Close() }()

	if srvPeer.Identity != "cpu01" || srvPeer.Role != RoleNode {
		t.Fatalf("unexpected server peer info: %+v", srvPeer)
	}

	got, err := cli.ReadFile(context.Background(), "/whoami")
	if err != nil {
		t.Fatalf("ReadFile(/whoami) as op01: %v", err)
	}
	if string(got) != "id=op01 role=client\n" {
		t.Fatalf("/whoami = %q, want %q", string(got), "id=op01 role=client\n")
	}

	// Node-to-node connection (RoleNode certificate acting as mTLS client).
	nodeCliTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS(cpu01): %v", err)
	}
	nodeCli, _, err := Dial9P(context.Background(), addr, nodeCliTLS, p9.ClientConfig{})
	if err != nil {
		t.Fatalf("Dial9P(cpu01): %v", err)
	}
	defer func() { _ = nodeCli.Close() }()

	gotNode, err := nodeCli.ReadFile(context.Background(), "/whoami")
	if err != nil {
		t.Fatalf("ReadFile(/whoami) as cpu01: %v", err)
	}
	if string(gotNode) != "id=cpu01 role=node\n" {
		t.Fatalf("node /whoami = %q, want %q", string(gotNode), "id=cpu01 role=node\n")
	}
}

func TestMuxSVCFullDuplexHalfCloseAndErrors(t *testing.T) {
	pki := setupTestPKI(t)

	// Start a local TCP backend service that reads until half-close EOF,
	// uppercases the payload, writes it back, and closes.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend Listen: %v", err)
	}
	defer func() { _ = backendLn.Close() }()

	go func() {
		for {
			c, aerr := backendLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				raw, rerr := io.ReadAll(conn)
				if rerr != nil {
					return
				}
				_, _ = conn.Write(bytes.ToUpper(raw))
			}(c)
		}
	}()

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}

	addr, cleanup := startTestServer(t, ServerConfig{
		TLS: srvTLS,
		SVCDialer: func(ctx context.Context, peer PeerInfo, service string) (io.ReadWriteCloser, error) {
			if service != "upper.v1" {
				return nil, fmt.Errorf("unknown service %s", service)
			}
			if peer.Identity != "op01" {
				return nil, fmt.Errorf("unexpected peer %s", peer.Identity)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", backendLn.Addr().String())
		},
	})
	defer cleanup()

	cliTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}

	// 1. Valid service stream with half-close propagation.
	svcConn, peer, err := DialSVC(context.Background(), addr, cliTLS, "upper.v1")
	if err != nil {
		t.Fatalf("DialSVC(upper.v1): %v", err)
	}
	if peer.Identity != "cpu01" {
		t.Fatalf("DialSVC peer = %+v", peer)
	}
	payload := "dragon raw byte splice over single port\n"
	if _, err := io.WriteString(svcConn, payload); err != nil {
		_ = svcConn.Close()
		t.Fatalf("svcConn.Write: %v", err)
	}
	if err := svcConn.CloseWrite(); err != nil {
		_ = svcConn.Close()
		t.Fatalf("svcConn.CloseWrite: %v", err)
	}
	reply, err := io.ReadAll(svcConn)
	_ = svcConn.Close()
	if err != nil {
		t.Fatalf("io.ReadAll(svcConn): %v", err)
	}
	if string(reply) != strings.ToUpper(payload) {
		t.Fatalf("SVC reply = %q, want %q", string(reply), strings.ToUpper(payload))
	}

	// 2. Missing service returns *SVCError.
	_, _, err = DialSVC(context.Background(), addr, cliTLS, "missing")
	var svcErr *SVCError
	if !errors.As(err, &svcErr) || !strings.Contains(svcErr.Reason, "unknown service missing") {
		t.Fatalf("DialSVC(missing) err = %v, want *SVCError", err)
	}

	// 3. Invalid service name rejected client-side before network I/O.
	if _, _, err := DialSVC(context.Background(), addr, cliTLS, "bad/name"); err == nil {
		t.Fatal("expected invalid service name with slash to fail")
	}
}

func TestMuxMalformedOversizedAndTimedOutPreamble(t *testing.T) {
	pki := setupTestPKI(t)

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	cliTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}

	addr, cleanup := startTestServer(t, ServerConfig{
		TLS:             srvTLS,
		PreambleTimeout: 120 * time.Millisecond,
	})
	defer cleanup()

	cases := []struct {
		name string
		send []byte
	}{
		{"InvalidProtocol", []byte("GET / HTTP/1.1\r\n")},
		{"OversizedNoNewline", bytes.Repeat([]byte("A"), MaxPreambleBytes+32)},
		{"TimeoutSilence", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("DialTimeout: %v", err)
			}
			tconn := tls.Client(raw, ClientConfigForAddr(cliTLS, addr))
			defer func() { _ = tconn.Close() }()

			if err := tconn.Handshake(); err != nil {
				t.Fatalf("Handshake: %v", err)
			}
			if len(tc.send) > 0 {
				_, _ = tconn.Write(tc.send)
			}
			_ = tconn.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			n, err := tconn.Read(one[:])
			if n != 0 || err == nil {
				t.Fatalf("expected server to close connection, got n=%d err=%v", n, err)
			}
		})
	}
}
