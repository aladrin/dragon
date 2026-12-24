package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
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

	caCert, err := InitCA(CAInitConfig{
		CommonName: "dragon-test-ca",
		CertPath:   pki.caCert,
		KeyPath:    pki.caKey,
	})
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if caCert.SignatureAlgorithm != x509.MLDSA44 {
		t.Fatalf("CA SignatureAlgorithm = %s, want ML-DSA-44", caCert.SignatureAlgorithm)
	}

	// Verify overwrite protection when Force is false.
	if _, err := InitCA(CAInitConfig{
		CertPath: pki.caCert,
		KeyPath:  pki.caKey,
	}); err == nil {
		t.Fatal("expected InitCA without Force to reject existing CA files")
	}

	nodeCert, err := SignNode(SignConfig{
		CACertPath: pki.caCert,
		CAKeyPath:  pki.caKey,
		Identity:   "cpu01",
		Hosts:      []string{"127.0.0.1", "localhost"},
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("SignNode: %v", err)
	}
	if nodeCert.SignatureAlgorithm != x509.MLDSA44 {
		t.Fatalf("node SignatureAlgorithm = %s, want ML-DSA-44", nodeCert.SignatureAlgorithm)
	}

	clientCert, err := SignClient(SignConfig{
		CACertPath: pki.caCert,
		CAKeyPath:  pki.caKey,
		Identity:   "op01",
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	})
	if err != nil {
		t.Fatalf("SignClient: %v", err)
	}
	if clientCert.SignatureAlgorithm != x509.MLDSA44 {
		t.Fatalf("client SignatureAlgorithm = %s, want ML-DSA-44", clientCert.SignatureAlgorithm)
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

func TestHybridPostQuantumKEXEnforcementAndFallback(t *testing.T) {
	pki := setupTestPKI(t)

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	if len(srvTLS.CurvePreferences) != 1 || srvTLS.CurvePreferences[0] != HybridPQCurveID {
		t.Fatalf("default server CurvePreferences = %v, want [%s]", srvTLS.CurvePreferences, HybridPQCurveID)
	}

	tree := vfs.NewTree(vfs.NewDir("/", vfs.NewStaticString("status", "pq-ok\n")))
	addr, cleanup := startTestServer(t, ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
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
	if len(cliTLS.CurvePreferences) != 1 || cliTLS.CurvePreferences[0] != HybridPQCurveID {
		t.Fatalf("default client CurvePreferences = %v, want [%s]", cliTLS.CurvePreferences, HybridPQCurveID)
	}

	// 1. Default connection must negotiate X25519MLKEM768 and carry verified ML-DSA-44 + Ed25519 keys.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rawConn, peer, err := Dial9PRaw(ctx, addr, cliTLS)
	if err != nil {
		t.Fatalf("Dial9PRaw(default PQ): %v", err)
	}
	cs := rawConn.ConnectionState()
	_ = rawConn.Close()
	if cs.CurveID != tls.X25519MLKEM768 || !peer.IsPostQuantum() {
		t.Fatalf("negotiated CurveID = %s (peer=%+v), want %s", cs.CurveID, peer, tls.X25519MLKEM768)
	}
	if len(peer.MLDSAPublicKey.Bytes()) != mldsa.MLDSA44PublicKeySize || len(peer.Ed25519PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected hybrid key lengths: mldsa=%d ed25519=%d", len(peer.MLDSAPublicKey.Bytes()), len(peer.Ed25519PublicKey))
	}

	// 2. Classical-only X25519 client must be rejected by default server.
	classicalOnlyCli, err := LoadClientTLS(TLSFiles{
		CACertPath:                pki.caCert,
		CertPath:                  pki.clientCert,
		KeyPath:                   pki.clientKey,
		AllowClassicalKEXFallback: true,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS(fallback): %v", err)
	}
	classicalOnlyCli = classicalOnlyCli.Clone()
	classicalOnlyCli.CurvePreferences = []tls.CurveID{tls.X25519}
	if c, _, err := Dial9PRaw(ctx, addr, classicalOnlyCli); err == nil {
		_ = c.Close()
		t.Fatal("expected default server to reject classical-only X25519 client")
	}

	// 3. Default client must reject a classical-only X25519 server.
	classicalSrvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath:                pki.caCert,
		CertPath:                  pki.nodeCert,
		KeyPath:                   pki.nodeKey,
		AllowClassicalKEXFallback: true,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS(fallback): %v", err)
	}
	classicalOnlySrv := classicalSrvTLS.Clone()
	classicalOnlySrv.CurvePreferences = []tls.CurveID{tls.X25519}
	cAddr, cCleanup := startTestServer(t, ServerConfig{
		TLS: classicalOnlySrv,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
	})
	defer cCleanup()

	if c, _, err := Dial9PRaw(ctx, cAddr, cliTLS); err == nil {
		_ = c.Close()
		t.Fatal("expected default client to reject classical-only X25519 server")
	}

	// 4. Opt-in AllowClassicalKEXFallback server accepts classical X25519 when
	// peer only offers X25519, prefers X25519MLKEM768 when available, and still
	// rejects non-OpenBSD NIST P-256 curves.
	fbAddr, fbCleanup := startTestServer(t, ServerConfig{
		TLS: classicalSrvTLS,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
	})
	defer fbCleanup()

	pqConn, pqPeer, err := Dial9PRaw(ctx, fbAddr, cliTLS)
	if err != nil {
		t.Fatalf("Dial9PRaw(PQ client -> fallback server): %v", err)
	}
	_ = pqConn.Close()
	if !pqPeer.IsPostQuantum() {
		t.Fatalf("expected fallback server to prefer X25519MLKEM768, got %s", pqPeer.KeyExchange)
	}

	fbConn, fbPeer, err := Dial9PRaw(ctx, fbAddr, classicalOnlyCli)
	if err != nil {
		t.Fatalf("Dial9PRaw(X25519 client -> fallback server): %v", err)
	}
	_ = fbConn.Close()
	if fbPeer.KeyExchange != tls.X25519 || fbPeer.IsPostQuantum() {
		t.Fatalf("expected classical X25519 fallback peer info, got %+v", fbPeer)
	}

	p256Cli := classicalOnlyCli.Clone()
	p256Cli.CurvePreferences = []tls.CurveID{tls.CurveP256}
	if c, _, err := Dial9PRaw(ctx, fbAddr, p256Cli); err == nil {
		_ = c.Close()
		t.Fatal("expected fallback server to reject NIST P-256 key exchange")
	}
}

func TestHybridMLDSA44AndEd25519TamperAndForgeryRejection(t *testing.T) {
	pki := setupTestPKI(t)

	caCertObj, caKeys, err := LoadCA(pki.caCert, pki.caKey)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}

	// 1. Single-key PEM files missing either half of the hybrid keypair must fail.
	onlyMLPKCS8, err := x509.MarshalPKCS8PrivateKey(caKeys.MLDSA)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey(MLDSA): %v", err)
	}
	onlyMLPath := filepath.Join(t.TempDir(), "only-mldsa.key")
	if err := os.WriteFile(onlyMLPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: onlyMLPKCS8}), 0o600); err != nil {
		t.Fatalf("WriteFile(onlyMLPath): %v", err)
	}
	if _, _, err := LoadCA(pki.caCert, onlyMLPath); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("expected LoadCA to reject single-key ML-DSA PEM, got %v", err)
	}

	onlyEdPKCS8, err := x509.MarshalPKCS8PrivateKey(caKeys.Ed25519)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey(Ed25519): %v", err)
	}
	onlyEdPath := filepath.Join(t.TempDir(), "only-ed25519.key")
	if err := os.WriteFile(onlyEdPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: onlyEdPKCS8}), 0o600); err != nil {
		t.Fatalf("WriteFile(onlyEdPath): %v", err)
	}
	if _, _, err := LoadCA(pki.caCert, onlyEdPath); err == nil || !strings.Contains(err.Error(), "ML-DSA-44") {
		t.Fatalf("expected LoadCA to reject single-key Ed25519 PEM, got %v", err)
	}

	srvTLS, err := LoadServerTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.nodeCert,
		KeyPath:    pki.nodeKey,
	})
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	validClientTLS, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   pki.clientCert,
		KeyPath:    pki.clientKey,
	})
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}

	tree := vfs.NewTree(vfs.NewDir("/", vfs.NewStaticString("status", "ok\n")))
	addr, cleanup := startTestServer(t, ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(tree, p9.ServerConfig{}),
	})
	defer cleanup()

	// 2. Pure ML-DSA-44 leaf certificate lacking oidDragonHybridEd25519 must be
	// rejected both locally and during server VerifyConnection.
	noExtMLPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	_, noExtEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	spiffeNoExt, _ := url.Parse("spiffe://dragon/client/op-no-ext")
	now := time.Now().UTC().Truncate(time.Second)
	noExtTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Issuer:       caCertObj.Subject,
		Subject: pkix.Name{
			CommonName:         "op-no-ext",
			Organization:       []string{"dragon"},
			OrganizationalUnit: []string{"client"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{spiffeNoExt},
	}
	noExtDER, err := x509.CreateCertificate(rand.Reader, noExtTmpl, caCertObj, noExtMLPriv.PublicKey(), caKeys.MLDSA)
	if err != nil {
		t.Fatalf("CreateCertificate(noExt): %v", err)
	}
	noExtCertPath := filepath.Join(t.TempDir(), "noext.crt")
	noExtKeyPath := filepath.Join(t.TempDir(), "noext.key")
	if err := writeHybridCertAndKey(noExtCertPath, noExtKeyPath, noExtDER, noExtMLPriv, noExtEdPriv); err != nil {
		t.Fatalf("writeHybridCertAndKey(noExt): %v", err)
	}
	if _, err := LoadClientTLS(TLSFiles{
		CACertPath: pki.caCert,
		CertPath:   noExtCertPath,
		KeyPath:    noExtKeyPath,
	}); err == nil {
		t.Fatal("expected LoadClientTLS to reject certificate missing hybrid Ed25519 extension")
	}

	caPEM, _ := os.ReadFile(pki.caCert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	noExtLeaf, _ := x509.ParseCertificate(noExtDER)
	rawNoExtTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{HybridPQCurveID},
		RootCAs:          pool,
		ServerName:       "127.0.0.1",
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{noExtDER},
			PrivateKey:  noExtMLPriv,
			Leaf:        noExtLeaf,
		}},
	}
	rawConn1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout: %v", err)
	}
	tconn1 := tls.Client(rawConn1, rawNoExtTLS)
	_ = tconn1.Handshake()
	_ = tconn1.SetReadDeadline(time.Now().Add(time.Second))
	var probe1 [1]byte
	if n, rerr := tconn1.Read(probe1[:]); n != 0 || rerr == nil {
		_ = tconn1.Close()
		t.Fatalf("expected server to reject pure ML-DSA-44 client cert lacking Ed25519 extension, got n=%d err=%v", n, rerr)
	}
	_ = tconn1.Close()

	// 3. Server certificate with genuine ML-DSA-44 CA signature but forged
	// Ed25519 CA co-signature must be rejected by client VerifyConnection.
	forgedMLPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(forged): %v", err)
	}
	forgedEdPub, forgedEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(forged): %v", err)
	}
	_, rogueCAEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(rogueCA): %v", err)
	}
	spiffeForged, _ := url.Parse("spiffe://dragon/node/cpu-forged")
	forgedTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(778),
		Issuer:       caCertObj.Subject,
		Subject: pkix.Name{
			CommonName:         "cpu-forged",
			Organization:       []string{"dragon"},
			OrganizationalUnit: []string{"node"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		URIs:                  []*url.URL{spiffeForged},
	}
	caMLPub := caKeys.MLDSA.PublicKey()
	caEdPub := caKeys.Ed25519.Public().(ed25519.PublicKey)
	forgedTranscript := hybridCertTranscript(forgedTmpl, caCertObj.Subject.CommonName, forgedMLPriv.PublicKey(), forgedEdPub, caMLPub, caEdPub)
	forgedEdSig := ed25519.Sign(rogueCAEdPriv, forgedTranscript)
	forgedTmpl.ExtraExtensions = []pkix.Extension{buildHybridEd25519Extension(forgedEdPub, forgedEdSig)}

	forgedDER, err := x509.CreateCertificate(rand.Reader, forgedTmpl, caCertObj, forgedMLPriv.PublicKey(), caKeys.MLDSA)
	if err != nil {
		t.Fatalf("CreateCertificate(forged): %v", err)
	}
	forgedLeaf, _ := x509.ParseCertificate(forgedDER)
	forgedSrvCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{HybridPQCurveID},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{forgedDER},
			PrivateKey: &hybridTLSSigner{
				mldsa:    forgedMLPriv,
				ed25519:  forgedEdPriv,
				mldsaPub: forgedMLPriv.PublicKey(),
				edPub:    forgedEdPub,
			},
			Leaf: forgedLeaf,
		}},
	}
	forgedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(forgedLn): %v", err)
	}
	defer func() { _ = forgedLn.Close() }()
	go func() {
		rc, aerr := forgedLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = rc.Close() }()
		sc := tls.Server(rc, forgedSrvCfg)
		_ = sc.Handshake()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if cli, _, err := Dial9P(ctx, forgedLn.Addr().String(), validClientTLS, p9.ClientConfig{}); err == nil {
		_ = cli.Close()
		t.Fatal("expected Dial9P to reject server cert with forged Ed25519 CA co-signature")
	} else if !strings.Contains(err.Error(), "Ed25519 CA co-signature") {
		t.Fatalf("unexpected error for forged Ed25519 CA co-signature: %v", err)
	}

	// 4. Valid hybrid mTLS 1.3 handshake followed by a forged client post-handshake
	// Ed25519 exporter proof must be terminated before DRAGON/1 routing.
	rawConn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout(forged client proof): %v", err)
	}
	tconn2 := tls.Client(rawConn2, ClientConfigForAddr(validClientTLS, addr))
	if err := tconn2.Handshake(); err != nil {
		_ = tconn2.Close()
		t.Fatalf("Handshake(validClientTLS): %v", err)
	}
	var badClientFrame [8 + ed25519.SignatureSize]byte
	copy(badClientFrame[:8], hybridAuthMagic[:])
	copy(badClientFrame[8:], bytes.Repeat([]byte{0x5a}, ed25519.SignatureSize))
	_, _ = tconn2.Write(badClientFrame[:])
	_, _ = io.WriteString(tconn2, Preamble9P2000+"\n")
	_ = tconn2.SetReadDeadline(time.Now().Add(time.Second))
	var probe2 [1]byte
	if n, rerr := tconn2.Read(probe2[:]); n != 0 || rerr == nil {
		_ = tconn2.Close()
		t.Fatalf("expected server to drop forged client Ed25519 exporter proof, got n=%d err=%v", n, rerr)
	}
	_ = tconn2.Close()

	// 5. Valid hybrid mTLS 1.3 handshake followed by a forged server post-handshake
	// Ed25519 exporter proof must fail Dial9P with ErrInvalidHybridAuth.
	badSrvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(badSrvLn): %v", err)
	}
	defer func() { _ = badSrvLn.Close() }()
	holdDone := make(chan struct{})
	defer close(holdDone)
	go func() {
		rc, aerr := badSrvLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = rc.Close() }()
		sc := tls.Server(rc, srvTLS)
		if sc.Handshake() != nil {
			return
		}
		var cliProof [8 + ed25519.SignatureSize]byte
		if _, rerr := io.ReadFull(sc, cliProof[:]); rerr != nil {
			return
		}
		var forgedReply [8 + ed25519.SignatureSize]byte
		copy(forgedReply[:8], hybridAuthMagic[:])
		_, _ = sc.Write(forgedReply[:])
		<-holdDone
	}()

	if cli, _, err := Dial9P(ctx, badSrvLn.Addr().String(), validClientTLS, p9.ClientConfig{}); !errors.Is(err, ErrInvalidHybridAuth) {
		if cli != nil {
			_ = cli.Close()
		}
		t.Fatalf("expected ErrInvalidHybridAuth from forged server exporter proof, got %v", err)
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
		return fmt.Sprintf("id=%s role=%s kex=%s pq=%t\n", peer.Identity, peer.Role, peer.KeyExchange, peer.IsPostQuantum()), nil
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

	if srvPeer.Identity != "cpu01" || srvPeer.Role != RoleNode || !srvPeer.IsPostQuantum() {
		t.Fatalf("unexpected server peer info: %+v", srvPeer)
	}

	got, err := cli.ReadFile(context.Background(), "/whoami")
	if err != nil {
		t.Fatalf("ReadFile(/whoami) as op01: %v", err)
	}
	if string(got) != "id=op01 role=client kex=X25519MLKEM768 pq=true\n" {
		t.Fatalf("/whoami = %q, want %q", string(got), "id=op01 role=client kex=X25519MLKEM768 pq=true\n")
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
	if string(gotNode) != "id=cpu01 role=node kex=X25519MLKEM768 pq=true\n" {
		t.Fatalf("node /whoami = %q, want %q", string(gotNode), "id=cpu01 role=node kex=X25519MLKEM768 pq=true\n")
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
			if peer.Identity != "op01" || !peer.IsPostQuantum() {
				return nil, fmt.Errorf("unexpected peer %+v", peer)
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
	if peer.Identity != "cpu01" || !peer.IsPostQuantum() {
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
	cliSigner, err := localHybridSigner(cliTLS)
	if err != nil {
		t.Fatalf("localHybridSigner: %v", err)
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
			srvPeer, err := PeerInfoFromTLS(tconn)
			if err != nil {
				t.Fatalf("PeerInfoFromTLS: %v", err)
			}
			if err := performClientHybridAuth(tconn, cliSigner, srvPeer); err != nil {
				t.Fatalf("performClientHybridAuth: %v", err)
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
