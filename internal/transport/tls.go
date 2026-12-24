package transport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
)

// HybridPQCurveID is OpenBSD's default hybrid post-quantum key exchange group
// (X25519 + NIST FIPS 203 ML-KEM-768), enforced by default on dragon mTLS 1.3 links.
const HybridPQCurveID = tls.X25519MLKEM768

const (
	hybridSessionExporterLabel = "EXPORTER-dragon-mldsa44-ed25519-v1"
	hybridClientProofDomain    = "dragon-hybrid-session-client-v1\x00"
	hybridServerProofDomain    = "dragon-hybrid-session-server-v1\x00"
)

var (
	hybridAuthMagic = [8]byte{'D', 'R', 'G', '1', 'P', 'Q', 0, 1}

	// ErrInvalidHybridAuth indicates a missing, malformed, or forged post-handshake
	// Ed25519 companion session proof.
	ErrInvalidHybridAuth = errors.New("transport: invalid hybrid Ed25519 session proof")
)

// hybridTLSSigner implements crypto.Signer using the primary ML-DSA-44 key for
// TLS 1.3 CertificateVerify while retaining the companion Ed25519 key across
// tls.Config.Clone() calls for post-handshake TLS exporter authentication.
type hybridTLSSigner struct {
	mldsa    *mldsa.PrivateKey
	ed25519  ed25519.PrivateKey
	mldsaPub *mldsa.PublicKey
	edPub    ed25519.PublicKey
}

func (s *hybridTLSSigner) Public() crypto.PublicKey {
	return s.mldsaPub
}

func (s *hybridTLSSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.mldsa.Sign(rand, digest, opts)
}

func localHybridSigner(cfg *tls.Config) (*hybridTLSSigner, error) {
	if cfg == nil || len(cfg.Certificates) == 0 {
		return nil, errors.New("transport: missing local TLS certificate")
	}
	s, ok := cfg.Certificates[0].PrivateKey.(*hybridTLSSigner)
	if !ok || s == nil || s.mldsa == nil || len(s.ed25519) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("transport: local TLS private key is %T, require hybrid ML-DSA-44+Ed25519 signer", cfg.Certificates[0].PrivateKey)
	}
	return s, nil
}

// PeerInfo describes an mTLS-authenticated remote node or operator client.
type PeerInfo struct {
	Identity         string
	Role             LeafRole
	RemoteAddr       string
	MLDSAPublicKey   *mldsa.PublicKey
	Ed25519PublicKey ed25519.PublicKey
	KeyExchange      tls.CurveID
}

// IsPostQuantum reports whether the session negotiated hybrid post-quantum
// key exchange (X25519MLKEM768) and authenticated a hybrid ML-DSA-44 + Ed25519 peer.
func (p PeerInfo) IsPostQuantum() bool {
	return p.KeyExchange == HybridPQCurveID &&
		p.MLDSAPublicKey != nil &&
		p.MLDSAPublicKey.Parameters() == mldsa.MLDSA44() &&
		len(p.Ed25519PublicKey) == ed25519.PublicKeySize
}

type peerContextKey struct{}

// WithPeer attaches verified mTLS PeerInfo to ctx.
func WithPeer(ctx context.Context, info PeerInfo) context.Context {
	return context.WithValue(ctx, peerContextKey{}, info)
}

// PeerFromContext extracts verified mTLS PeerInfo from ctx, if present.
func PeerFromContext(ctx context.Context) (PeerInfo, bool) {
	info, ok := ctx.Value(peerContextKey{}).(PeerInfo)
	return info, ok
}

// TLSFiles specifies the PEM paths, optional SNI override, and key-exchange
// policy used to build mutual TLS 1.3 configurations.
type TLSFiles struct {
	CACertPath string
	CertPath   string
	KeyPath    string
	ServerName string
	// AllowClassicalKEXFallback permits classical X25519 key exchange fallback
	// after X25519MLKEM768 when explicitly set. When false (default), dragon
	// enforces X25519MLKEM768 exclusively and rejects classical KEX downgrades.
	AllowClassicalKEXFallback bool
}

func curvePreferences(allowClassicalFallback bool) []tls.CurveID {
	if allowClassicalFallback {
		return []tls.CurveID{HybridPQCurveID, tls.X25519}
	}
	return []tls.CurveID{HybridPQCurveID}
}

// LoadServerTLS constructs a strict TLS 1.3 server configuration enforcing
// X25519MLKEM768 hybrid post-quantum key exchange (unless classical fallback
// is explicitly opted in), requiring hybrid ML-DSA-44 + Ed25519 client
// certificates signed by CACertPath, and verifying that the server's own
// certificate carries ServerAuth / RoleNode privileges.
func LoadServerTLS(files TLSFiles) (*tls.Config, error) {
	pool, cert, leaf, err := loadKeyMaterial(files)
	if err != nil {
		return nil, err
	}
	selfInfo, err := extractPeerInfo(leaf, "", 0)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid server certificate: %w", err)
	}
	if selfInfo.Role != RoleNode || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, fmt.Errorf("transport: certificate %q (role=%s) lacks ServerAuth privileges", selfInfo.Identity, selfInfo.Role)
	}
	allowClassical := files.AllowClassicalKEXFallback

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curvePreferences(allowClassical),
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := verifyPeer(cs, "", allowClassical)
			return err
		},
	}, nil
}

// LoadClientTLS constructs a strict TLS 1.3 client configuration enforcing
// X25519MLKEM768 hybrid post-quantum key exchange (unless classical fallback
// is explicitly opted in), authenticating with CertPath/KeyPath, and requiring
// the remote server to present a hybrid ML-DSA-44 + Ed25519 RoleNode
// certificate signed by CACertPath.
func LoadClientTLS(files TLSFiles) (*tls.Config, error) {
	pool, cert, leaf, err := loadKeyMaterial(files)
	if err != nil {
		return nil, err
	}
	if _, err := extractPeerInfo(leaf, "", 0); err != nil {
		return nil, fmt.Errorf("transport: invalid client certificate: %w", err)
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return nil, fmt.Errorf("transport: certificate %q lacks ClientAuth privileges", leaf.Subject.CommonName)
	}
	allowClassical := files.AllowClassicalKEXFallback

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curvePreferences(allowClassical),
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       files.ServerName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			info, err := verifyPeer(cs, "", allowClassical)
			if err != nil {
				return err
			}
			if info.Role != RoleNode {
				return fmt.Errorf("transport: remote server %q presented non-node role %q", info.Identity, info.Role)
			}
			return nil
		},
	}, nil
}

// ClientConfigForAddr clones base and populates ServerName from addr's host
// component when base.ServerName is unset.
func ClientConfigForAddr(base *tls.Config, addr string) *tls.Config {
	cfg := base.Clone()
	if cfg.ServerName != "" {
		return cfg
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	cfg.ServerName = host
	return cfg
}

// PeerInfoFromTLS extracts verified PeerInfo from a completed mTLS 1.3 connection.
func PeerInfoFromTLS(conn *tls.Conn) (PeerInfo, error) {
	if conn == nil {
		return PeerInfo{}, errors.New("transport: nil TLS connection")
	}
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete {
		return PeerInfo{}, errors.New("transport: TLS handshake incomplete")
	}
	var remote string
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	return verifyPeer(cs, remote, true)
}

func loadKeyMaterial(files TLSFiles) (*x509.CertPool, tls.Certificate, *x509.Certificate, error) {
	if files.CACertPath == "" || files.CertPath == "" || files.KeyPath == "" {
		return nil, tls.Certificate{}, nil, errors.New("transport: CA, cert, and key paths are required")
	}
	caPEM, err := os.ReadFile(files.CACertPath)
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: read CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	caCount := 0
	restCA := caPEM
	for len(bytes.TrimSpace(restCA)) > 0 {
		var blk *pem.Block
		blk, restCA = pem.Decode(restCA)
		if blk == nil {
			return nil, tls.Certificate{}, nil, fmt.Errorf("transport: invalid PEM in %s", files.CACertPath)
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		caCert, perr := x509.ParseCertificate(blk.Bytes)
		if perr != nil {
			return nil, tls.Certificate{}, nil, fmt.Errorf("transport: parse CA cert: %w", perr)
		}
		if !caCert.IsCA {
			return nil, tls.Certificate{}, nil, fmt.Errorf("transport: certificate %q in %s is not a CA", caCert.Subject.CommonName, files.CACertPath)
		}
		if _, _, verr := verifyHybridCertExtension(caCert, caCert); verr != nil {
			return nil, tls.Certificate{}, nil, verr
		}
		if serr := caCert.CheckSignatureFrom(caCert); serr != nil {
			return nil, tls.Certificate{}, nil, fmt.Errorf("transport: verify CA ML-DSA-44 signature: %w", serr)
		}
		pool.AddCert(caCert)
		caCount++
	}
	if caCount == 0 {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: no valid CA certificates in %s", files.CACertPath)
	}

	certPEM, err := os.ReadFile(files.CertPath)
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: read leaf cert: %w", err)
	}
	var rawCerts [][]byte
	restCert := certPEM
	for len(bytes.TrimSpace(restCert)) > 0 {
		var blk *pem.Block
		blk, restCert = pem.Decode(restCert)
		if blk == nil {
			return nil, tls.Certificate{}, nil, fmt.Errorf("transport: invalid PEM in %s", files.CertPath)
		}
		if blk.Type == "CERTIFICATE" {
			rawCerts = append(rawCerts, blk.Bytes)
		}
	}
	if len(rawCerts) == 0 {
		return nil, tls.Certificate{}, nil, errors.New("transport: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: parse leaf cert: %w", err)
	}
	leafMLDSAPub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || leafMLDSAPub.Parameters() != mldsa.MLDSA44() {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: local leaf key is %T, want ML-DSA-44 *mldsa.PublicKey", leaf.PublicKey)
	}
	leafEdPub, _, err := extractHybridEd25519Extension(leaf)
	if err != nil {
		return nil, tls.Certificate{}, nil, err
	}

	keyPEM, err := os.ReadFile(files.KeyPath)
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: read leaf key: %w", err)
	}
	mldsaPriv, edPriv, err := parseHybridPrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: parse leaf key: %w", err)
	}
	if !mldsaPriv.PublicKey().Equal(leafMLDSAPub) {
		return nil, tls.Certificate{}, nil, errors.New("transport: leaf ML-DSA-44 private key does not match certificate")
	}
	if !edPriv.Public().(ed25519.PublicKey).Equal(leafEdPub) {
		return nil, tls.Certificate{}, nil, errors.New("transport: leaf Ed25519 private key does not match certificate")
	}

	cert := tls.Certificate{
		Certificate: rawCerts,
		PrivateKey: &hybridTLSSigner{
			mldsa:    mldsaPriv,
			ed25519:  edPriv,
			mldsaPub: leafMLDSAPub,
			edPub:    leafEdPub,
		},
		Leaf: leaf,
	}
	return pool, cert, leaf, nil
}

func verifyPeer(cs tls.ConnectionState, remoteAddr string, allowClassicalKEX bool) (PeerInfo, error) {
	if cs.Version != tls.VersionTLS13 {
		return PeerInfo{}, fmt.Errorf("transport: negotiated TLS version 0x%04x, require TLS 1.3", cs.Version)
	}
	switch cs.CurveID {
	case HybridPQCurveID:
	case tls.X25519:
		if !allowClassicalKEX {
			return PeerInfo{}, fmt.Errorf("transport: negotiated classical key exchange %s, require hybrid post-quantum %s", cs.CurveID, HybridPQCurveID)
		}
	default:
		return PeerInfo{}, fmt.Errorf("transport: negotiated unsupported key exchange %s (0x%04x), require %s", cs.CurveID, uint16(cs.CurveID), HybridPQCurveID)
	}
	if len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return PeerInfo{}, errors.New("transport: missing verified peer certificate chain")
	}
	chain := cs.VerifiedChains[0]
	for i, c := range chain {
		issuer := c
		if i+1 < len(chain) {
			issuer = chain[i+1]
		}
		if _, _, err := verifyHybridCertExtension(c, issuer); err != nil {
			return PeerInfo{}, err
		}
	}
	return extractPeerInfo(chain[0], remoteAddr, cs.CurveID)
}

func extractPeerInfo(leaf *x509.Certificate, remoteAddr string, kex tls.CurveID) (PeerInfo, error) {
	mldsaPub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || mldsaPub.Parameters() != mldsa.MLDSA44() {
		return PeerInfo{}, fmt.Errorf("transport: peer leaf key is %T, want ML-DSA-44 *mldsa.PublicKey", leaf.PublicKey)
	}
	edPub, _, err := extractHybridEd25519Extension(leaf)
	if err != nil {
		return PeerInfo{}, err
	}
	id := leaf.Subject.CommonName
	if err := ValidateIdentity(id); err != nil {
		return PeerInfo{}, err
	}

	var role LeafRole
	for _, u := range leaf.URIs {
		if u.Scheme == "spiffe" && u.Host == "dragon" {
			parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
			if len(parts) != 2 {
				return PeerInfo{}, fmt.Errorf("transport: malformed dragon SPIFFE URI %q", u.String())
			}
			if parts[1] != id {
				return PeerInfo{}, fmt.Errorf("transport: SPIFFE identity %q mismatches CN %q", parts[1], id)
			}
			role = LeafRole(parts[0])
			break
		}
	}
	if role == "" {
		if len(leaf.Subject.OrganizationalUnit) > 0 {
			role = LeafRole(leaf.Subject.OrganizationalUnit[0])
		} else if slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			role = RoleNode
		} else {
			role = RoleClient
		}
	}
	if role != RoleNode && role != RoleClient {
		return PeerInfo{}, fmt.Errorf("transport: unsupported peer role %q", role)
	}

	return PeerInfo{
		Identity:         id,
		Role:             role,
		RemoteAddr:       remoteAddr,
		MLDSAPublicKey:   mldsaPub,
		Ed25519PublicKey: edPub,
		KeyExchange:      kex,
	}, nil
}

func exportHybridSessionBinding(conn *tls.Conn) ([]byte, error) {
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete {
		return nil, errors.New("transport: TLS handshake incomplete for exporter binding")
	}
	return cs.ExportKeyingMaterial(hybridSessionExporterLabel, nil, 32)
}

func buildHybridSessionTranscript(
	domain string,
	exporter []byte,
	clientMLDSA *mldsa.PublicKey,
	clientEd ed25519.PublicKey,
	serverMLDSA *mldsa.PublicKey,
	serverEd ed25519.PublicKey,
) []byte {
	var b bytes.Buffer
	b.WriteString(domain)
	writeLP := func(p []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
		b.Write(hdr[:])
		b.Write(p)
	}
	writeLP(exporter)
	writeLP(clientMLDSA.Bytes())
	writeLP(clientEd)
	writeLP(serverMLDSA.Bytes())
	writeLP(serverEd)
	return b.Bytes()
}

func performClientHybridAuth(conn *tls.Conn, local *hybridTLSSigner, serverPeer PeerInfo) error {
	exporter, err := exportHybridSessionBinding(conn)
	if err != nil {
		return err
	}
	cliMsg := buildHybridSessionTranscript(
		hybridClientProofDomain,
		exporter,
		local.mldsaPub,
		local.edPub,
		serverPeer.MLDSAPublicKey,
		serverPeer.Ed25519PublicKey,
	)
	cliSig := ed25519.Sign(local.ed25519, cliMsg)

	var frame [8 + ed25519.SignatureSize]byte
	copy(frame[:8], hybridAuthMagic[:])
	copy(frame[8:], cliSig)
	if _, err := conn.Write(frame[:]); err != nil {
		return err
	}

	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr != hybridAuthMagic {
		return ErrInvalidHybridAuth
	}
	var srvSig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(conn, srvSig[:]); err != nil {
		return err
	}
	srvMsg := buildHybridSessionTranscript(
		hybridServerProofDomain,
		exporter,
		local.mldsaPub,
		local.edPub,
		serverPeer.MLDSAPublicKey,
		serverPeer.Ed25519PublicKey,
	)
	if !ed25519.Verify(serverPeer.Ed25519PublicKey, srvMsg, srvSig[:]) {
		return fmt.Errorf("%w: server Ed25519 verification failed", ErrInvalidHybridAuth)
	}
	return nil
}

func performServerHybridAuth(conn *tls.Conn, local *hybridTLSSigner, clientPeer PeerInfo) error {
	exporter, err := exportHybridSessionBinding(conn)
	if err != nil {
		return err
	}
	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr != hybridAuthMagic {
		return ErrInvalidHybridAuth
	}
	var cliSig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(conn, cliSig[:]); err != nil {
		return err
	}
	cliMsg := buildHybridSessionTranscript(
		hybridClientProofDomain,
		exporter,
		clientPeer.MLDSAPublicKey,
		clientPeer.Ed25519PublicKey,
		local.mldsaPub,
		local.edPub,
	)
	if !ed25519.Verify(clientPeer.Ed25519PublicKey, cliMsg, cliSig[:]) {
		return fmt.Errorf("%w: client Ed25519 verification failed", ErrInvalidHybridAuth)
	}

	srvMsg := buildHybridSessionTranscript(
		hybridServerProofDomain,
		exporter,
		clientPeer.MLDSAPublicKey,
		clientPeer.Ed25519PublicKey,
		local.mldsaPub,
		local.edPub,
	)
	srvSig := ed25519.Sign(local.ed25519, srvMsg)
	var frame [8 + ed25519.SignatureSize]byte
	copy(frame[:8], hybridAuthMagic[:])
	copy(frame[8:], srvSig)
	_, err = conn.Write(frame[:])
	return err
}
