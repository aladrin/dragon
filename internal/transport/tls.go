package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
)

// PeerInfo describes an mTLS-authenticated remote node or operator client.
type PeerInfo struct {
	Identity   string
	Role       LeafRole
	RemoteAddr string
	PublicKey  ed25519.PublicKey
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

// TLSFiles specifies the PEM paths and optional SNI override used to build
// mutual TLS 1.3 configurations.
type TLSFiles struct {
	CACertPath string
	CertPath   string
	KeyPath    string
	ServerName string
}

// LoadServerTLS constructs a strict TLS 1.3 server configuration requiring
// Ed25519 client certificates signed by CACertPath and verifying that the
// server's own certificate carries ServerAuth / RoleNode privileges.
func LoadServerTLS(files TLSFiles) (*tls.Config, error) {
	pool, cert, leaf, err := loadKeyMaterial(files)
	if err != nil {
		return nil, err
	}
	selfInfo, err := extractPeerInfo(leaf, "")
	if err != nil {
		return nil, fmt.Errorf("transport: invalid server certificate: %w", err)
	}
	if selfInfo.Role != RoleNode || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, fmt.Errorf("transport: certificate %q (role=%s) lacks ServerAuth privileges", selfInfo.Identity, selfInfo.Role)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := verifyEd25519Peer(cs, "")
			return err
		},
	}, nil
}

// LoadClientTLS constructs a strict TLS 1.3 client configuration authenticating
// with CertPath/KeyPath and requiring the remote server to present an Ed25519
// RoleNode certificate signed by CACertPath.
func LoadClientTLS(files TLSFiles) (*tls.Config, error) {
	pool, cert, leaf, err := loadKeyMaterial(files)
	if err != nil {
		return nil, err
	}
	if _, err := extractPeerInfo(leaf, ""); err != nil {
		return nil, fmt.Errorf("transport: invalid client certificate: %w", err)
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return nil, fmt.Errorf("transport: certificate %q lacks ClientAuth privileges", leaf.Subject.CommonName)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   files.ServerName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			info, err := verifyEd25519Peer(cs, "")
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
	return verifyEd25519Peer(cs, remote)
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
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: no valid PEM certificates in %s", files.CACertPath)
	}

	cert, err := tls.LoadX509KeyPair(files.CertPath, files.KeyPath)
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: load keypair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, tls.Certificate{}, nil, errors.New("transport: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: parse leaf cert: %w", err)
	}
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
		return nil, tls.Certificate{}, nil, fmt.Errorf("transport: local leaf key is %T, want ed25519.PublicKey", leaf.PublicKey)
	}
	cert.Leaf = leaf
	return pool, cert, leaf, nil
}

func verifyEd25519Peer(cs tls.ConnectionState, remoteAddr string) (PeerInfo, error) {
	if cs.Version != tls.VersionTLS13 {
		return PeerInfo{}, fmt.Errorf("transport: negotiated TLS version 0x%04x, require TLS 1.3", cs.Version)
	}
	if len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return PeerInfo{}, errors.New("transport: missing verified peer certificate chain")
	}
	for _, c := range cs.VerifiedChains[0] {
		if _, ok := c.PublicKey.(ed25519.PublicKey); !ok {
			return PeerInfo{}, fmt.Errorf("transport: certificate %q uses %T, require ed25519.PublicKey", c.Subject.CommonName, c.PublicKey)
		}
	}
	return extractPeerInfo(cs.VerifiedChains[0][0], remoteAddr)
}

func extractPeerInfo(leaf *x509.Certificate, remoteAddr string) (PeerInfo, error) {
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return PeerInfo{}, fmt.Errorf("transport: peer leaf key is %T, want ed25519.PublicKey", leaf.PublicKey)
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
		Identity:   id,
		Role:       role,
		RemoteAddr: remoteAddr,
		PublicKey:  append(ed25519.PublicKey(nil), pub...),
	}, nil
}
