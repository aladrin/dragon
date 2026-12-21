// Package transport implements dragon's Ed25519 mutual TLS 1.3 PKI,
// peer identity verification, and single-port DRAGON/1 preamble multiplexer.
package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	// DefaultPort is the single mTLS TCP port shared by 9P2000 and /svc streams.
	DefaultPort = 5640
	// DefaultAddr is the default loopback listener/client target address.
	DefaultAddr = "127.0.0.1:5640"

	// Default certificate validity windows.
	DefaultCAValidity   = 10 * 365 * 24 * time.Hour
	DefaultLeafValidity = 365 * 24 * time.Hour

	clockSkewLeeway = 5 * time.Minute
)

// LeafRole distinguishes cluster daemon node certificates from operator client certificates.
type LeafRole string

const (
	// RoleNode grants both ServerAuth and ClientAuth for daemon-to-daemon mTLS links.
	RoleNode LeafRole = "node"
	// RoleClient grants ClientAuth only so operator keys cannot impersonate cluster servers.
	RoleClient LeafRole = "client"
)

// ValidateIdentity checks that a node or client identifier is safe for X.509 CNs,
// URI SANs, and dragonfs(4) /nodes/<id> path components.
func ValidateIdentity(id string) error {
	if id == "" {
		return errors.New("transport: empty identity")
	}
	if len(id) > 128 {
		return fmt.Errorf("transport: identity %q exceeds 128 bytes", id)
	}
	if id == "." || id == ".." {
		return fmt.Errorf("transport: invalid relative identity %q", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return fmt.Errorf("transport: identity %q contains invalid character %q", id, c)
		}
	}
	return nil
}

// CAInitConfig configures offline Ed25519 Root CA creation.
type CAInitConfig struct {
	CommonName string
	CertPath   string
	KeyPath    string
	Validity   time.Duration
	Force      bool
}

// InitCA generates a self-signed Ed25519 Root CA certificate and PKCS#8 private key.
func InitCA(cfg CAInitConfig) (*x509.Certificate, error) {
	if cfg.CertPath == "" || cfg.KeyPath == "" {
		return nil, errors.New("transport: CA cert and key output paths are required")
	}
	if !cfg.Force {
		if err := ensureAbsent(cfg.CertPath, cfg.KeyPath); err != nil {
			return nil, err
		}
	}
	cn := cfg.CommonName
	if cn == "" {
		cn = "dragon-root-ca"
	}
	validity := cfg.Validity
	if validity <= 0 {
		validity = DefaultCAValidity
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate Ed25519 CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	skid := subjectKeyID(pub)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"dragon"},
		},
		NotBefore:             now.Add(-clockSkewLeeway),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          skid,
		AuthorityKeyId:        skid,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("transport: self-sign Ed25519 CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	if err := writeCertAndKey(cfg.CertPath, cfg.KeyPath, der, priv); err != nil {
		return nil, err
	}
	return cert, nil
}

// LoadCA reads an Ed25519 Root CA certificate and private key from PEM files.
func LoadCA(caCertPath, caKeyPath string) (*x509.Certificate, ed25519.PrivateKey, error) {
	certPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: read CA cert: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("transport: invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: parse CA cert: %w", err)
	}
	if !caCert.IsCA {
		return nil, nil, errors.New("transport: certificate is not a CA")
	}
	caPub, ok := caCert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("transport: CA public key is %T, want ed25519.PublicKey", caCert.PublicKey)
	}

	keyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, nil, errors.New("transport: invalid CA private key PEM")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: parse CA key: %w", err)
	}
	caPriv, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("transport: CA private key is %T, want ed25519.PrivateKey", parsedKey)
	}
	if !caPriv.Public().(ed25519.PublicKey).Equal(caPub) {
		return nil, nil, errors.New("transport: CA private key does not match CA certificate")
	}
	return caCert, caPriv, nil
}

// SignConfig configures signing an Ed25519 node or client leaf certificate.
type SignConfig struct {
	CACertPath string
	CAKeyPath  string
	Identity   string
	Role       LeafRole
	Hosts      []string
	CertPath   string
	KeyPath    string
	Validity   time.Duration
	Force      bool
}

// SignNode signs and writes a cluster daemon leaf certificate (ServerAuth + ClientAuth).
func SignNode(cfg SignConfig) (*x509.Certificate, error) {
	cfg.Role = RoleNode
	return signLeaf(cfg)
}

// SignClient signs and writes an operator leaf certificate (ClientAuth only).
func SignClient(cfg SignConfig) (*x509.Certificate, error) {
	cfg.Role = RoleClient
	return signLeaf(cfg)
}

func signLeaf(cfg SignConfig) (*x509.Certificate, error) {
	if err := ValidateIdentity(cfg.Identity); err != nil {
		return nil, err
	}
	if cfg.CertPath == "" || cfg.KeyPath == "" {
		return nil, errors.New("transport: leaf cert and key output paths are required")
	}
	if cfg.Role != RoleNode && cfg.Role != RoleClient {
		return nil, fmt.Errorf("transport: unsupported leaf role %q", cfg.Role)
	}
	if !cfg.Force {
		if err := ensureAbsent(cfg.CertPath, cfg.KeyPath); err != nil {
			return nil, err
		}
	}

	caCert, caPriv, err := LoadCA(cfg.CACertPath, cfg.CAKeyPath)
	if err != nil {
		return nil, err
	}
	validity := cfg.Validity
	if validity <= 0 {
		validity = DefaultLeafValidity
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate Ed25519 leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	ekus := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if cfg.Role == RoleNode {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}

	spiffeURI, err := url.Parse("spiffe://dragon/" + string(cfg.Role) + "/" + cfg.Identity)
	if err != nil {
		return nil, fmt.Errorf("transport: build identity URI: %w", err)
	}

	dnsNames, ips := collectSANs(cfg.Role, cfg.Identity, cfg.Hosts)
	now := time.Now().UTC()

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         cfg.Identity,
			Organization:       []string{"dragon"},
			OrganizationalUnit: []string{string(cfg.Role)},
		},
		NotBefore:             now.Add(-clockSkewLeeway),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           ekus,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyID(pub),
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		URIs:                  []*url.URL{spiffeURI},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caPriv)
	if err != nil {
		return nil, fmt.Errorf("transport: sign Ed25519 leaf cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	if err := writeCertAndKey(cfg.CertPath, cfg.KeyPath, der, priv); err != nil {
		return nil, err
	}
	return cert, nil
}

func collectSANs(role LeafRole, identity string, hosts []string) ([]string, []net.IP) {
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})
	var dnsNames []string
	var ips []net.IP

	addToken := func(tok string) {
		if tok == "" {
			return
		}
		if ip := net.ParseIP(tok); ip != nil {
			key := ip.String()
			if _, dup := seenIP[key]; !dup {
				seenIP[key] = struct{}{}
				ips = append(ips, ip)
			}
			return
		}
		if _, dup := seenDNS[tok]; !dup {
			seenDNS[tok] = struct{}{}
			dnsNames = append(dnsNames, tok)
		}
	}

	if role == RoleNode {
		addToken(identity)
	}
	for _, h := range hosts {
		addToken(h)
	}
	return dnsNames, ips
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("transport: generate serial: %w", err)
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func subjectKeyID(pub ed25519.PublicKey) []byte {
	sum := sha256.Sum256(pub)
	return sum[:20]
}

func ensureAbsent(paths ...string) error {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("transport: %s already exists (use -force to overwrite)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func writeCertAndKey(certPath, keyPath string, certDER []byte, priv ed25519.PrivateKey) error {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("transport: marshal PKCS#8 key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("transport: write key %s: %w", keyPath, err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("transport: write cert %s: %w", certPath, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dragon-pki-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
