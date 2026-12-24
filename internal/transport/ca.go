// Package transport implements dragon's hybrid post-quantum mutual TLS 1.3
// transport (X25519MLKEM768 key exchange with ML-DSA-44 + Ed25519 hybrid PKI
// and live session exporter authentication) and single-port DRAGON/1 multiplexer.
package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

	hybridEd25519ExtLen     = ed25519.PublicKeySize + ed25519.SignatureSize
	hybridCertDomainContext = "dragon-x509-hybrid-mldsa44-ed25519-v1\x00"
)

// oidDragonHybridEd25519 carries the subject's 32-byte companion Ed25519 public
// key concatenated with the issuing CA's 64-byte Ed25519 co-signature over the
// canonical certificate identity, SAN, validity, role, and dual-key transcript.
var oidDragonHybridEd25519 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 56400, 1, 1}

// LeafRole distinguishes cluster daemon node certificates from operator client certificates.
type LeafRole string

const (
	// RoleNode grants both ServerAuth and ClientAuth for daemon-to-daemon mTLS links.
	RoleNode LeafRole = "node"
	// RoleClient grants ClientAuth only so operator keys cannot impersonate cluster servers.
	RoleClient LeafRole = "client"
)

// CAKeyPair holds the Root CA's post-quantum ML-DSA-44 signing key alongside
// its classical Ed25519 co-signing key.
type CAKeyPair struct {
	MLDSA   *mldsa.PrivateKey
	Ed25519 ed25519.PrivateKey
}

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
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return fmt.Errorf("transport: identity %q contains invalid character %q", id, c)
		}
	}
	return nil
}

// CAInitConfig configures offline hybrid ML-DSA-44 + Ed25519 Root CA creation.
type CAInitConfig struct {
	CommonName string
	CertPath   string
	KeyPath    string
	Validity   time.Duration
	Force      bool
}

// InitCA generates a self-signed hybrid ML-DSA-44 + Ed25519 Root CA certificate
// and dual PKCS#8 private key file.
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
	validity := cfg.Validity.Truncate(time.Second)
	if validity <= 0 {
		validity = DefaultCAValidity
	}

	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, fmt.Errorf("transport: generate ML-DSA-44 CA key: %w", err)
	}
	mldsaPub := mldsaPriv.PublicKey()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate Ed25519 CA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	skid := hybridSubjectKeyID(mldsaPub, edPub)

	subj := pkix.Name{
		CommonName:   cn,
		Organization: []string{"dragon"},
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Issuer:                subj,
		Subject:               subj,
		NotBefore:             now.Add(-clockSkewLeeway),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          skid,
		AuthorityKeyId:        skid,
	}

	transcript := hybridCertTranscript(tmpl, cn, mldsaPub, edPub, mldsaPub, edPub)
	edSig := ed25519.Sign(edPriv, transcript)
	tmpl.ExtraExtensions = []pkix.Extension{buildHybridEd25519Extension(edPub, edSig)}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, mldsaPub, mldsaPriv)
	if err != nil {
		return nil, fmt.Errorf("transport: self-sign ML-DSA-44+Ed25519 CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, _, err := verifyHybridCertExtension(cert, cert); err != nil {
		return nil, err
	}

	if err := writeHybridCertAndKey(cfg.CertPath, cfg.KeyPath, der, mldsaPriv, edPriv); err != nil {
		return nil, err
	}
	return cert, nil
}

// LoadCA reads and verifies a hybrid ML-DSA-44 + Ed25519 Root CA certificate
// and dual PKCS#8 private key file.
func LoadCA(caCertPath, caKeyPath string) (*x509.Certificate, *CAKeyPair, error) {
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
	caMLDSAPub, caEdPub, err := verifyHybridCertExtension(caCert, caCert)
	if err != nil {
		return nil, nil, err
	}
	if err := caCert.CheckSignatureFrom(caCert); err != nil {
		return nil, nil, fmt.Errorf("transport: verify CA ML-DSA-44 self-signature: %w", err)
	}

	keyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: read CA key: %w", err)
	}
	mldsaPriv, edPriv, err := parseHybridPrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: parse CA key: %w", err)
	}
	if !mldsaPriv.PublicKey().Equal(caMLDSAPub) {
		return nil, nil, errors.New("transport: CA ML-DSA-44 private key does not match CA certificate")
	}
	if !edPriv.Public().(ed25519.PublicKey).Equal(caEdPub) {
		return nil, nil, errors.New("transport: CA Ed25519 private key does not match CA certificate")
	}
	return caCert, &CAKeyPair{MLDSA: mldsaPriv, Ed25519: edPriv}, nil
}

// SignConfig configures signing a hybrid ML-DSA-44 + Ed25519 node or client leaf certificate.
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

	caCert, caKeys, err := LoadCA(cfg.CACertPath, cfg.CAKeyPath)
	if err != nil {
		return nil, err
	}
	caMLDSAPub := caKeys.MLDSA.PublicKey()
	caEdPub := caKeys.Ed25519.Public().(ed25519.PublicKey)

	validity := cfg.Validity.Truncate(time.Second)
	if validity <= 0 {
		validity = DefaultLeafValidity
	}

	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, fmt.Errorf("transport: generate ML-DSA-44 leaf key: %w", err)
	}
	mldsaPub := mldsaPriv.PublicKey()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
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
	now := time.Now().UTC().Truncate(time.Second)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Issuer:       caCert.Subject,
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
		SubjectKeyId:          hybridSubjectKeyID(mldsaPub, edPub),
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		URIs:                  []*url.URL{spiffeURI},
	}

	transcript := hybridCertTranscript(tmpl, caCert.Subject.CommonName, mldsaPub, edPub, caMLDSAPub, caEdPub)
	edSig := ed25519.Sign(caKeys.Ed25519, transcript)
	tmpl.ExtraExtensions = []pkix.Extension{buildHybridEd25519Extension(edPub, edSig)}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, mldsaPub, caKeys.MLDSA)
	if err != nil {
		return nil, fmt.Errorf("transport: sign ML-DSA-44+Ed25519 leaf cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, _, err := verifyHybridCertExtension(cert, caCert); err != nil {
		return nil, err
	}

	if err := writeHybridCertAndKey(cfg.CertPath, cfg.KeyPath, der, mldsaPriv, edPriv); err != nil {
		return nil, err
	}
	return cert, nil
}

func buildHybridEd25519Extension(edPub ed25519.PublicKey, edSig []byte) pkix.Extension {
	val := make([]byte, hybridEd25519ExtLen)
	copy(val[:ed25519.PublicKeySize], edPub)
	copy(val[ed25519.PublicKeySize:], edSig)
	return pkix.Extension{
		Id:       oidDragonHybridEd25519,
		Critical: false,
		Value:    val,
	}
}

func extractHybridEd25519Extension(cert *x509.Certificate) (ed25519.PublicKey, []byte, error) {
	if cert == nil {
		return nil, nil, errors.New("transport: nil certificate")
	}
	var found []byte
	count := 0
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidDragonHybridEd25519) {
			count++
			found = ext.Value
		}
	}
	if count == 0 {
		return nil, nil, fmt.Errorf("transport: certificate %q missing hybrid Ed25519 extension", cert.Subject.CommonName)
	}
	if count > 1 {
		return nil, nil, fmt.Errorf("transport: certificate %q has duplicate hybrid Ed25519 extensions", cert.Subject.CommonName)
	}
	if len(found) != hybridEd25519ExtLen {
		return nil, nil, fmt.Errorf("transport: certificate %q hybrid Ed25519 extension length = %d, want %d", cert.Subject.CommonName, len(found), hybridEd25519ExtLen)
	}
	pub := append(ed25519.PublicKey(nil), found[:ed25519.PublicKeySize]...)
	sig := bytes.Clone(found[ed25519.PublicKeySize:])
	return pub, sig, nil
}

func verifyHybridCertExtension(cert, issuer *x509.Certificate) (*mldsa.PublicKey, ed25519.PublicKey, error) {
	if cert == nil || issuer == nil {
		return nil, nil, errors.New("transport: nil certificate in hybrid verification")
	}
	subjMLDSA, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || subjMLDSA.Parameters() != mldsa.MLDSA44() {
		return nil, nil, fmt.Errorf("transport: certificate %q primary key is %T, require ML-DSA-44", cert.Subject.CommonName, cert.PublicKey)
	}
	if cert.SignatureAlgorithm != x509.MLDSA44 {
		return nil, nil, fmt.Errorf("transport: certificate %q signature algorithm is %s, require ML-DSA-44", cert.Subject.CommonName, cert.SignatureAlgorithm)
	}
	issuerMLDSA, ok := issuer.PublicKey.(*mldsa.PublicKey)
	if !ok || issuerMLDSA.Parameters() != mldsa.MLDSA44() {
		return nil, nil, fmt.Errorf("transport: issuer %q primary key is %T, require ML-DSA-44", issuer.Subject.CommonName, issuer.PublicKey)
	}

	subjEd, edSig, err := extractHybridEd25519Extension(cert)
	if err != nil {
		return nil, nil, err
	}
	issuerEd, _, err := extractHybridEd25519Extension(issuer)
	if err != nil {
		return nil, nil, err
	}

	transcript := hybridCertTranscript(cert, issuer.Subject.CommonName, subjMLDSA, subjEd, issuerMLDSA, issuerEd)
	if !ed25519.Verify(issuerEd, transcript, edSig) {
		return nil, nil, fmt.Errorf("transport: certificate %q failed hybrid Ed25519 CA co-signature verification", cert.Subject.CommonName)
	}
	return subjMLDSA, subjEd, nil
}

func hybridCertTranscript(
	cert *x509.Certificate,
	issuerCN string,
	subjMLDSA *mldsa.PublicKey,
	subjEd ed25519.PublicKey,
	issuerMLDSA *mldsa.PublicKey,
	issuerEd ed25519.PublicKey,
) []byte {
	var b bytes.Buffer
	b.WriteString(hybridCertDomainContext)
	if cert.IsCA {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}

	writeLPBytes := func(p []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
		b.Write(hdr[:])
		b.Write(p)
	}
	writeLPStr := func(s string) {
		writeLPBytes([]byte(s))
	}
	writeU32 := func(v uint32) {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		b.Write(buf[:])
	}
	writeI64 := func(v int64) {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(v))
		b.Write(buf[:])
	}

	writeLPBytes(cert.SerialNumber.Bytes())
	writeLPStr(issuerCN)
	writeLPStr(cert.Subject.CommonName)

	writeU32(uint32(len(cert.Subject.Organization)))
	for _, org := range cert.Subject.Organization {
		writeLPStr(org)
	}
	writeU32(uint32(len(cert.Subject.OrganizationalUnit)))
	for _, ou := range cert.Subject.OrganizationalUnit {
		writeLPStr(ou)
	}

	writeI64(cert.NotBefore.UTC().Unix())
	writeI64(cert.NotAfter.UTC().Unix())
	writeU32(uint32(cert.KeyUsage))

	writeU32(uint32(len(cert.ExtKeyUsage)))
	for _, eku := range cert.ExtKeyUsage {
		writeU32(uint32(eku))
	}

	writeU32(uint32(len(cert.DNSNames)))
	for _, dns := range cert.DNSNames {
		writeLPStr(dns)
	}

	writeU32(uint32(len(cert.IPAddresses)))
	for _, ip := range cert.IPAddresses {
		if ip16 := ip.To16(); ip16 != nil {
			writeLPBytes(ip16)
		} else {
			writeLPBytes(ip)
		}
	}

	writeU32(uint32(len(cert.URIs)))
	for _, u := range cert.URIs {
		writeLPStr(u.String())
	}

	writeLPBytes(subjMLDSA.Bytes())
	writeLPBytes(subjEd)
	writeLPBytes(issuerMLDSA.Bytes())
	writeLPBytes(issuerEd)
	return b.Bytes()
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

func hybridSubjectKeyID(mldsaPub *mldsa.PublicKey, edPub ed25519.PublicKey) []byte {
	h := sha256.New()
	h.Write(mldsaPub.Bytes())
	h.Write(edPub)
	sum := h.Sum(nil)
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

func parseHybridPrivateKeyPEM(keyPEM []byte) (*mldsa.PrivateKey, ed25519.PrivateKey, error) {
	var (
		mldsaPriv *mldsa.PrivateKey
		edPriv    ed25519.PrivateKey
		rest      = keyPEM
	)
	for len(bytes.TrimSpace(rest)) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, nil, errors.New("invalid PEM block in hybrid private key file")
		}
		if block.Type != "PRIVATE KEY" {
			return nil, nil, fmt.Errorf("unexpected PEM block type %q, want PRIVATE KEY", block.Type)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		switch k := parsed.(type) {
		case *mldsa.PrivateKey:
			if k.PublicKey().Parameters() != mldsa.MLDSA44() {
				return nil, nil, fmt.Errorf("unsupported ML-DSA parameter set %s, require ML-DSA-44", k.PublicKey().Parameters())
			}
			if mldsaPriv != nil {
				return nil, nil, errors.New("duplicate ML-DSA-44 private key in PEM")
			}
			mldsaPriv = k
		case ed25519.PrivateKey:
			if edPriv != nil {
				return nil, nil, errors.New("duplicate Ed25519 private key in PEM")
			}
			edPriv = k
		default:
			return nil, nil, fmt.Errorf("unsupported private key type %T in hybrid key file", parsed)
		}
	}
	if mldsaPriv == nil || edPriv == nil {
		var missing []string
		if mldsaPriv == nil {
			missing = append(missing, "ML-DSA-44")
		}
		if edPriv == nil {
			missing = append(missing, "Ed25519")
		}
		return nil, nil, fmt.Errorf("hybrid private key file missing %s key", strings.Join(missing, " and "))
	}
	return mldsaPriv, edPriv, nil
}

func encodeHybridPrivateKeyPEM(mldsaPriv *mldsa.PrivateKey, edPriv ed25519.PrivateKey) ([]byte, error) {
	mldsaPKCS8, err := x509.MarshalPKCS8PrivateKey(mldsaPriv)
	if err != nil {
		return nil, fmt.Errorf("transport: marshal ML-DSA-44 PKCS#8 key: %w", err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		return nil, fmt.Errorf("transport: marshal Ed25519 PKCS#8 key: %w", err)
	}
	var out bytes.Buffer
	if err := pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: mldsaPKCS8}); err != nil {
		return nil, err
	}
	if err := pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeHybridCertAndKey(certPath, keyPath string, certDER []byte, mldsaPriv *mldsa.PrivateKey, edPriv ed25519.PrivateKey) error {
	keyPEM, err := encodeHybridPrivateKeyPEM(mldsaPriv, edPriv)
	if err != nil {
		return err
	}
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
