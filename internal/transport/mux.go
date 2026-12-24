package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/p9"
)

const (
	// Preamble9P2000 selects the multiplexed 9P2000 control-plane protocol.
	Preamble9P2000 = "DRAGON/1 9P2000"
	// PreambleSVCPrefix selects raw full-duplex service stream splicing.
	PreambleSVCPrefix = "DRAGON/1 SVC "

	// MaxPreambleBytes bounds the post-TLS ASCII protocol routing header.
	MaxPreambleBytes = 256

	// DefaultHandshakeTimeout bounds incoming mTLS 1.3 handshakes.
	DefaultHandshakeTimeout = 5 * time.Second
	// DefaultPreambleTimeout bounds the post-handshake Ed25519 exporter proof
	// exchange and reading or writing the DRAGON/1 preamble line.
	DefaultPreambleTimeout = 2 * time.Second
)

var (
	// ErrPreambleTooLong indicates the client sent 256 bytes without a terminating LF.
	ErrPreambleTooLong = errors.New("transport: preamble exceeds 256 bytes")
	// ErrInvalidPreamble indicates an unrecognized DRAGON/1 routing line.
	ErrInvalidPreamble = errors.New("transport: invalid DRAGON/1 preamble")
)

// SVCError represents an `ERR ...` response returned by a remote SVC endpoint.
type SVCError struct {
	Reason string
}

func (e *SVCError) Error() string {
	return "transport: remote service error: " + e.Reason
}

// ValidateServiceName checks that a /svc name is safe for single-line DRAGON/1 framing.
func ValidateServiceName(name string) error {
	if name == "" {
		return errors.New("transport: empty service name")
	}
	if len(name) > 128 {
		return fmt.Errorf("transport: service name %q exceeds 128 bytes", name)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("transport: invalid service name %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("transport: service name %q contains invalid character %q", name, c)
		}
	}
	return nil
}

// SVCDialer connects an incoming authenticated SVC stream request to its local backend.
type SVCDialer func(ctx context.Context, peer PeerInfo, service string) (io.ReadWriteCloser, error)

// SVCHandler handles an authenticated raw SVC TLS connection directly after preamble parsing.
type SVCHandler func(ctx context.Context, peer PeerInfo, service string, conn *tls.Conn) error

// ServerConfig configures the single-port mTLS 1.3 DRAGON/1 server.
type ServerConfig struct {
	TLS              *tls.Config
	P9               *p9.Server
	SVCDialer        SVCDialer
	SVCHandler       SVCHandler
	HandshakeTimeout time.Duration
	PreambleTimeout  time.Duration
}

// Server accepts hybrid post-quantum mTLS 1.3 connections, verifies the
// companion Ed25519 exporter proof, and routes streams by DRAGON/1 preamble.
type Server struct {
	tlsCfg           *tls.Config
	localSigner      *hybridTLSSigner
	p9Server         *p9.Server
	svcHandler       SVCHandler
	handshakeTimeout time.Duration
	preambleTimeout  time.Duration
}

// NewServer validates cfg and constructs a single-port DRAGON/1 Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.TLS == nil {
		return nil, errors.New("transport: ServerConfig.TLS is required")
	}
	localSigner, err := localHybridSigner(cfg.TLS)
	if err != nil {
		return nil, err
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultHandshakeTimeout
	}
	preTimeout := cfg.PreambleTimeout
	if preTimeout <= 0 {
		preTimeout = DefaultPreambleTimeout
	}

	handler := cfg.SVCHandler
	if handler == nil && cfg.SVCDialer != nil {
		dialer := cfg.SVCDialer
		handler = func(ctx context.Context, peer PeerInfo, service string, conn *tls.Conn) error {
			backend, err := dialer(ctx, peer, service)
			if err != nil {
				_ = conn.SetWriteDeadline(time.Now().Add(preTimeout))
				_ = WriteSVCError(conn, err.Error())
				return err
			}
			if err := conn.SetWriteDeadline(time.Now().Add(preTimeout)); err != nil {
				_ = backend.Close()
				return err
			}
			if err := WriteSVCOK(conn); err != nil {
				_ = backend.Close()
				return err
			}
			_ = conn.SetWriteDeadline(time.Time{})
			return Splice(ctx, conn, backend)
		}
	}

	return &Server{
		tlsCfg:           cfg.TLS,
		localSigner:      localSigner,
		p9Server:         cfg.P9,
		svcHandler:       handler,
		handshakeTimeout: hsTimeout,
		preambleTimeout:  preTimeout,
	}, nil
}

// ListenAndServe binds a TCP listener on addr and serves until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if addr == "" {
		addr = DefaultAddr
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve accepts raw stream connections from ln, upgrades each to hybrid mTLS 1.3,
// verifies the post-handshake Ed25519 session proof, reads the DRAGON/1 preamble,
// and dispatches to 9P2000 or SVC.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var mu sync.Mutex
	active := make(map[net.Conn]struct{})

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-srvCtx.Done():
			_ = ln.Close()
			mu.Lock()
			for c := range active {
				_ = c.Close()
			}
			mu.Unlock()
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	var acceptErr error
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if srvCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			acceptErr = err
			break
		}

		mu.Lock()
		if srvCtx.Err() != nil {
			mu.Unlock()
			_ = rawConn.Close()
			break
		}
		active[rawConn] = struct{}{}
		mu.Unlock()

		wg.Add(1)
		go func(rc net.Conn) {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(active, rc)
				mu.Unlock()
				_ = rc.Close()
			}()
			s.handleConn(srvCtx, rc)
		}(rawConn)
	}

	cancel()
	close(stopDone)
	_ = ln.Close()
	wg.Wait()
	return acceptErr
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	tlsConn := tls.Server(rawConn, s.tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	hsCtx, hsCancel := context.WithTimeout(ctx, s.handshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		return
	}

	peer, err := PeerInfoFromTLS(tlsConn)
	if err != nil {
		return
	}

	if err := tlsConn.SetDeadline(time.Now().Add(s.preambleTimeout)); err != nil {
		return
	}
	if err := performServerHybridAuth(tlsConn, s.localSigner, peer); err != nil {
		return
	}
	line, err := readLineBounded(tlsConn, MaxPreambleBytes)
	if err != nil {
		return
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return
	}

	peerCtx := WithPeer(ctx, peer)

	if line == Preamble9P2000 {
		if s.p9Server == nil {
			return
		}
		_ = s.p9Server.ServeConn(peerCtx, tlsConn)
		return
	}

	if strings.HasPrefix(line, PreambleSVCPrefix) {
		svcName := strings.TrimPrefix(line, PreambleSVCPrefix)
		if err := ValidateServiceName(svcName); err != nil {
			_ = tlsConn.SetWriteDeadline(time.Now().Add(s.preambleTimeout))
			_ = WriteSVCError(tlsConn, "invalid service name")
			return
		}
		if s.svcHandler == nil {
			_ = tlsConn.SetWriteDeadline(time.Now().Add(s.preambleTimeout))
			_ = WriteSVCError(tlsConn, "service routing unavailable")
			return
		}
		_ = s.svcHandler(peerCtx, peer, svcName, tlsConn)
		return
	}
}

// Dial9PRaw establishes a hybrid post-quantum mTLS 1.3 connection to addr,
// completes the Ed25519 session exporter proof, sends the DRAGON/1 9P2000
// preamble, and returns the raw *tls.Conn ready for 9P2000 wire frames (used by
// both p9.Client and OS v9fs / 9pfuse mount bridges).
func Dial9PRaw(ctx context.Context, addr string, tlsCfg *tls.Config) (*tls.Conn, PeerInfo, error) {
	if tlsCfg == nil {
		return nil, PeerInfo{}, errors.New("transport: nil TLS config")
	}
	if addr == "" {
		addr = DefaultAddr
	}
	tlsConn, peer, err := dialTLS(ctx, addr, tlsCfg)
	if err != nil {
		return nil, PeerInfo{}, err
	}
	if err := withContextIO(ctx, tlsConn, DefaultPreambleTimeout, func() error {
		_, werr := io.WriteString(tlsConn, Preamble9P2000+"\n")
		return werr
	}); err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}
	return tlsConn, peer, nil
}

// Dial9P establishes a hybrid post-quantum mTLS 1.3 connection to addr, sends
// the DRAGON/1 9P2000 preamble, and negotiates a multiplexed p9.Client session.
func Dial9P(ctx context.Context, addr string, tlsCfg *tls.Config, cliCfg p9.ClientConfig) (*p9.Client, PeerInfo, error) {
	if tlsCfg == nil {
		return nil, PeerInfo{}, errors.New("transport: nil TLS config")
	}
	if cliCfg.Uname == "" && len(tlsCfg.Certificates) > 0 && tlsCfg.Certificates[0].Leaf != nil {
		cliCfg.Uname = tlsCfg.Certificates[0].Leaf.Subject.CommonName
	}

	tlsConn, peer, err := Dial9PRaw(ctx, addr, tlsCfg)
	if err != nil {
		return nil, PeerInfo{}, err
	}

	cli, err := p9.NewClient(ctx, tlsConn, cliCfg)
	if err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}
	return cli, peer, nil
}

// DialSVC establishes a hybrid post-quantum mTLS 1.3 connection to addr,
// negotiates the DRAGON/1 SVC preamble for service, and returns the raw
// full-duplex *tls.Conn upon `OK`.
func DialSVC(ctx context.Context, addr string, tlsCfg *tls.Config, service string) (*tls.Conn, PeerInfo, error) {
	if tlsCfg == nil {
		return nil, PeerInfo{}, errors.New("transport: nil TLS config")
	}
	if err := ValidateServiceName(service); err != nil {
		return nil, PeerInfo{}, err
	}
	if addr == "" {
		addr = DefaultAddr
	}

	tlsConn, peer, err := dialTLS(ctx, addr, tlsCfg)
	if err != nil {
		return nil, PeerInfo{}, err
	}

	var reply string
	err = withContextIO(ctx, tlsConn, DefaultPreambleTimeout, func() error {
		if _, werr := io.WriteString(tlsConn, PreambleSVCPrefix+service+"\n"); werr != nil {
			return werr
		}
		var rerr error
		reply, rerr = readLineBounded(tlsConn, MaxPreambleBytes)
		return rerr
	})
	if err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}

	if reply == "OK" {
		return tlsConn, peer, nil
	}
	_ = tlsConn.Close()
	if strings.HasPrefix(reply, "ERR ") {
		return nil, PeerInfo{}, &SVCError{Reason: strings.TrimPrefix(reply, "ERR ")}
	}
	return nil, PeerInfo{}, fmt.Errorf("%w: unexpected SVC response %q", ErrInvalidPreamble, reply)
}

func dialTLS(ctx context.Context, addr string, tlsCfg *tls.Config) (*tls.Conn, PeerInfo, error) {
	localSigner, err := localHybridSigner(tlsCfg)
	if err != nil {
		return nil, PeerInfo{}, err
	}
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, PeerInfo{}, err
	}
	tlsConn := tls.Client(rawConn, ClientConfigForAddr(tlsCfg, addr))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}
	peer, err := PeerInfoFromTLS(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}
	if err := withContextIO(ctx, tlsConn, DefaultPreambleTimeout, func() error {
		return performClientHybridAuth(tlsConn, localSigner, peer)
	}); err != nil {
		_ = tlsConn.Close()
		return nil, PeerInfo{}, err
	}
	return tlsConn, peer, nil
}

func withContextIO(ctx context.Context, conn *tls.Conn, timeout time.Duration, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	var mu sync.Mutex
	finished := false
	stopAbort := context.AfterFunc(ctx, func() {
		mu.Lock()
		if !finished {
			_ = conn.SetDeadline(time.Now())
		}
		mu.Unlock()
	})

	err := fn()

	stopAbort()
	mu.Lock()
	finished = true
	var clearErr error
	if err == nil {
		clearErr = conn.SetDeadline(time.Time{})
	}
	mu.Unlock()

	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return clearErr
}

// readLineBounded reads a single LF-terminated line up to maxBytes without
// buffering past '\n', preserving unread stream bytes inside r.
func readLineBounded(r io.Reader, maxBytes int) (string, error) {
	buf := make([]byte, 0, 64)
	var one [1]byte
	for len(buf) < maxBytes {
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", ErrPreambleTooLong
}

// WriteSVCOK writes the positive SVC stream splice acknowledgement line.
func WriteSVCOK(w io.Writer) error {
	_, err := io.WriteString(w, "OK\n")
	return err
}

// WriteSVCError writes a sanitized single-line `ERR ...` failure response.
func WriteSVCError(w io.Writer, reason string) error {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, strings.TrimSpace(reason))
	if clean == "" {
		clean = "request failed"
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	_, err := io.WriteString(w, "ERR "+clean+"\n")
	return err
}

type halfCloser interface {
	CloseWrite() error
}

// Splice copies bytes bidirectionally between a and b, propagating CloseWrite()
// half-closes in each direction before closing both streams.
func Splice(ctx context.Context, a, b io.ReadWriteCloser) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()

	errCh := make(chan error, 2)
	pump := func(dst, src io.ReadWriteCloser) {
		_, err := io.Copy(dst, src)
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
		errCh <- err
	}

	go pump(b, a)
	go pump(a, b)

	err1 := <-errCh
	err2 := <-errCh
	close(done)

	_ = a.Close()
	_ = b.Close()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err1 != nil && !errors.Is(err1, net.ErrClosed) {
		return err1
	}
	if err2 != nil && !errors.Is(err2, net.ErrClosed) {
		return err2
	}
	return nil
}
