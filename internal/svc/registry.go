// Package svc implements dragon's protocol-blind L4 /svc registry, dynamic
// dragonfs(4) /svc/<name> synthetic files, sandbox consumer UNIX/TCP listeners,
// local short-circuit splicing, and cross-node DRAGON/1 SVC mTLS stream routing.
package svc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

const (
	// DefaultDialTimeout bounds dialing local UNIX/TCP sockets or remote SVC nodes.
	DefaultDialTimeout = 3 * time.Second
)

var (
	// ErrServiceUnavailable indicates neither a healthy local endpoint nor a reachable remote route exists.
	ErrServiceUnavailable = errors.New("svc: service unavailable")
)

// Endpoint describes a locally published workload L4 socket exported in /svc/<Service>.
type Endpoint struct {
	ProcID  string
	Service string
	Proto   string // "unix" or "tcp"
	Target  string // host socket path for "unix", host:port for "tcp"
	PID     int
}

// FormatLine renders e in the canonical 1-line dragonfs(4) /svc/<name> format:
// "<proto> <target> pid <pid>".
func (e Endpoint) FormatLine() string {
	return fmt.Sprintf("%s %s pid %d", e.Proto, e.Target, e.PID)
}

// ParseEndpoints parses the line-oriented contents of /svc/<name>.
func ParseEndpoints(raw string) ([]Endpoint, error) {
	var out []Endpoint
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[2] != "pid" {
			return nil, fmt.Errorf("svc: malformed endpoint line %q", line)
		}
		proto := fields[0]
		if proto != "unix" && proto != "tcp" {
			return nil, fmt.Errorf("svc: unsupported endpoint proto %q", proto)
		}
		pid, err := strconv.Atoi(fields[3])
		if err != nil || pid < 0 {
			return nil, fmt.Errorf("svc: invalid endpoint pid %q", fields[3])
		}
		out = append(out, Endpoint{
			Proto:  proto,
			Target: fields[1],
			PID:    pid,
		})
	}
	return out, nil
}

// ConsumerBind describes a listening socket created inside a consumer workload's
// sandbox (such as <root>/svc/postgres or 127.0.0.1:5432) that splices accepted
// streams to Service.
type ConsumerBind struct {
	Service    string
	Proto      string // "unix" or "tcp"
	ListenAddr string // host socket path for "unix", host:port for "tcp"
	SocketUID  int    // optional >= 0 chown UID for unix socket
	SocketGID  int    // optional >= 0 chown GID for unix socket
}

// Config configures a per-node Service Registry.
type Config struct {
	ClientTLS   *tls.Config
	DialTimeout time.Duration
	SelfAddrs   []string
	OnEvent     func(event, detail string)
}

type consumerGroup struct {
	cancel    context.CancelFunc
	listeners []net.Listener
	unixPaths []string
	wg        sync.WaitGroup
}

// Registry tracks locally published /svc endpoints, remote node routes, and
// per-workload consumer socket listeners on a single dragon compute node.
type Registry struct {
	dialTimeout time.Duration
	onEvent     func(event, detail string)
	rrSeq       atomic.Uint64

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu        sync.RWMutex
	closed    bool
	clientTLS *tls.Config
	selfAddrs map[string]struct{}
	local     map[string]map[string]Endpoint // service -> procID -> Endpoint
	routes    map[string][]string            // service -> remote host:port list
	consumers map[string]*consumerGroup      // procID -> active consumer listeners
}

// NewRegistry constructs an active /svc Registry.
func NewRegistry(cfg Config) *Registry {
	dt := cfg.DialTimeout
	if dt <= 0 {
		dt = DefaultDialTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Registry{
		dialTimeout: dt,
		onEvent:     cfg.OnEvent,
		baseCtx:     ctx,
		baseCancel:  cancel,
		clientTLS:   cfg.ClientTLS,
		selfAddrs:   make(map[string]struct{}),
		local:       make(map[string]map[string]Endpoint),
		routes:      make(map[string][]string),
		consumers:   make(map[string]*consumerGroup),
	}
	r.SetSelfAddrs(cfg.SelfAddrs...)
	return r
}

// SetClientTLS updates the outbound mTLS configuration used for cross-node DRAGON/1 SVC dials.
func (r *Registry) SetClientTLS(tlsCfg *tls.Config) {
	r.mu.Lock()
	r.clientTLS = tlsCfg
	r.mu.Unlock()
}

// SetSelfAddrs records local listener addresses so remote route fallback skips self-dials.
func (r *Registry) SetSelfAddrs(addrs ...string) {
	next := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a != "" {
			next[a] = struct{}{}
		}
	}
	r.mu.Lock()
	r.selfAddrs = next
	r.mu.Unlock()
}

// BindDir attaches a dynamic child generator to dir so /svc/<name> synthetic
// files appear and vanish automatically as local providers start and stop.
func (r *Registry) BindDir(dir *vfs.Dir) {
	if dir == nil {
		return
	}
	dir.SetDynamic(func(_ context.Context) ([]vfs.Entry, error) {
		names := r.LocalServices()
		entries := make([]vfs.Entry, 0, len(names))
		for _, svcName := range names {
			name := svcName
			entries = append(entries, vfs.NewSnapshotString(name, func(_ context.Context) (string, error) {
				eps := r.LocalEndpoints(name)
				if len(eps) == 0 {
					return "", p9.ErrNotFound
				}
				var b strings.Builder
				for _, ep := range eps {
					b.WriteString(ep.FormatLine())
					b.WriteByte('\n')
				}
				return b.String(), nil
			}))
		}
		return entries, nil
	})
}

// Publish registers or updates a locally running service endpoint for ep.ProcID.
func (r *Registry) Publish(ep Endpoint) error {
	if ep.ProcID == "" {
		return errors.New("svc: empty proc ID")
	}
	if err := transport.ValidateServiceName(ep.Service); err != nil {
		return err
	}
	if err := validateProtoTarget(ep.Proto, ep.Target); err != nil {
		return err
	}
	if ep.PID < 0 {
		return fmt.Errorf("svc: invalid pid %d", ep.PID)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("svc: registry closed")
	}
	byProc, ok := r.local[ep.Service]
	if !ok {
		byProc = make(map[string]Endpoint)
		r.local[ep.Service] = byProc
	}
	byProc[ep.ProcID] = ep
	r.mu.Unlock()

	r.emit("svc_publish", fmt.Sprintf("service=%s id=%s proto=%s target=%s pid=%d",
		ep.Service, ep.ProcID, ep.Proto, ep.Target, ep.PID))
	return nil
}

// UpdateProcPID refreshes the recorded PID on all published endpoints owned by procID.
func (r *Registry) UpdateProcPID(procID string, pid int) {
	if procID == "" || pid <= 0 {
		return
	}
	r.mu.Lock()
	for svcName, byProc := range r.local {
		if ep, ok := byProc[procID]; ok {
			ep.PID = pid
			byProc[procID] = ep
			r.local[svcName] = byProc
		}
	}
	r.mu.Unlock()
}

// UnpublishProc removes any local /svc endpoints published by procID.
func (r *Registry) UnpublishProc(procID string) {
	if procID == "" {
		return
	}
	var removed []string
	r.mu.Lock()
	for svcName, byProc := range r.local {
		if _, ok := byProc[procID]; ok {
			delete(byProc, procID)
			removed = append(removed, svcName)
			if len(byProc) == 0 {
				delete(r.local, svcName)
			}
		}
	}
	r.mu.Unlock()

	slices.Sort(removed)
	for _, svcName := range removed {
		r.emit("svc_unpublish", fmt.Sprintf("service=%s id=%s", svcName, procID))
	}
}

// LocalServices returns the sorted names of all locally published services.
func (r *Registry) LocalServices() []string {
	r.mu.RLock()
	names := make([]string, 0, len(r.local))
	for name, byProc := range r.local {
		if len(byProc) > 0 {
			names = append(names, name)
		}
	}
	r.mu.RUnlock()
	slices.Sort(names)
	return names
}

// LocalEndpoints returns the locally published endpoints for service sorted by ProcID.
func (r *Registry) LocalEndpoints(service string) []Endpoint {
	r.mu.RLock()
	byProc := r.local[service]
	if len(byProc) == 0 {
		r.mu.RUnlock()
		return nil
	}
	eps := make([]Endpoint, 0, len(byProc))
	for _, ep := range byProc {
		eps = append(eps, ep)
	}
	r.mu.RUnlock()

	slices.SortFunc(eps, func(a, b Endpoint) int {
		return strings.Compare(a.ProcID, b.ProcID)
	})
	return eps
}

// SetRoute installs or replaces the remote host:port route list for service.
func (r *Registry) SetRoute(service string, addrs []string) error {
	if err := transport.ValidateServiceName(service); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(addrs))
	clean := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("svc: invalid route address %q (expected host:port)", addr)
		}
		if _, dup := seen[addr]; !dup {
			seen[addr] = struct{}{}
			clean = append(clean, addr)
		}
	}
	if len(clean) == 0 {
		return errors.New("svc: SetRoute requires at least one host:port target")
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("svc: registry closed")
	}
	r.routes[service] = clean
	r.mu.Unlock()

	r.emit("svc_route", fmt.Sprintf("service=%s targets=%s", service, strings.Join(clean, ",")))
	return nil
}

// DeleteRoute removes remote routes for service.
func (r *Registry) DeleteRoute(service string) error {
	if err := transport.ValidateServiceName(service); err != nil {
		return err
	}
	r.mu.Lock()
	_, existed := r.routes[service]
	delete(r.routes, service)
	r.mu.Unlock()

	if existed {
		r.emit("svc_unroute", "service="+service)
	}
	return nil
}

// Routes returns a snapshot copy of configured remote service routes.
func (r *Registry) Routes() map[string][]string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make(map[string][]string, len(r.routes))
	for k, v := range r.routes {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// BindConsumers creates listening UNIX or TCP sockets for procID's consumed
// services, replacing any previous consumer listeners held for procID.
func (r *Registry) BindConsumers(procID string, binds []ConsumerBind) error {
	if procID == "" {
		return errors.New("svc: empty proc ID")
	}
	r.UnbindConsumers(procID)
	if len(binds) == 0 {
		return nil
	}

	for _, b := range binds {
		if err := transport.ValidateServiceName(b.Service); err != nil {
			return err
		}
		if err := validateProtoTarget(b.Proto, b.ListenAddr); err != nil {
			return err
		}
	}

	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return errors.New("svc: registry closed")
	}
	parentCtx := r.baseCtx
	r.mu.RUnlock()

	grpCtx, grpCancel := context.WithCancel(parentCtx)
	grp := &consumerGroup{cancel: grpCancel}

	rollback := func() {
		grpCancel()
		for _, ln := range grp.listeners {
			_ = ln.Close()
		}
		for _, p := range grp.unixPaths {
			_ = os.Remove(p)
		}
		grp.wg.Wait()
	}

	for _, bind := range binds {
		var (
			ln  net.Listener
			err error
		)
		switch bind.Proto {
		case "unix":
			if err := os.MkdirAll(filepath.Dir(bind.ListenAddr), 0o755); err != nil {
				rollback()
				return fmt.Errorf("svc: mkdir consumer dir for %s: %w", bind.Service, err)
			}
			_ = os.Remove(bind.ListenAddr)
			ln, err = net.Listen("unix", bind.ListenAddr)
			if err != nil {
				rollback()
				return fmt.Errorf("svc: listen unix %s for %s: %w", bind.ListenAddr, bind.Service, err)
			}
			// connect(2) on AF_UNIX requires write permission on the socket inode;
			// 0666 inside the workload's private /svc anchor permits privilege-dropped UIDs.
			_ = os.Chmod(bind.ListenAddr, 0o666)
			if bind.SocketUID >= 0 || bind.SocketGID >= 0 {
				_ = os.Chown(bind.ListenAddr, bind.SocketUID, bind.SocketGID)
			}
			grp.unixPaths = append(grp.unixPaths, bind.ListenAddr)

		case "tcp":
			ln, err = net.Listen("tcp", bind.ListenAddr)
			if err != nil {
				rollback()
				return fmt.Errorf("svc: listen tcp %s for %s: %w", bind.ListenAddr, bind.Service, err)
			}
		}

		grp.listeners = append(grp.listeners, ln)
		svcName := bind.Service
		grp.wg.Add(1)
		go r.acceptLoop(grpCtx, grp, ln, procID, svcName)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		rollback()
		return errors.New("svc: registry closed")
	}
	r.consumers[procID] = grp
	r.mu.Unlock()
	return nil
}

// UnbindConsumers tears down all consumer listeners and active spliced streams for procID.
func (r *Registry) UnbindConsumers(procID string) {
	r.mu.Lock()
	grp, ok := r.consumers[procID]
	if ok {
		delete(r.consumers, procID)
	}
	r.mu.Unlock()
	if !ok {
		return
	}
	stopConsumerGroup(grp, true)
}

// DialLocal connects strictly to a locally published endpoint for service.
// It satisfies transport.SVCDialer for inbound DRAGON/1 SVC connections and
// never forwards across remote routes, making routing loops impossible.
func (r *Registry) DialLocal(ctx context.Context, _ transport.PeerInfo, service string) (io.ReadWriteCloser, error) {
	if err := transport.ValidateServiceName(service); err != nil {
		return nil, err
	}
	eps := r.LocalEndpoints(service)
	if len(eps) == 0 {
		return nil, fmt.Errorf("%w: no local endpoint for %s", ErrServiceUnavailable, service)
	}

	start := int(r.rrSeq.Add(1)-1) % len(eps)
	var lastErr error
	for i := 0; i < len(eps); i++ {
		ep := eps[(start+i)%len(eps)]
		d := net.Dialer{Timeout: r.dialTimeout}
		conn, err := d.DialContext(ctx, ep.Proto, ep.Target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("svc: local dial %s failed: %w", service, lastErr)
}

// DialService connects to service, short-circuiting directly to a local endpoint
// when healthy on this host and otherwise opening a cross-node DRAGON/1 SVC mTLS stream.
func (r *Registry) DialService(ctx context.Context, service string) (io.ReadWriteCloser, error) {
	if err := transport.ValidateServiceName(service); err != nil {
		return nil, err
	}
	if len(r.LocalEndpoints(service)) > 0 {
		if conn, err := r.DialLocal(ctx, transport.PeerInfo{}, service); err == nil {
			return conn, nil
		}
	}

	r.mu.RLock()
	addrs := append([]string(nil), r.routes[service]...)
	tlsCfg := r.clientTLS
	self := r.selfAddrs
	r.mu.RUnlock()

	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: no local provider or remote route for %s", ErrServiceUnavailable, service)
	}
	if tlsCfg == nil {
		return nil, fmt.Errorf("svc: cannot dial remote route for %s: nil client TLS config", service)
	}

	start := int(r.rrSeq.Add(1)-1) % len(addrs)
	var lastErr error
	tried := 0
	for i := 0; i < len(addrs); i++ {
		addr := addrs[(start+i)%len(addrs)]
		if _, isSelf := self[addr]; isSelf {
			continue
		}
		tried++
		dialCtx, cancel := context.WithTimeout(ctx, r.dialTimeout)
		conn, _, err := transport.DialSVC(dialCtx, addr, tlsCfg, service)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if tried == 0 {
		return nil, fmt.Errorf("%w: no non-local route available for %s", ErrServiceUnavailable, service)
	}
	return nil, fmt.Errorf("svc: remote dial %s failed: %w", service, lastErr)
}

// Close shuts down all consumer listeners and in-flight spliced connections.
func (r *Registry) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	groups := make([]*consumerGroup, 0, len(r.consumers))
	for id, g := range r.consumers {
		groups = append(groups, g)
		delete(r.consumers, id)
	}
	r.baseCancel()
	r.mu.Unlock()

	for _, g := range groups {
		stopConsumerGroup(g, false)
	}
	return nil
}

func stopConsumerGroup(g *consumerGroup, unlinkUnix bool) {
	g.cancel()
	for _, ln := range g.listeners {
		_ = ln.Close()
	}
	if unlinkUnix {
		for _, p := range g.unixPaths {
			_ = os.Remove(p)
		}
	}
	g.wg.Wait()
}

func (r *Registry) acceptLoop(ctx context.Context, grp *consumerGroup, ln net.Listener, procID, service string) {
	defer grp.wg.Done()
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		grp.wg.Add(1)
		go func(downstream net.Conn) {
			defer grp.wg.Done()
			upstream, derr := r.DialService(ctx, service)
			if derr != nil {
				_ = downstream.Close()
				r.emit("svc_dial_err", fmt.Sprintf("id=%s service=%s err=%q", procID, service, derr.Error()))
				return
			}
			_ = transport.Splice(ctx, downstream, upstream)
		}(clientConn)
	}
}

func (r *Registry) emit(event, detail string) {
	if r.onEvent != nil {
		r.onEvent(event, detail)
	}
}

func validateProtoTarget(proto, target string) error {
	if proto != "unix" && proto != "tcp" {
		return fmt.Errorf("svc: unsupported protocol %q (want unix or tcp)", proto)
	}
	if target == "" {
		return errors.New("svc: empty endpoint target")
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c <= ' ' || c == 0x7f {
			return fmt.Errorf("svc: endpoint target %q contains whitespace or control character", target)
		}
	}
	if proto == "unix" && !filepath.IsAbs(target) {
		return fmt.Errorf("svc: unix target %q must be an absolute path", target)
	}
	if proto == "tcp" {
		host, port, err := net.SplitHostPort(target)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("svc: invalid tcp target %q (want host:port)", target)
		}
	}
	return nil
}
