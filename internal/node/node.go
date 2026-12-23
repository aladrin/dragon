package node

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/store"
	"github.com/aladrin/dragon/internal/svc"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

// Config configures a stateless dragon compute node instance.
type Config struct {
	NodeID      string
	Executable  string
	ProcDir     string
	RunDir      string
	StoreDir    string
	StoreAddr   string
	CgroupRoot  string
	Stager      string
	SandboxMode sandbox.Mode
	StopGrace   time.Duration
	ClientTLS   *tls.Config
	SelfAddrs   []string
	MetricsFn   func() HostMetrics
}

// NodeStatus holds the key=value fields of dragonfs(4) /status on a compute node.
type NodeStatus struct {
	Node       string
	OS         string
	Arch       string
	CPUs       int
	Epoch      uint64
	Keeper     string
	UpSec      int64
	Load       float64
	MemUsedMB  uint64
	MemTotalMB uint64
	Procs      int
}

// FormatLine renders NodeStatus as the canonical 1-line dragonfs(4) /status record.
func (s NodeStatus) FormatLine() string {
	cpus := s.CPUs
	if cpus <= 0 {
		cpus = 1
	}
	return fmt.Sprintf(
		"node=%s os=%s arch=%s cpus=%d epoch=%d keeper=%s up=%d load=%.2f mem_used_mb=%d mem_total_mb=%d procs=%d",
		s.Node,
		s.OS,
		s.Arch,
		cpus,
		s.Epoch,
		s.Keeper,
		s.UpSec,
		s.Load,
		s.MemUsedMB,
		s.MemTotalMB,
		s.Procs,
	)
}

// ParseNodeStatus parses a single-line dragonfs(4) /status record.
func ParseNodeStatus(line string) (NodeStatus, error) {
	var st NodeStatus
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return st, errors.New("node: empty status line")
	}
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return st, fmt.Errorf("node: malformed status token %q", f)
		}
		switch k {
		case "node":
			st.Node = v
		case "os":
			st.OS = v
		case "arch":
			st.Arch = v
		case "cpus":
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return st, fmt.Errorf("node: invalid cpus %q", v)
			}
			st.CPUs = n
		case "epoch":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("node: invalid epoch %q", v)
			}
			st.Epoch = n
		case "keeper":
			st.Keeper = v
		case "up":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("node: invalid up %q", v)
			}
			st.UpSec = n
		case "load":
			fl, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return st, fmt.Errorf("node: invalid load %q", v)
			}
			st.Load = fl
		case "mem_used_mb":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("node: invalid mem_used_mb %q", v)
			}
			st.MemUsedMB = n
		case "mem_total_mb":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("node: invalid mem_total_mb %q", v)
			}
			st.MemTotalMB = n
		case "procs":
			n, err := strconv.Atoi(v)
			if err != nil {
				return st, fmt.Errorf("node: invalid procs %q", v)
			}
			st.Procs = n
		}
	}
	if st.Node == "" || st.OS == "" || st.Arch == "" || st.Keeper == "" {
		return st, fmt.Errorf("node: incomplete status line %q", line)
	}
	return st, nil
}

// Node manages the synthetic dragonfs(4) hierarchy, content-addressed /store,
// local + cross-node /svc splicer, and detached shim table for one compute node.
type Node struct {
	cfg       Config
	startedAt time.Time
	events    *vfs.Ring
	store     *store.Store
	svc       *svc.Registry
	rootDir   *vfs.Dir
	procDir   *vfs.Dir
	svcDir    *vfs.Dir
	tree      *vfs.Tree

	closeOnce sync.Once
	bgCtx     context.Context
	bgCancel  context.CancelFunc
	bgWG      sync.WaitGroup

	mu        sync.Mutex
	epoch     uint64
	keeper    string
	storeAddr string
	clientTLS *tls.Config
	nextID    uint64
	procs     map[string]*procSlot
}

// NewNode initializes a stateless compute node VFS rooted at /.
func NewNode(cfg Config) (*Node, error) {
	cfg.NodeID = strings.TrimSpace(cfg.NodeID)
	if err := transport.ValidateIdentity(cfg.NodeID); err != nil {
		return nil, fmt.Errorf("node: invalid node identity %q: %w", cfg.NodeID, err)
	}
	if cfg.ProcDir == "" {
		cfg.ProcDir = shim.DefaultProcDir
	}
	if cfg.RunDir == "" {
		cfg.RunDir = sandbox.DefaultRunDir
	}
	if cfg.StoreDir == "" {
		cfg.StoreDir = sandbox.DefaultStoreDir
	}
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = sandbox.DefaultCgroupRoot
	}
	if cfg.Stager == "" {
		cfg.Stager = "ffs2"
	}
	if cfg.SandboxMode == "" {
		cfg.SandboxMode = sandbox.ModeStrict
	}
	if cfg.SandboxMode != sandbox.ModeStrict && cfg.SandboxMode != sandbox.ModeHost {
		return nil, fmt.Errorf("node: unsupported sandbox mode %q", cfg.SandboxMode)
	}
	if cfg.StopGrace <= 0 {
		cfg.StopGrace = shim.DefaultStopGrace
	}
	if cfg.MetricsFn == nil {
		cfg.MetricsFn = ReadHostMetrics
	}
	storeAddr := strings.TrimSpace(cfg.StoreAddr)
	if storeAddr != "" {
		if err := validateHostPort(storeAddr); err != nil {
			return nil, fmt.Errorf("node: invalid store_addr %q: %w", storeAddr, err)
		}
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	now := time.Now().UTC()
	n := &Node{
		cfg:       cfg,
		startedAt: now,
		events:    vfs.NewRing(vfs.DefaultRingSize),
		store:     store.New(cfg.StoreDir),
		svcDir:    vfs.NewDir("svc"),
		bgCtx:     bgCtx,
		bgCancel:  bgCancel,
		keeper:    "none",
		storeAddr: storeAddr,
		clientTLS: cfg.ClientTLS,
		procs:     make(map[string]*procSlot),
	}

	n.svc = svc.NewRegistry(svc.Config{
		ClientTLS: cfg.ClientTLS,
		SelfAddrs: cfg.SelfAddrs,
		OnEvent:   n.emitEvent,
	})
	n.svc.BindDir(n.svcDir)

	n.procDir = vfs.NewDir("proc", n.newCloneEntry())
	n.rootDir = vfs.NewDir("/",
		vfs.NewSnapshotString("status", func(_ context.Context) (string, error) {
			return n.Status().FormatLine() + "\n", nil
		}),
		vfs.NewLineCtlFile("ctl", n.handleRootCtl),
		vfs.NewStreamFile("events", n.events, vfs.StreamReplay),
		n.procDir,
		n.svcDir,
		n.store.VFS("store"),
	)
	n.tree = vfs.NewTree(n.rootDir)

	n.emitEvent("boot", fmt.Sprintf("arch=%s/%s cpus=%d", runtime.GOOS, runtime.GOARCH, runtime.NumCPU()))
	return n, nil
}

// Tree returns the attachable 9P2000 synthetic filesystem for this compute node.
func (n *Node) Tree() *vfs.Tree { return n.tree }

// Store returns the content-addressed artifact Store backing /store.
func (n *Node) Store() *store.Store { return n.store }

// Services returns the L4 /svc Registry for this compute node.
func (n *Node) Services() *svc.Registry { return n.svc }

// SVCDialer returns the transport.SVCDialer serving inbound DRAGON/1 SVC streams.
func (n *Node) SVCDialer() transport.SVCDialer { return n.svc.DialLocal }

// SetSelfAddrs updates the local listener addresses skipped during remote /svc dials.
func (n *Node) SetSelfAddrs(addrs ...string) { n.svc.SetSelfAddrs(addrs...) }

// SetClientTLS updates the node-role mTLS configuration used for outbound 9P store
// pulls and cross-node DRAGON/1 SVC stream splices.
func (n *Node) SetClientTLS(tlsCfg *tls.Config) {
	n.mu.Lock()
	n.clientTLS = tlsCfg
	n.mu.Unlock()
	n.svc.SetClientTLS(tlsCfg)
}

// SetStoreAddr sets or clears ("") the upstream 9P2000 host:port used on /store cache misses.
func (n *Node) SetStoreAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "none" {
		addr = ""
	}
	if addr != "" {
		if err := validateHostPort(addr); err != nil {
			return err
		}
	}
	n.mu.Lock()
	n.storeAddr = addr
	n.mu.Unlock()
	return nil
}

// ProcVFS returns the synthetic /proc directory.
func (n *Node) ProcVFS() *vfs.Dir { return n.procDir }

// SvcVFS returns the synthetic /svc directory.
func (n *Node) SvcVFS() *vfs.Dir { return n.svcDir }

// Status samples current host telemetry and returns the /status record.
func (n *Node) Status() NodeStatus {
	n.mu.Lock()
	epoch := n.epoch
	keeper := n.keeper
	procCount := len(n.procs)
	n.mu.Unlock()

	up := int64(time.Since(n.startedAt).Seconds())
	if up < 0 {
		up = 0
	}
	hm := n.cfg.MetricsFn()
	cpus := hm.CPUs
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}

	return NodeStatus{
		Node:       n.cfg.NodeID,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		CPUs:       cpus,
		Epoch:      epoch,
		Keeper:     keeper,
		UpSec:      up,
		Load:       hm.Load1,
		MemUsedMB:  hm.MemUsedMB,
		MemTotalMB: hm.MemTotalMB,
		Procs:      procCount,
	}
}

// Adopt scans cfg.ProcDir for surviving detached dragon shim instances, re-mounts
// them under /proc/<id>, re-binds their /svc publications and consumer sockets,
// and advances the monotonic clone counter past adopted IDs.
func (n *Node) Adopt(ctx context.Context) (int, error) {
	clients, err := shim.Discover(ctx, n.cfg.ProcDir)
	if err != nil {
		return 0, err
	}
	adopted := 0
	for _, cli := range clients {
		if err := n.adoptClient(ctx, cli); err != nil {
			continue
		}
		adopted++
	}
	return adopted, nil
}

// LiveStoreHashes returns all /store/<sha256> digests referenced by tracked slots
// or detached shim instances in cfg.ProcDir.
func (n *Node) LiveStoreHashes(ctx context.Context) map[string]struct{} {
	keep := make(map[string]struct{})

	n.mu.Lock()
	slots := make([]*procSlot, 0, len(n.procs))
	for _, slot := range n.procs {
		slots = append(slots, slot)
	}
	n.mu.Unlock()

	for _, slot := range slots {
		slot.mu.Lock()
		spec := slot.spec
		slot.mu.Unlock()
		if spec != nil {
			if h, ok := spec.StoreHash(); ok {
				keep[h] = struct{}{}
			}
		}
	}

	if clients, err := shim.Discover(ctx, n.cfg.ProcDir); err == nil {
		for _, cli := range clients {
			if st, serr := cli.Status(ctx); serr == nil {
				if h, perr := store.ParseStoreRef(st.Root); perr == nil {
					keep[h] = struct{}{}
				}
			}
			if raw, rerr := cli.Spec(ctx); rerr == nil {
				if parsed, jerr := jobfile.Parse(raw); jerr == nil {
					if h, ok := parsed.StoreHash(); ok {
						keep[h] = struct{}{}
					}
				}
			}
		}
	}
	return keep
}

// GCStore prunes unreferenced /store/<sha256> trees older than grace.
func (n *Node) GCStore(ctx context.Context, grace time.Duration, dryRun bool) (store.GCResult, error) {
	res, err := n.store.GC(ctx, store.GCOptions{
		Keep:   n.LiveStoreHashes(ctx),
		Grace:  grace,
		DryRun: dryRun,
	})
	if err == nil {
		n.emitEvent("store_gc", fmt.Sprintf("removed=%d kept=%d", len(res.Removed), len(res.Kept)))
	}
	return res, err
}

// Close detaches background shim event watchers, closes local consumer splicing
// listeners, and closes the node event ring while leaving all detached dragon
// shim supervisors running hitlessly.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.bgCancel()
		n.bgWG.Wait()
		_ = n.svc.Close()
		n.mu.Lock()
		for _, slot := range n.procs {
			slot.zeroSecrets()
		}
		n.mu.Unlock()
		_ = n.events.Close()
	})
	return nil
}

// PurgeAll terminates and purges every tracked process slot on the node.
func (n *Node) PurgeAll(ctx context.Context) error {
	n.mu.Lock()
	slots := make([]*procSlot, 0, len(n.procs))
	for _, slot := range n.procs {
		slots = append(slots, slot)
	}
	n.mu.Unlock()

	var errs []error
	for _, slot := range slots {
		if err := slot.purge(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (n *Node) handleRootCtl(ctx context.Context, line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return errors.New("empty control command")
	}
	switch fields[0] {
	case "claim":
		if len(fields) != 3 {
			return errors.New("usage: claim <epoch> <keeper-id>")
		}
		nextEpoch, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || nextEpoch == 0 {
			return fmt.Errorf("invalid claim epoch %q", fields[1])
		}
		keeperID := fields[2]
		if err := transport.ValidateIdentity(keeperID); err != nil {
			return fmt.Errorf("invalid keeper identity %q: %w", keeperID, err)
		}

		n.mu.Lock()
		if nextEpoch <= n.epoch {
			cur := n.epoch
			n.mu.Unlock()
			return fmt.Errorf("stale claim epoch %d <= current %d", nextEpoch, cur)
		}
		n.epoch = nextEpoch
		n.keeper = keeperID
		n.mu.Unlock()

		peerID := "unknown"
		if peer, ok := transport.PeerFromContext(ctx); ok {
			peerID = peer.Identity
		}
		n.emitEvent("claim", fmt.Sprintf("epoch=%d keeper=%s peer=%s", nextEpoch, keeperID, peerID))
		return nil

	case "store":
		if len(fields) != 2 {
			return errors.New("usage: store <host:port|none>")
		}
		if err := n.SetStoreAddr(fields[1]); err != nil {
			return fmt.Errorf("invalid store upstream %q: %w", fields[1], err)
		}
		target := fields[1]
		if target == "" {
			target = "none"
		}
		n.emitEvent("store_upstream", "addr="+target)
		return nil

	case "route":
		if len(fields) < 3 {
			return errors.New("usage: route <service> <host:port>...")
		}
		return n.svc.SetRoute(fields[1], fields[2:])

	case "unroute":
		if len(fields) != 2 {
			return errors.New("usage: unroute <service>")
		}
		return n.svc.DeleteRoute(fields[1])

	case "gc":
		if len(fields) > 2 {
			return errors.New("usage: gc [grace-duration]")
		}
		grace := store.DefaultGCGrace
		if len(fields) == 2 {
			d, err := time.ParseDuration(fields[1])
			if err != nil || d < 0 {
				return fmt.Errorf("invalid gc grace duration %q", fields[1])
			}
			grace = d
		}
		_, err := n.GCStore(ctx, grace, false)
		return err

	default:
		return fmt.Errorf("unknown ctl command %q", fields[0])
	}
}

func (n *Node) emitEvent(event, detail string) {
	ts := time.Now().UTC().Unix()
	if detail == "" {
		_ = n.events.WriteLine(fmt.Sprintf("ts=%d event=%s node=%s", ts, event, n.cfg.NodeID))
		return
	}
	_ = n.events.WriteLine(fmt.Sprintf("ts=%d event=%s node=%s %s", ts, event, n.cfg.NodeID, detail))
}

func (n *Node) watchShimEvents(slot *procSlot, cli *shim.Client) context.CancelFunc {
	watchCtx, cancel := context.WithCancel(n.bgCtx)
	rc, err := cli.Stream(watchCtx, shim.StreamEvents, true)
	if err != nil {
		cancel()
		return func() {}
	}

	n.bgWG.Add(1)
	go func() {
		defer n.bgWG.Done()
		defer func() { _ = rc.Close() }()

		sc := bufio.NewScanner(rc)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			n.syncSvcFromShimEvent(slot, line)
			_ = n.events.WriteLine(fmt.Sprintf("%s node=%s", line, n.cfg.NodeID))
		}
	}()
	return cancel
}
