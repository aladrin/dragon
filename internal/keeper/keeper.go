package keeper

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/secrets"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/store"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

const (
	// DefaultJobsDir is the default directory holding flat *.job files on the keeper.
	DefaultJobsDir = "/etc/dragon/jobs"
	// DefaultReconcileInterval is the background drift-check cadence.
	DefaultReconcileInterval = 5 * time.Second
	// DefaultNodeDialTimeout bounds mTLS 9P2000 dials from keeper to compute nodes.
	DefaultNodeDialTimeout = 3 * time.Second
)

// Config configures a stateless dragon keeper instance.
type Config struct {
	KeeperID          string
	AdvertiseAddr     string
	JobsDir           string
	SecretsDir        string
	AgeKeyFile        string
	AgeIdentities     []*secrets.AgeIdentity
	StoreDir          string
	Nodes             []NodeTarget
	ClientTLS         *tls.Config
	InitialEpoch      uint64
	ReconcileInterval time.Duration
	DialTimeout       time.Duration
}

// Keeper mounts configured compute nodes into /nodes/<host>/..., serves the
// authoritative /store/<sha256> tree, unseals factotum secrets in memory,
// converges /svc routing tables, and reconciles /jobs/<name>/ specifications.
type Keeper struct {
	cfg     Config
	store   *store.Store
	secrets *secrets.Unsealer
	events  *vfs.Ring

	rootDir  *vfs.Dir
	nodesDir *vfs.Dir
	svcDir   *vfs.Dir
	jobsDir  *vfs.Dir
	tree     *vfs.Tree

	opMu sync.Mutex

	bgCtx       context.Context
	bgCancel    context.CancelFunc
	bgWG        sync.WaitGroup
	reconcileCh chan struct{}
	startOnce   sync.Once
	closeOnce   sync.Once

	mu            sync.Mutex
	epoch         uint64
	fenced        bool
	fencedReason  string
	advertiseAddr string
	nodes         map[string]*managedNode
	jobs          map[string]*managedJob
	svcTable      map[string][]servicePlacement
}

// New validates cfg, loads any initial *.job files from cfg.JobsDir, and
// constructs the keeper's synthetic dragonfs(4) hierarchy.
func New(cfg Config) (*Keeper, error) {
	cfg.KeeperID = strings.TrimSpace(cfg.KeeperID)
	if err := transport.ValidateIdentity(cfg.KeeperID); err != nil {
		return nil, fmt.Errorf("keeper: invalid keeper identity %q: %w", cfg.KeeperID, err)
	}
	if cfg.StoreDir == "" {
		cfg.StoreDir = store.DefaultDir
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = DefaultReconcileInterval
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultNodeDialTimeout
	}
	adv := strings.TrimSpace(cfg.AdvertiseAddr)
	if adv != "" {
		if h, p, err := net.SplitHostPort(adv); err != nil || h == "" || p == "" {
			return nil, fmt.Errorf("keeper: invalid advertise_addr %q (expected host:port)", adv)
		}
	}
	targets, err := validateNodeTargets(cfg.Nodes)
	if err != nil {
		return nil, err
	}

	secBase := cfg.SecretsDir
	if secBase == "" && cfg.JobsDir != "" {
		secBase = cfg.JobsDir
	}
	unsealer, err := secrets.NewUnsealer(secrets.Config{
		BaseDir:       secBase,
		AgeKeyFile:    cfg.AgeKeyFile,
		AgeIdentities: cfg.AgeIdentities,
	})
	if err != nil {
		return nil, fmt.Errorf("keeper: initialize factotum unsealer: %w", err)
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	k := &Keeper{
		cfg:           cfg,
		store:         store.New(cfg.StoreDir),
		secrets:       unsealer,
		events:        vfs.NewRing(vfs.DefaultRingSize),
		nodesDir:      vfs.NewDir("nodes"),
		svcDir:        vfs.NewDir("svc"),
		jobsDir:       vfs.NewDir("jobs"),
		bgCtx:         bgCtx,
		bgCancel:      bgCancel,
		reconcileCh:   make(chan struct{}, 1),
		advertiseAddr: adv,
		nodes:         make(map[string]*managedNode, len(targets)),
		jobs:          make(map[string]*managedJob),
		svcTable:      make(map[string][]servicePlacement),
	}

	for _, t := range targets {
		mn := newManagedNode(t)
		k.nodes[t.Name] = mn
		mountNode := mn
		_ = k.nodesDir.Add(newNodeMountEntry(t.Name, k.nodesDir, func(ctx context.Context) (*p9.Client, error) {
			return k.getOrDialNodeClient(ctx, mountNode)
		}))
	}

	k.svcDir.SetDynamic(k.dynamicSvcEntries)

	k.rootDir = vfs.NewDir("/",
		vfs.NewLineCtlFile("ctl", k.handleRootCtl),
		vfs.NewSnapshotString("status", func(ctx context.Context) (string, error) {
			return k.Status(ctx).FormatLine() + "\n", nil
		}),
		vfs.NewStreamFile("events", k.events, vfs.StreamReplay),
		k.store.VFS("store"),
		k.nodesDir,
		k.svcDir,
		k.jobsDir,
	)
	k.tree = vfs.NewTree(k.rootDir)

	if err := k.reloadJobsFromDisk(); err != nil {
		_ = unsealer.Close()
		bgCancel()
		return nil, err
	}

	k.emitEvent("boot", fmt.Sprintf("keeper=%s nodes=%d", cfg.KeeperID, len(targets)))
	return k, nil
}

// Tree returns the attachable 9P2000 fleet dragonfs(4) hierarchy.
func (k *Keeper) Tree() *vfs.Tree { return k.tree }

// Store returns the authoritative content-addressed Store backing /store.
func (k *Keeper) Store() *store.Store { return k.store }

// SetAdvertiseAddr sets the keeper's host:port pushed as `store <addr>` to compute nodes.
func (k *Keeper) SetAdvertiseAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr != "" {
		if h, p, err := net.SplitHostPort(addr); err != nil || h == "" || p == "" {
			return fmt.Errorf("keeper: invalid advertise address %q", addr)
		}
	}
	k.mu.Lock()
	k.advertiseAddr = addr
	k.mu.Unlock()
	return nil
}

// AdvertiseAddr returns the keeper's configured store upstream host:port.
func (k *Keeper) AdvertiseAddr() string {
	k.mu.Lock()
	adv := k.advertiseAddr
	k.mu.Unlock()
	return adv
}

// Start connects to configured compute nodes, claims the next monotonic cluster
// epoch, converges initial routes/drift, and launches the background drift loop.
func (k *Keeper) Start(ctx context.Context) error {
	if err := k.Reconcile(ctx); err != nil {
		k.mu.Lock()
		fenced := k.fenced
		k.mu.Unlock()
		if fenced {
			return err
		}
	}

	k.startOnce.Do(func() {
		k.bgWG.Add(1)
		go k.reconcileLoop()
	})
	return nil
}

func (k *Keeper) reconcileLoop() {
	defer k.bgWG.Done()
	ticker := time.NewTicker(k.cfg.ReconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-k.bgCtx.Done():
			return
		case <-ticker.C:
			_ = k.Reconcile(k.bgCtx)
		case <-k.reconcileCh:
			_ = k.Reconcile(k.bgCtx)
		}
	}
}

func (k *Keeper) triggerReconcile() {
	select {
	case k.reconcileCh <- struct{}{}:
	default:
	}
}

// LiveStoreHashes collects all /store/<sha256> digests referenced by loaded
// /jobs/*/spec definitions and active /nodes/*/proc/* workloads.
func (k *Keeper) LiveStoreHashes(ctx context.Context) map[string]struct{} {
	keep := make(map[string]struct{})
	for _, mj := range k.sortedJobs() {
		spec, _, _, _ := mj.getSpec()
		if spec != nil {
			if h, ok := spec.StoreHash(); ok {
				keep[h] = struct{}{}
			}
		}
	}
	if snap, err := k.collectClusterSnapshot(ctx); err == nil {
		for _, ns := range snap.nodes {
			for _, lp := range ns.procs {
				if h, perr := store.ParseStoreRef(lp.status.Root); perr == nil {
					keep[h] = struct{}{}
				}
			}
		}
	}
	return keep
}

// GCStore prunes unreferenced /store/<sha256> trees from the keeper's authoritative store.
func (k *Keeper) GCStore(ctx context.Context, grace time.Duration, dryRun bool) (store.GCResult, error) {
	if err := k.ensureNotFenced(); err != nil {
		return store.GCResult{}, err
	}
	res, err := k.store.GC(ctx, store.GCOptions{
		Keep:   k.LiveStoreHashes(ctx),
		Grace:  grace,
		DryRun: dryRun,
	})
	if err == nil {
		k.emitEvent("store_gc", fmt.Sprintf("removed=%d kept=%d", len(res.Removed), len(res.Kept)))
	}
	return res, err
}

// Status computes the live 1-line fleet /status summary.
func (k *Keeper) Status(ctx context.Context) KeeperStatus {
	snap, _ := k.collectClusterSnapshot(ctx)

	k.mu.Lock()
	epoch := k.epoch
	fenced := k.fenced
	nodesTotal := len(k.nodes)
	k.mu.Unlock()

	state := "active"
	if fenced {
		state = "fenced"
	}

	drained := 0
	for _, mn := range k.sortedNodes() {
		if mn.isDrained() {
			drained++
		}
	}

	nodesUp := 0
	if snap != nil {
		nodesUp = len(snap.nodes)
	}

	jobs := k.sortedJobs()
	jobsTotal := len(jobs)
	jobsHealthy := 0
	repRunning := 0
	repDesired := 0

	for _, mj := range jobs {
		spec, _, active, _ := mj.getSpec()
		want := 0
		if active && spec != nil {
			want = spec.Replicas
		}
		repDesired += want

		got := 0
		if snap != nil {
			seenRep := make(map[int]bool)
			for _, lp := range snap.byJob[mj.name] {
				if lp.status.State == shim.StateRunning && lp.replica >= 0 && !seenRep[lp.replica] {
					seenRep[lp.replica] = true
					got++
				}
			}
		}
		repRunning += got
		if !active {
			if got == 0 {
				jobsHealthy++
			}
		} else if spec != nil && got >= want {
			jobsHealthy++
		}
	}

	return KeeperStatus{
		Keeper:          k.cfg.KeeperID,
		Epoch:           epoch,
		State:           state,
		NodesUp:         nodesUp,
		NodesTotal:      nodesTotal,
		NodesDrained:    drained,
		JobsTotal:       jobsTotal,
		JobsHealthy:     jobsHealthy,
		ReplicasRunning: repRunning,
		ReplicasDesired: repDesired,
	}
}

// Close stops background reconciliation, zeroes retained factotum age keys, and
// closes 9P client sessions to compute nodes while leaving remote workloads running.
func (k *Keeper) Close() error {
	k.closeOnce.Do(func() {
		k.bgCancel()
		for _, mn := range k.sortedNodes() {
			mn.dropClient(nil)
		}
		k.bgWG.Wait()
		if k.secrets != nil {
			_ = k.secrets.Close()
		}
		_ = k.events.Close()
	})
	return nil
}

func (k *Keeper) handleRootCtl(ctx context.Context, line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return errors.New("empty keeper ctl command")
	}
	switch fields[0] {
	case "reconcile":
		if len(fields) != 1 {
			return errors.New("usage: reconcile")
		}
		return k.Reconcile(ctx)

	case "reload":
		if len(fields) != 1 {
			return errors.New("usage: reload")
		}
		k.opMu.Lock()
		err := k.reloadJobsFromDisk()
		k.opMu.Unlock()
		if err == nil {
			k.emitEvent("reload", "status=ok")
		}
		return err

	case "drain":
		if len(fields) != 2 {
			return errors.New("usage: drain <node>")
		}
		mn, ok := k.lookupNode(fields[1])
		if !ok {
			return fmt.Errorf("unknown node %q", fields[1])
		}
		mn.setDrained(true)
		k.emitEvent("node_drain", "node="+mn.target.Name)
		return k.Reconcile(ctx)

	case "undrain":
		if len(fields) != 2 {
			return errors.New("usage: undrain <node>")
		}
		mn, ok := k.lookupNode(fields[1])
		if !ok {
			return fmt.Errorf("unknown node %q", fields[1])
		}
		mn.setDrained(false)
		k.emitEvent("node_undrain", "node="+mn.target.Name)
		return nil

	case "create":
		if len(fields) != 2 {
			return errors.New("usage: create <jobname>")
		}
		_, err := k.ensureJobSlot(fields[1])
		return err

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
		k.opMu.Lock()
		_, err := k.GCStore(ctx, grace, false)
		k.opMu.Unlock()
		return err

	default:
		return fmt.Errorf("unknown keeper ctl command %q", fields[0])
	}
}

func (k *Keeper) ensureNotFenced() error {
	k.mu.Lock()
	fenced := k.fenced
	reason := k.fencedReason
	k.mu.Unlock()
	if fenced {
		return fmt.Errorf("keeper %s is fenced: %s", k.cfg.KeeperID, reason)
	}
	return nil
}

func (k *Keeper) lookupNode(name string) (*managedNode, bool) {
	k.mu.Lock()
	mn, ok := k.nodes[name]
	k.mu.Unlock()
	return mn, ok
}

func (k *Keeper) sortedNodes() []*managedNode {
	k.mu.Lock()
	names := make([]string, 0, len(k.nodes))
	for name := range k.nodes {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]*managedNode, 0, len(names))
	for _, name := range names {
		out = append(out, k.nodes[name])
	}
	k.mu.Unlock()
	return out
}

func (k *Keeper) sortedJobs() []*managedJob {
	k.mu.Lock()
	names := make([]string, 0, len(k.jobs))
	for name := range k.jobs {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]*managedJob, 0, len(names))
	for _, name := range names {
		out = append(out, k.jobs[name])
	}
	k.mu.Unlock()
	return out
}

func (k *Keeper) cacheServiceTable(next map[string][]servicePlacement) {
	cp := make(map[string][]servicePlacement, len(next))
	for svcName, list := range next {
		cp[svcName] = append([]servicePlacement(nil), list...)
	}
	k.mu.Lock()
	k.svcTable = cp
	k.mu.Unlock()
}

func (k *Keeper) dynamicSvcEntries(ctx context.Context) ([]vfs.Entry, error) {
	_, _ = k.collectClusterSnapshot(ctx)

	k.mu.Lock()
	names := make([]string, 0, len(k.svcTable))
	tableCopy := make(map[string][]servicePlacement, len(k.svcTable))
	for name, list := range k.svcTable {
		if len(list) > 0 {
			names = append(names, name)
			tableCopy[name] = append([]servicePlacement(nil), list...)
		}
	}
	k.mu.Unlock()
	slices.Sort(names)

	entries := make([]vfs.Entry, 0, len(names))
	for _, svcName := range names {
		sName := svcName
		targets := tableCopy[sName]
		parts := make([]string, 0, len(targets))
		for _, t := range targets {
			parts = append(parts, t.nodeName+":"+t.procID)
		}
		line := fmt.Sprintf("%s -> %s\n", sName, strings.Join(parts, ", "))
		entries = append(entries, vfs.NewStaticString(sName, line))
	}
	return entries, nil
}

func (k *Keeper) emitEvent(event, detail string) {
	ts := time.Now().UTC().Unix()
	if detail == "" {
		_ = k.events.WriteLine(fmt.Sprintf("ts=%d event=%s keeper=%s", ts, event, k.cfg.KeeperID))
		return
	}
	_ = k.events.WriteLine(fmt.Sprintf("ts=%d event=%s keeper=%s %s", ts, event, k.cfg.KeeperID, detail))
}
