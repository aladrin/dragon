package keeper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/node"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
)

const defaultNodeFlushTimeout = 500 * time.Millisecond

// NodeTarget declares a compute node managed and mounted under /nodes/<Name>.
type NodeTarget struct {
	Name string
	Addr string
}

type managedNode struct {
	target NodeTarget

	mu           sync.Mutex
	client       *p9.Client
	drained      bool
	claimedEpoch uint64
	lastStatus   node.NodeStatus
	hasStatus    bool
	storePushed  string
	routesPushed map[string]string
	watchCancel  context.CancelFunc
}

func newManagedNode(t NodeTarget) *managedNode {
	return &managedNode{
		target:       t,
		routesPushed: make(map[string]string),
	}
}

func (mn *managedNode) isDrained() bool {
	mn.mu.Lock()
	d := mn.drained
	mn.mu.Unlock()
	return d
}

func (mn *managedNode) setDrained(drained bool) {
	mn.mu.Lock()
	mn.drained = drained
	mn.mu.Unlock()
}

func (mn *managedNode) currentClient() *p9.Client {
	mn.mu.Lock()
	c := mn.client
	mn.mu.Unlock()
	return c
}

func (mn *managedNode) dropClient(target *p9.Client) {
	mn.mu.Lock()
	if target != nil && mn.client != target {
		mn.mu.Unlock()
		return
	}
	c := mn.client
	cancel := mn.watchCancel
	mn.client = nil
	mn.watchCancel = nil
	mn.claimedEpoch = 0
	mn.storePushed = ""
	mn.routesPushed = make(map[string]string)
	mn.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if c != nil {
		_ = c.Close()
	}
}

func validateNodeTargets(targets []NodeTarget) ([]NodeTarget, error) {
	seen := make(map[string]struct{}, len(targets))
	out := make([]NodeTarget, 0, len(targets))
	for _, raw := range targets {
		name := strings.TrimSpace(raw.Name)
		addr := strings.TrimSpace(raw.Addr)
		if err := transport.ValidateIdentity(name); err != nil {
			return nil, fmt.Errorf("keeper: invalid node name %q: %w", name, err)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("keeper: invalid address %q for node %s (expected host:port)", addr, name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("keeper: duplicate node target %q", name)
		}
		seen[name] = struct{}{}
		out = append(out, NodeTarget{Name: name, Addr: addr})
	}
	slices.SortFunc(out, func(a, b NodeTarget) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (k *Keeper) nodeRPCContext(ctx context.Context) (context.Context, context.CancelFunc) {
	to := k.cfg.DialTimeout
	if to <= 0 {
		to = DefaultNodeDialTimeout
	}
	return context.WithTimeout(ctx, to)
}

func (k *Keeper) readNodeFile(ctx context.Context, cli *p9.Client, path string) ([]byte, error) {
	rpcCtx, cancel := k.nodeRPCContext(ctx)
	defer cancel()
	return cli.ReadFile(rpcCtx, path)
}

func (k *Keeper) readNodeDir(ctx context.Context, cli *p9.Client, path string) ([]p9.Dir, error) {
	rpcCtx, cancel := k.nodeRPCContext(ctx)
	defer cancel()
	return cli.ReadDir(rpcCtx, path)
}

func (k *Keeper) writeNodeFile(ctx context.Context, cli *p9.Client, path string, data []byte, trunc bool) error {
	rpcCtx, cancel := k.nodeRPCContext(ctx)
	defer cancel()
	return cli.WriteFile(rpcCtx, path, data, trunc)
}

func (k *Keeper) getOrDialNodeClient(ctx context.Context, mn *managedNode) (*p9.Client, error) {
	if cli := mn.currentClient(); cli != nil {
		return cli, nil
	}
	dialCtx, cancel := k.nodeRPCContext(ctx)
	defer cancel()

	flushTO := defaultNodeFlushTimeout
	if k.cfg.DialTimeout > 0 && k.cfg.DialTimeout < flushTO {
		flushTO = k.cfg.DialTimeout
	}

	cli, peer, err := transport.Dial9P(dialCtx, mn.target.Addr, k.cfg.ClientTLS, p9.ClientConfig{
		MSize:          p9.DefaultMSize,
		PipelineWindow: p9.DefaultPipelineWindow,
		FlushTimeout:   flushTO,
		Uname:          k.cfg.KeeperID,
	})
	if err != nil {
		return nil, fmt.Errorf("node %s (%s) offline: %w", mn.target.Name, mn.target.Addr, err)
	}
	if peer.Identity != mn.target.Name {
		_ = cli.Close()
		return nil, fmt.Errorf("node %s presented unexpected mTLS identity %q", mn.target.Name, peer.Identity)
	}

	mn.mu.Lock()
	if mn.client != nil {
		existing := mn.client
		mn.mu.Unlock()
		_ = cli.Close()
		return existing, nil
	}
	mn.client = cli
	mn.routesPushed = make(map[string]string)
	mn.storePushed = ""
	mn.watchCancel = k.watchNodeEvents(mn, cli)
	mn.mu.Unlock()

	k.emitEvent("node_up", fmt.Sprintf("node=%s addr=%s", mn.target.Name, mn.target.Addr))
	return cli, nil
}

// connectAndClaimNodes dials all reachable compute nodes, establishes a strictly
// monotonic cluster epoch on initial boot, claims any newly connected/rebooted
// compute nodes, and self-fences if a newer keeper holds a higher epoch.
func (k *Keeper) connectAndClaimNodes(ctx context.Context) error {
	if err := k.ensureNotFenced(); err != nil {
		return err
	}
	nodes := k.sortedNodes()
	if len(nodes) == 0 {
		return nil
	}

	type observed struct {
		mn  *managedNode
		cli *p9.Client
		st  node.NodeStatus
	}
	var live []observed
	var maxObserved uint64

	for _, mn := range nodes {
		cli, err := k.getOrDialNodeClient(ctx, mn)
		if err != nil {
			continue
		}
		rawSt, err := k.readNodeFile(ctx, cli, "/status")
		if err != nil {
			mn.dropClient(cli)
			k.emitEvent("node_down", fmt.Sprintf("node=%s err=%q", mn.target.Name, err.Error()))
			continue
		}
		st, err := node.ParseNodeStatus(string(rawSt))
		if err != nil {
			mn.dropClient(cli)
			continue
		}
		mn.mu.Lock()
		mn.lastStatus = st
		mn.hasStatus = true
		mn.mu.Unlock()

		if st.Epoch > maxObserved {
			maxObserved = st.Epoch
		}
		live = append(live, observed{mn: mn, cli: cli, st: st})
	}

	k.mu.Lock()
	if k.fenced {
		reason := k.fencedReason
		k.mu.Unlock()
		return fmt.Errorf("keeper %s is fenced: %s", k.cfg.KeeperID, reason)
	}
	if k.epoch == 0 {
		next := maxObserved + 1
		if k.cfg.InitialEpoch > next {
			next = k.cfg.InitialEpoch
		}
		k.epoch = next
	}
	curEpoch := k.epoch
	k.mu.Unlock()

	for _, ob := range live {
		if ob.st.Epoch > curEpoch || (ob.st.Epoch == curEpoch && ob.st.Keeper != "none" && ob.st.Keeper != k.cfg.KeeperID) {
			reason := fmt.Sprintf("node %s claimed by keeper=%s at epoch=%d (local epoch=%d)",
				ob.mn.target.Name, ob.st.Keeper, ob.st.Epoch, curEpoch)
			k.fenceSelf(reason)
			return fmt.Errorf("keeper %s fenced: %s", k.cfg.KeeperID, reason)
		}

		needClaim := ob.st.Epoch < curEpoch || ob.st.Keeper != k.cfg.KeeperID
		if needClaim {
			claimLine := fmt.Sprintf("claim %d %s\n", curEpoch, k.cfg.KeeperID)
			if err := k.writeNodeFile(ctx, ob.cli, "/ctl", []byte(claimLine), false); err != nil {
				if strings.Contains(err.Error(), "stale claim epoch") {
					k.fenceSelf(fmt.Sprintf("node %s rejected claim %d: %v", ob.mn.target.Name, curEpoch, err))
					return fmt.Errorf("keeper %s fenced: %w", k.cfg.KeeperID, err)
				}
				ob.mn.dropClient(ob.cli)
				continue
			}
			ob.st.Epoch = curEpoch
			ob.st.Keeper = k.cfg.KeeperID
			ob.mn.mu.Lock()
			ob.mn.claimedEpoch = curEpoch
			ob.mn.lastStatus = ob.st
			ob.mn.mu.Unlock()
			k.emitEvent("node_claim", fmt.Sprintf("node=%s epoch=%d", ob.mn.target.Name, curEpoch))
		}

		if err := k.pushStoreUpstream(ctx, ob.mn, ob.cli); err != nil {
			ob.mn.dropClient(ob.cli)
		}
	}
	return nil
}

func (k *Keeper) pushStoreUpstream(ctx context.Context, mn *managedNode, cli *p9.Client) error {
	adv := k.AdvertiseAddr()
	if adv == "" {
		return nil
	}
	mn.mu.Lock()
	already := mn.storePushed == adv
	mn.mu.Unlock()
	if already {
		return nil
	}
	if err := k.writeNodeFile(ctx, cli, "/ctl", []byte("store "+adv+"\n"), false); err != nil {
		return err
	}
	mn.mu.Lock()
	mn.storePushed = adv
	mn.mu.Unlock()
	return nil
}

func (k *Keeper) fenceSelf(reason string) {
	k.mu.Lock()
	already := k.fenced
	k.fenced = true
	if k.fencedReason == "" {
		k.fencedReason = reason
	}
	k.mu.Unlock()
	if !already {
		k.emitEvent("fenced", fmt.Sprintf("reason=%q", reason))
	}
}

func (k *Keeper) watchNodeEvents(mn *managedNode, cli *p9.Client) context.CancelFunc {
	watchCtx, cancel := context.WithCancel(k.bgCtx)
	k.bgWG.Add(1)
	go func() {
		defer k.bgWG.Done()

		walkCtx, walkCancel := k.nodeRPCContext(watchCtx)
		fid, err := cli.WalkPath(walkCtx, "/events")
		walkCancel()
		if err != nil {
			return
		}
		defer func() {
			clunkCtx, clunkCancel := context.WithTimeout(context.Background(), time.Second)
			defer clunkCancel()
			_ = fid.Clunk(clunkCtx)
		}()

		openCtx, openCancel := k.nodeRPCContext(watchCtx)
		err = fid.Open(openCtx, p9.OREAD)
		openCancel()
		if err != nil {
			return
		}

		skipInitial := true
		var carry []byte
		var offset int64
		for {
			chunk, rerr := fid.ReadChunk(watchCtx, offset, 64<<10)
			if rerr != nil {
				if !errors.Is(rerr, context.Canceled) && watchCtx.Err() == nil {
					mn.dropClient(cli)
					k.emitEvent("node_down", fmt.Sprintf("node=%s err=%q", mn.target.Name, rerr.Error()))
					k.triggerReconcile()
				}
				return
			}
			if len(chunk) == 0 {
				return
			}
			offset += int64(len(chunk))
			if skipInitial {
				skipInitial = false
				continue
			}

			carry = append(carry, chunk...)
			for {
				nl := bytes.IndexByte(carry, '\n')
				if nl < 0 {
					break
				}
				line := strings.TrimSpace(string(carry[:nl]))
				carry = carry[nl+1:]
				if line == "" {
					continue
				}
				if !strings.Contains(line, "node=") {
					line = line + " node=" + mn.target.Name
				}
				_ = k.events.WriteLine(line)
				if strings.Contains(line, "event=exited") || strings.Contains(line, "event=failed") {
					k.triggerReconcile()
				}
			}
		}
	}()
	return cancel
}
