package node

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/svc"
	"github.com/aladrin/dragon/internal/transport"
)

func validateHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("expected host:port, got %q", addr)
	}
	return nil
}

func (n *Node) resolveSlotSandboxPath(procID, sandboxAbs string) (string, error) {
	if sandboxAbs == "" || sandboxAbs[0] != '/' {
		return "", fmt.Errorf("node: sandbox path %q must be absolute", sandboxAbs)
	}
	base := filepath.Join(filepath.Clean(n.cfg.RunDir), procID, "root")
	rel := strings.TrimPrefix(filepath.Clean(sandboxAbs), "/")
	joined := filepath.Join(base, rel)
	if joined != base && !strings.HasPrefix(joined, base+string(filepath.Separator)) {
		return "", fmt.Errorf("node: sandbox path %q escapes %q", sandboxAbs, base)
	}
	return joined, nil
}

// ensureStoreRoot pulls /store/<sha256> over 1 MiB pipelined 9P2000 frames when
// spec references a content-addressed artifact tree that is not yet cached locally.
func (n *Node) ensureStoreRoot(ctx context.Context, slot *procSlot, spec *jobfile.Spec) error {
	hash, ok := spec.StoreHash()
	if !ok {
		return nil
	}
	if n.store.Has(hash) {
		return nil
	}

	n.mu.Lock()
	upstreamAddr := n.storeAddr
	tlsCfg := n.clientTLS
	n.mu.Unlock()

	if upstreamAddr == "" {
		return fmt.Errorf("node: missing /store/%s locally and no upstream store configured", hash)
	}
	if tlsCfg == nil {
		return fmt.Errorf("node: cannot pull /store/%s from %s: nil client TLS config", hash, upstreamAddr)
	}

	slot.mu.Lock()
	if slot.purged {
		slot.mu.Unlock()
		return p9.ErrNotFound
	}
	slot.fetching = true
	slot.mu.Unlock()

	defer func() {
		slot.mu.Lock()
		slot.fetching = false
		slot.mu.Unlock()
	}()

	n.emitEvent("store_pull_start", fmt.Sprintf("id=%s sha256=%s addr=%s", slot.id, hash, upstreamAddr))

	remoteCli, _, err := transport.Dial9P(ctx, upstreamAddr, tlsCfg, p9.ClientConfig{
		MSize:          p9.DefaultMSize,
		PipelineWindow: p9.DefaultPipelineWindow,
	})
	if err != nil {
		return fmt.Errorf("node: dial upstream store %s: %w", upstreamAddr, err)
	}
	defer func() { _ = remoteCli.Close() }()

	if _, err := n.store.Pull(ctx, remoteCli, "/store", hash); err != nil {
		return err
	}

	n.emitEvent("store_pull_ok", fmt.Sprintf("id=%s sha256=%s addr=%s", slot.id, hash, upstreamAddr))
	return nil
}

func (n *Node) bindSlotConsumers(procID string, spec *jobfile.Spec) error {
	if spec == nil || len(spec.Consume) == 0 {
		return nil
	}
	uid := -1
	if spec.HasUID {
		uid = int(spec.UID)
	}
	gid := -1
	if spec.HasGID {
		gid = int(spec.GID)
	}

	binds := make([]svc.ConsumerBind, 0, len(spec.Consume))
	for _, con := range spec.Consume {
		listenAddr := con.Target
		if con.Proto == "unix" {
			var err error
			listenAddr, err = n.resolveSlotSandboxPath(procID, con.Target)
			if err != nil {
				return err
			}
		}
		binds = append(binds, svc.ConsumerBind{
			Service:    con.Service,
			Proto:      con.Proto,
			ListenAddr: listenAddr,
			SocketUID:  uid,
			SocketGID:  gid,
		})
	}
	return n.svc.BindConsumers(procID, binds)
}

func (n *Node) publishSlotServices(slot *procSlot, pid int) error {
	slot.mu.Lock()
	if slot.purged || slot.spec == nil {
		slot.mu.Unlock()
		return nil
	}
	spec := slot.spec
	procID := slot.id
	slot.mu.Unlock()

	for _, pub := range spec.Publish {
		target := pub.Target
		if pub.Proto == "unix" {
			var err error
			target, err = n.resolveSlotSandboxPath(procID, pub.Target)
			if err != nil {
				return err
			}
		}
		if err := n.svc.Publish(svc.Endpoint{
			ProcID:  procID,
			Service: pub.Service,
			Proto:   pub.Proto,
			Target:  target,
			PID:     pid,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) syncSvcFromShimEvent(slot *procSlot, line string) {
	var eventName string
	var pid int
	for _, tok := range strings.Fields(line) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "event":
			eventName = v
		case "pid":
			if parsed, err := strconv.Atoi(v); err == nil {
				pid = parsed
			}
		}
	}

	switch eventName {
	case "running":
		if pid > 0 {
			_ = n.publishSlotServices(slot, pid)
		}
	case "stopping", "killing", "exit":
		n.svc.UnpublishProc(slot.id)
	case "exited", "failed":
		n.svc.UnpublishProc(slot.id)
		n.svc.UnbindConsumers(slot.id)
	}
}
