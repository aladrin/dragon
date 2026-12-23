package keeper

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/node"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/svc"
)

type liveProc struct {
	node    *managedNode
	cli     *p9.Client
	status  shim.Status
	jobName string
	replica int
	hasRep  bool
}

type nodeSnapshot struct {
	node    *managedNode
	cli     *p9.Client
	status  node.NodeStatus
	drained bool
	procs   []liveProc
	svcs    map[string][]svc.Endpoint
}

type replicaRef struct {
	replica int
	node    *managedNode
	procID  string
	status  shim.Status
}

type servicePlacement struct {
	nodeName string
	nodeAddr string
	procID   string
}

type clusterSnapshot struct {
	nodes    []*nodeSnapshot
	byJob    map[string][]liveProc
	services map[string][]servicePlacement
}

func parseReplicaJobTag(tag string) (jobName string, replica int, ok bool) {
	dot := strings.LastIndexByte(tag, '.')
	if dot <= 0 || dot == len(tag)-1 {
		return "", 0, false
	}
	r, err := strconv.Atoi(tag[dot+1:])
	if err != nil || r < 0 {
		return "", 0, false
	}
	return tag[:dot], r, true
}

func isRunningOrStarting(st shim.State) bool {
	return st == shim.StateRunning || string(st) == "starting" || string(st) == "fetching"
}

func (k *Keeper) collectClusterSnapshot(ctx context.Context) (*clusterSnapshot, error) {
	if err := k.connectAndClaimNodes(ctx); err != nil {
		return nil, err
	}

	snap := &clusterSnapshot{
		byJob:    make(map[string][]liveProc),
		services: make(map[string][]servicePlacement),
	}

	for _, mn := range k.sortedNodes() {
		cli := mn.currentClient()
		if cli == nil {
			continue
		}
		rawSt, err := k.readNodeFile(ctx, cli, "/status")
		if err != nil {
			mn.dropClient(cli)
			continue
		}
		nst, err := node.ParseNodeStatus(string(rawSt))
		if err != nil {
			mn.dropClient(cli)
			continue
		}

		// Split-brain fence check on every cluster observation.
		k.mu.Lock()
		curEpoch := k.epoch
		k.mu.Unlock()
		if nst.Epoch > curEpoch || (nst.Epoch == curEpoch && nst.Keeper != "none" && nst.Keeper != k.cfg.KeeperID) {
			reason := fmt.Sprintf("node %s reports epoch=%d keeper=%s (local=%d)", mn.target.Name, nst.Epoch, nst.Keeper, curEpoch)
			k.fenceSelf(reason)
			return nil, fmt.Errorf("keeper %s fenced: %s", k.cfg.KeeperID, reason)
		}

		mn.mu.Lock()
		mn.lastStatus = nst
		mn.hasStatus = true
		drained := mn.drained
		mn.mu.Unlock()

		ns := &nodeSnapshot{
			node:    mn,
			cli:     cli,
			status:  nst,
			drained: drained,
			svcs:    make(map[string][]svc.Endpoint),
		}

		pidToProc := make(map[int]string)
		procEntries, err := k.readNodeDir(ctx, cli, "/proc")
		if err == nil {
			for _, pe := range procEntries {
				if pe.Name == "clone" || (pe.Qid.Type&p9.QTDIR == 0 && pe.Mode&p9.DMDIR == 0) {
					continue
				}
				pRaw, rerr := k.readNodeFile(ctx, cli, "/proc/"+pe.Name+"/status")
				if rerr != nil {
					continue
				}
				pst, perr := shim.ParseStatusLine(string(pRaw))
				if perr != nil {
					continue
				}
				if pst.PID > 0 {
					pidToProc[pst.PID] = pst.ID
				}
				jName, rep, hasRep := parseReplicaJobTag(pst.Job)
				lp := liveProc{
					node:    mn,
					cli:     cli,
					status:  pst,
					jobName: jName,
					replica: rep,
					hasRep:  hasRep,
				}
				ns.procs = append(ns.procs, lp)
				if hasRep {
					snap.byJob[jName] = append(snap.byJob[jName], lp)
				}
			}
		}

		svcEntries, err := k.readNodeDir(ctx, cli, "/svc")
		if err == nil {
			for _, se := range svcEntries {
				sRaw, rerr := k.readNodeFile(ctx, cli, "/svc/"+se.Name)
				if rerr != nil {
					continue
				}
				eps, perr := svc.ParseEndpoints(string(sRaw))
				if perr != nil || len(eps) == 0 {
					continue
				}
				ns.svcs[se.Name] = eps
				for _, ep := range eps {
					procID := pidToProc[ep.PID]
					if procID == "" {
						procID = strconv.Itoa(ep.PID)
					}
					snap.services[se.Name] = append(snap.services[se.Name], servicePlacement{
						nodeName: mn.target.Name,
						nodeAddr: mn.target.Addr,
						procID:   procID,
					})
				}
			}
		}

		snap.nodes = append(snap.nodes, ns)
	}

	for svcName, list := range snap.services {
		slices.SortFunc(list, func(a, b servicePlacement) int {
			if c := strings.Compare(a.nodeName, b.nodeName); c != 0 {
				return c
			}
			return compareNumericOrLex(a.procID, b.procID)
		})
		snap.services[svcName] = list
	}

	// Infer desired active=true for disk-loaded jobs discovered already running on the fleet.
	for _, mj := range k.sortedJobs() {
		_, _, _, initDone := mj.getSpec()
		if !initDone {
			for _, lp := range snap.byJob[mj.name] {
				if isRunningOrStarting(lp.status.State) {
					mj.setActive(true)
					break
				}
			}
		}
	}

	k.cacheServiceTable(snap.services)
	return snap, nil
}

func (k *Keeper) convergeRoutes(ctx context.Context, snap *clusterSnapshot) {
	desired := make(map[string][]string, len(snap.services))
	for svcName, placements := range snap.services {
		seen := make(map[string]struct{}, len(placements))
		var addrs []string
		for _, pl := range placements {
			if _, dup := seen[pl.nodeAddr]; !dup {
				seen[pl.nodeAddr] = struct{}{}
				addrs = append(addrs, pl.nodeAddr)
			}
		}
		if len(addrs) > 0 {
			desired[svcName] = addrs
		}
	}

	for _, ns := range snap.nodes {
		ns.node.mu.Lock()
		prev := make(map[string]string, len(ns.node.routesPushed))
		for rk, rv := range ns.node.routesPushed {
			prev[rk] = rv
		}
		ns.node.mu.Unlock()

		var cmds []string
		nextPushed := make(map[string]string, len(desired))
		for svcName, addrs := range desired {
			joined := strings.Join(addrs, " ")
			nextPushed[svcName] = joined
			if prev[svcName] != joined {
				cmds = append(cmds, fmt.Sprintf("route %s %s", svcName, joined))
			}
		}
		for oldSvc := range prev {
			if _, stillPresent := nextPushed[oldSvc]; !stillPresent {
				cmds = append(cmds, "unroute "+oldSvc)
			}
		}
		if len(cmds) == 0 {
			continue
		}
		payload := strings.Join(cmds, "\n") + "\n"
		if err := k.writeNodeFile(ctx, ns.cli, "/ctl", []byte(payload), false); err != nil {
			continue
		}
		ns.node.mu.Lock()
		ns.node.routesPushed = nextPushed
		ns.node.mu.Unlock()
	}
}

func (k *Keeper) applyJob(ctx context.Context, mj *managedJob, forceRestart bool) error {
	k.opMu.Lock()
	defer k.opMu.Unlock()

	if err := k.ensureNotFenced(); err != nil {
		return err
	}
	spec, canonBytes, _, _ := mj.getSpec()
	if spec == nil {
		return fmt.Errorf("keeper: job %s has no spec loaded", mj.name)
	}
	if hash, isStore := spec.StoreHash(); isStore && !k.store.Has(hash) {
		return fmt.Errorf("keeper: /store/%s not found in keeper store (run 'dragon store pack')", hash)
	}

	snap, err := k.collectClusterSnapshot(ctx)
	if err != nil {
		return err
	}
	k.convergeRoutes(ctx, snap)

	mj.setActive(true)
	_, err = k.convergeSingleJobLocked(ctx, snap, mj, spec, string(canonBytes), forceRestart)
	return err
}

func (k *Keeper) stopJob(ctx context.Context, mj *managedJob) error {
	k.opMu.Lock()
	defer k.opMu.Unlock()

	if err := k.ensureNotFenced(); err != nil {
		return err
	}
	mj.setActive(false)

	snap, err := k.collectClusterSnapshot(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, lp := range snap.byJob[mj.name] {
		if err := stopAndPurgeRemote(ctx, lp.cli, lp.status.ID); err != nil {
			errs = append(errs, err)
		}
	}
	if postSnap, serr := k.collectClusterSnapshot(ctx); serr == nil {
		k.convergeRoutes(ctx, postSnap)
	}
	k.emitEvent("job_stop", "job="+mj.name)
	return errors.Join(errs...)
}

func (k *Keeper) scaleJob(ctx context.Context, mj *managedJob, replicas int) error {
	if replicas == 0 {
		return k.stopJob(ctx, mj)
	}

	k.opMu.Lock()
	defer k.opMu.Unlock()

	if err := k.ensureNotFenced(); err != nil {
		return err
	}
	spec, _, wasActive, _ := mj.getSpec()
	if spec == nil {
		return fmt.Errorf("keeper: job %s has no spec loaded", mj.name)
	}

	cp := *spec
	cp.Replicas = replicas
	updated, err := mj.updateSpecBytes([]byte(cp.Format()), true)
	if err != nil {
		return err
	}
	k.emitEvent("job_scale", fmt.Sprintf("job=%s replicas=%d", mj.name, replicas))

	if !wasActive {
		return nil
	}
	snap, err := k.collectClusterSnapshot(ctx)
	if err != nil {
		return err
	}
	k.convergeRoutes(ctx, snap)
	_, err = k.convergeSingleJobLocked(ctx, snap, mj, updated, updated.Format(), false)
	return err
}

// Reconcile executes one synchronous fleet drift-recovery and route-convergence pass.
func (k *Keeper) Reconcile(ctx context.Context) error {
	k.opMu.Lock()
	defer k.opMu.Unlock()

	if err := k.ensureNotFenced(); err != nil {
		return err
	}
	snap, err := k.collectClusterSnapshot(ctx)
	if err != nil {
		return err
	}
	k.convergeRoutes(ctx, snap)

	var errs []error
	for _, mj := range k.sortedJobs() {
		spec, canonBytes, active, _ := mj.getSpec()
		if !active || spec == nil {
			continue
		}
		mutated, err := k.convergeSingleJobLocked(ctx, snap, mj, spec, string(canonBytes), false)
		if err != nil {
			errs = append(errs, err)
		}
		if mutated {
			if nextSnap, serr := k.collectClusterSnapshot(ctx); serr == nil {
				snap = nextSnap
				k.convergeRoutes(ctx, snap)
			}
		}
	}
	return errors.Join(errs...)
}

func isSpreadNode(mode jobfile.SpreadMode) bool {
	return mode == jobfile.SpreadNode || mode == jobfile.SpreadHost
}

func (k *Keeper) convergeSingleJobLocked(
	ctx context.Context,
	snap *clusterSnapshot,
	mj *managedJob,
	spec *jobfile.Spec,
	canonSpec string,
	forceRestart bool,
) (bool, error) {
	existingByRep := make(map[int][]liveProc)
	var extras []liveProc
	for _, lp := range snap.byJob[mj.name] {
		if lp.replica >= 0 && lp.replica < spec.Replicas {
			existingByRep[lp.replica] = append(existingByRep[lp.replica], lp)
		} else {
			extras = append(extras, lp)
		}
	}

	// Track which nodes hold a kept or newly placed replica of this job (for spread=node).
	occupiedNodes := make(map[string]int)
	nodeProcDelta := make(map[string]int)
	keepRep := make(map[int]liveProc)

	for rep := 0; rep < spec.Replicas; rep++ {
		cands := existingByRep[rep]
		if len(cands) == 0 {
			continue
		}
		var chosen *liveProc
		for i := range cands {
			lp := &cands[i]
			if forceRestart || !isRunningOrStarting(lp.status.State) || lp.node.isDrained() {
				continue
			}
			if !nodeEligibleForSpec(findNodeSnap(snap, lp.node.target.Name), spec) {
				continue
			}
			if isSpreadNode(spec.Spread.Mode) && occupiedNodes[lp.node.target.Name] > 0 {
				continue
			}
			remoteSpecRaw, rerr := k.readNodeFile(ctx, lp.cli, "/proc/"+lp.status.ID+"/spec")
			if rerr != nil || strings.TrimSpace(string(remoteSpecRaw)) != strings.TrimSpace(canonSpec) {
				continue
			}
			chosen = lp
			break
		}
		for i := range cands {
			if chosen != nil && cands[i].node == chosen.node && cands[i].status.ID == chosen.status.ID {
				keepRep[rep] = *chosen
				occupiedNodes[chosen.node.target.Name]++
			} else {
				extras = append(extras, cands[i])
			}
		}
	}

	// Pre-validate spread=node / pin feasibility before tearing down existing replicas.
	eligibleCount := 0
	for _, ns := range snap.nodes {
		if nodeEligibleForSpec(ns, spec) {
			eligibleCount++
		}
	}
	if isSpreadNode(spec.Spread.Mode) && eligibleCount < spec.Replicas {
		return false, fmt.Errorf("keeper: job %s requires %d eligible distinct nodes for spread=node, have %d",
			mj.name, spec.Replicas, eligibleCount)
	}
	if spec.Spread.Mode == jobfile.SpreadPin && eligibleCount == 0 {
		return false, fmt.Errorf("keeper: job %s pinned node %q is unavailable, drained, or incompatible",
			mj.name, spec.Spread.Node)
	}

	// Purge excess (> spec.Replicas) or duplicate replicas first.
	for _, ex := range extras {
		if ex.replica >= spec.Replicas || !forceRestart {
			_ = stopAndPurgeRemote(ctx, ex.cli, ex.status.ID)
			nodeProcDelta[ex.node.target.Name]--
		}
	}

	mutated := len(extras) > 0
	for rep := 0; rep < spec.Replicas; rep++ {
		if _, ok := keepRep[rep]; ok {
			continue
		}
		// In rolling restart mode, stop this replica's old instance right before launching its replacement.
		if forceRestart {
			for _, old := range existingByRep[rep] {
				_ = stopAndPurgeRemote(ctx, old.cli, old.status.ID)
				nodeProcDelta[old.node.target.Name]--
				mutated = true
			}
		}

		targetNS, err := selectTargetNode(snap, spec, occupiedNodes, nodeProcDelta)
		if err != nil {
			return mutated, fmt.Errorf("keeper: schedule %s.%d: %w", mj.name, rep, err)
		}
		procID, err := k.launchReplica(ctx, targetNS, mj.name, rep, spec, canonSpec)
		if err != nil {
			return mutated, err
		}
		occupiedNodes[targetNS.node.target.Name]++
		nodeProcDelta[targetNS.node.target.Name]++
		mutated = true

		k.emitEvent("replica_ready", fmt.Sprintf("job=%s.%d node=%s id=%s",
			mj.name, rep, targetNS.node.target.Name, procID))

		// Converge /svc routes immediately after each ready replica during rolling restarts/rollouts.
		if postSnap, serr := k.collectClusterSnapshot(ctx); serr == nil {
			snap = postSnap
			k.convergeRoutes(ctx, postSnap)
		}
	}

	if mutated {
		if postSnap, serr := k.collectClusterSnapshot(ctx); serr == nil {
			k.convergeRoutes(ctx, postSnap)
		}
	}
	return mutated, nil
}

func findNodeSnap(snap *clusterSnapshot, name string) *nodeSnapshot {
	for _, ns := range snap.nodes {
		if ns.node.target.Name == name {
			return ns
		}
	}
	return nil
}

func nodeEligibleForSpec(ns *nodeSnapshot, spec *jobfile.Spec) bool {
	if ns == nil || ns.drained {
		return false
	}
	if !spec.MatchesPlatform(ns.status.OS, ns.status.Arch) {
		return false
	}
	if spec.Spread.Mode == jobfile.SpreadPin && ns.node.target.Name != spec.Spread.Node {
		return false
	}
	if spec.MemMax > 0 && ns.status.MemTotalMB > 0 {
		reqMB := spec.MemMax / (1 << 20)
		if reqMB > ns.status.MemTotalMB {
			return false
		}
		if ns.status.MemUsedMB > 0 && ns.status.MemUsedMB < ns.status.MemTotalMB {
			availMB := ns.status.MemTotalMB - ns.status.MemUsedMB
			if reqMB > availMB {
				return false
			}
		}
	}
	return true
}

func selectTargetNode(
	snap *clusterSnapshot,
	spec *jobfile.Spec,
	occupiedNodes map[string]int,
	procDelta map[string]int,
) (*nodeSnapshot, error) {
	var cands []*nodeSnapshot
	for _, ns := range snap.nodes {
		if !nodeEligibleForSpec(ns, spec) {
			continue
		}
		if isSpreadNode(spec.Spread.Mode) && occupiedNodes[ns.node.target.Name] > 0 {
			continue
		}
		cands = append(cands, ns)
	}
	if len(cands) == 0 {
		return nil, errors.New("no eligible connected undrained node satisfies placement constraints")
	}

	slices.SortFunc(cands, func(a, b *nodeSnapshot) int {
		occA := occupiedNodes[a.node.target.Name]
		occB := occupiedNodes[b.node.target.Name]
		if occA != occB {
			return occA - occB
		}
		procsA := a.status.Procs + procDelta[a.node.target.Name]
		procsB := b.status.Procs + procDelta[b.node.target.Name]
		if procsA != procsB {
			return procsA - procsB
		}
		loadA := a.status.Load / float64(max(a.status.CPUs, 1))
		loadB := b.status.Load / float64(max(b.status.CPUs, 1))
		if loadA < loadB {
			return -1
		}
		if loadA > loadB {
			return 1
		}
		return strings.Compare(a.node.target.Name, b.node.target.Name)
	})
	return cands[0], nil
}

func (k *Keeper) launchReplica(
	ctx context.Context,
	ns *nodeSnapshot,
	jobName string,
	replica int,
	spec *jobfile.Spec,
	canonSpec string,
) (string, error) {
	if err := k.pushStoreUpstream(ctx, ns.node, ns.cli); err != nil {
		return "", fmt.Errorf("%s: configure store upstream: %w", ns.node.target.Name, err)
	}

	// Pre-unseal all factotum secrets in keeper RAM before allocating a remote slot.
	type secretCmd struct {
		target string
		raw    []byte
	}
	var unsealed []secretCmd
	defer func() {
		for i := range unsealed {
			sandbox.ZeroBytes(unsealed[i].raw)
		}
	}()

	if len(spec.Secrets) > 0 {
		if k.secrets == nil || !k.secrets.HasIdentities() {
			return "", fmt.Errorf("keeper: job %s requires %d secret(s) but no age identity is configured",
				jobName, len(spec.Secrets))
		}
		unsealed = make([]secretCmd, 0, len(spec.Secrets))
		for _, sm := range spec.Secrets {
			plain, err := k.secrets.ResolveMount(sm)
			if err != nil {
				return "", fmt.Errorf("keeper: unseal %s:%s: %w", sm.SourceFile, sm.Key, err)
			}
			target := "mem:" + sm.Path
			if sm.Kind == jobfile.SecretFD {
				target = fmt.Sprintf("fd:%d", sm.FD)
			}
			unsealed = append(unsealed, secretCmd{target: target, raw: plain})
		}
	}

	idRaw, err := ns.cli.ReadFile(ctx, "/proc/clone")
	if err != nil {
		return "", fmt.Errorf("%s: allocate /proc/clone: %w", ns.node.target.Name, err)
	}
	procID := strings.TrimSpace(string(idRaw))
	if procID == "" {
		return "", fmt.Errorf("%s: empty /proc/clone allocation", ns.node.target.Name)
	}

	procPrefix := "/proc/" + procID
	purgeBestEffort := func() {
		pCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ns.cli.WriteFile(pCtx, procPrefix+"/ctl", []byte("purge\n"), false)
	}

	if err := ns.cli.WriteFile(ctx, procPrefix+"/spec", []byte(canonSpec), true); err != nil {
		purgeBestEffort()
		return "", formatNodeProcErr(ns.node.target.Name, procID, err)
	}

	var ctlLines []string
	ctlLines = append(ctlLines, fmt.Sprintf("job %s.%d", jobName, replica))
	for i := range unsealed {
		tok := "-"
		if len(unsealed[i].raw) > 0 {
			tok = base64.StdEncoding.EncodeToString(unsealed[i].raw)
		}
		sandbox.ZeroBytes(unsealed[i].raw)
		ctlLines = append(ctlLines, fmt.Sprintf("secret %s %s", unsealed[i].target, tok))
	}
	ctlPayload := []byte(strings.Join(ctlLines, "\n") + "\n")
	err = ns.cli.WriteFile(ctx, procPrefix+"/ctl", ctlPayload, false)
	sandbox.ZeroBytes(ctlPayload)
	if err != nil {
		purgeBestEffort()
		return "", formatNodeProcErr(ns.node.target.Name, procID, err)
	}

	if err := ns.cli.WriteFile(ctx, procPrefix+"/ctl", []byte("start\n"), false); err != nil {
		purgeBestEffort()
		return "", formatNodeProcErr(ns.node.target.Name, procID, err)
	}
	return procID, nil
}

func formatNodeProcErr(nodeName, procID string, err error) error {
	msg := strings.TrimSpace(err.Error())
	prefix := procID + ":"
	if strings.HasPrefix(msg, prefix) {
		return fmt.Errorf("%s/%s", nodeName, msg)
	}
	return fmt.Errorf("%s/%s: %s", nodeName, procID, msg)
}

func stopAndPurgeRemote(ctx context.Context, cli *p9.Client, procID string) error {
	_ = cli.WriteFile(ctx, "/proc/"+procID+"/ctl", []byte("stop\n"), false)
	return cli.WriteFile(ctx, "/proc/"+procID+"/ctl", []byte("purge\n"), false)
}

func (k *Keeper) liveReplicasForJob(ctx context.Context, jobName string) []replicaRef {
	snap, err := k.collectClusterSnapshot(ctx)
	if err != nil {
		return nil
	}
	list := snap.byJob[jobName]
	if len(list) == 0 {
		return nil
	}
	byIdx := make(map[int]replicaRef, len(list))
	for _, lp := range list {
		prev, exists := byIdx[lp.replica]
		if !exists || (!isRunningOrStarting(prev.status.State) && isRunningOrStarting(lp.status.State)) {
			byIdx[lp.replica] = replicaRef{
				replica: lp.replica,
				node:    lp.node,
				procID:  lp.status.ID,
				status:  lp.status,
			}
		}
	}
	out := make([]replicaRef, 0, len(byIdx))
	for _, ref := range byIdx {
		out = append(out, ref)
	}
	slices.SortFunc(out, func(a, b replicaRef) int {
		return a.replica - b.replica
	})
	return out
}

func (k *Keeper) renderJobStatus(ctx context.Context, mj *managedJob) (string, error) {
	spec, _, active, _ := mj.getSpec()
	desiredReplicas := 0
	desiredState := "stopped"
	spreadStr := "none"
	if spec != nil {
		spreadStr = spec.Spread.String()
		if active {
			desiredReplicas = spec.Replicas
			desiredState = "running"
		}
	}

	refs := k.liveReplicasForJob(ctx, mj.name)
	running := 0
	placements := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.status.State == shim.StateRunning {
			running++
		}
		placements = append(placements, fmt.Sprintf("%d:%s/%s(%s)",
			r.replica, r.node.target.Name, r.procID, r.status.State))
	}
	placeField := "none"
	if len(placements) > 0 {
		placeField = strings.Join(placements, ",")
	}
	return fmt.Sprintf("job=%s desired=%s replicas_running=%d replicas_desired=%d spread=%s placements=%s\n",
		mj.name, desiredState, running, desiredReplicas, spreadStr, placeField), nil
}

func compareNumericOrLex(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	if errA == nil && errB == nil {
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}
