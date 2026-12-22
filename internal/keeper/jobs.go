package keeper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

// KeeperStatus holds the fixed-column fields of dragonfs(4) /status on a keeper.
type KeeperStatus struct {
	Keeper          string
	Epoch           uint64
	State           string // "active" or "fenced"
	NodesUp         int
	NodesTotal      int
	NodesDrained    int
	JobsTotal       int
	JobsHealthy     int
	ReplicasRunning int
	ReplicasDesired int
}

// FormatLine renders KeeperStatus as a single-line dragonfs(4) /status record.
func (s KeeperStatus) FormatLine() string {
	return fmt.Sprintf(
		"keeper=%s epoch=%d state=%s nodes_up=%d nodes_total=%d nodes_drained=%d jobs_total=%d jobs_healthy=%d replicas_running=%d replicas_desired=%d",
		s.Keeper,
		s.Epoch,
		s.State,
		s.NodesUp,
		s.NodesTotal,
		s.NodesDrained,
		s.JobsTotal,
		s.JobsHealthy,
		s.ReplicasRunning,
		s.ReplicasDesired,
	)
}

// ParseKeeperStatus parses a 1-line keeper /status record.
func ParseKeeperStatus(line string) (KeeperStatus, error) {
	var st KeeperStatus
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return st, errors.New("keeper: empty status line")
	}
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return st, fmt.Errorf("keeper: malformed status token %q", f)
		}
		var err error
		switch k {
		case "keeper":
			st.Keeper = v
		case "epoch":
			st.Epoch, err = strconv.ParseUint(v, 10, 64)
		case "state":
			st.State = v
		case "nodes_up":
			st.NodesUp, err = strconv.Atoi(v)
		case "nodes_total":
			st.NodesTotal, err = strconv.Atoi(v)
		case "nodes_drained":
			st.NodesDrained, err = strconv.Atoi(v)
		case "jobs_total":
			st.JobsTotal, err = strconv.Atoi(v)
		case "jobs_healthy":
			st.JobsHealthy, err = strconv.Atoi(v)
		case "replicas_running":
			st.ReplicasRunning, err = strconv.Atoi(v)
		case "replicas_desired":
			st.ReplicasDesired, err = strconv.Atoi(v)
		}
		if err != nil {
			return st, fmt.Errorf("keeper: invalid %s=%q: %w", k, v, err)
		}
	}
	if st.Keeper == "" || st.State == "" {
		return st, fmt.Errorf("keeper: incomplete status line %q", line)
	}
	return st, nil
}

type managedJob struct {
	keeper  *Keeper
	name    string
	file    string
	specQid uint64
	dir     *vfs.Dir

	mu         sync.Mutex
	spec       *jobfile.Spec
	specRaw    []byte
	specVers   uint32
	active     bool
	activeInit bool
}

var (
	jobQidMu  sync.Mutex
	jobQidSeq uint64
)

func nextJobQid() uint64 {
	jobQidMu.Lock()
	jobQidSeq++
	v := uint64(2)<<48 | jobQidSeq
	jobQidMu.Unlock()
	return v
}

func newManagedJob(k *Keeper, name, diskPath string, spec *jobfile.Spec) *managedJob {
	mj := &managedJob{
		keeper:  k,
		name:    name,
		file:    diskPath,
		specQid: nextJobQid(),
	}
	if spec != nil {
		mj.spec = spec
		mj.specRaw = []byte(spec.Format())
	}
	mj.dir = vfs.NewDir(name,
		&jobSpecEntry{job: mj},
		vfs.NewLineCtlFile("ctl", mj.handleCtl),
		vfs.NewSnapshotString("status", mj.renderStatus),
	)
	mj.dir.SetDynamic(mj.dynamicReplicaDirs)
	return mj
}

func (mj *managedJob) getSpec() (*jobfile.Spec, []byte, bool, bool) {
	mj.mu.Lock()
	defer mj.mu.Unlock()
	cp := append([]byte(nil), mj.specRaw...)
	return mj.spec, cp, mj.active, mj.activeInit
}

func (mj *managedJob) setActive(active bool) {
	mj.mu.Lock()
	mj.active = active
	mj.activeInit = true
	mj.mu.Unlock()
}

func (mj *managedJob) updateSpecBytes(raw []byte, persist bool) (*jobfile.Spec, error) {
	parsed, err := jobfile.Parse(raw)
	if err != nil {
		return nil, err
	}
	if parsed.Name != mj.name {
		return nil, fmt.Errorf("keeper: spec name %q does not match /jobs/%s", parsed.Name, mj.name)
	}
	canon := []byte(parsed.Format())

	if persist && mj.file != "" {
		if err := writeFileAtomic(mj.file, canon, 0o644); err != nil {
			return nil, fmt.Errorf("keeper: write %s: %w", mj.file, err)
		}
	}

	mj.mu.Lock()
	mj.spec = parsed
	mj.specRaw = canon
	mj.specVers++
	mj.mu.Unlock()
	return parsed, nil
}

func (mj *managedJob) handleCtl(ctx context.Context, line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return errors.New("empty job ctl command")
	}
	switch fields[0] {
	case "apply":
		if len(fields) != 1 {
			return errors.New("usage: apply")
		}
		return mj.keeper.applyJob(ctx, mj, false)

	case "start":
		if len(fields) != 1 {
			return errors.New("usage: start")
		}
		return mj.keeper.applyJob(ctx, mj, false)

	case "restart":
		if len(fields) != 1 {
			return errors.New("usage: restart")
		}
		return mj.keeper.applyJob(ctx, mj, true)

	case "stop":
		if len(fields) != 1 {
			return errors.New("usage: stop")
		}
		return mj.keeper.stopJob(ctx, mj)

	case "scale":
		if len(fields) != 2 {
			return errors.New("usage: scale <replicas>")
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 0 || n > 10000 {
			return fmt.Errorf("invalid replica count %q", fields[1])
		}
		return mj.keeper.scaleJob(ctx, mj, n)

	default:
		return fmt.Errorf("unknown job ctl command %q", fields[0])
	}
}

func (mj *managedJob) renderStatus(ctx context.Context) (string, error) {
	return mj.keeper.renderJobStatus(ctx, mj)
}

func (mj *managedJob) dynamicReplicaDirs(ctx context.Context) ([]vfs.Entry, error) {
	placements := mj.keeper.liveReplicasForJob(ctx, mj.name)
	if len(placements) == 0 {
		return nil, nil
	}
	entries := make([]vfs.Entry, 0, len(placements))
	for _, pl := range placements {
		p := pl
		repName := strconv.Itoa(p.replica)
		mn := p.node
		procPath := "/proc/" + p.procID
		scope := fmt.Sprintf("job:%s:%s:%s:%s", mj.name, repName, mn.target.Name, p.procID)
		entries = append(entries, newRemoteProxyNode(repName, scope, procPath, mj.dir, func(cctx context.Context) (*p9.Client, error) {
			return mj.keeper.getOrDialNodeClient(cctx, mn)
		}))
	}
	return entries, nil
}

// reloadJobsFromDisk loads or refreshes *.job specifications from cfg.JobsDir.
func (k *Keeper) reloadJobsFromDisk() error {
	if k.cfg.JobsDir == "" {
		return nil
	}
	entries, err := os.ReadDir(k.cfg.JobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("keeper: readdir %s: %w", k.cfg.JobsDir, err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".job") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)

	for _, fname := range names {
		full := filepath.Join(k.cfg.JobsDir, fname)
		raw, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("keeper: read %s: %w", full, err)
		}
		spec, err := jobfile.Parse(raw)
		if err != nil {
			return fmt.Errorf("keeper: parse %s: %w", full, err)
		}
		baseName := strings.TrimSuffix(fname, ".job")
		if spec.Name != baseName {
			return fmt.Errorf("keeper: %s declares name=%q (must match filename %q)", fname, spec.Name, baseName)
		}
		if err := validateJobName(spec.Name); err != nil {
			return err
		}

		k.mu.Lock()
		existing, ok := k.jobs[spec.Name]
		if !ok {
			mj := newManagedJob(k, spec.Name, full, spec)
			k.jobs[spec.Name] = mj
			k.mu.Unlock()
			_ = k.jobsDir.Add(mj.dir)
		} else {
			k.mu.Unlock()
			if _, uerr := existing.updateSpecBytes(raw, false); uerr != nil {
				return uerr
			}
		}
	}
	return nil
}

func (k *Keeper) ensureJobSlot(name string) (*managedJob, error) {
	if err := validateJobName(name); err != nil {
		return nil, err
	}
	k.mu.Lock()
	if existing, ok := k.jobs[name]; ok {
		k.mu.Unlock()
		return existing, nil
	}
	var diskFile string
	if k.cfg.JobsDir != "" {
		diskFile = filepath.Join(k.cfg.JobsDir, name+".job")
	}
	mj := newManagedJob(k, name, diskFile, nil)
	k.jobs[name] = mj
	k.mu.Unlock()

	_ = k.jobsDir.Add(mj.dir)
	k.emitEvent("job_create", "job="+name)
	return mj, nil
}

func validateJobName(name string) error {
	if err := transport.ValidateServiceName(name); err != nil {
		return fmt.Errorf("keeper: invalid job name %q: %w", name, err)
	}
	if strings.Contains(name, ".") {
		return fmt.Errorf("keeper: job name %q must not contain '.' (reserved for <job>.<replica>)", name)
	}
	return nil
}

type jobSpecEntry struct {
	job *managedJob
}

func (*jobSpecEntry) Name() string { return "spec" }

func (e *jobSpecEntry) Stat(_ context.Context) (p9.Dir, error) {
	e.job.mu.Lock()
	vers := e.job.specVers
	length := uint64(len(e.job.specRaw))
	e.job.mu.Unlock()
	return p9.Dir{
		Qid:    p9.Qid{Type: p9.QTFILE, Vers: vers, Path: e.job.specQid},
		Mode:   0o666,
		Length: length,
		Name:   "spec",
		UID:    vfs.DefaultOwner,
		GID:    vfs.DefaultOwner,
		MUID:   vfs.DefaultOwner,
	}, nil
}

func (*jobSpecEntry) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

func (e *jobSpecEntry) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if mode&p9.ORCLOSE != 0 || mode&3 == p9.OEXEC {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
	e.job.mu.Lock()
	initBuf := append([]byte(nil), e.job.specRaw...)
	qid := p9.Qid{Type: p9.QTFILE, Vers: e.job.specVers, Path: e.job.specQid}
	e.job.mu.Unlock()

	return &jobSpecHandle{
		job:       e.job,
		buf:       initBuf,
		truncNext: mode&p9.OTRUNC != 0,
	}, qid, 0, nil
}

type jobSpecHandle struct {
	job       *managedJob
	mu        sync.Mutex
	buf       []byte
	truncNext bool
}

func (h *jobSpecHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	_, raw, _, _ := h.job.getSpec()
	if offset >= int64(len(raw)) {
		return 0, io.EOF
	}
	return copy(p, raw[offset:]), nil
}

func (h *jobSpecHandle) WriteAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	end := offset + int64(len(p))
	if end > vfs.MaxBufferSize {
		return 0, fmt.Errorf("keeper: spec exceeds %d byte ceiling", vfs.MaxBufferSize)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	base := h.buf
	if h.truncNext || offset == 0 {
		base = nil
	}
	nextLen := len(base)
	if int(end) > nextLen {
		nextLen = int(end)
	}
	next := make([]byte, nextLen)
	copy(next, base)
	copy(next[offset:], p)

	if _, err := h.job.updateSpecBytes(next, true); err != nil {
		return 0, err
	}
	h.buf = next
	h.truncNext = false
	return len(p), nil
}

func (*jobSpecHandle) Close() error { return nil }

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dragon-job-*")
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
