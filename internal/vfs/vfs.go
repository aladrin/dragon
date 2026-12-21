package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aladrin/dragon/internal/p9"
)

const (
	// DefaultOwner is the synthetic UID/GID/MUID reported in dragonfs(4) Dir entries.
	DefaultOwner = "dragon"

	// MaxBufferSize bounds in-memory BufferFile allocations against sparse high-offset writes.
	MaxBufferSize = 16 << 20
)

var qidSeq atomic.Uint64

func nextQidPath() uint64 {
	return qidSeq.Add(1)
}

func nowUnix() uint32 {
	sec := time.Now().Unix()
	if sec < 0 {
		return 0
	}
	if sec > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(sec)
}

func validateChildName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("vfs: invalid entry name %q", name)
	}
	if strings.IndexByte(name, '/') >= 0 || strings.IndexByte(name, 0) >= 0 {
		return fmt.Errorf("vfs: entry name %q contains forbidden separator", name)
	}
	return nil
}

func checkOpenMode(mode uint8, perm uint32, isDir bool) error {
	if mode&p9.ORCLOSE != 0 {
		return p9.ErrPerm
	}
	acc := mode & 3
	if isDir {
		if acc != p9.OREAD || mode&p9.OTRUNC != 0 || perm&0o400 == 0 {
			return p9.ErrPerm
		}
		return nil
	}

	canRead := perm&0o400 != 0
	canWrite := perm&0o200 != 0
	canExec := perm&0o100 != 0

	switch acc {
	case p9.OREAD:
		if !canRead {
			return p9.ErrPerm
		}
	case p9.OWRITE:
		if !canWrite {
			return p9.ErrPerm
		}
	case p9.ORDWR:
		if !canRead || !canWrite {
			return p9.ErrPerm
		}
	case p9.OEXEC:
		if !canExec {
			return p9.ErrPerm
		}
	}
	if mode&p9.OTRUNC != 0 && !canWrite {
		return p9.ErrPerm
	}
	return nil
}

// Entry is a named synthetic filesystem node that can be registered directly in a Dir.
type Entry interface {
	p9.Node
	Name() string
}

// Tree exports a synthetic Dir hierarchy as an attachable p9.FS.
type Tree struct {
	root *Dir
}

// NewTree constructs a p9.FS rooted at root (allocating an empty "/" Dir if nil).
func NewTree(root *Dir) *Tree {
	if root == nil {
		root = NewDir("/")
	}
	return &Tree{root: root}
}

// Root returns the root directory of the synthetic tree.
func (t *Tree) Root() *Dir { return t.root }

// Attach resolves the requested attach path ("" or "/" for root, or a subdirectory).
func (t *Tree) Attach(ctx context.Context, _, aname string) (p9.Node, error) {
	elems, err := p9.SplitPath(aname)
	if err != nil {
		return nil, p9.ErrNotFound
	}
	var cur p9.Node = t.root
	for _, elem := range elems {
		cur, err = cur.Walk(ctx, elem)
		if err != nil {
			return nil, err
		}
	}
	st, err := cur.Stat(ctx)
	if err != nil {
		return nil, err
	}
	if st.Qid.Type&p9.QTDIR == 0 {
		return nil, p9.ErrNotDir
	}
	return cur, nil
}

// Dir is a thread-safe in-memory synthetic directory supporting live child registration
// and deterministic lexicographically sorted directory reads.
type Dir struct {
	name    string
	qidPath uint64
	perm    uint32

	mu       sync.RWMutex
	vers     uint32
	mtime    uint32
	parent   *Dir
	children map[string]p9.Node
	dynamic  func(ctx context.Context) ([]Entry, error)
}

// NewDir allocates a read/traverse synthetic directory (`r-xr-xr-x`) populated with entries.
func NewDir(name string, entries ...Entry) *Dir {
	if name == "" {
		name = "/"
	}
	d := &Dir{
		name:     name,
		qidPath:  nextQidPath(),
		perm:     0o555,
		mtime:    nowUnix(),
		children: make(map[string]p9.Node, len(entries)),
	}
	for _, e := range entries {
		if e != nil {
			_ = d.Add(e)
		}
	}
	return d
}

// Name returns the directory's entry name.
func (d *Dir) Name() string { return d.name }

func (d *Dir) setParent(p *Dir) {
	d.mu.Lock()
	d.parent = p
	d.mu.Unlock()
}

// SetDynamic registers an optional callback invoked during Walk and Open to synthesize
// ephemeral child entries alongside static children.
func (d *Dir) SetDynamic(fn func(ctx context.Context) ([]Entry, error)) {
	d.mu.Lock()
	d.dynamic = fn
	d.mu.Unlock()
}

// Add registers one or more named Entries inside d, replacing any prior entry of the same name.
func (d *Dir) Add(entries ...Entry) error {
	for _, e := range entries {
		if e == nil {
			return errors.New("vfs: nil entry")
		}
		if err := d.Put(e.Name(), e); err != nil {
			return err
		}
	}
	return nil
}

// Put binds an arbitrary p9.Node under name inside d (for example, mounting a remote
// node's root tree under /nodes/<host>).
func (d *Dir) Put(name string, node p9.Node) error {
	if node == nil {
		return errors.New("vfs: nil node")
	}
	if err := validateChildName(name); err != nil {
		return err
	}
	bound := node
	if e, ok := node.(Entry); !ok || e.Name() != name {
		bound = &namedNode{name: name, inner: node}
	}

	d.mu.Lock()
	d.children[name] = bound
	d.vers++
	d.mtime = nowUnix()
	d.mu.Unlock()

	if sub, ok := node.(*Dir); ok && sub != d {
		sub.setParent(d)
	}
	return nil
}

// Remove unlinks name from d, returning true if an entry existed.
func (d *Dir) Remove(name string) bool {
	d.mu.Lock()
	prev, ok := d.children[name]
	if ok {
		delete(d.children, name)
		d.vers++
		d.mtime = nowUnix()
	}
	d.mu.Unlock()

	if sub, isDir := prev.(*Dir); isDir {
		sub.setParent(nil)
	}
	return ok
}

// Lookup returns the static child registered under name, if present.
func (d *Dir) Lookup(name string) (p9.Node, bool) {
	d.mu.RLock()
	n, ok := d.children[name]
	d.mu.RUnlock()
	return n, ok
}

// Stat returns 9P2000 directory metadata for d.
func (d *Dir) Stat(_ context.Context) (p9.Dir, error) {
	d.mu.RLock()
	vers := d.vers
	ts := d.mtime
	d.mu.RUnlock()

	return p9.Dir{
		Qid:    p9.Qid{Type: p9.QTDIR, Vers: vers, Path: d.qidPath},
		Mode:   p9.DMDIR | d.perm,
		Atime:  ts,
		Mtime:  ts,
		Length: 0,
		Name:   d.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk resolves ".", "..", static children, and dynamic entries inside d.
func (d *Dir) Walk(ctx context.Context, name string) (p9.Node, error) {
	if name == "" || name == "." {
		return d, nil
	}
	if name == ".." {
		d.mu.RLock()
		p := d.parent
		d.mu.RUnlock()
		if p != nil {
			return p, nil
		}
		return d, nil
	}

	d.mu.RLock()
	child, ok := d.children[name]
	dyn := d.dynamic
	d.mu.RUnlock()
	if ok {
		return child, nil
	}
	if dyn != nil {
		list, err := dyn(ctx)
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			if e != nil && e.Name() == name {
				return e, nil
			}
		}
	}
	return nil, p9.ErrNotFound
}

// Open snapshots d's children in sorted name order and returns a stat(5) directory handle.
func (d *Dir) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, d.perm, true); err != nil {
		return nil, p9.Qid{}, 0, err
	}

	d.mu.RLock()
	merged := make(map[string]p9.Node, len(d.children))
	for k, v := range d.children {
		merged[k] = v
	}
	dyn := d.dynamic
	qid := p9.Qid{Type: p9.QTDIR, Vers: d.vers, Path: d.qidPath}
	d.mu.RUnlock()

	if dyn != nil {
		extra, err := dyn(ctx)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		for _, e := range extra {
			if e != nil {
				if _, exists := merged[e.Name()]; !exists {
					merged[e.Name()] = e
				}
			}
		}
	}

	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	sort.Strings(names)

	entries := make([]p9.Dir, 0, len(names))
	for _, name := range names {
		st, err := merged[name].Stat(ctx)
		if errors.Is(err, p9.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		st.Name = name
		entries = append(entries, st)
	}

	h, err := p9.NewDirHandle(entries)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return h, qid, 0, nil
}

type namedNode struct {
	name  string
	inner p9.Node
}

func (n *namedNode) Name() string { return n.name }

func (n *namedNode) Stat(ctx context.Context) (p9.Dir, error) {
	st, err := n.inner.Stat(ctx)
	if err != nil {
		return p9.Dir{}, err
	}
	st.Name = n.name
	return st, nil
}

func (n *namedNode) Walk(ctx context.Context, elem string) (p9.Node, error) {
	return n.inner.Walk(ctx, elem)
}

func (n *namedNode) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	return n.inner.Open(ctx, mode)
}

// StaticFile is an immutable read-only synthetic file with known byte length.
type StaticFile struct {
	name    string
	qidPath uint64
	perm    uint32
	mtime   uint32
	data    []byte
}

// NewStaticFile allocates an immutable read-only (`r--r--r--`) file containing a copy of data.
func NewStaticFile(name string, data []byte) *StaticFile {
	cp := append([]byte(nil), data...)
	return &StaticFile{
		name:    name,
		qidPath: nextQidPath(),
		perm:    0o444,
		mtime:   nowUnix(),
		data:    cp,
	}
}

// NewStaticString allocates an immutable read-only file containing text.
func NewStaticString(name, text string) *StaticFile {
	return NewStaticFile(name, []byte(text))
}

// Name returns the entry name of f.
func (f *StaticFile) Name() string { return f.name }

func (f *StaticFile) qid() p9.Qid {
	return p9.Qid{Type: p9.QTFILE, Vers: 0, Path: f.qidPath}
}

// Stat returns metadata including exact byte Length.
func (f *StaticFile) Stat(_ context.Context) (p9.Dir, error) {
	return p9.Dir{
		Qid:    f.qid(),
		Mode:   f.perm,
		Atime:  f.mtime,
		Mtime:  f.mtime,
		Length: uint64(len(f.data)),
		Name:   f.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk fails with p9.ErrNotDir.
func (*StaticFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open returns a read-only handle over f's immutable slice.
func (f *StaticFile) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return NewBytesHandle(f.data), f.qid(), 0, nil
}

// SnapshotFile renders dynamic read-only text on each Open (such as /status or /svc/<name>),
// guaranteeing tear-free reads across sequential Tread calls on the same fid.
type SnapshotFile struct {
	name    string
	qidPath uint64
	perm    uint32
	render  func(ctx context.Context) ([]byte, error)
}

// NewSnapshotFile constructs a read-only dynamic file backed by render.
func NewSnapshotFile(name string, render func(ctx context.Context) ([]byte, error)) *SnapshotFile {
	return &SnapshotFile{
		name:    name,
		qidPath: nextQidPath(),
		perm:    0o444,
		render:  render,
	}
}

// NewSnapshotString constructs a read-only dynamic UTF-8 text file backed by render.
func NewSnapshotString(name string, render func(ctx context.Context) (string, error)) *SnapshotFile {
	return NewSnapshotFile(name, func(ctx context.Context) ([]byte, error) {
		if render == nil {
			return nil, nil
		}
		s, err := render(ctx)
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	})
}

// Name returns the entry name of f.
func (f *SnapshotFile) Name() string { return f.name }

func (f *SnapshotFile) qid() p9.Qid {
	return p9.Qid{Type: p9.QTFILE, Vers: 0, Path: f.qidPath}
}

// Stat reports Length 0 per Plan 9 dynamic synthetic file convention.
func (f *SnapshotFile) Stat(_ context.Context) (p9.Dir, error) {
	ts := nowUnix()
	return p9.Dir{
		Qid:    f.qid(),
		Mode:   f.perm,
		Atime:  ts,
		Mtime:  ts,
		Length: 0,
		Name:   f.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk fails with p9.ErrNotDir.
func (*SnapshotFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open invokes render once and pins the resulting byte snapshot to the returned Handle.
func (f *SnapshotFile) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	var data []byte
	if f.render != nil {
		var err error
		data, err = f.render(ctx)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
	}
	return NewBytesHandle(data), f.qid(), 0, nil
}

// CtlFile is a synchronous write-only (`--w--w--w-`) synthetic control file.
// Any error returned by handler propagates directly as a 9P2000 Rerror frame.
type CtlFile struct {
	name    string
	qidPath uint64
	perm    uint32
	mtime   atomic.Uint32
	handler func(ctx context.Context, data []byte) error
}

// NewCtlFile constructs a write-only control file invoking handler synchronously on each Twrite.
func NewCtlFile(name string, handler func(ctx context.Context, data []byte) error) *CtlFile {
	f := &CtlFile{
		name:    name,
		qidPath: nextQidPath(),
		perm:    0o222,
		handler: handler,
	}
	f.mtime.Store(nowUnix())
	return f
}

// NewLineCtlFile constructs a write-only control file that parses incoming UTF-8 payloads
// into trimmed non-empty command lines (ignoring `#` comment lines) and executes handler
// synchronously in order.
func NewLineCtlFile(name string, handler func(ctx context.Context, line string) error) *CtlFile {
	return NewCtlFile(name, func(ctx context.Context, data []byte) error {
		if handler == nil {
			return p9.ErrPerm
		}
		executed := 0
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			executed++
			if err := handler(ctx, line); err != nil {
				return err
			}
		}
		if executed == 0 {
			return errors.New("empty control write")
		}
		return nil
	})
}

// Name returns the entry name of f.
func (f *CtlFile) Name() string { return f.name }

func (f *CtlFile) qid() p9.Qid {
	return p9.Qid{Type: p9.QTFILE, Vers: 0, Path: f.qidPath}
}

// Stat returns write-only metadata with Length 0.
func (f *CtlFile) Stat(_ context.Context) (p9.Dir, error) {
	ts := f.mtime.Load()
	return p9.Dir{
		Qid:    f.qid(),
		Mode:   f.perm,
		Atime:  ts,
		Mtime:  ts,
		Length: 0,
		Name:   f.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk fails with p9.ErrNotDir.
func (*CtlFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open validates write mode and returns a synchronous control handle.
func (f *CtlFile) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return &ctlHandle{file: f}, f.qid(), 0, nil
}

type ctlHandle struct {
	file *CtlFile
}

func (*ctlHandle) ReadAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (h *ctlHandle) WriteAt(ctx context.Context, p []byte, _ int64) (int, error) {
	if h.file.handler == nil {
		return 0, p9.ErrPerm
	}
	if err := h.file.handler(ctx, p); err != nil {
		return 0, err
	}
	h.file.mtime.Store(nowUnix())
	return len(p), nil
}

func (*ctlHandle) Close() error { return nil }

// BufferFile is a thread-safe mutable read-write synthetic file (such as /proc/<id>/spec)
// with optional synchronous write validation.
type BufferFile struct {
	name     string
	qidPath  uint64
	perm     uint32
	validate func(ctx context.Context, next []byte) error

	mu    sync.RWMutex
	vers  uint32
	mtime uint32
	data  []byte
}

// NewBufferFile allocates a read-write synthetic file (`rw-r--r--` default if perm == 0)
// seeded with initial bytes and guarded by an optional validate hook.
func NewBufferFile(name string, perm uint32, initial []byte, validate func(ctx context.Context, next []byte) error) *BufferFile {
	if perm == 0 {
		perm = 0o644
	}
	return &BufferFile{
		name:     name,
		qidPath:  nextQidPath(),
		perm:     perm & 0o777,
		validate: validate,
		mtime:    nowUnix(),
		data:     append([]byte(nil), initial...),
	}
}

// Name returns the entry name of f.
func (f *BufferFile) Name() string { return f.name }

// Bytes returns a copy of f's current contents.
func (f *BufferFile) Bytes() []byte {
	f.mu.RLock()
	out := append([]byte(nil), f.data...)
	f.mu.RUnlock()
	return out
}

// SetBytes replaces f's contents directly from host code.
func (f *BufferFile) SetBytes(data []byte) {
	f.mu.Lock()
	f.data = append([]byte(nil), data...)
	f.vers++
	f.mtime = nowUnix()
	f.mu.Unlock()
}

// Stat returns current Qid version and byte Length.
func (f *BufferFile) Stat(_ context.Context) (p9.Dir, error) {
	f.mu.RLock()
	vers := f.vers
	ts := f.mtime
	length := uint64(len(f.data))
	f.mu.RUnlock()

	return p9.Dir{
		Qid:    p9.Qid{Type: p9.QTFILE, Vers: vers, Path: f.qidPath},
		Mode:   f.perm,
		Atime:  ts,
		Mtime:  ts,
		Length: length,
		Name:   f.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk fails with p9.ErrNotDir.
func (*BufferFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open validates open flags, truncating on OTRUNC when no non-empty validator rejects empty state.
func (f *BufferFile) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	truncOnFirstWrite := false
	f.mu.Lock()
	if mode&p9.OTRUNC != 0 {
		if f.validate == nil {
			f.data = nil
			f.vers++
			f.mtime = nowUnix()
		} else {
			// Defer truncation to the incoming Twrite so validate inspects the new payload atomically.
			truncOnFirstWrite = true
		}
	}
	qid := p9.Qid{Type: p9.QTFILE, Vers: f.vers, Path: f.qidPath}
	f.mu.Unlock()

	return &bufferHandle{file: f, truncNext: truncOnFirstWrite}, qid, 0, nil
}

type bufferHandle struct {
	file      *BufferFile
	mu        sync.Mutex
	truncNext bool
}

func (h *bufferHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	h.file.mu.RLock()
	defer h.file.mu.RUnlock()

	if offset >= int64(len(h.file.data)) {
		return 0, io.EOF
	}
	return copy(p, h.file.data[offset:]), nil
}

func (h *bufferHandle) WriteAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	end := offset + int64(len(p))
	if end > MaxBufferSize {
		return 0, fmt.Errorf("vfs: write exceeds %d byte buffer ceiling", MaxBufferSize)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.file.mu.Lock()
	base := h.file.data
	if h.truncNext {
		base = nil
	}
	nextLen := len(base)
	if int(end) > nextLen {
		nextLen = int(end)
	}
	next := make([]byte, nextLen)
	copy(next, base)
	copy(next[offset:], p)
	validate := h.file.validate
	h.file.mu.Unlock()

	if validate != nil {
		if err := validate(ctx, next); err != nil {
			return 0, err
		}
	}

	h.file.mu.Lock()
	h.file.data = next
	h.file.vers++
	h.file.mtime = nowUnix()
	h.truncNext = false
	h.file.mu.Unlock()

	return len(p), nil
}

func (*bufferHandle) Close() error { return nil }

// OpenFunc constructs a custom per-open p9.Handle (used by /proc/clone and /proc/<id>/wait).
type OpenFunc func(ctx context.Context, mode uint8) (p9.Handle, error)

// OpenFile delegates each Open call to a custom OpenFunc factory.
type OpenFile struct {
	name    string
	qidPath uint64
	perm    uint32
	openFn  OpenFunc
}

// NewOpenFile constructs a synthetic file node backed by openFn.
func NewOpenFile(name string, perm uint32, openFn OpenFunc) *OpenFile {
	return &OpenFile{
		name:    name,
		qidPath: nextQidPath(),
		perm:    perm & 0o777,
		openFn:  openFn,
	}
}

// Name returns the entry name of f.
func (f *OpenFile) Name() string { return f.name }

func (f *OpenFile) qid() p9.Qid {
	return p9.Qid{Type: p9.QTFILE, Vers: 0, Path: f.qidPath}
}

// Stat returns synthetic file metadata with Length 0.
func (f *OpenFile) Stat(_ context.Context) (p9.Dir, error) {
	ts := nowUnix()
	return p9.Dir{
		Qid:    f.qid(),
		Mode:   f.perm,
		Atime:  ts,
		Mtime:  ts,
		Length: 0,
		Name:   f.name,
		UID:    DefaultOwner,
		GID:    DefaultOwner,
		MUID:   DefaultOwner,
	}, nil
}

// Walk fails with p9.ErrNotDir.
func (*OpenFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open validates open flags against perm and delegates handle creation to openFn.
func (f *OpenFile) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	if f.openFn == nil {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
	h, err := f.openFn(ctx, mode)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return h, f.qid(), 0, nil
}

// NewBytesHandle wraps an immutable byte slice as a read-only p9.Handle.
func NewBytesHandle(data []byte) p9.Handle {
	return &bytesHandle{data: data}
}

type bytesHandle struct {
	data []byte
}

func (h *bytesHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	if offset >= int64(len(h.data)) {
		return 0, io.EOF
	}
	return copy(p, h.data[offset:]), nil
}

func (*bytesHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (*bytesHandle) Close() error { return nil }
