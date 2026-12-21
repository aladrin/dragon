package p9

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Common synthetic filesystem errors translated into 9P2000 Rerror responses.
var (
	ErrNotFound    = errors.New("file does not exist")
	ErrPerm        = errors.New("permission denied")
	ErrNotDir      = errors.New("not a directory")
	ErrIsDir       = errors.New("is a directory")
	ErrBadOffset   = errors.New("bad directory read offset")
	ErrNotOpen     = errors.New("fid not open for I/O")
	ErrAlreadyOpen = errors.New("fid already open")
	ErrUnknownFid  = errors.New("unknown fid")
	ErrDupFid      = errors.New("duplicate fid")
	ErrDupTag      = errors.New("duplicate tag")
)

// FS is the root 9P2000 filesystem attachment interface.
type FS interface {
	Attach(ctx context.Context, uname, aname string) (Node, error)
}

// AuthFS may be implemented by an FS that supports in-band Tauth handshakes.
// By default dragon authenticates at the mTLS transport layer and rejects Tauth.
type AuthFS interface {
	FS
	Auth(ctx context.Context, uname, aname string) (Node, Qid, error)
}

// Node represents a walked filesystem entry (file or directory) prior to Open.
type Node interface {
	Stat(ctx context.Context) (Dir, error)
	Walk(ctx context.Context, name string) (Node, error)
	Open(ctx context.Context, mode uint8) (Handle, Qid, uint32, error)
}

// Creator is an optional Node extension supporting Tcreate inside directories.
type Creator interface {
	Create(ctx context.Context, name string, perm uint32, mode uint8) (Node, Handle, Qid, uint32, error)
}

// Remover is an optional Node extension supporting Tremove.
type Remover interface {
	Remove(ctx context.Context) error
}

// Wstater is an optional Node extension supporting Twstat metadata updates.
type Wstater interface {
	Wstat(ctx context.Context, stat Dir) error
}

// Handle represents an open per-fid I/O descriptor returned by Node.Open or Creator.Create.
type Handle interface {
	ReadAt(ctx context.Context, p []byte, offset int64) (int, error)
	WriteAt(ctx context.Context, p []byte, offset int64) (int, error)
	Close() error
}

// NewDirHandle packs a snapshot of directory entries into integral 9P2000 stat(5)
// frames across sequential Tread calls, supporting rewind on offset == 0.
func NewDirHandle(entries []Dir) (Handle, error) {
	chunks := make([][]byte, 0, len(entries))
	for _, d := range entries {
		raw, err := d.MarshalBinary()
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, raw)
	}
	return &dirHandle{chunks: chunks}, nil
}

type dirHandle struct {
	mu     sync.Mutex
	chunks [][]byte
	idx    int
	off    int64
}

func (h *dirHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if offset == 0 {
		h.idx = 0
		h.off = 0
	} else if offset != h.off {
		return 0, ErrBadOffset
	}

	written := 0
	for h.idx < len(h.chunks) {
		entry := h.chunks[h.idx]
		if len(entry) > len(p)-written {
			if written == 0 {
				return 0, fmt.Errorf("directory entry (%d bytes) exceeds read count (%d bytes)", len(entry), len(p))
			}
			break
		}
		copy(p[written:], entry)
		written += len(entry)
		h.idx++
	}
	h.off += int64(written)
	if written == 0 {
		return 0, io.EOF
	}
	return written, nil
}

func (*dirHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, ErrIsDir
}

func (*dirHandle) Close() error { return nil }

// ServerConfig controls 9P2000 connection negotiation limits.
type ServerConfig struct {
	MaxMSize uint32
}

// Server exports an FS over raw 9P2000 byte streams.
type Server struct {
	fs       FS
	maxMSize uint32
}

// NewServer constructs a 9P2000 server for fs with a default 1 MiB msize ceiling.
func NewServer(fs FS, cfg ServerConfig) *Server {
	maxMS := cfg.MaxMSize
	if maxMS == 0 {
		maxMS = DefaultMSize
	}
	if maxMS < MinMSize {
		maxMS = MinMSize
	}
	if maxMS > MaxMSize {
		maxMS = MaxMSize
	}
	return &Server{
		fs:       fs,
		maxMSize: maxMS,
	}
}

type srvFid struct {
	mu     sync.RWMutex
	node   Node
	opened bool
	mode   uint8
	handle Handle
}

func (f *srvFid) closeHandle() error {
	f.mu.Lock()
	h := f.handle
	f.handle = nil
	f.opened = false
	f.mu.Unlock()
	if h != nil {
		return h.Close()
	}
	return nil
}

type inflightReq struct {
	cancel  context.CancelFunc
	done    chan struct{}
	flushed bool
}

type srvConn struct {
	srv     *Server
	rwc     io.ReadWriteCloser
	baseCtx context.Context
	cancel  context.CancelFunc

	writeMu sync.Mutex

	mu       sync.Mutex
	msize    uint32
	version  bool
	fids     map[uint32]*srvFid
	inflight map[uint16]*inflightReq

	wg sync.WaitGroup
}

// ServeConn serves 9P2000 requests from rwc until EOF, ctx cancellation, or transport error.
func (s *Server) ServeConn(ctx context.Context, rwc io.ReadWriteCloser) error {
	baseCtx, cancel := context.WithCancel(ctx)
	c := &srvConn{
		srv:      s,
		rwc:      rwc,
		baseCtx:  baseCtx,
		cancel:   cancel,
		msize:    s.maxMSize,
		fids:     make(map[uint32]*srvFid),
		inflight: make(map[uint16]*inflightReq),
	}

	stopWatcher := make(chan struct{})
	go func() {
		select {
		case <-baseCtx.Done():
			_ = rwc.Close()
		case <-stopWatcher:
		}
	}()

	var readErr error
	for {
		c.mu.Lock()
		ms := c.msize
		c.mu.Unlock()

		tag, msg, err := ReadFrame(rwc, ms)
		if err != nil {
			readErr = err
			break
		}

		if tv, ok := msg.(*Tversion); ok {
			if err := c.handleVersion(tag, tv); err != nil {
				readErr = err
				break
			}
			continue
		}

		reqCtx, reqCancel := context.WithCancel(baseCtx)
		slot := &inflightReq{
			cancel: reqCancel,
			done:   make(chan struct{}),
		}

		c.mu.Lock()
		if !c.version {
			c.mu.Unlock()
			reqCancel()
			_ = c.writeRaw(tag, &Rerror{Ename: "Tversion required before session requests"})
			continue
		}
		if _, dup := c.inflight[tag]; dup {
			c.mu.Unlock()
			reqCancel()
			_ = c.writeRaw(tag, &Rerror{Ename: ErrDupTag.Error()})
			continue
		}
		c.inflight[tag] = slot
		c.wg.Add(1)
		c.mu.Unlock()

		if tf, ok := msg.(*Tflush); ok {
			go c.runFlush(tag, reqCtx, slot, tf.Oldtag)
		} else {
			go c.runRequest(tag, reqCtx, slot, msg)
		}
	}

	cancel()
	close(stopWatcher)
	c.wg.Wait()
	c.clunkAll()
	_ = rwc.Close()

	if errors.Is(readErr, io.EOF) {
		return nil
	}
	return readErr
}

func (c *srvConn) handleVersion(tag uint16, tv *Tversion) error {
	// Per version(5), Tversion aborts all outstanding I/O and clunks all fids.
	c.mu.Lock()
	for _, r := range c.inflight {
		r.flushed = true
		r.cancel()
	}
	c.mu.Unlock()

	c.wg.Wait()
	c.clunkAll()

	negMSize := tv.MSize
	if negMSize > c.srv.maxMSize {
		negMSize = c.srv.maxMSize
	}
	ver := Version9P2000
	if negMSize < MinMSize || len(tv.Version) < len(Version9P2000) || tv.Version[:len(Version9P2000)] != Version9P2000 {
		ver = VersionUnknown
	}

	c.mu.Lock()
	if ver == Version9P2000 {
		c.msize = negMSize
		c.version = true
	} else {
		c.version = false
	}
	c.mu.Unlock()

	return c.writeRaw(tag, &Rversion{MSize: negMSize, Version: ver})
}

func (c *srvConn) runFlush(tag uint16, ctx context.Context, self *inflightReq, oldtag uint16) {
	defer c.wg.Done()
	defer self.cancel()

	if oldtag != tag {
		c.mu.Lock()
		target := c.inflight[oldtag]
		if target != nil {
			target.flushed = true
			target.cancel()
		}
		c.mu.Unlock()

		if target != nil {
			select {
			case <-target.done:
			case <-ctx.Done():
			case <-c.baseCtx.Done():
			}
		}
	}

	c.finishRequest(tag, self, &Rflush{})
}

func (c *srvConn) runRequest(tag uint16, ctx context.Context, self *inflightReq, msg Message) {
	defer c.wg.Done()
	defer self.cancel()

	resp, err := c.dispatch(ctx, msg)
	if err != nil {
		resp = &Rerror{Ename: err.Error()}
	}
	c.finishRequest(tag, self, resp)
}

func (c *srvConn) finishRequest(tag uint16, self *inflightReq, resp Message) {
	c.mu.Lock()
	flushed := self.flushed
	ms := c.msize
	c.mu.Unlock()

	if !flushed && resp != nil {
		c.writeMu.Lock()
		// Re-check flushed under writeMu so a late flush never crosses an Rflush frame.
		c.mu.Lock()
		stillValid := !self.flushed
		c.mu.Unlock()
		if stillValid {
			_ = WriteFrame(c.rwc, ms, tag, resp)
		}
		c.writeMu.Unlock()
	}

	c.mu.Lock()
	delete(c.inflight, tag)
	close(self.done)
	c.mu.Unlock()
}

func (c *srvConn) writeRaw(tag uint16, msg Message) error {
	c.mu.Lock()
	ms := c.msize
	c.mu.Unlock()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteFrame(c.rwc, ms, tag, msg)
}

func (c *srvConn) clunkAll() {
	c.mu.Lock()
	fids := c.fids
	c.fids = make(map[uint32]*srvFid)
	c.mu.Unlock()

	for _, f := range fids {
		_ = f.closeHandle()
	}
}

func (c *srvConn) getFid(id uint32) (*srvFid, error) {
	c.mu.Lock()
	f, ok := c.fids[id]
	c.mu.Unlock()
	if !ok {
		return nil, ErrUnknownFid
	}
	return f, nil
}

func (c *srvConn) putFid(id uint32, f *srvFid) error {
	if id == NoFid {
		return ErrUnknownFid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.fids[id]; exists {
		return ErrDupFid
	}
	c.fids[id] = f
	return nil
}

func (c *srvConn) popFid(id uint32) (*srvFid, error) {
	c.mu.Lock()
	f, ok := c.fids[id]
	if ok {
		delete(c.fids, id)
	}
	c.mu.Unlock()
	if !ok {
		return nil, ErrUnknownFid
	}
	return f, nil
}

func (c *srvConn) maxPayload() uint32 {
	c.mu.Lock()
	ms := c.msize
	c.mu.Unlock()
	if ms <= IOHdrSize {
		return 1
	}
	return ms - IOHdrSize
}

func (c *srvConn) dispatch(ctx context.Context, msg Message) (Message, error) {
	switch m := msg.(type) {
	case *Tauth:
		afs, ok := c.srv.fs.(AuthFS)
		if !ok {
			return nil, errors.New("authentication not required over mTLS")
		}
		if m.Afid == NoFid {
			return nil, ErrUnknownFid
		}
		node, qid, err := afs.Auth(ctx, m.Uname, m.Aname)
		if err != nil {
			return nil, err
		}
		if err := c.putFid(m.Afid, &srvFid{node: node}); err != nil {
			return nil, err
		}
		return &Rauth{Aqid: qid}, nil

	case *Tattach:
		if m.Afid != NoFid {
			if _, err := c.getFid(m.Afid); err != nil {
				return nil, err
			}
		}
		root, err := c.srv.fs.Attach(ctx, m.Uname, m.Aname)
		if err != nil {
			return nil, err
		}
		st, err := root.Stat(ctx)
		if err != nil {
			return nil, err
		}
		if err := c.putFid(m.Fid, &srvFid{node: root}); err != nil {
			return nil, err
		}
		return &Rattach{Qid: st.Qid}, nil

	case *Twalk:
		base, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		base.mu.RLock()
		opened := base.opened
		cur := base.node
		base.mu.RUnlock()
		if opened {
			return nil, ErrAlreadyOpen
		}
		if m.Newfid != m.Fid {
			c.mu.Lock()
			_, dup := c.fids[m.Newfid]
			c.mu.Unlock()
			if dup {
				return nil, ErrDupFid
			}
		}
		if len(m.Wnames) == 0 {
			if m.Newfid != m.Fid {
				if err := c.putFid(m.Newfid, &srvFid{node: cur}); err != nil {
					return nil, err
				}
			}
			return &Rwalk{}, nil
		}

		wqids := make([]Qid, 0, len(m.Wnames))
		for i, name := range m.Wnames {
			next, werr := cur.Walk(ctx, name)
			if werr != nil {
				if i == 0 {
					return nil, werr
				}
				// Partial walk per walk(5): return traversed qids without allocating newfid.
				return &Rwalk{Wqids: wqids}, nil
			}
			st, serr := next.Stat(ctx)
			if serr != nil {
				if i == 0 {
					return nil, serr
				}
				return &Rwalk{Wqids: wqids}, nil
			}
			wqids = append(wqids, st.Qid)
			cur = next
		}

		if m.Newfid == m.Fid {
			base.mu.Lock()
			if base.opened {
				base.mu.Unlock()
				return nil, ErrAlreadyOpen
			}
			base.node = cur
			base.mu.Unlock()
		} else {
			if err := c.putFid(m.Newfid, &srvFid{node: cur}); err != nil {
				return nil, err
			}
		}
		return &Rwalk{Wqids: wqids}, nil

	case *Topen:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.opened {
			return nil, ErrAlreadyOpen
		}
		h, qid, iounit, err := f.node.Open(ctx, m.Mode)
		if err != nil {
			return nil, err
		}
		if iounit == 0 || iounit > c.maxPayload() {
			iounit = c.maxPayload()
		}
		f.handle = h
		f.mode = m.Mode
		f.opened = true
		return &Ropen{Qid: qid, IOUnit: iounit}, nil

	case *Tcreate:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.opened {
			return nil, ErrAlreadyOpen
		}
		cr, ok := f.node.(Creator)
		if !ok {
			return nil, ErrPerm
		}
		child, h, qid, iounit, err := cr.Create(ctx, m.Name, m.Perm, m.Mode)
		if err != nil {
			return nil, err
		}
		if iounit == 0 || iounit > c.maxPayload() {
			iounit = c.maxPayload()
		}
		f.node = child
		f.handle = h
		f.mode = m.Mode
		f.opened = true
		return &Rcreate{Qid: qid, IOUnit: iounit}, nil

	case *Tread:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.RLock()
		opened := f.opened
		mode := f.mode & 3
		h := f.handle
		f.mu.RUnlock()
		if !opened || h == nil || mode == OWRITE {
			return nil, ErrNotOpen
		}
		cnt := m.Count
		if maxP := c.maxPayload(); cnt > maxP {
			cnt = maxP
		}
		if cnt == 0 {
			return &Rread{}, nil
		}
		buf := make([]byte, int(cnt))
		n, err := h.ReadAt(ctx, buf, int64(m.Offset))
		if n > 0 {
			return &Rread{Data: buf[:n]}, nil
		}
		if errors.Is(err, io.EOF) || err == nil {
			return &Rread{}, nil
		}
		return nil, err

	case *Twrite:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.RLock()
		opened := f.opened
		mode := f.mode & 3
		h := f.handle
		f.mu.RUnlock()
		if !opened || h == nil || (mode != OWRITE && mode != ORDWR) {
			return nil, ErrNotOpen
		}
		n, err := h.WriteAt(ctx, m.Data, int64(m.Offset))
		if err != nil {
			return nil, err
		}
		return &Rwrite{Count: uint32(n)}, nil

	case *Tclunk:
		f, err := c.popFid(m.Fid)
		if err != nil {
			return nil, err
		}
		_ = f.closeHandle()
		return &Rclunk{}, nil

	case *Tremove:
		// Per remove(5), Tremove always clunks the fid even if removal fails.
		f, err := c.popFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.RLock()
		node := f.node
		f.mu.RUnlock()
		_ = f.closeHandle()
		rm, ok := node.(Remover)
		if !ok {
			return nil, ErrPerm
		}
		if err := rm.Remove(ctx); err != nil {
			return nil, err
		}
		return &Rremove{}, nil

	case *Tstat:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.RLock()
		node := f.node
		f.mu.RUnlock()
		st, err := node.Stat(ctx)
		if err != nil {
			return nil, err
		}
		return &Rstat{Stat: st}, nil

	case *Twstat:
		f, err := c.getFid(m.Fid)
		if err != nil {
			return nil, err
		}
		f.mu.RLock()
		node := f.node
		f.mu.RUnlock()
		ws, ok := node.(Wstater)
		if !ok {
			return nil, ErrPerm
		}
		if err := ws.Wstat(ctx, m.Stat); err != nil {
			return nil, err
		}
		return &Rwstat{}, nil

	default:
		return nil, fmt.Errorf("unsupported 9P2000 request %T", msg)
	}
}
