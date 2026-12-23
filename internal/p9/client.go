package p9

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Reserve upper tag capacity so Tflush calls still have free tags under heavy concurrency.
	maxNormalTags = 32768

	// DefaultFlushTimeout bounds how long Do waits for Rflush after ctx cancellation
	// before declaring the underlying transport unresponsive and closing the session.
	DefaultFlushTimeout = 2 * time.Second
)

// ClientConfig configures a 9P2000 client session.
type ClientConfig struct {
	MSize          uint32
	Uname          string
	Aname          string
	PipelineWindow int
	FlushTimeout   time.Duration
}

type pendingCall struct {
	ch chan Message
}

// Client multiplexes concurrent 9P2000 requests over a single connection.
type Client struct {
	rwc            io.ReadWriteCloser
	msize          uint32
	pipelineWindow int
	flushTimeout   time.Duration

	writeMu sync.Mutex

	tagMu    sync.Mutex
	tagCond  *sync.Cond
	tagsUsed map[uint16]struct{}
	nextTag  uint16

	fidSeq atomic.Uint32

	mu      sync.Mutex
	pending map[uint16]*pendingCall
	closed  bool
	err     error
	done    chan struct{}

	root *ClientFid
}

// NewClient negotiates Tversion + Tattach over rwc and starts the demux loop.
func NewClient(ctx context.Context, rwc io.ReadWriteCloser, cfg ClientConfig) (*Client, error) {
	if err := ctx.Err(); err != nil {
		_ = rwc.Close()
		return nil, err
	}

	reqMSize := cfg.MSize
	if reqMSize == 0 {
		reqMSize = DefaultMSize
	}
	if reqMSize < MinMSize {
		reqMSize = MinMSize
	}
	if reqMSize > MaxMSize {
		reqMSize = MaxMSize
	}
	win := cfg.PipelineWindow
	if win <= 0 {
		win = DefaultPipelineWindow
	}
	flushTO := cfg.FlushTimeout
	if flushTO <= 0 {
		flushTO = DefaultFlushTimeout
	}
	uname := cfg.Uname
	if uname == "" {
		uname = "dragon"
	}

	c := &Client{
		rwc:            rwc,
		msize:          reqMSize,
		pipelineWindow: win,
		flushTimeout:   flushTO,
		tagsUsed:       make(map[uint16]struct{}),
		pending:        make(map[uint16]*pendingCall),
		done:           make(chan struct{}),
	}
	c.tagCond = sync.NewCond(&c.tagMu)

	// Abort blocked Tversion/Rversion I/O if ctx is canceled during the handshake,
	// while ensuring post-return cancellation of a dialCtx cannot close rwc.
	var hsMu sync.Mutex
	hsDone := false
	hsAborted := false
	stopAbort := context.AfterFunc(ctx, func() {
		hsMu.Lock()
		if !hsDone {
			hsAborted = true
			_ = rwc.Close()
		}
		hsMu.Unlock()
	})
	finishHandshake := func() bool {
		stopAbort()
		hsMu.Lock()
		hsDone = true
		aborted := hsAborted
		hsMu.Unlock()
		return aborted
	}

	err := WriteFrame(rwc, reqMSize, NoTag, &Tversion{
		MSize:   reqMSize,
		Version: Version9P2000,
	})
	if err != nil {
		aborted := finishHandshake()
		_ = rwc.Close()
		if aborted || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, context.Canceled
		}
		return nil, err
	}

	rtag, rmsg, err := ReadFrame(rwc, reqMSize)
	aborted := finishHandshake()
	if err != nil {
		_ = rwc.Close()
		if aborted || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, context.Canceled
		}
		return nil, err
	}
	if aborted {
		_ = rwc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, context.Canceled
	}
	if rtag != NoTag {
		_ = rwc.Close()
		return nil, fmt.Errorf("p9: unexpected Tversion reply tag %d", rtag)
	}
	if rerr, ok := rmsg.(*Rerror); ok {
		_ = rwc.Close()
		return nil, &ServerError{Ename: rerr.Ename}
	}
	rv, ok := rmsg.(*Rversion)
	if !ok {
		_ = rwc.Close()
		return nil, fmt.Errorf("p9: unexpected Tversion reply %T", rmsg)
	}
	if rv.Version != Version9P2000 {
		_ = rwc.Close()
		return nil, fmt.Errorf("p9: version negotiation failed (server returned %q)", rv.Version)
	}
	if rv.MSize < MinMSize || rv.MSize > reqMSize {
		_ = rwc.Close()
		return nil, fmt.Errorf("p9: invalid negotiated msize %d (requested %d)", rv.MSize, reqMSize)
	}
	c.msize = rv.MSize

	go c.readLoop()

	rootID := c.allocFid()
	resp, err := c.Do(ctx, &Tattach{
		Fid:   rootID,
		Afid:  NoFid,
		Uname: uname,
		Aname: cfg.Aname,
	})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ra, ok := resp.(*Rattach)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("p9: unexpected Tattach reply %T", resp)
	}
	c.root = &ClientFid{
		client: c,
		fid:    rootID,
		qid:    ra.Qid,
	}
	return c, nil
}

// MSize returns the negotiated 9P2000 maximum frame size in bytes.
func (c *Client) MSize() uint32 { return c.msize }

// MaxPayload returns the maximum single-frame read/write data payload (msize - IOHdrSize).
func (c *Client) MaxPayload() uint32 {
	if c.msize <= IOHdrSize {
		return 1
	}
	return c.msize - IOHdrSize
}

// Root returns the attached root directory fid. Callers should Walk from Root
// rather than clunking it directly; Client.Close tears down the session.
func (c *Client) Root() *ClientFid { return c.root }

// Close terminates the client session and closes the underlying transport.
func (c *Client) Close() error {
	return c.shutdown(errors.New("p9: client closed"))
}

func (c *Client) isClosed() bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	return closed
}

func (c *Client) connErr() error {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err == nil {
		return io.EOF
	}
	return err
}

func (c *Client) shutdown(cause error) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.err == nil {
		c.err = cause
	}
	pending := c.pending
	c.pending = make(map[uint16]*pendingCall)
	close(c.done)
	c.mu.Unlock()

	for _, call := range pending {
		close(call.ch)
	}

	c.tagMu.Lock()
	c.tagCond.Broadcast()
	c.tagMu.Unlock()

	return c.rwc.Close()
}

func (c *Client) readLoop() {
	for {
		tag, msg, err := ReadFrame(c.rwc, c.msize)
		if err != nil {
			_ = c.shutdown(err)
			return
		}
		c.mu.Lock()
		call, ok := c.pending[tag]
		if ok {
			delete(c.pending, tag)
		}
		c.mu.Unlock()
		if ok {
			call.ch <- msg
		}
	}
}

func (c *Client) allocFid() uint32 {
	for {
		id := c.fidSeq.Add(1)
		if id != NoFid {
			return id
		}
	}
}

func (c *Client) acquireTag(forFlush bool) (uint16, error) {
	limit := maxNormalTags
	if forFlush {
		limit = int(NoTag)
	}

	c.tagMu.Lock()
	defer c.tagMu.Unlock()

	for {
		if c.isClosed() {
			return 0, c.connErr()
		}
		if len(c.tagsUsed) < limit {
			for i := 0; i < int(NoTag); i++ {
				cand := c.nextTag
				c.nextTag++
				if c.nextTag == NoTag {
					c.nextTag = 0
				}
				if _, busy := c.tagsUsed[cand]; !busy {
					c.tagsUsed[cand] = struct{}{}
					return cand, nil
				}
			}
		}
		c.tagCond.Wait()
	}
}

func (c *Client) releaseTag(tag uint16) {
	c.tagMu.Lock()
	delete(c.tagsUsed, tag)
	c.tagCond.Signal()
	c.tagMu.Unlock()
}

func (c *Client) removePending(tag uint16) {
	c.mu.Lock()
	delete(c.pending, tag)
	c.mu.Unlock()
}

// Do executes a single 9P2000 request/response transaction. If ctx is canceled
// while the request is in flight, Do automatically issues Tflush(oldtag) and
// waits up to FlushTimeout for Rflush before either releasing the tag or closing
// an unresponsive session.
func (c *Client) Do(ctx context.Context, req Message) (Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tag, err := c.acquireTag(false)
	if err != nil {
		return nil, err
	}

	call := &pendingCall{ch: make(chan Message, 1)}
	c.mu.Lock()
	if c.closed {
		err := c.err
		c.mu.Unlock()
		c.releaseTag(tag)
		return nil, err
	}
	c.pending[tag] = call
	c.mu.Unlock()

	c.writeMu.Lock()
	werr := WriteFrame(c.rwc, c.msize, tag, req)
	c.writeMu.Unlock()
	if werr != nil {
		c.removePending(tag)
		c.releaseTag(tag)
		_ = c.shutdown(werr)
		return nil, werr
	}

	select {
	case resp, ok := <-call.ch:
		if !ok {
			return nil, c.connErr()
		}
		c.releaseTag(tag)
		if rerr, isErr := resp.(*Rerror); isErr {
			return nil, &ServerError{Ename: rerr.Ename}
		}
		return resp, nil

	case <-c.done:
		c.removePending(tag)
		return nil, c.connErr()

	case <-ctx.Done():
		flushed := c.flushOldTag(tag)
		c.removePending(tag)
		if flushed {
			c.releaseTag(tag)
		}
		return nil, ctx.Err()
	}
}

func (c *Client) flushOldTag(oldtag uint16) bool {
	ftag, err := c.acquireTag(true)
	if err != nil {
		return false
	}
	fcall := &pendingCall{ch: make(chan Message, 1)}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.releaseTag(ftag)
		return false
	}
	c.pending[ftag] = fcall
	c.mu.Unlock()

	c.writeMu.Lock()
	werr := WriteFrame(c.rwc, c.msize, ftag, &Tflush{Oldtag: oldtag})
	c.writeMu.Unlock()
	if werr != nil {
		c.removePending(ftag)
		c.releaseTag(ftag)
		_ = c.shutdown(werr)
		return false
	}

	timer := time.NewTimer(c.flushTimeout)
	defer timer.Stop()

	select {
	case _, ok := <-fcall.ch:
		if ok {
			c.releaseTag(ftag)
			return true
		}
		return false
	case <-c.done:
		c.removePending(ftag)
		return false
	case <-timer.C:
		c.removePending(ftag)
		_ = c.shutdown(fmt.Errorf("p9: Tflush(%d) timed out after %s", oldtag, c.flushTimeout))
		return false
	}
}

func (c *Client) clunkBestEffort(f *ClientFid) {
	if f == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.flushTimeout)
	defer cancel()
	_ = f.Clunk(ctx)
}

// SplitPath normalizes a slash-delimited 9P path into clean walk elements.
func SplitPath(p string) ([]string, error) {
	if strings.IndexByte(p, 0) >= 0 {
		return nil, errors.New("p9: NUL byte in path")
	}
	var elems []string
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(elems) > 0 {
				elems = elems[:len(elems)-1]
			}
		default:
			elems = append(elems, part)
		}
	}
	return elems, nil
}

// WalkPath walks a slash-separated path from Root and returns the resulting ClientFid.
func (c *Client) WalkPath(ctx context.Context, path string) (*ClientFid, error) {
	elems, err := SplitPath(path)
	if err != nil {
		return nil, err
	}
	return c.root.Walk(ctx, elems...)
}

// StatPath queries Dir metadata for path.
func (c *Client) StatPath(ctx context.Context, path string) (Dir, error) {
	f, err := c.WalkPath(ctx, path)
	if err != nil {
		return Dir{}, err
	}
	defer c.clunkBestEffort(f)
	return f.Stat(ctx)
}

// ReadDir opens directory path and decodes all child Dir entries.
func (c *Client) ReadDir(ctx context.Context, path string) ([]Dir, error) {
	f, err := c.WalkPath(ctx, path)
	if err != nil {
		return nil, err
	}
	defer c.clunkBestEffort(f)

	if err := f.Open(ctx, OREAD); err != nil {
		return nil, err
	}
	var dirs []Dir
	var offset int64
	for {
		chunk, err := f.ReadChunk(ctx, offset, f.IOUnit())
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			return dirs, nil
		}
		part, err := DecodeDirs(chunk)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, part...)
		offset += int64(len(chunk))
	}
}

// CopyFile streams path into dst, engaging multi-tag pipelined Tread requests
// when Stat reports a static file larger than a single 9P payload frame.
func (c *Client) CopyFile(ctx context.Context, path string, dst io.Writer) (int64, error) {
	f, err := c.WalkPath(ctx, path)
	if err != nil {
		return 0, err
	}
	defer c.clunkBestEffort(f)

	st, err := f.Stat(ctx)
	if err != nil {
		return 0, err
	}
	if st.Qid.Type&QTDIR != 0 {
		return 0, &ServerError{Ename: ErrIsDir.Error()}
	}
	if err := f.Open(ctx, OREAD); err != nil {
		return 0, err
	}

	if st.Length > uint64(f.IOUnit()) && st.Length <= math.MaxInt64 {
		return f.ReadPipeline(ctx, 0, int64(st.Length), c.pipelineWindow, dst)
	}

	var written int64
	for {
		chunk, err := f.ReadChunk(ctx, written, f.IOUnit())
		if err != nil {
			return written, err
		}
		if len(chunk) == 0 {
			return written, nil
		}
		n, werr := dst.Write(chunk)
		written += int64(n)
		if werr != nil {
			return written, werr
		}
	}
}

// ReadFile reads the complete contents of path into memory.
func (c *Client) ReadFile(ctx context.Context, path string) ([]byte, error) {
	var out bytes.Buffer
	if _, err := c.CopyFile(ctx, path, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// WriteFile opens path for writing and writes data synchronously at offset 0.
func (c *Client) WriteFile(ctx context.Context, path string, data []byte, trunc bool) error {
	f, err := c.WalkPath(ctx, path)
	if err != nil {
		return err
	}
	defer c.clunkBestEffort(f)

	mode := OWRITE
	if trunc {
		mode |= OTRUNC
	}
	if err := f.Open(ctx, mode); err != nil {
		return err
	}
	_, err = f.WriteAt(ctx, data, 0)
	return err
}
