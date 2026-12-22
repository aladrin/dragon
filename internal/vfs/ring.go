// Package vfs implements dragon's in-memory synthetic 9P2000 filesystems
// and circular non-blocking stream buffers for dragonfs(4).
package vfs

import (
	"context"
	"io"
	"strings"
	"sync"

	"github.com/aladrin/dragon/internal/p9"
)

// DefaultRingSize is the standard 256 KiB circular buffer size used for
// per-process stdout/stderr capture and node/fleet event streams.
const DefaultRingSize = 256 << 10

// StreamMode controls where a new reader's cursor begins when opening a StreamFile.
type StreamMode uint8

const (
	// StreamReplay starts each open handle at the oldest retained byte in the
	// circular buffer, replaying buffered history before tailing live output.
	StreamReplay StreamMode = iota
	// StreamLive starts each open handle at the current live tip of the buffer,
	// yielding only records written after Open completes.
	StreamLive
)

// Ring is a fixed-capacity circular byte buffer supporting non-blocking writes
// and concurrent blocking stream readers without helper goroutines.
type Ring struct {
	mu     sync.Mutex
	buf    []byte
	head   int64
	closed bool
	notify chan struct{}
	mtime  uint32
}

// NewRing allocates a circular buffer of capacity bytes (defaulting to 256 KiB if <= 0).
func NewRing(capacity int) *Ring {
	if capacity <= 0 {
		capacity = DefaultRingSize
	}
	return &Ring{
		buf:    make([]byte, capacity),
		notify: make(chan struct{}),
		mtime:  nowUnix(),
	}
}

// Cap returns the circular buffer capacity in bytes.
func (r *Ring) Cap() int {
	return len(r.buf)
}

// Head returns the monotonic total number of bytes written to r since creation.
func (r *Ring) Head() int64 {
	r.mu.Lock()
	h := r.head
	r.mu.Unlock()
	return h
}

// Oldest returns the lowest monotonic stream offset still retained in r.
func (r *Ring) Oldest() int64 {
	r.mu.Lock()
	o := r.oldestLocked()
	r.mu.Unlock()
	return o
}

// Buffered returns the number of unread historical bytes currently retained in r.
func (r *Ring) Buffered() int {
	r.mu.Lock()
	n := int(r.head - r.oldestLocked())
	r.mu.Unlock()
	return n
}

// Closed reports whether Close has been called on r.
func (r *Ring) Closed() bool {
	r.mu.Lock()
	c := r.closed
	r.mu.Unlock()
	return c
}

// Mtime returns the Unix timestamp (seconds) of the last write or close on r.
func (r *Ring) Mtime() uint32 {
	r.mu.Lock()
	ts := r.mtime
	r.mu.Unlock()
	return ts
}

func (r *Ring) oldestLocked() int64 {
	cap64 := int64(len(r.buf))
	if r.head <= cap64 {
		return 0
	}
	return r.head - cap64
}

// Write appends p into the circular buffer without blocking readers, overwriting
// the oldest retained bytes on wraparound and waking all waiting tail readers.
func (r *Ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return 0, io.ErrClosedPipe
	}
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}

	capBytes := len(r.buf)
	if len(p) > capBytes {
		skip := len(p) - capBytes
		r.head += int64(skip)
		p = p[skip:]
	}

	start := int(r.head % int64(capBytes))
	first := copy(r.buf[start:], p)
	if first < len(p) {
		copy(r.buf[:len(p)-first], p[first:])
	}
	r.head += int64(len(p))
	r.mtime = nowUnix()

	ch := r.notify
	r.notify = make(chan struct{})
	close(ch)
	return origLen, nil
}

// WriteLine appends s as an atomic LF-terminated line record.
func (r *Ring) WriteLine(s string) error {
	if strings.HasSuffix(s, "\n") {
		_, err := r.Write([]byte(s))
		return err
	}
	buf := make([]byte, len(s)+1)
	copy(buf, s)
	buf[len(s)] = '\n'
	_, err := r.Write(buf)
	return err
}

// Snapshot returns a non-blocking copy of all bytes currently retained in r.
func (r *Ring) Snapshot() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	oldest := r.oldestLocked()
	n := int(r.head - oldest)
	if n == 0 {
		return nil
	}
	out := make([]byte, n)
	_, _ = r.copyFromLocked(oldest, out)
	return out
}

// ReadFrom copies available bytes starting at cursor into dst without blocking.
// If cursor lags behind Oldest(), it advances to Oldest(). When zero bytes are
// available, ReadFrom returns the current wakeup channel and closed state.
func (r *Ring) ReadFrom(cursor int64, dst []byte) (n int, next int64, notify <-chan struct{}, closed bool) {
	r.mu.Lock()
	n, next = r.copyFromLocked(cursor, dst)
	notify = r.notify
	closed = r.closed
	r.mu.Unlock()
	return n, next, notify, closed
}

// Close marks the stream as finished and wakes all blocked readers so they
// drain any remaining bytes and observe io.EOF.
func (r *Ring) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.closed {
		r.closed = true
		r.mtime = nowUnix()
		ch := r.notify
		r.notify = make(chan struct{})
		close(ch)
	}
	return nil
}

func (r *Ring) copyFromLocked(cursor int64, dst []byte) (int, int64) {
	oldest := r.oldestLocked()
	if cursor < oldest {
		cursor = oldest
	}
	if cursor >= r.head {
		return 0, r.head
	}

	avail := int(r.head - cursor)
	toCopy := len(dst)
	if avail < toCopy {
		toCopy = avail
	}

	cap64 := int64(len(r.buf))
	start := int(cursor % cap64)
	first := copy(dst[:toCopy], r.buf[start:])
	if first < toCopy {
		copy(dst[first:toCopy], r.buf[:toCopy-first])
	}
	return toCopy, cursor + int64(toCopy)
}

// StreamFile exposes a Ring as a read-only 9P2000 synthetic stream file.
type StreamFile struct {
	name    string
	qidPath uint64
	perm    uint32
	ring    *Ring
	mode    StreamMode
}

// NewStreamFile constructs a read-only synthetic stream node backed by ring.
func NewStreamFile(name string, ring *Ring, mode StreamMode) *StreamFile {
	if ring == nil {
		ring = NewRing(DefaultRingSize)
	}
	return &StreamFile{
		name:    name,
		qidPath: nextQidPath(),
		perm:    0o444,
		ring:    ring,
		mode:    mode,
	}
}

// Name returns the directory entry name of f.
func (f *StreamFile) Name() string { return f.name }

// Ring returns the underlying circular buffer backing f.
func (f *StreamFile) Ring() *Ring { return f.ring }

func (f *StreamFile) qid() p9.Qid {
	return p9.Qid{Type: p9.QTFILE, Vers: 0, Path: f.qidPath}
}

// Stat returns synthetic stream metadata with Length 0 per Plan 9 stream convention.
func (f *StreamFile) Stat(_ context.Context) (p9.Dir, error) {
	ts := f.ring.Mtime()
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

// Walk always fails with p9.ErrNotDir on a stream file.
func (*StreamFile) Walk(_ context.Context, _ string) (p9.Node, error) {
	return nil, p9.ErrNotDir
}

// Open allocates an independent per-fid reader cursor positioned per f.mode.
func (f *StreamFile) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if err := checkOpenMode(mode, f.perm, false); err != nil {
		return nil, p9.Qid{}, 0, err
	}
	var start int64
	if f.mode == StreamLive {
		start = f.ring.Head()
	} else {
		start = f.ring.Oldest()
	}
	h := &streamHandle{
		ring:    f.ring,
		closeCh: make(chan struct{}),
		cursor:  start,
	}
	return h, f.qid(), 0, nil
}

type streamHandle struct {
	ring    *Ring
	closeCh chan struct{}
	once    sync.Once

	mu     sync.Mutex
	cursor int64
}

func (h *streamHandle) ReadAt(ctx context.Context, p []byte, _ int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		select {
		case <-h.closeCh:
			return 0, io.EOF
		default:
		}

		h.mu.Lock()
		h.ring.mu.Lock()
		n, next := h.ring.copyFromLocked(h.cursor, p)
		if n > 0 {
			h.cursor = next
			h.ring.mu.Unlock()
			h.mu.Unlock()
			return n, nil
		}
		h.cursor = next
		closed := h.ring.closed
		waitCh := h.ring.notify
		h.ring.mu.Unlock()
		h.mu.Unlock()

		if closed {
			return 0, io.EOF
		}

		select {
		case <-waitCh:
		case <-h.closeCh:
			return 0, io.EOF
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (*streamHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (h *streamHandle) Close() error {
	h.once.Do(func() {
		close(h.closeCh)
	})
	return nil
}
