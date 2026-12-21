package p9

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// ClientFid represents an allocated remote fid on a Client connection.
type ClientFid struct {
	client *Client
	fid    uint32
	qid    Qid
	iounit uint32
	clunk  atomic.Bool
}

type pipeResult struct {
	data []byte
	err  error
}

type pipeTask struct {
	off   int64
	size  int
	resCh chan pipeResult
}

// Qid returns the most recent Qid observed for this fid.
func (f *ClientFid) Qid() Qid { return f.qid }

// IOUnit returns the negotiated I/O unit after Open/Create (or MaxPayload).
func (f *ClientFid) IOUnit() uint32 {
	if f.iounit > 0 && f.iounit <= f.client.MaxPayload() {
		return f.iounit
	}
	return f.client.MaxPayload()
}

// Walk traverses names from f onto a newly allocated ClientFid, automatically
// splitting walks exceeding 16 elements across sequential Twalk messages.
func (f *ClientFid) Walk(ctx context.Context, names ...string) (*ClientFid, error) {
	newID := f.client.allocFid()
	if len(names) == 0 {
		resp, err := f.client.Do(ctx, &Twalk{Fid: f.fid, Newfid: newID})
		if err != nil {
			return nil, err
		}
		if _, ok := resp.(*Rwalk); !ok {
			return nil, fmt.Errorf("p9: unexpected Twalk reply %T", resp)
		}
		return &ClientFid{client: f.client, fid: newID, qid: f.qid}, nil
	}

	curSrc := f.fid
	allocated := false
	var lastQid Qid

	for off := 0; off < len(names); off += MaxWelem {
		end := off + MaxWelem
		if end > len(names) {
			end = len(names)
		}
		chunk := names[off:end]
		resp, err := f.client.Do(ctx, &Twalk{
			Fid:    curSrc,
			Newfid: newID,
			Wnames: chunk,
		})
		if err != nil {
			if allocated {
				_ = (&ClientFid{client: f.client, fid: newID}).Clunk(context.Background())
			}
			return nil, err
		}
		rw, ok := resp.(*Rwalk)
		if !ok {
			if allocated {
				_ = (&ClientFid{client: f.client, fid: newID}).Clunk(context.Background())
			}
			return nil, fmt.Errorf("p9: unexpected Twalk reply %T", resp)
		}
		if len(rw.Wqids) != len(chunk) {
			if allocated {
				_ = (&ClientFid{client: f.client, fid: newID}).Clunk(context.Background())
			}
			return nil, &ServerError{Ename: ErrNotFound.Error()}
		}
		lastQid = rw.Wqids[len(rw.Wqids)-1]
		allocated = true
		curSrc = newID
	}

	return &ClientFid{client: f.client, fid: newID, qid: lastQid}, nil
}

// Open prepares f for I/O with the specified 9P2000 mode (OREAD, OWRITE, ORDWR, OTRUNC).
func (f *ClientFid) Open(ctx context.Context, mode uint8) error {
	resp, err := f.client.Do(ctx, &Topen{Fid: f.fid, Mode: mode})
	if err != nil {
		return err
	}
	ro, ok := resp.(*Ropen)
	if !ok {
		return fmt.Errorf("p9: unexpected Topen reply %T", resp)
	}
	f.qid = ro.Qid
	f.iounit = ro.IOUnit
	return nil
}

// Create creates name inside directory f and transitions f to the open newly created child.
func (f *ClientFid) Create(ctx context.Context, name string, perm uint32, mode uint8) error {
	resp, err := f.client.Do(ctx, &Tcreate{
		Fid:  f.fid,
		Name: name,
		Perm: perm,
		Mode: mode,
	})
	if err != nil {
		return err
	}
	rc, ok := resp.(*Rcreate)
	if !ok {
		return fmt.Errorf("p9: unexpected Tcreate reply %T", resp)
	}
	f.qid = rc.Qid
	f.iounit = rc.IOUnit
	return nil
}

// Stat queries f's 9P2000 Dir metadata.
func (f *ClientFid) Stat(ctx context.Context) (Dir, error) {
	resp, err := f.client.Do(ctx, &Tstat{Fid: f.fid})
	if err != nil {
		return Dir{}, err
	}
	rs, ok := resp.(*Rstat)
	if !ok {
		return Dir{}, fmt.Errorf("p9: unexpected Tstat reply %T", resp)
	}
	f.qid = rs.Stat.Qid
	return rs.Stat, nil
}

// Wstat updates f's Dir metadata via Twstat.
func (f *ClientFid) Wstat(ctx context.Context, st Dir) error {
	resp, err := f.client.Do(ctx, &Twstat{Fid: f.fid, Stat: st})
	if err != nil {
		return err
	}
	if _, ok := resp.(*Rwstat); !ok {
		return fmt.Errorf("p9: unexpected Twstat reply %T", resp)
	}
	return nil
}

// ReadChunk issues a single Tread at offset up to count bytes (clamped to IOUnit).
func (f *ClientFid) ReadChunk(ctx context.Context, offset int64, count uint32) ([]byte, error) {
	if offset < 0 {
		return nil, fmt.Errorf("p9: negative read offset %d", offset)
	}
	if maxIO := f.IOUnit(); count > maxIO {
		count = maxIO
	}
	resp, err := f.client.Do(ctx, &Tread{
		Fid:    f.fid,
		Offset: uint64(offset),
		Count:  count,
	})
	if err != nil {
		return nil, err
	}
	rr, ok := resp.(*Rread)
	if !ok {
		return nil, fmt.Errorf("p9: unexpected Tread reply %T", resp)
	}
	return rr.Data, nil
}

// ReadAt reads into p starting at offset, returning io.EOF when 0 bytes are returned.
func (f *ClientFid) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	maxIO := f.IOUnit()
	var cnt uint32
	if uint64(len(p)) > uint64(maxIO) {
		cnt = maxIO
	} else {
		cnt = uint32(len(p))
	}
	data, err := f.ReadChunk(ctx, offset, cnt)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, io.EOF
	}
	return copy(p, data), nil
}

// WriteAt writes all of p starting at offset, splitting across IOUnit frames if needed.
// A zero-length p still emits a single 0-byte Twrite so synthetic control files see it.
func (f *ClientFid) WriteAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fmt.Errorf("p9: negative write offset %d", offset)
	}
	if len(p) == 0 {
		resp, err := f.client.Do(ctx, &Twrite{Fid: f.fid, Offset: uint64(offset)})
		if err != nil {
			return 0, err
		}
		if _, ok := resp.(*Rwrite); !ok {
			return 0, fmt.Errorf("p9: unexpected Twrite reply %T", resp)
		}
		return 0, nil
	}

	maxIO := int(f.IOUnit())
	total := 0
	for total < len(p) {
		chunk := p[total:]
		if len(chunk) > maxIO {
			chunk = chunk[:maxIO]
		}
		resp, err := f.client.Do(ctx, &Twrite{
			Fid:    f.fid,
			Offset: uint64(offset) + uint64(total),
			Data:   chunk,
		})
		if err != nil {
			return total, err
		}
		rw, ok := resp.(*Rwrite)
		if !ok {
			return total, fmt.Errorf("p9: unexpected Twrite reply %T", resp)
		}
		if rw.Count == 0 {
			return total, io.ErrShortWrite
		}
		total += int(rw.Count)
		if int(rw.Count) < len(chunk) {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// ReadPipeline streams length bytes starting at offset into dst using up to window
// concurrent pipelined Tread tags, writing chunks in deterministic offset order.
func (f *ClientFid) ReadPipeline(ctx context.Context, offset, length int64, window int, dst io.Writer) (int64, error) {
	if offset < 0 {
		return 0, fmt.Errorf("p9: negative read offset %d", offset)
	}
	if length <= 0 {
		return 0, nil
	}
	if window <= 0 {
		window = f.client.pipelineWindow
	}
	chunkSize := int64(f.IOUnit())
	numChunks := int((length + chunkSize - 1) / chunkSize)
	if window > numChunks {
		window = numChunks
	}

	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	orderedCh := make(chan (chan pipeResult), window)
	taskCh := make(chan pipeTask, window)

	var wg sync.WaitGroup
	for w := 0; w < window; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				buf, err := f.readExactChunk(pipeCtx, task.off, task.size)
				task.resCh <- pipeResult{data: buf, err: err}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(taskCh)
		defer close(orderedCh)

		for idx := 0; idx < numChunks; idx++ {
			off := offset + int64(idx)*chunkSize
			rem := length - int64(idx)*chunkSize
			sz := int(chunkSize)
			if rem < chunkSize {
				sz = int(rem)
			}
			resCh := make(chan pipeResult, 1)
			select {
			case orderedCh <- resCh:
			case <-pipeCtx.Done():
				return
			}
			select {
			case taskCh <- pipeTask{off: off, size: sz, resCh: resCh}:
			case <-pipeCtx.Done():
				return
			}
		}
	}()

	var written int64
	var firstErr error
	for resCh := range orderedCh {
		select {
		case res := <-resCh:
			if res.err != nil {
				firstErr = res.err
				cancel()
			} else {
				n, werr := dst.Write(res.data)
				written += int64(n)
				if werr != nil {
					firstErr = werr
					cancel()
				}
			}
		case <-pipeCtx.Done():
			if firstErr == nil {
				firstErr = pipeCtx.Err()
			}
			cancel()
		}
		if firstErr != nil {
			break
		}
	}

	cancel()
	for range orderedCh {
	}
	wg.Wait()
	return written, firstErr
}

func (f *ClientFid) readExactChunk(ctx context.Context, offset int64, want int) ([]byte, error) {
	data, err := f.ReadChunk(ctx, offset, uint32(want))
	if err != nil {
		return nil, err
	}
	if len(data) == want {
		return data, nil
	}
	if len(data) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, want)
	filled := copy(out, data)
	for filled < want {
		part, err := f.ReadChunk(ctx, offset+int64(filled), uint32(want-filled))
		if err != nil {
			return nil, err
		}
		if len(part) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		filled += copy(out[filled:], part)
	}
	return out, nil
}

// Remove deletes the remote file/directory referenced by f and clunks the fid.
func (f *ClientFid) Remove(ctx context.Context) error {
	f.clunk.Store(true)
	resp, err := f.client.Do(ctx, &Tremove{Fid: f.fid})
	if err != nil {
		return err
	}
	if _, ok := resp.(*Rremove); !ok {
		return fmt.Errorf("p9: unexpected Tremove reply %T", resp)
	}
	return nil
}

// Clunk releases the remote fid idempotently.
func (f *ClientFid) Clunk(ctx context.Context) error {
	if !f.clunk.CompareAndSwap(false, true) {
		return nil
	}
	resp, err := f.client.Do(ctx, &Tclunk{Fid: f.fid})
	if err != nil {
		return err
	}
	if _, ok := resp.(*Rclunk); !ok {
		return fmt.Errorf("p9: unexpected Tclunk reply %T", resp)
	}
	return nil
}
