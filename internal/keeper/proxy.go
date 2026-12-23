// Package keeper implements dragon's stateless fleet namespace mounter,
// monotonic epoch fencer, authoritative /store exporter, factotum secret
// injector, /svc route converger, and synchronous jobfile(5) reconciler.
package keeper

import (
	"context"
	"hash/fnv"
	"io"
	"path"
	"strings"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/vfs"
)

type clientGetter func(ctx context.Context) (*p9.Client, error)

// remoteProxyNode mounts a remote compute node's 9P2000 path inside the keeper's
// synthetic VFS (used for both /nodes/<host>/... and /jobs/<name>/<replica>/...).
type remoteProxyNode struct {
	name       string
	scope      string
	remotePath string
	parent     p9.Node
	getClient  clientGetter
}

func newRemoteProxyNode(name, scope, remotePath string, parent p9.Node, getClient clientGetter) *remoteProxyNode {
	if remotePath == "" {
		remotePath = "/"
	}
	return &remoteProxyNode{
		name:       name,
		scope:      scope,
		remotePath: remotePath,
		parent:     parent,
		getClient:  getClient,
	}
}

func (n *remoteProxyNode) Name() string { return n.name }

func (n *remoteProxyNode) Stat(ctx context.Context) (p9.Dir, error) {
	cli, err := n.getClient(ctx)
	if err != nil {
		return p9.Dir{}, err
	}
	st, err := cli.StatPath(ctx, n.remotePath)
	if err != nil {
		return p9.Dir{}, err
	}
	st.Name = n.name
	st.Qid.Path = proxyQidPath(n.scope, n.remotePath, st.Qid.Path)
	return st, nil
}

func (n *remoteProxyNode) Walk(ctx context.Context, elem string) (p9.Node, error) {
	if elem == "" || elem == "." {
		return n, nil
	}
	if elem == ".." {
		if n.parent != nil {
			return n.parent, nil
		}
		return n, nil
	}
	if strings.IndexByte(elem, '/') >= 0 || strings.IndexByte(elem, 0) >= 0 {
		return nil, p9.ErrNotFound
	}

	cli, err := n.getClient(ctx)
	if err != nil {
		return nil, err
	}
	parentSt, err := cli.StatPath(ctx, n.remotePath)
	if err != nil {
		return nil, err
	}
	if parentSt.Qid.Type&p9.QTDIR == 0 && parentSt.Mode&p9.DMDIR == 0 {
		return nil, p9.ErrNotDir
	}

	childRemote := path.Join(n.remotePath, elem)
	if _, err := cli.StatPath(ctx, childRemote); err != nil {
		return nil, err
	}
	return newRemoteProxyNode(elem, n.scope, childRemote, n, n.getClient), nil
}

func (n *remoteProxyNode) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	cli, err := n.getClient(ctx)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	st, err := cli.StatPath(ctx, n.remotePath)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	qid := st.Qid
	qid.Path = proxyQidPath(n.scope, n.remotePath, qid.Path)

	if st.Qid.Type&p9.QTDIR != 0 || st.Mode&p9.DMDIR != 0 {
		if mode&3 != p9.OREAD || mode&(p9.OTRUNC|p9.ORCLOSE) != 0 {
			return nil, p9.Qid{}, 0, p9.ErrPerm
		}
		entries, err := cli.ReadDir(ctx, n.remotePath)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		for i := range entries {
			childPath := path.Join(n.remotePath, entries[i].Name)
			entries[i].Qid.Path = proxyQidPath(n.scope, childPath, entries[i].Qid.Path)
		}
		dh, err := p9.NewDirHandle(entries)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		return dh, qid, 0, nil
	}

	fid, err := cli.WalkPath(ctx, n.remotePath)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	if err := fid.Open(ctx, mode); err != nil {
		_ = fid.Clunk(context.Background())
		return nil, p9.Qid{}, 0, err
	}
	openQid := fid.Qid()
	openQid.Path = proxyQidPath(n.scope, n.remotePath, openQid.Path)
	return &remoteFileHandle{fid: fid}, openQid, fid.IOUnit(), nil
}

type remoteFileHandle struct {
	fid *p9.ClientFid
}

// ReadAt forwards a single 9P Tread via ReadChunk so blocking streams
// (/events, /proc/<id>/stdout, /proc/<id>/wait) stream line-by-line and
// propagate 9P Tflush context cancellation directly to the remote compute node.
func (h *remoteFileHandle) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	count := uint32(len(p))
	if iou := h.fid.IOUnit(); iou > 0 && count > iou {
		count = iou
	}
	chunk, err := h.fid.ReadChunk(ctx, offset, count)
	if err != nil {
		return 0, err
	}
	if len(chunk) == 0 {
		return 0, io.EOF
	}
	return copy(p, chunk), nil
}

func (h *remoteFileHandle) WriteAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	return h.fid.WriteAt(ctx, p, offset)
}

func (h *remoteFileHandle) Close() error {
	return h.fid.Clunk(context.Background())
}

func proxyQidPath(scope, remotePath string, remoteQid uint64) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, "dragon-proxy:")
	_, _ = io.WriteString(h, scope)
	_, _ = io.WriteString(h, ":")
	_, _ = io.WriteString(h, remotePath)
	var b [8]byte
	for i := 0; i < 8; i++ {
		b[i] = byte(remoteQid >> uint(8*i))
	}
	_, _ = h.Write(b[:])
	return h.Sum64()
}

func newNodeMountEntry(nodeName string, parent p9.Node, getClient clientGetter) vfs.Entry {
	return &nodeMountRoot{
		name:      nodeName,
		parent:    parent,
		getClient: getClient,
		qidPath:   proxyQidPath("node:"+nodeName, "/", 0),
	}
}

type nodeMountRoot struct {
	name      string
	parent    p9.Node
	getClient clientGetter
	qidPath   uint64
}

func (n *nodeMountRoot) Name() string { return n.name }

func (n *nodeMountRoot) Stat(_ context.Context) (p9.Dir, error) {
	return p9.Dir{
		Qid:  p9.Qid{Type: p9.QTDIR, Path: n.qidPath},
		Mode: p9.DMDIR | 0o555,
		Name: n.name,
		UID:  vfs.DefaultOwner,
		GID:  vfs.DefaultOwner,
		MUID: vfs.DefaultOwner,
	}, nil
}

func (n *nodeMountRoot) Walk(ctx context.Context, elem string) (p9.Node, error) {
	if elem == "" || elem == "." {
		return n, nil
	}
	if elem == ".." {
		if n.parent != nil {
			return n.parent, nil
		}
		return n, nil
	}
	proxy := newRemoteProxyNode(n.name, "node:"+n.name, "/", n.parent, n.getClient)
	return proxy.Walk(ctx, elem)
}

func (n *nodeMountRoot) Open(ctx context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	proxy := newRemoteProxyNode(n.name, "node:"+n.name, "/", n.parent, n.getClient)
	h, _, iou, err := proxy.Open(ctx, mode)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return h, p9.Qid{Type: p9.QTDIR, Path: n.qidPath}, iou, nil
}
