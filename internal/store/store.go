package store

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/vfs"
)

// Store manages local content-addressed /store/<sha256> trees and exports
// them read-only over 9P2000.
type Store struct {
	dir string

	pullMu sync.Mutex
	pulls  map[string]*inflightPull
}

// New constructs a Store rooted at dir (defaulting to DefaultDir when empty).
func New(dir string) *Store {
	if dir == "" {
		dir = DefaultDir
	}
	return &Store{
		dir:   filepath.Clean(dir),
		pulls: make(map[string]*inflightPull),
	}
}

// Dir returns the host root directory of the store.
func (s *Store) Dir() string { return s.dir }

// TreePath validates hash and returns its local filesystem path <dir>/<hash>.
func (s *Store) TreePath(hash string) (string, error) {
	if err := ValidateHash(hash); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, hash), nil
}

// Has reports whether <dir>/<hash> exists locally as a directory.
func (s *Store) Has(hash string) bool {
	p, err := s.TreePath(hash)
	if err != nil {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// Verify recomputes the Merkle tree SHA-256 of <dir>/<hash> and verifies it matches hash.
func (s *Store) Verify(hash string) error {
	p, err := s.TreePath(hash)
	if err != nil {
		return err
	}
	got, err := HashTree(p)
	if err != nil {
		return err
	}
	if got != hash {
		return fmt.Errorf("%w: expected %s, got %s", ErrHashMismatch, hash, got)
	}
	return nil
}

// List returns all valid 64-hex artifact digests present in the store in sorted order.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: readdir %s: %w", s.dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && ValidateHash(e.Name()) == nil {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// Pack hashes srcDir, stages an immutable read-only copy into <dir>/<sha256>
// via atomic rename, re-verifies integrity, and returns the 64-hex sha256 digest.
func (s *Store) Pack(ctx context.Context, srcDir string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cleanSrc := filepath.Clean(srcDir)
	hash, err := HashTree(cleanSrc)
	if err != nil {
		return "", err
	}
	destDir := filepath.Join(s.dir, hash)
	if s.Has(hash) && s.Verify(hash) == nil {
		return hash, nil
	}

	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", fmt.Errorf("store: mkdir %s: %w", s.dir, err)
	}
	tmpDir, err := os.MkdirTemp(s.dir, ".tmp-pack-"+hash[:12]+"-*")
	if err != nil {
		return "", fmt.Errorf("store: mkdirtemp: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = RemoveTree(tmpDir)
		}
	}()

	if err := copyNormalizedTree(ctx, cleanSrc, tmpDir, ""); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpDir, 0o555); err != nil {
		return "", fmt.Errorf("store: chmod %s: %w", tmpDir, err)
	}

	got, err := HashTree(tmpDir)
	if err != nil {
		return "", err
	}
	if got != hash {
		return "", fmt.Errorf("%w during pack (source mutated): expected %s, got %s", ErrHashMismatch, hash, got)
	}

	// Remove any damaged pre-existing directory before atomic publish.
	if _, stErr := os.Lstat(destDir); stErr == nil {
		if s.Verify(hash) == nil {
			return hash, nil
		}
		_ = RemoveTree(destDir)
	}

	if err := os.Rename(tmpDir, destDir); err != nil {
		if s.Has(hash) && s.Verify(hash) == nil {
			return hash, nil
		}
		return "", fmt.Errorf("store: publish %s: %w", destDir, err)
	}
	cleanupTmp = false
	return hash, nil
}

func copyNormalizedTree(ctx context.Context, srcDir, dstDir, relPrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if err := validateEntryName(name); err != nil {
			return err
		}
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		srcPath := filepath.Join(srcDir, name)
		dstPath := filepath.Join(dstDir, name)

		info, err := os.Lstat(srcPath)
		if err != nil {
			return err
		}
		mode := info.Mode()

		switch {
		case mode.IsDir():
			if err := os.Mkdir(dstPath, 0o755); err != nil {
				return err
			}
			if err := copyNormalizedTree(ctx, srcPath, dstPath, rel); err != nil {
				return err
			}
			if err := os.Chmod(dstPath, 0o555); err != nil {
				return err
			}

		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(srcPath)
			if err != nil {
				return err
			}
			if err := validateRelativeSymlink(rel, target); err != nil {
				return err
			}
			if err := os.Symlink(target, dstPath); err != nil {
				return err
			}

		case mode.IsRegular():
			perm := os.FileMode(0o444)
			if mode.Perm()&0o111 != 0 {
				perm = 0o555
			}
			if err := copyReadOnlyFile(srcPath, dstPath, perm); err != nil {
				return err
			}

		default:
			return fmt.Errorf("store: unsupported special file %s (%s)", rel, mode.String())
		}
	}
	return nil
}

func copyReadOnlyFile(srcPath, dstPath string, perm os.FileMode) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Chmod(perm); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// RemoveTree unlocks read-only 0555 directory permissions inside root and removes the tree.
func RemoveTree(root string) error {
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}

// VFS exports the store as a read-only 9P2000 directory entry (typically named "store")
// backed by zero-copy pread(2) file handles suitable for pipelined 1 MiB Tread windows.
func (s *Store) VFS(name string) vfs.Entry {
	if name == "" {
		name = "store"
	}
	return &storeRootNode{
		store:   s,
		name:    name,
		qidPath: storeQidPath("root:" + name),
	}
}

type storeRootNode struct {
	store   *Store
	name    string
	qidPath uint64
}

func (n *storeRootNode) Name() string { return n.name }

func (n *storeRootNode) Stat(_ context.Context) (p9.Dir, error) {
	ts := clampUnix(time.Now())
	if st, err := os.Stat(n.store.dir); err == nil {
		ts = clampUnix(st.ModTime())
	}
	return p9.Dir{
		Qid:   p9.Qid{Type: p9.QTDIR, Vers: 0, Path: n.qidPath},
		Mode:  p9.DMDIR | 0o555,
		Atime: ts,
		Mtime: ts,
		Name:  n.name,
		UID:   vfs.DefaultOwner,
		GID:   vfs.DefaultOwner,
		MUID:  vfs.DefaultOwner,
	}, nil
}

func (n *storeRootNode) Walk(_ context.Context, elem string) (p9.Node, error) {
	if elem == "" || elem == "." || elem == ".." {
		return n, nil
	}
	if ValidateHash(elem) != nil || !n.store.Has(elem) {
		return nil, p9.ErrNotFound
	}
	return &storeFSNode{
		parent:   n,
		name:     elem,
		relKey:   elem,
		hostPath: filepath.Join(n.store.dir, elem),
	}, nil
}

func (n *storeRootNode) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if mode&3 != p9.OREAD || mode&(p9.OTRUNC|p9.ORCLOSE) != 0 {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
	hashes, err := n.store.List()
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	dirs := make([]p9.Dir, 0, len(hashes))
	for _, h := range hashes {
		node := &storeFSNode{
			parent:   n,
			name:     h,
			relKey:   h,
			hostPath: filepath.Join(n.store.dir, h),
		}
		st, serr := node.Stat(context.Background())
		if serr == nil {
			dirs = append(dirs, st)
		}
	}
	dh, err := p9.NewDirHandle(dirs)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}
	return dh, p9.Qid{Type: p9.QTDIR, Path: n.qidPath}, 0, nil
}

type storeFSNode struct {
	parent   p9.Node
	name     string
	relKey   string
	hostPath string
}

func (n *storeFSNode) Stat(_ context.Context) (p9.Dir, error) {
	info, err := os.Lstat(n.hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return p9.Dir{}, p9.ErrNotFound
		}
		return p9.Dir{}, err
	}
	return statFromFileInfo(n.name, n.relKey, n.hostPath, info)
}

func (n *storeFSNode) Walk(_ context.Context, elem string) (p9.Node, error) {
	info, err := os.Lstat(n.hostPath)
	if err != nil {
		return nil, p9.ErrNotFound
	}
	if !info.IsDir() {
		return nil, p9.ErrNotDir
	}
	if elem == "" || elem == "." {
		return n, nil
	}
	if elem == ".." {
		if n.parent != nil {
			return n.parent, nil
		}
		return n, nil
	}
	if validateEntryName(elem) != nil {
		return nil, p9.ErrNotFound
	}
	childHost := filepath.Join(n.hostPath, elem)
	if _, err := os.Lstat(childHost); err != nil {
		return nil, p9.ErrNotFound
	}
	return &storeFSNode{
		parent:   n,
		name:     elem,
		relKey:   n.relKey + "/" + elem,
		hostPath: childHost,
	}, nil
}

func (n *storeFSNode) Open(_ context.Context, mode uint8) (p9.Handle, p9.Qid, uint32, error) {
	if mode&(p9.OTRUNC|p9.ORCLOSE) != 0 {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
	acc := mode & 3
	if acc != p9.OREAD && acc != p9.OEXEC {
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}

	info, err := os.Lstat(n.hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, p9.Qid{}, 0, p9.ErrNotFound
		}
		return nil, p9.Qid{}, 0, err
	}
	st, err := statFromFileInfo(n.name, n.relKey, n.hostPath, info)
	if err != nil {
		return nil, p9.Qid{}, 0, err
	}

	switch {
	case info.IsDir():
		if acc != p9.OREAD {
			return nil, p9.Qid{}, 0, p9.ErrPerm
		}
		entries, err := os.ReadDir(n.hostPath)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if validateEntryName(e.Name()) == nil {
				names = append(names, e.Name())
			}
		}
		slices.Sort(names)

		dirs := make([]p9.Dir, 0, len(names))
		for _, childName := range names {
			childPath := filepath.Join(n.hostPath, childName)
			cinfo, lerr := os.Lstat(childPath)
			if lerr != nil {
				continue
			}
			cst, serr := statFromFileInfo(childName, n.relKey+"/"+childName, childPath, cinfo)
			if serr == nil {
				dirs = append(dirs, cst)
			}
		}
		dh, err := p9.NewDirHandle(dirs)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		return dh, st.Qid, 0, nil

	case info.Mode()&os.ModeSymlink != 0:
		if acc != p9.OREAD {
			return nil, p9.Qid{}, 0, p9.ErrPerm
		}
		target, err := os.Readlink(n.hostPath)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		return vfs.NewBytesHandle([]byte(target)), st.Qid, 0, nil

	case info.Mode().IsRegular():
		if acc == p9.OEXEC && st.Mode&0o100 == 0 {
			return nil, p9.Qid{}, 0, p9.ErrPerm
		}
		f, err := os.Open(n.hostPath)
		if err != nil {
			return nil, p9.Qid{}, 0, err
		}
		return &storeFileHandle{f: f}, st.Qid, 0, nil

	default:
		return nil, p9.Qid{}, 0, p9.ErrPerm
	}
}

type storeFileHandle struct {
	f *os.File
}

func (h *storeFileHandle) ReadAt(_ context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, p9.ErrBadOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := h.f.ReadAt(p, offset)
	if n > 0 && errors.Is(err, io.EOF) {
		return n, nil
	}
	return n, err
}

func (*storeFileHandle) WriteAt(_ context.Context, _ []byte, _ int64) (int, error) {
	return 0, p9.ErrPerm
}

func (h *storeFileHandle) Close() error {
	return h.f.Close()
}

func statFromFileInfo(name, relKey, hostPath string, info os.FileInfo) (p9.Dir, error) {
	ts := clampUnix(info.ModTime())
	qpath := storeQidPath(relKey)
	fmode := info.Mode()

	switch {
	case fmode.IsDir():
		return p9.Dir{
			Qid:   p9.Qid{Type: p9.QTDIR, Path: qpath},
			Mode:  p9.DMDIR | 0o555,
			Atime: ts,
			Mtime: ts,
			Name:  name,
			UID:   vfs.DefaultOwner,
			GID:   vfs.DefaultOwner,
			MUID:  vfs.DefaultOwner,
		}, nil

	case fmode&os.ModeSymlink != 0:
		target, err := os.Readlink(hostPath)
		if err != nil {
			return p9.Dir{}, err
		}
		return p9.Dir{
			Qid:    p9.Qid{Type: p9.QTSYMLINK, Path: qpath},
			Mode:   p9.DMSYMLINK | 0o777,
			Atime:  ts,
			Mtime:  ts,
			Length: uint64(len(target)),
			Name:   name,
			UID:    vfs.DefaultOwner,
			GID:    vfs.DefaultOwner,
			MUID:   vfs.DefaultOwner,
		}, nil

	case fmode.IsRegular():
		perm := uint32(0o444)
		if fmode.Perm()&0o111 != 0 {
			perm = 0o555
		}
		size := info.Size()
		if size < 0 {
			size = 0
		}
		return p9.Dir{
			Qid:    p9.Qid{Type: p9.QTFILE, Path: qpath},
			Mode:   perm,
			Atime:  ts,
			Mtime:  ts,
			Length: uint64(size),
			Name:   name,
			UID:    vfs.DefaultOwner,
			GID:    vfs.DefaultOwner,
			MUID:   vfs.DefaultOwner,
		}, nil

	default:
		return p9.Dir{}, p9.ErrPerm
	}
}

func storeQidPath(key string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, "dragon-store:")
	_, _ = io.WriteString(h, key)
	return h.Sum64()
}

func clampUnix(t time.Time) uint32 {
	sec := t.Unix()
	if sec <= 0 {
		return 0
	}
	if sec > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(sec)
}
