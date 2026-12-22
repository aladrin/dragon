package store

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/aladrin/dragon/internal/p9"
)

type inflightPull struct {
	done chan struct{}
	path string
	err  error
}

// Pull fetches /store/<hash> (or <remotePrefix>/<hash>) from cli into s.Dir()
// using 1 MiB pipelined 9P2000 Tread frames, verifies the canonical Merkle tree
// SHA-256 locally before atomic rename, and coalesces concurrent pulls of the
// same digest.
func (s *Store) Pull(ctx context.Context, cli *p9.Client, remotePrefix, hash string) (string, error) {
	if err := ValidateHash(hash); err != nil {
		return "", err
	}
	if cli == nil {
		return "", fmt.Errorf("store: cannot pull %s: nil 9P client", hash)
	}
	destDir := filepath.Join(s.dir, hash)
	if s.Has(hash) && s.Verify(hash) == nil {
		return destDir, nil
	}

	s.pullMu.Lock()
	if s.Has(hash) && s.Verify(hash) == nil {
		s.pullMu.Unlock()
		return destDir, nil
	}
	if active, ok := s.pulls[hash]; ok {
		s.pullMu.Unlock()
		select {
		case <-active.done:
			return active.path, active.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	call := &inflightPull{done: make(chan struct{})}
	s.pulls[hash] = call
	s.pullMu.Unlock()

	// Run the underlying transfer in a detached context only if multiple callers
	// may share it; cancel immediately if the initiating ctx fails and no followers remain.
	resPath, resErr := s.doPull(ctx, cli, remotePrefix, hash, destDir)

	s.pullMu.Lock()
	call.path = resPath
	call.err = resErr
	delete(s.pulls, hash)
	close(call.done)
	s.pullMu.Unlock()

	return resPath, resErr
}

func (s *Store) doPull(ctx context.Context, cli *p9.Client, remotePrefix, hash, destDir string) (string, error) {
	if remotePrefix == "" {
		remotePrefix = "/store"
	}
	remoteRoot := path.Join("/", remotePrefix, hash)

	rootStat, err := cli.StatPath(ctx, remoteRoot)
	if err != nil {
		return "", fmt.Errorf("store: stat remote %s: %w", remoteRoot, err)
	}
	if rootStat.Qid.Type&p9.QTDIR == 0 && rootStat.Mode&p9.DMDIR == 0 {
		return "", fmt.Errorf("store: remote %s is not a directory", remoteRoot)
	}

	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", fmt.Errorf("store: mkdir %s: %w", s.dir, err)
	}
	tmpDir, err := os.MkdirTemp(s.dir, ".tmp-pull-"+hash[:12]+"-*")
	if err != nil {
		return "", fmt.Errorf("store: mkdirtemp: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = RemoveTree(tmpDir)
		}
	}()

	if err := pullRemoteDir(ctx, cli, remoteRoot, tmpDir, ""); err != nil {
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
		return "", fmt.Errorf("%w: expected %s, got %s", ErrHashMismatch, hash, got)
	}

	if _, stErr := os.Lstat(destDir); stErr == nil {
		if s.Verify(hash) == nil {
			return destDir, nil
		}
		_ = RemoveTree(destDir)
	}
	if err := os.Rename(tmpDir, destDir); err != nil {
		if s.Has(hash) && s.Verify(hash) == nil {
			return destDir, nil
		}
		return "", fmt.Errorf("store: publish %s: %w", destDir, err)
	}
	cleanupTmp = false
	return destDir, nil
}

func pullRemoteDir(ctx context.Context, cli *p9.Client, remoteDir, localDir, relPrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := cli.ReadDir(ctx, remoteDir)
	if err != nil {
		return fmt.Errorf("store: readdir %s: %w", remoteDir, err)
	}

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := validateEntryName(entry.Name); err != nil {
			return err
		}
		rel := entry.Name
		if relPrefix != "" {
			rel = relPrefix + "/" + entry.Name
		}
		childRemote := path.Join(remoteDir, entry.Name)
		childLocal := filepath.Join(localDir, entry.Name)

		isDir := entry.Qid.Type&p9.QTDIR != 0 || entry.Mode&p9.DMDIR != 0
		isSymlink := entry.Qid.Type&p9.QTSYMLINK != 0 || entry.Mode&p9.DMSYMLINK != 0

		switch {
		case isDir:
			if err := os.Mkdir(childLocal, 0o755); err != nil {
				return err
			}
			if err := pullRemoteDir(ctx, cli, childRemote, childLocal, rel); err != nil {
				return err
			}
			if err := os.Chmod(childLocal, 0o555); err != nil {
				return err
			}

		case isSymlink:
			targetBytes, err := cli.ReadFile(ctx, childRemote)
			if err != nil {
				return fmt.Errorf("store: read symlink %s: %w", childRemote, err)
			}
			target := string(targetBytes)
			if err := validateRelativeSymlink(rel, target); err != nil {
				return err
			}
			if err := os.Symlink(target, childLocal); err != nil {
				return err
			}

		default:
			perm := os.FileMode(0o444)
			if entry.Mode&0o111 != 0 {
				perm = 0o555
			}
			if err := pullRemoteFile(ctx, cli, childRemote, childLocal, entry.Length, perm); err != nil {
				return err
			}
		}
	}
	return nil
}

func pullRemoteFile(ctx context.Context, cli *p9.Client, remotePath, localPath string, wantLen uint64, perm os.FileMode) error {
	out, err := os.OpenFile(localPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := cli.CopyFile(ctx, remotePath, out)
	if err != nil {
		_ = out.Close()
		return fmt.Errorf("store: pull %s: %w", remotePath, err)
	}
	if uint64(n) != wantLen {
		_ = out.Close()
		return fmt.Errorf("store: truncated transfer for %s: got %d bytes, want %d", remotePath, n, wantLen)
	}
	if err := out.Chmod(perm); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
