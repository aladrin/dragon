package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// DefaultGCGrace is the default minimum age required before an unreferenced
// /store/<sha256> tree or orphaned .tmp-* staging directory is pruned.
const DefaultGCGrace = 5 * time.Minute

// GCOptions configures a mark-and-sweep garbage collection pass on a Store.
type GCOptions struct {
	Keep   map[string]struct{}
	Grace  time.Duration
	DryRun bool
}

// GCResult summarizes a completed Store garbage collection pass.
type GCResult struct {
	Kept        []string
	Removed     []string
	TempRemoved []string
}

// GC prunes unreferenced /store/<sha256> trees and stale .tmp-* staging
// directories older than opts.Grace while protecting active in-flight pulls.
func (s *Store) GC(ctx context.Context, opts GCOptions) (GCResult, error) {
	if err := ctx.Err(); err != nil {
		return GCResult{}, err
	}

	s.pullMu.Lock()
	inflight := make(map[string]struct{}, len(s.pulls))
	for h := range s.pulls {
		inflight[h] = struct{}{}
	}
	s.pullMu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return GCResult{}, nil
		}
		return GCResult{}, fmt.Errorf("store: gc readdir %s: %w", s.dir, err)
	}

	now := time.Now()
	var res GCResult

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		name := e.Name()
		full := filepath.Join(s.dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return res, fmt.Errorf("store: gc lstat %s: %w", full, err)
		}

		tooYoung := opts.Grace > 0 && now.Sub(info.ModTime()) < opts.Grace

		if e.IsDir() && ValidateHash(name) == nil {
			_, inKeep := opts.Keep[name]
			_, inPull := inflight[name]
			if inKeep || inPull || tooYoung {
				res.Kept = append(res.Kept, name)
				continue
			}
			if !opts.DryRun {
				if err := RemoveTree(full); err != nil {
					return res, fmt.Errorf("store: gc remove %s: %w", full, err)
				}
			}
			res.Removed = append(res.Removed, name)
			continue
		}

		if strings.HasPrefix(name, ".tmp-") {
			if tooYoung || matchesInflightTemp(name, inflight) {
				continue
			}
			if !opts.DryRun {
				if err := RemoveTree(full); err != nil {
					return res, fmt.Errorf("store: gc remove temp %s: %w", full, err)
				}
			}
			res.TempRemoved = append(res.TempRemoved, name)
		}
	}

	slices.Sort(res.Kept)
	slices.Sort(res.Removed)
	slices.Sort(res.TempRemoved)
	return res, nil
}

func matchesInflightTemp(entryName string, inflight map[string]struct{}) bool {
	if len(inflight) == 0 {
		return false
	}
	for h := range inflight {
		if len(h) >= 12 && strings.HasPrefix(entryName, ".tmp-pull-"+h[:12]+"-") {
			return true
		}
		if len(h) >= 12 && strings.HasPrefix(entryName, ".tmp-pack-"+h[:12]+"-") {
			return true
		}
	}
	return false
}
