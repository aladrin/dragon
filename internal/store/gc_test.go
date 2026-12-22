package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreGCKeepGraceDryRunAndTempCleanup(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), "store")
	t.Cleanup(func() { _ = RemoveTree(storeDir) })

	st := New(storeDir)
	ctx := context.Background()

	srcKeep, _ := buildSampleArtifactSource(t, 1024)
	srcOld, _ := buildSampleArtifactSource(t, 2048)
	srcYoung, _ := buildSampleArtifactSource(t, 3072)

	hKeep, err := st.Pack(ctx, srcKeep)
	if err != nil {
		t.Fatalf("Pack(keep): %v", err)
	}
	hOld, err := st.Pack(ctx, srcOld)
	if err != nil {
		t.Fatalf("Pack(old): %v", err)
	}
	hYoung, err := st.Pack(ctx, srcYoung)
	if err != nil {
		t.Fatalf("Pack(young): %v", err)
	}

	// Create an orphaned .tmp-* directory and backdate both it and hOld by 10 minutes.
	staleTmp := filepath.Join(storeDir, ".tmp-pull-deadbeefcafe-12345")
	if err := os.MkdirAll(staleTmp, 0o755); err != nil {
		t.Fatalf("MkdirAll(staleTmp): %v", err)
	}
	tenMinAgo := time.Now().Add(-10 * time.Minute)
	for _, p := range []string{filepath.Join(storeDir, hKeep), filepath.Join(storeDir, hOld), staleTmp} {
		if err := os.Chtimes(p, tenMinAgo, tenMinAgo); err != nil {
			t.Fatalf("Chtimes(%s): %v", p, err)
		}
	}

	keepSet := map[string]struct{}{hKeep: {}}

	// 1. Dry-run with 5m grace: hOld + staleTmp reported for removal, hKeep + hYoung kept on disk.
	dryRes, err := st.GC(ctx, GCOptions{
		Keep:   keepSet,
		Grace:  5 * time.Minute,
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("GC(dry-run): %v", err)
	}
	if len(dryRes.Removed) != 1 || dryRes.Removed[0] != hOld {
		t.Fatalf("dry-run Removed = %v, want [%s]", dryRes.Removed, hOld)
	}
	if len(dryRes.TempRemoved) != 1 || len(dryRes.Kept) != 2 {
		t.Fatalf("dry-run result = %+v", dryRes)
	}
	if !st.Has(hOld) {
		t.Fatal("dry-run must not delete hOld")
	}

	// 2. Real GC with 5m grace: hOld and staleTmp removed; hKeep (referenced) and hYoung (<5m) survive.
	res, err := st.GC(ctx, GCOptions{
		Keep:  keepSet,
		Grace: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(res.Removed) != 1 || res.Removed[0] != hOld {
		t.Fatalf("Removed = %v, want [%s]", res.Removed, hOld)
	}
	if st.Has(hOld) {
		t.Fatal("expected hOld to be pruned")
	}
	if !st.Has(hKeep) || !st.Has(hYoung) {
		t.Fatalf("expected hKeep and hYoung to remain (hasKeep=%v hasYoung=%v)", st.Has(hKeep), st.Has(hYoung))
	}
	if _, err := os.Lstat(staleTmp); !os.IsNotExist(err) {
		t.Fatalf("expected stale temp dir to be removed, err=%v", err)
	}

	// 3. GC with Grace=0 prunes hYoung while still retaining hKeep.
	resZero, err := st.GC(ctx, GCOptions{
		Keep:  keepSet,
		Grace: 0,
	})
	if err != nil {
		t.Fatalf("GC(grace=0): %v", err)
	}
	if len(resZero.Removed) != 1 || resZero.Removed[0] != hYoung || !st.Has(hKeep) {
		t.Fatalf("GC(grace=0) = %+v, hasKeep=%v", resZero, st.Has(hKeep))
	}
}
