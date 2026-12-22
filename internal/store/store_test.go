package store

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/vfs"
)

func buildSampleArtifactSource(t *testing.T, largeSize int) (string, []byte) {
	t.Helper()
	src := t.TempDir()

	for _, dir := range []string{"bin", "etc", "var/empty"} {
		if err := os.MkdirAll(filepath.Join(src, dir), 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", dir, err)
		}
	}

	// Deterministic multi-MiB payload exercising 1 MiB msize pipelined Tread windows.
	large := make([]byte, largeSize)
	for i := range large {
		large[i] = byte((i*31 + 17) & 0xFF)
	}
	if err := os.WriteFile(filepath.Join(src, "bin", "solver"), large, 0o755); err != nil {
		t.Fatalf("WriteFile solver: %v", err)
	}
	if err := os.Symlink("solver", filepath.Join(src, "bin", "current")); err != nil {
		t.Fatalf("Symlink current: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "etc", "app.conf"), []byte("threads = 16\n"), 0o640); err != nil {
		t.Fatalf("WriteFile app.conf: %v", err)
	}
	return src, large
}

func startStore9PServer(t *testing.T, st *Store) (*p9.Client, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	root := vfs.NewDir("/", st.VFS("store"))
	srv := p9.NewServer(vfs.NewTree(root), p9.ServerConfig{})
	srvCtx, srvCancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				_ = srv.ServeConn(srvCtx, c)
				_ = c.Close()
			}(conn)
		}
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		srvCancel()
		_ = ln.Close()
		wg.Wait()
		t.Fatalf("Dial: %v", err)
	}
	cli, err := p9.NewClient(context.Background(), rawConn, p9.ClientConfig{
		MSize:          p9.DefaultMSize,
		PipelineWindow: p9.DefaultPipelineWindow,
	})
	if err != nil {
		_ = rawConn.Close()
		srvCancel()
		_ = ln.Close()
		wg.Wait()
		t.Fatalf("NewClient: %v", err)
	}

	cleanup := func() {
		_ = cli.Close()
		_ = ln.Close()
		srvCancel()
		wg.Wait()
	}
	return cli, cleanup
}

func TestHashTreeDeterminismAndSymlinkContainment(t *testing.T) {
	src1, _ := buildSampleArtifactSource(t, 4096)
	src2, _ := buildSampleArtifactSource(t, 4096)

	// Alter non-executable group/other bits and mtime on src2: canonical digest must match src1.
	conf2 := filepath.Join(src2, "etc", "app.conf")
	if err := os.Chmod(conf2, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	past := time.Date(2021, 5, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(conf2, past, past); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	h1, err := HashTree(src1)
	if err != nil {
		t.Fatalf("HashTree(src1): %v", err)
	}
	h2, err := HashTree(src2)
	if err != nil {
		t.Fatalf("HashTree(src2): %v", err)
	}
	if h1 != h2 {
		t.Fatalf("hash mismatch across mtime/umask variation: %s vs %s", h1, h2)
	}
	if parsed, err := ParseStoreRef("/store/" + h1); err != nil || parsed != h1 {
		t.Fatalf("ParseStoreRef = (%q, %v), want %q", parsed, err, h1)
	}

	// Toggling the executable bit must change the Merkle digest.
	if err := os.Chmod(conf2, 0o755); err != nil {
		t.Fatalf("Chmod +x: %v", err)
	}
	hExec, err := HashTree(src2)
	if err != nil {
		t.Fatalf("HashTree(+x): %v", err)
	}
	if hExec == h1 {
		t.Fatal("expected executable bit change to produce a distinct Merkle digest")
	}

	// Escaping relative symlink and absolute symlink must be rejected.
	badRel := t.TempDir()
	if err := os.Symlink("../../etc/passwd", filepath.Join(badRel, "escape")); err != nil {
		t.Fatalf("Symlink escape: %v", err)
	}
	if _, err := HashTree(badRel); err == nil || !strings.Contains(err.Error(), "escapes artifact root") {
		t.Fatalf("expected escaping symlink error, got %v", err)
	}

	badAbs := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(badAbs, "abs")); err != nil {
		t.Fatalf("Symlink abs: %v", err)
	}
	if _, err := HashTree(badAbs); err == nil || !strings.Contains(err.Error(), "relative POSIX path") {
		t.Fatalf("expected absolute symlink error, got %v", err)
	}
}

func TestPackExport9PAndPipelinedConcurrentPull(t *testing.T) {
	// 3.5 MiB + odd tail forces 4 pipelined 1 MiB 9P2000 Tread frames.
	const payloadBytes = (3 << 20) + (512 << 10) + 137
	srcDir, wantPayload := buildSampleArtifactSource(t, payloadBytes)

	upstreamDir := filepath.Join(t.TempDir(), "upstream-store")
	downstreamDir := filepath.Join(t.TempDir(), "downstream-store")
	t.Cleanup(func() {
		_ = RemoveTree(upstreamDir)
		_ = RemoveTree(downstreamDir)
	})

	upstream := New(upstreamDir)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hash, err := upstream.Pack(ctx, srcDir)
	if err != nil {
		t.Fatalf("upstream.Pack: %v", err)
	}
	if err := upstream.Verify(hash); err != nil {
		t.Fatalf("upstream.Verify: %v", err)
	}

	// Re-packing identical tree must short-circuit idempotently.
	hash2, err := upstream.Pack(ctx, srcDir)
	if err != nil || hash2 != hash {
		t.Fatalf("idempotent Pack = (%q, %v), want %q", hash2, err, hash)
	}

	cli, close9P := startStore9PServer(t, upstream)
	defer close9P()

	// Verify read-only enforcement over 9P.
	if err := cli.WriteFile(ctx, "/store/"+hash+"/etc/app.conf", []byte("tamper"), false); err == nil {
		t.Fatal("expected 9P write to /store file to fail with permission error")
	}

	// Issue 4 concurrent Pull calls to verify singleflight coalescing and pipelined transfer.
	downstream := New(downstreamDir)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	paths := make([]string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			paths[idx], errs[idx] = downstream.Pull(ctx, cli, "/store", hash)
		}(i)
	}
	wg.Wait()

	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("concurrent Pull[%d] failed: %v", i, errs[i])
		}
		if paths[i] != filepath.Join(downstreamDir, hash) {
			t.Fatalf("Pull[%d] path = %q", i, paths[i])
		}
	}

	if err := downstream.Verify(hash); err != nil {
		t.Fatalf("downstream.Verify: %v", err)
	}

	pulledBin := filepath.Join(downstreamDir, hash, "bin", "solver")
	gotBytes, err := os.ReadFile(pulledBin)
	if err != nil {
		t.Fatalf("ReadFile pulled solver: %v", err)
	}
	if !bytes.Equal(gotBytes, wantPayload) {
		t.Fatalf("pulled 3.5 MiB binary content mismatch (got %d bytes, want %d)", len(gotBytes), len(wantPayload))
	}
	binInfo, err := os.Lstat(pulledBin)
	if err != nil || binInfo.Mode().Perm() != 0o555 {
		t.Fatalf("pulled binary mode = %v (err=%v), want 0555", binInfo.Mode().Perm(), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(downstreamDir, hash, "bin", "current"))
	if err != nil || linkTarget != "solver" {
		t.Fatalf("pulled symlink = (%q, %v), want solver", linkTarget, err)
	}
	emptyInfo, err := os.Stat(filepath.Join(downstreamDir, hash, "var", "empty"))
	if err != nil || !emptyInfo.IsDir() || emptyInfo.Mode().Perm() != 0o555 {
		t.Fatalf("pulled empty dir = (%v, %v), want 0555 dir", emptyInfo, err)
	}
}

func TestPullRejectsTamperedRemoteArtifactAndCleansTempTree(t *testing.T) {
	srcDir, _ := buildSampleArtifactSource(t, 8192)

	upstreamDir := filepath.Join(t.TempDir(), "upstream")
	downstreamDir := filepath.Join(t.TempDir(), "downstream")
	t.Cleanup(func() {
		_ = RemoveTree(upstreamDir)
		_ = RemoveTree(downstreamDir)
	})

	upstream := New(upstreamDir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hash, err := upstream.Pack(ctx, srcDir)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}

	// Corrupt a byte inside the upstream store file behind the Store's back.
	confPath := filepath.Join(upstreamDir, hash, "etc", "app.conf")
	_ = os.Chmod(filepath.Dir(confPath), 0o755)
	_ = os.Chmod(confPath, 0o644)
	if err := os.WriteFile(confPath, []byte("threads = 99\n"), 0o444); err != nil {
		t.Fatalf("tamper WriteFile: %v", err)
	}
	_ = os.Chmod(filepath.Dir(confPath), 0o555)

	cli, close9P := startStore9PServer(t, upstream)
	defer close9P()

	downstream := New(downstreamDir)
	_, err = downstream.Pull(ctx, cli, "/store", hash)
	if !errors.Is(err, ErrHashMismatch) || !strings.Contains(err.Error(), "store hash mismatch") {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	if downstream.Has(hash) {
		t.Fatal("corrupted tree must not be published into downstream store")
	}
	entries, err := os.ReadDir(downstreamDir)
	if err != nil {
		t.Fatalf("ReadDir(downstreamDir): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover staging directories after failed pull: %v", entries)
	}
}
