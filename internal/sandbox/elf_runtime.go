package sandbox

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

var defaultELFLibDirs = []string{
	"/usr/lib",
	"/lib",
	"/usr/local/lib",
}

type elfDeps struct {
	interp string
	needed []string
	rpaths []string
	isELF  bool
}

// inspectELFDeps parses an ELF binary header and dynamic table if path is an ELF object.
// Non-existent or non-ELF files (such as shell scripts) return isELF=false, err=nil.
func inspectELFDeps(path string) (elfDeps, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return elfDeps{}, nil
		}
		return elfDeps{}, err
	}
	defer func() { _ = f.Close() }()

	ef, err := elf.NewFile(f)
	if err != nil {
		return elfDeps{}, nil
	}
	defer func() { _ = ef.Close() }()

	out := elfDeps{isELF: true}
	hasDynamic := false
	for _, prog := range ef.Progs {
		switch prog.Type {
		case elf.PT_INTERP:
			raw, rerr := io.ReadAll(io.LimitReader(prog.Open(), 4096))
			if rerr != nil {
				return out, fmt.Errorf("sandbox: read ELF PT_INTERP from %s: %w", path, rerr)
			}
			out.interp = strings.TrimRight(string(raw), "\x00\r\n")
		case elf.PT_DYNAMIC:
			hasDynamic = true
		}
	}
	if !hasDynamic {
		return out, nil
	}

	if libs, lerr := ef.ImportedLibraries(); lerr == nil {
		for _, lib := range libs {
			lib = strings.TrimSpace(lib)
			if lib != "" {
				out.needed = append(out.needed, lib)
			}
		}
	}
	for _, tag := range []elf.DynTag{elf.DT_RPATH, elf.DT_RUNPATH} {
		if vals, derr := ef.DynString(tag); derr == nil {
			for _, raw := range vals {
				for _, part := range strings.Split(raw, ":") {
					part = strings.TrimSpace(part)
					if part != "" {
						out.rpaths = append(out.rpaths, part)
					}
				}
			}
		}
	}
	return out, nil
}

// stageChrootELFRuntime inspects sandboxExec inside stageRoot and stages its
// PT_INTERP runtime linker and DT_NEEDED shared libraries read-only from hostRoot.
// Static ELF binaries and non-ELF scripts incur zero extra staged files.
func stageChrootELFRuntime(ctx context.Context, hostRoot, stageRoot, sandboxExec string) error {
	if sandboxExec == "" || !filepath.IsAbs(sandboxExec) {
		return nil
	}
	cleanStage := filepath.Clean(stageRoot)
	if cleanStage == "" || cleanStage == "/" || cleanStage == "." {
		return nil
	}
	if hostRoot == "" {
		hostRoot = "/"
	}

	stagedExec, err := joinContainedPath(cleanStage, sandboxExec)
	if err != nil {
		return err
	}
	deps, err := inspectELFDeps(stagedExec)
	if err != nil || !deps.isELF {
		return err
	}
	if deps.interp == "" && len(deps.needed) == 0 {
		return nil
	}

	tracker := newRuntimeStageTracker(cleanStage)
	defer tracker.sealAll()

	if deps.interp != "" {
		if !filepath.IsAbs(deps.interp) {
			return fmt.Errorf("sandbox: relative ELF interpreter %q in %s", deps.interp, sandboxExec)
		}
		if _, err := tracker.stageIfMissing(hostRoot, deps.interp); err != nil {
			return fmt.Errorf("sandbox: stage ELF interpreter %s: %w", deps.interp, err)
		}
	}

	type libReq struct {
		name   string
		origin string
		rpaths []string
	}

	execDir := filepath.Dir(filepath.Clean(sandboxExec))
	queue := make([]libReq, 0, len(deps.needed))
	for _, lib := range deps.needed {
		queue = append(queue, libReq{
			name:   lib,
			origin: execDir,
			rpaths: deps.rpaths,
		})
	}

	seen := make(map[string]struct{}, len(queue))
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		req := queue[0]
		queue = queue[1:]
		if _, done := seen[req.name]; done {
			continue
		}
		seen[req.name] = struct{}{}

		stagedLibPath, err := resolveAndStageSharedLib(hostRoot, tracker, req.name, req.origin, req.rpaths)
		if err != nil {
			return fmt.Errorf("sandbox: %w (required by %s)", err, sandboxExec)
		}

		subDeps, err := inspectELFDeps(stagedLibPath)
		if err != nil || !subDeps.isELF {
			continue
		}
		libSandboxDir := "/"
		if rel, rerr := filepath.Rel(cleanStage, filepath.Dir(stagedLibPath)); rerr == nil && rel != "." {
			libSandboxDir = "/" + filepath.ToSlash(rel)
		}
		mergedRPaths := slices.Concat(subDeps.rpaths, req.rpaths)
		for _, childLib := range subDeps.needed {
			if _, done := seen[childLib]; !done {
				queue = append(queue, libReq{
					name:   childLib,
					origin: libSandboxDir,
					rpaths: mergedRPaths,
				})
			}
		}
	}
	return nil
}

func resolveAndStageSharedLib(
	hostRoot string,
	tracker *runtimeStageTracker,
	libName string,
	originDir string,
	rpaths []string,
) (string, error) {
	if filepath.IsAbs(libName) {
		return tracker.stageIfMissing(hostRoot, libName)
	}
	if strings.ContainsRune(libName, '/') {
		return "", fmt.Errorf("unsupported relative shared library path %q", libName)
	}

	searchDirs := buildELFSearchDirs(originDir, rpaths)

	// Prefer a matching library already present inside the staged root artifact.
	for _, dir := range searchDirs {
		stageDir, err := joinContainedPath(tracker.stageRoot, dir)
		if err != nil {
			continue
		}
		if match := pickBestSOMatch(stageDir, libName); match != "" {
			return filepath.Join(stageDir, match), nil
		}
	}

	// Otherwise locate the highest-versioned matching shared object on hostRoot.
	for _, dir := range searchDirs {
		hostDir, err := joinContainedPath(hostRoot, dir)
		if err != nil {
			continue
		}
		if match := pickBestSOMatch(hostDir, libName); match != "" {
			return tracker.stageIfMissing(hostRoot, filepath.Join(dir, match))
		}
	}

	return "", fmt.Errorf("shared library %q not found in %v", libName, searchDirs)
}

func buildELFSearchDirs(originDir string, rpaths []string) []string {
	seen := make(map[string]struct{}, len(rpaths)+len(defaultELFLibDirs))
	var out []string
	add := func(p string) {
		clean := filepath.Clean(strings.TrimSpace(p))
		if !filepath.IsAbs(clean) || clean == "/" {
			return
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	for _, rp := range rpaths {
		expanded := strings.ReplaceAll(rp, "${ORIGIN}", originDir)
		expanded = strings.ReplaceAll(expanded, "$ORIGIN", originDir)
		add(expanded)
	}
	for _, def := range defaultELFLibDirs {
		add(def)
	}
	return out
}

func pickBestSOMatch(dir, needed string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var best string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		cand := e.Name()
		if !matchesSOName(cand, needed) {
			continue
		}
		if cand == needed {
			return cand
		}
		if best == "" || compareSOVersion(cand[len(needed)+1:], best[len(needed)+1:]) > 0 {
			best = cand
		}
	}
	return best
}

func matchesSOName(candidate, needed string) bool {
	if candidate == needed {
		return true
	}
	if !strings.HasPrefix(candidate, needed+".") {
		return false
	}
	rest := candidate[len(needed)+1:]
	if rest == "" {
		return false
	}
	parts := strings.Split(rest, ".")
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func compareSOVersion(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb uint64
		if i < len(pa) {
			va, _ = strconv.ParseUint(pa[i], 10, 64)
		}
		if i < len(pb) {
			vb, _ = strconv.ParseUint(pb[i], 10, 64)
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func joinContainedPath(root, absPath string) (string, error) {
	cleanRoot := filepath.Clean(root)
	rel := strings.TrimPrefix(filepath.Clean(absPath), "/")
	if cleanRoot == "/" {
		return "/" + rel, nil
	}
	joined := filepath.Join(cleanRoot, rel)
	if joined != cleanRoot && !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("sandbox: path %q escapes %q", absPath, cleanRoot)
	}
	return joined, nil
}

type runtimeStageTracker struct {
	stageRoot string
	sealDirs  []string
	seenSeal  map[string]struct{}
}

func newRuntimeStageTracker(stageRoot string) *runtimeStageTracker {
	return &runtimeStageTracker{
		stageRoot: stageRoot,
		seenSeal:  make(map[string]struct{}),
	}
}

func (t *runtimeStageTracker) ensureWritableDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if cleanDir == t.stageRoot || !strings.HasPrefix(cleanDir, t.stageRoot+string(filepath.Separator)) {
		return nil
	}
	if err := t.ensureWritableDir(filepath.Dir(cleanDir)); err != nil {
		return err
	}
	st, err := os.Stat(cleanDir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.Mkdir(cleanDir, 0o755); mkErr != nil {
			return mkErr
		}
		t.recordSeal(cleanDir)
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o200 == 0 {
		if chErr := os.Chmod(cleanDir, st.Mode().Perm()|0o200); chErr != nil {
			return chErr
		}
		t.recordSeal(cleanDir)
	}
	return nil
}

func (t *runtimeStageTracker) recordSeal(dir string) {
	if _, ok := t.seenSeal[dir]; !ok {
		t.seenSeal[dir] = struct{}{}
		t.sealDirs = append(t.sealDirs, dir)
	}
}

func (t *runtimeStageTracker) stageIfMissing(hostRoot, sandboxAbs string) (string, error) {
	dst, err := joinContainedPath(t.stageRoot, sandboxAbs)
	if err != nil {
		return "", err
	}
	if st, serr := os.Stat(dst); serr == nil && !st.IsDir() {
		return dst, nil
	}
	src, err := joinContainedPath(hostRoot, sandboxAbs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(src)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s is a directory", src)
	}
	if err := t.ensureWritableDir(filepath.Dir(dst)); err != nil {
		return "", err
	}
	perm := os.FileMode(0o444)
	if info.Mode().Perm()&0o111 != 0 {
		perm = 0o555
	}
	if err := copyFileReadOnly(src, dst, perm); err != nil {
		return "", err
	}
	return dst, nil
}

func (t *runtimeStageTracker) sealAll() {
	for i := len(t.sealDirs) - 1; i >= 0; i-- {
		_ = os.Chmod(t.sealDirs[i], 0o555)
	}
}
