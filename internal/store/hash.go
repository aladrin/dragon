// Package store implements dragon's content-addressed /store/<sha256> artifact
// directory packager, deterministic Merkle tree SHA-256 verifier, zero-copy
// read-only 9P2000 exporter, and pipelined 1 MiB-frame 9P tree puller.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// DefaultDir is the canonical host directory holding unpacked /store/<sha256> trees.
	DefaultDir = "/var/dragon/store"

	hashFormatHeader = "dragon-store-v1\n"
)

var (
	// ErrInvalidHash indicates a malformed /store/<sha256> digest string.
	ErrInvalidHash = errors.New("store: invalid sha256 digest")
	// ErrHashMismatch indicates an artifact tree's computed digest did not match its expected sha256.
	ErrHashMismatch = errors.New("store: store hash mismatch")
)

// ValidateHash checks that h is a 64-character lowercase hexadecimal SHA-256 digest.
func ValidateHash(h string) error {
	if len(h) != 64 {
		return fmt.Errorf("%w %q (want 64 lowercase hex chars)", ErrInvalidHash, h)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w %q", ErrInvalidHash, h)
		}
	}
	return nil
}

// ParseStoreRef normalizes either "<sha256>" or "/store/<sha256>" into its 64-hex digest.
func ParseStoreRef(ref string) (string, error) {
	s := strings.TrimSpace(ref)
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimPrefix(s, "/store/")
	if err := ValidateHash(s); err != nil {
		return "", err
	}
	return s, nil
}

// HashTree computes the deterministic, OS-independent Merkle tree SHA-256 digest
// of rootDir across sorted relative paths, normalized executable permissions
// (0555 vs 0444), file byte contents, and contained relative symlink targets.
func HashTree(rootDir string) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	st, err := os.Stat(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("store: stat %s: %w", cleanRoot, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("store: %s is not a directory", cleanRoot)
	}

	h := sha256.New()
	_, _ = io.WriteString(h, hashFormatHeader)
	if err := hashSubdir(h, cleanRoot, ""); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashSubdir(h hash.Hash, hostDir, relPrefix string) error {
	entries, err := os.ReadDir(hostDir)
	if err != nil {
		return fmt.Errorf("store: readdir %s: %w", hostDir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if err := validateEntryName(name); err != nil {
			return err
		}
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		full := filepath.Join(hostDir, name)
		info, err := os.Lstat(full)
		if err != nil {
			return fmt.Errorf("store: lstat %s: %w", full, err)
		}
		mode := info.Mode()

		switch {
		case mode.IsDir():
			_, _ = fmt.Fprintf(h, "dir %d:%s\n", len(rel), rel)
			if err := hashSubdir(h, full, rel); err != nil {
				return err
			}

		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return fmt.Errorf("store: readlink %s: %w", full, err)
			}
			if err := validateRelativeSymlink(rel, target); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(h, "sym %d:%s -> %d:%s\n", len(rel), rel, len(target), target)

		case mode.IsRegular():
			permStr := "0444"
			if mode.Perm()&0o111 != 0 {
				permStr = "0555"
			}
			fileSum, size, err := hashFileBytes(full)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(h, "file %s %d %s %d:%s\n", permStr, size, fileSum, len(rel), rel)

		default:
			return fmt.Errorf("store: unsupported special file %s (%s)", rel, mode.String())
		}
	}
	return nil
}

func hashFileBytes(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, fmt.Errorf("store: open %s: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	fh := sha256.New()
	n, err := io.Copy(fh, f)
	if err != nil {
		return "", 0, fmt.Errorf("store: read %s: %w", filePath, err)
	}
	return hex.EncodeToString(fh.Sum(nil)), n, nil
}

func validateEntryName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("store: invalid directory entry %q", name)
	}
	if strings.IndexByte(name, '/') >= 0 || strings.IndexByte(name, 0) >= 0 {
		return fmt.Errorf("store: entry %q contains forbidden separator", name)
	}
	return nil
}

func validateRelativeSymlink(relPath, target string) error {
	if target == "" || strings.IndexByte(target, 0) >= 0 {
		return fmt.Errorf("store: invalid empty or NUL symlink target at %s", relPath)
	}
	if strings.HasPrefix(target, "/") || filepath.IsAbs(target) || strings.ContainsRune(target, '\\') {
		return fmt.Errorf("store: symlink %s -> %q must be a relative POSIX path", relPath, target)
	}
	var stack []string
	dir := path.Dir(relPath)
	if dir != "." && dir != "/" && dir != "" {
		stack = strings.Split(dir, "/")
	}
	for _, seg := range strings.Split(target, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return fmt.Errorf("store: symlink %s -> %q escapes artifact root", relPath, target)
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
		}
	}
	return nil
}
