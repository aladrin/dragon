package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/sandbox"
)

var sopsLeafPrefix = "ENC[AES256" + "_GCM,"

// Unsealer holds keeper-side age identities (hybrid ML-KEM-768+X25519 or
// classical X25519) in memory and unseals SOPS v3 (YAML, JSON, dotenv) and
// standalone .age secret files on demand.
type Unsealer struct {
	baseDir string

	mu         sync.RWMutex
	identities []*AgeIdentity
}

// Config configures a keeper-side factotum Unsealer.
type Config struct {
	BaseDir       string
	AgeKeyFile    string
	AgeIdentities []*AgeIdentity
}

// NewUnsealer constructs a keeper-side secret Unsealer rooted at cfg.BaseDir.
func NewUnsealer(cfg Config) (*Unsealer, error) {
	var ids []*AgeIdentity
	if len(cfg.AgeIdentities) > 0 {
		ids = append(ids, cfg.AgeIdentities...)
	}
	if strings.TrimSpace(cfg.AgeKeyFile) != "" {
		loaded, err := LoadAgeIdentitiesFile(cfg.AgeKeyFile)
		if err != nil {
			return nil, err
		}
		ids = append(ids, loaded...)
	}
	base := cfg.BaseDir
	if base != "" {
		abs, err := filepath.Abs(base)
		if err != nil {
			return nil, err
		}
		base = abs
	}
	return &Unsealer{
		baseDir:    base,
		identities: ids,
	}, nil
}

// HasIdentities reports whether at least one age identity is loaded.
func (u *Unsealer) HasIdentities() bool {
	u.mu.RLock()
	n := len(u.identities)
	u.mu.RUnlock()
	return n > 0
}

// Close zeroes all retained age secret scalars in memory.
func (u *Unsealer) Close() error {
	u.mu.Lock()
	for _, id := range u.identities {
		id.Zero()
	}
	u.identities = nil
	u.mu.Unlock()
	return nil
}

// ResolveMount unseals sm.SourceFile:sm.Key strictly in memory.
// Callers must zero the returned slice via sandbox.ZeroBytes after delivery.
func (u *Unsealer) ResolveMount(sm jobfile.SecretMount) ([]byte, error) {
	return u.UnsealFileKey(sm.SourceFile, sm.Key)
}

// UnsealFileKey reads relOrPath (contained inside BaseDir when BaseDir is set)
// and decrypts keyPath (dotted path such as "session_key" or "db.password").
func (u *Unsealer) UnsealFileKey(relOrPath, keyPath string) ([]byte, error) {
	u.mu.RLock()
	ids := append([]*AgeIdentity(nil), u.identities...)
	u.mu.RUnlock()
	if len(ids) == 0 {
		return nil, errors.New("secrets: no age identities configured on keeper")
	}

	resolved, err := u.resolveContainedPath(relOrPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return nil, fmt.Errorf("secrets: read %s: %w", relOrPath, err)
	}

	ext := strings.ToLower(filepath.Ext(resolved))
	if ext == ".age" {
		if keyPath != "" && keyPath != "." && keyPath != "raw" {
			return nil, fmt.Errorf("secrets: standalone .age file %s requires key 'raw' or '.' (got %q)", relOrPath, keyPath)
		}
		return DecryptAge(raw, ids)
	}
	return UnsealSOPSBytes(raw, ext, keyPath, ids)
}

func (u *Unsealer) resolveContainedPath(p string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." {
		return "", errors.New("secrets: empty secret source file")
	}
	if u.baseDir == "" {
		return clean, nil
	}
	target := clean
	if !filepath.IsAbs(target) {
		target = filepath.Join(u.baseDir, target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if !isWithinDir(u.baseDir, absTarget) {
		return "", fmt.Errorf("secrets: path %q escapes base directory %q", p, u.baseDir)
	}
	realBase, err := filepath.EvalSymlinks(u.baseDir)
	if err == nil {
		if realTarget, terr := filepath.EvalSymlinks(absTarget); terr == nil {
			if !isWithinDir(realBase, realTarget) {
				return "", fmt.Errorf("secrets: symlink %q escapes base directory", p)
			}
		}
	}
	return absTarget, nil
}

func isWithinDir(base, candidate string) bool {
	base = filepath.Clean(base)
	candidate = filepath.Clean(candidate)
	return candidate == base || strings.HasPrefix(candidate, base+string(filepath.Separator))
}

// UnsealSOPSBytes parses a SOPS v3 YAML (.yaml/.yml), JSON (.json), or dotenv (.env)
// document, unwraps the 32-byte AES-256 DEK from sops.age, and decrypts keyPath
// verifying SOPS's full colon-delimited tree-path GCM AAD.
func UnsealSOPSBytes(docBytes []byte, formatHint, keyPath string, identities []*AgeIdentity) ([]byte, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil, errors.New("secrets: empty secret key selector")
	}
	var (
		root map[string]any
		err  error
	)
	switch strings.ToLower(strings.TrimSpace(formatHint)) {
	case ".json", "json":
		err = json.Unmarshal(docBytes, &root)
	case ".env", "env", "dotenv":
		root, err = parseSOPSDotenv(string(docBytes))
	default:
		// JSON is a valid YAML 1.2 subset; try JSON first if leading '{'.
		trimmed := strings.TrimSpace(string(docBytes))
		if strings.HasPrefix(trimmed, "{") {
			err = json.Unmarshal(docBytes, &root)
		} else {
			root, err = parseSOPSYAML(string(docBytes))
		}
	}
	if err != nil {
		return nil, fmt.Errorf("secrets: parse sops document: %w", err)
	}

	dek, err := unwrapSOPSDataKey(root, identities)
	if err != nil {
		return nil, err
	}
	defer sandbox.ZeroBytes(dek)

	segments, rawVal, err := lookupTreeKey(root, keyPath)
	if err != nil {
		return nil, err
	}
	strVal, ok := rawVal.(string)
	if !ok {
		return nil, fmt.Errorf("secrets: key %q is not a scalar string leaf (%T)", keyPath, rawVal)
	}
	if !strings.HasPrefix(strVal, sopsLeafPrefix) {
		return nil, fmt.Errorf("secrets: key %q is not an encrypted SOPS AES256_GCM value", keyPath)
	}
	aad := strings.Join(segments, ":") + ":"
	return decryptSOPSLeaf(dek, strVal, []byte(aad))
}

func unwrapSOPSDataKey(root map[string]any, identities []*AgeIdentity) ([]byte, error) {
	sopsRaw, ok := root["sops"]
	if !ok {
		return nil, errors.New("secrets: missing top-level 'sops' metadata stanza")
	}
	sopsMap, ok := sopsRaw.(map[string]any)
	if !ok {
		return nil, errors.New("secrets: malformed 'sops' metadata stanza")
	}
	ageRaw, ok := sopsMap["age"]
	if !ok {
		return nil, errors.New("secrets: sops metadata contains no 'age' recipients")
	}
	ageList, ok := ageRaw.([]any)
	if !ok || len(ageList) == 0 {
		return nil, errors.New("secrets: empty sops.age recipient list")
	}

	var lastErr error
	for _, item := range ageList {
		m, isMap := item.(map[string]any)
		if !isMap {
			continue
		}
		encStr, hasEnc := m["enc"].(string)
		if !hasEnc || strings.TrimSpace(encStr) == "" {
			continue
		}
		dek, err := DecryptAge([]byte(encStr), identities)
		if err == nil {
			if len(dek) != 32 {
				sandbox.ZeroBytes(dek)
				return nil, fmt.Errorf("secrets: unwrapped SOPS DEK is %d bytes, want 32", len(dek))
			}
			return dek, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoMatchingIdentity
}

func lookupTreeKey(root map[string]any, keyPath string) ([]string, any, error) {
	// Fast path: exact flat key (common in .env files with underscores/dots).
	if v, ok := root[keyPath]; ok && keyPath != "sops" {
		return []string{keyPath}, v, nil
	}
	parts := strings.Split(keyPath, ".")
	if len(parts) > 0 && parts[0] == "sops" {
		return nil, nil, errors.New("secrets: cannot select reserved 'sops' metadata branch")
	}
	var cur any = root
	for _, seg := range parts {
		if seg == "" {
			return nil, nil, fmt.Errorf("secrets: invalid key path %q", keyPath)
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("secrets: key %q not found", keyPath)
		}
		next, exists := m[seg]
		if !exists {
			return nil, nil, fmt.Errorf("secrets: key %q not found", keyPath)
		}
		cur = next
	}
	return parts, cur, nil
}

func decryptSOPSLeaf(dek []byte, token string, aad []byte) ([]byte, error) {
	if !strings.HasPrefix(token, sopsLeafPrefix) || !strings.HasSuffix(token, "]") {
		return nil, errors.New("secrets: malformed SOPS ENC[...] envelope")
	}
	body := token[len(sopsLeafPrefix) : len(token)-1]

	var dataB64, ivB64, tagB64 string
	var hasData, hasIV, hasTag bool
	for _, part := range strings.Split(body, ",") {
		k, v, ok := strings.Cut(part, ":")
		if !ok {
			return nil, fmt.Errorf("secrets: malformed SOPS field %q", part)
		}
		switch k {
		case "data":
			dataB64, hasData = v, true
		case "iv":
			ivB64, hasIV = v, true
		case "tag":
			tagB64, hasTag = v, true
		}
	}
	if !hasData || !hasIV || !hasTag {
		return nil, errors.New("secrets: SOPS envelope missing data, iv, or tag")
	}
	ct, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		return nil, fmt.Errorf("secrets: decode SOPS data: %w", err)
	}
	iv, err := base64.StdEncoding.DecodeString(ivB64)
	if err != nil || len(iv) == 0 {
		return nil, fmt.Errorf("secrets: decode SOPS iv: %w", err)
	}
	tag, err := base64.StdEncoding.DecodeString(tagB64)
	if err != nil || len(tag) != 16 {
		return nil, fmt.Errorf("secrets: decode SOPS tag: %w", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return nil, err
	}

	sealed := make([]byte, len(ct)+len(tag))
	copy(sealed, ct)
	copy(sealed[len(ct):], tag)
	plain, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, errors.New("secrets: SOPS AES256_GCM authentication failed")
	}
	return plain, nil
}

func parseSOPSDotenv(text string) (map[string]any, error) {
	root := make(map[string]any)
	ageByIdx := make(map[int]map[string]any)
	maxIdx := -1

	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.ReplaceAll(v, `\n`, "\n")

		if rest, isAge := strings.CutPrefix(k, "sops_age__list_"); isAge {
			idxStr, fieldPart, hasMap := strings.Cut(rest, "__map_")
			if idx, perr := strconv.Atoi(idxStr); hasMap && perr == nil && idx >= 0 {
				entry := ageByIdx[idx]
				if entry == nil {
					entry = make(map[string]any)
					ageByIdx[idx] = entry
				}
				entry[fieldPart] = v
				if idx > maxIdx {
					maxIdx = idx
				}
				continue
			}
		}
		if strings.HasPrefix(k, "sops_") {
			continue
		}
		root[k] = v
	}

	var ageList []any
	for i := 0; i <= maxIdx; i++ {
		if entry, ok := ageByIdx[i]; ok {
			ageList = append(ageList, entry)
		}
	}
	root["sops"] = map[string]any{"age": ageList}
	return root, nil
}

type yamlLine struct {
	indent int
	text   string
}

func parseSOPSYAML(text string) (map[string]any, error) {
	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var lines []yamlLine
	for i := 0; i < len(rawLines); i++ {
		raw := rawLines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countIndent(raw)
		lines = append(lines, yamlLine{indent: indent, text: trimmed})

		// Preserve raw block-scalar lines (`|` or `|-`) verbatim without stripping '#' inside armor.
		if strings.HasSuffix(trimmed, ": |") || strings.HasSuffix(trimmed, ": |-") {
			var blockLines []string
			blockIndent := -1
			for i+1 < len(rawLines) {
				nextRaw := rawLines[i+1]
				if strings.TrimSpace(nextRaw) == "" {
					blockLines = append(blockLines, "")
					i++
					continue
				}
				ni := countIndent(nextRaw)
				if ni <= indent {
					break
				}
				if blockIndent < 0 {
					blockIndent = ni
				}
				cut := blockIndent
				if cut > len(nextRaw) {
					cut = len(nextRaw)
				}
				blockLines = append(blockLines, nextRaw[cut:])
				i++
			}
			val := strings.Join(blockLines, "\n")
			if strings.HasSuffix(trimmed, ": |") && val != "" && !strings.HasSuffix(val, "\n") {
				val += "\n"
			}
			keyPart := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(trimmed, "|-"), "|"))
			keyPart = strings.TrimSuffix(keyPart, ":")
			lines[len(lines)-1].text = strings.TrimSpace(keyPart) + ": " + strconv.Quote(val)
		}
	}

	idx := 0
	return parseYAMLMap(lines, &idx, 0)
}

func parseYAMLMap(lines []yamlLine, idx *int, minIndent int) (map[string]any, error) {
	out := make(map[string]any)
	for *idx < len(lines) {
		cur := lines[*idx]
		if cur.indent < minIndent || strings.HasPrefix(cur.text, "- ") || cur.text == "-" {
			break
		}
		k, rest, ok := cutYAMLKeyValue(cur.text)
		if !ok {
			return nil, fmt.Errorf("malformed YAML mapping line %q", cur.text)
		}
		*idx++
		if rest != "" {
			out[k] = parseYAMLScalar(rest)
			continue
		}
		if *idx >= len(lines) || lines[*idx].indent <= cur.indent {
			out[k] = map[string]any{}
			continue
		}
		next := lines[*idx]
		if strings.HasPrefix(next.text, "- ") || next.text == "-" {
			seq, err := parseYAMLSeq(lines, idx, next.indent)
			if err != nil {
				return nil, err
			}
			out[k] = seq
		} else {
			sub, err := parseYAMLMap(lines, idx, next.indent)
			if err != nil {
				return nil, err
			}
			out[k] = sub
		}
	}
	return out, nil
}

func parseYAMLSeq(lines []yamlLine, idx *int, seqIndent int) ([]any, error) {
	var out []any
	for *idx < len(lines) {
		cur := lines[*idx]
		if cur.indent < seqIndent || (!strings.HasPrefix(cur.text, "- ") && cur.text != "-") {
			break
		}
		itemText := strings.TrimSpace(strings.TrimPrefix(cur.text, "-"))
		*idx++
		if itemText == "" {
			if *idx < len(lines) && lines[*idx].indent > cur.indent {
				sub, err := parseYAMLMap(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, sub)
			}
			continue
		}
		if k, rest, isKV := cutYAMLKeyValue(itemText); isKV {
			itemMap := make(map[string]any)
			if rest != "" {
				itemMap[k] = parseYAMLScalar(rest)
			}
			if *idx < len(lines) && lines[*idx].indent > cur.indent {
				sub, err := parseYAMLMap(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				for sk, sv := range sub {
					itemMap[sk] = sv
				}
			}
			out = append(out, itemMap)
		} else {
			out = append(out, parseYAMLScalar(itemText))
		}
	}
	return out, nil
}

func cutYAMLKeyValue(s string) (string, string, bool) {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				key := strings.Trim(strings.TrimSpace(s[:i]), `"'`)
				val := strings.TrimSpace(s[i+1:])
				return key, val, key != ""
			}
		}
	}
	return "", "", false
}

func parseYAMLScalar(s string) any {
	if s == "[]" {
		return []any{}
	}
	if s == "{}" {
		return map[string]any{}
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

func countIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}
