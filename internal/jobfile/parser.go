package jobfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseError reports a line-numbered syntax or validation error in a jobfile.
type ParseError struct {
	Line int
	Key  string
	Err  error
}

func (e *ParseError) Error() string {
	if e.Key != "" {
		return fmt.Sprintf("jobfile:%d (%s): %v", e.Line, e.Key, e.Err)
	}
	return fmt.Sprintf("jobfile:%d: %v", e.Line, e.Err)
}

func (e *ParseError) Unwrap() error { return e.Err }

// Parse decodes and validates a jobfile(5) byte slice.
func Parse(data []byte) (*Spec, error) {
	return ParseReader(bytes.NewReader(data))
}

// ParseString decodes and validates a jobfile(5) UTF-8 string.
func ParseString(text string) (*Spec, error) {
	return ParseReader(strings.NewReader(text))
}

// ParseFile reads, decodes, and validates a jobfile(5) path from disk.
func ParseFile(path string) (*Spec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseReader(f)
}

// ParseReader decodes and validates a jobfile(5) stream.
func ParseReader(r io.Reader) (*Spec, error) {
	spec := DefaultSpec()
	seenScalar := make(map[string]int)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	lineNo := 0
	for sc.Scan() {
		lineNo++
		rawLine := strings.TrimRight(sc.Text(), "\r")
		trimmed := trimHorizSpace(rawLine)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}

		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx <= 0 {
			return nil, &ParseError{Line: lineNo, Err: errors.New("expected 'key = value'")}
		}
		key := trimHorizSpace(trimmed[:eqIdx])
		if err := validateKeySyntax(key); err != nil {
			return nil, &ParseError{Line: lineNo, Err: err}
		}
		rawRHS := trimHorizSpace(trimmed[eqIdx+1:])

		canonSlot := canonicalScalarSlot(key)
		if canonSlot != "" {
			if prevLine, dup := seenScalar[canonSlot]; dup {
				return nil, &ParseError{
					Line: lineNo,
					Key:  key,
					Err:  fmt.Errorf("duplicate key (first defined on line %d)", prevLine),
				}
			}
			seenScalar[canonSlot] = lineNo
		}

		if key == "exec" {
			argv, err := parseExecRHS(rawRHS)
			if err != nil {
				return nil, &ParseError{Line: lineNo, Key: key, Err: err}
			}
			spec.Exec = argv
			continue
		}

		val, err := parseValueRHS(rawRHS)
		if err != nil {
			return nil, &ParseError{Line: lineNo, Key: key, Err: err}
		}
		if err := applyKeyValue(&spec, key, val); err != nil {
			return nil, &ParseError{Line: lineNo, Key: key, Err: err}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("jobfile: scan failed: %w", err)
	}

	if _, ok := seenScalar["name"]; !ok {
		return nil, errors.New("jobfile: missing required key \"name\"")
	}
	if _, ok := seenScalar["root"]; !ok {
		return nil, errors.New("jobfile: missing required key \"root\"")
	}
	if _, ok := seenScalar["exec"]; !ok {
		return nil, errors.New("jobfile: missing required key \"exec\"")
	}

	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &spec, nil
}

func canonicalScalarSlot(key string) string {
	switch key {
	case "env", "bind_ro", "bind_rw", "dev", "publish", "consume", "secret":
		return ""
	case "ready", "ready_unix", "ready_tcp", "ready_delay":
		return "ready"
	default:
		return key
	}
}

func applyKeyValue(spec *Spec, key, val string) error {
	if val == "" {
		return errors.New("empty value")
	}
	switch key {
	case "name":
		spec.Name = val
	case "root":
		spec.Root = val
	case "workdir":
		spec.Workdir = val
	case "env":
		if err := validateEnvEntry(val); err != nil {
			return err
		}
		spec.Env = append(spec.Env, val)

	case "os":
		list, err := parseCSVTokens(val)
		if err != nil {
			return err
		}
		spec.OS = list
	case "arch":
		list, err := parseCSVTokens(val)
		if err != nil {
			return err
		}
		spec.Arch = list
	case "replicas":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 10000 {
			return fmt.Errorf("invalid replicas %q", val)
		}
		spec.Replicas = n
	case "spread":
		sp, err := parseSpread(val)
		if err != nil {
			return err
		}
		spec.Spread = sp

	case "uid":
		u, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid uid %q", val)
		}
		spec.UID = uint32(u)
		spec.HasUID = true
	case "gid":
		g, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid gid %q", val)
		}
		spec.GID = uint32(g)
		spec.HasGID = true
	case "mem_max":
		n, err := ParseBytes(val)
		if err != nil {
			return err
		}
		spec.MemMax = n
	case "cpu_max":
		c, err := strconv.ParseUint(val, 10, 32)
		if err != nil || c == 0 {
			return fmt.Errorf("invalid cpu_max %q (expected positive percentage)", val)
		}
		spec.CPUMax = uint32(c)
	case "pids_max":
		p, err := strconv.ParseUint(val, 10, 32)
		if err != nil || p == 0 {
			return fmt.Errorf("invalid pids_max %q", val)
		}
		spec.PidsMax = uint32(p)
	case "nofile":
		nf, err := strconv.ParseUint(val, 10, 64)
		if err != nil || nf == 0 {
			return fmt.Errorf("invalid nofile %q", val)
		}
		spec.NoFile = nf
	case "restart":
		switch RestartPolicy(val) {
		case RestartOnFailure, RestartAlways, RestartNever:
			spec.Restart = RestartPolicy(val)
		default:
			return fmt.Errorf("unsupported restart policy %q (want always, on-failure, or never)", val)
		}
	case "backoff":
		d, err := time.ParseDuration(val)
		if err != nil || d < 0 || d > 24*time.Hour {
			return fmt.Errorf("invalid backoff duration %q", val)
		}
		spec.Backoff = d

	case "host_net":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean %q for host_net", val)
		}
		spec.HostNet = b
	case "bind_ro":
		bm, err := parseBindMount(val, true)
		if err != nil {
			return err
		}
		spec.BindRO = append(spec.BindRO, bm)
	case "bind_rw":
		bm, err := parseBindMount(val, false)
		if err != nil {
			return err
		}
		spec.BindRW = append(spec.BindRW, bm)

	case "cpuset":
		if err := ValidateIndexList(val, 16383); err != nil {
			return err
		}
		spec.CPUSet = val
	case "numa_mems":
		if err := ValidateIndexList(val, 1023); err != nil {
			return err
		}
		spec.NUMAMems = val
	case "memlock":
		if val == "unlimited" {
			spec.MemLock = MemLockLimit{Unlimited: true}
		} else {
			n, err := ParseBytes(val)
			if err != nil {
				return fmt.Errorf("invalid memlock %q: %w", val, err)
			}
			spec.MemLock = MemLockLimit{Bytes: n}
		}
	case "dev":
		if err := validateDevicePath(val); err != nil {
			return err
		}
		spec.Devices = append(spec.Devices, val)

	case "publish":
		sb, err := parseServiceBind(val)
		if err != nil {
			return err
		}
		spec.Publish = append(spec.Publish, sb)
	case "consume":
		sb, err := parseServiceBind(val)
		if err != nil {
			return err
		}
		spec.Consume = append(spec.Consume, sb)
	case "secret":
		sm, err := parseSecretMount(val)
		if err != nil {
			return err
		}
		spec.Secrets = append(spec.Secrets, sm)

	case "ready":
		rp, err := parseReady(val)
		if err != nil {
			return err
		}
		spec.Ready = rp
	case "ready_unix":
		rp, err := parseReady("unix:" + val)
		if err != nil {
			return err
		}
		spec.Ready = rp
	case "ready_tcp":
		rp, err := parseReady("tcp:" + val)
		if err != nil {
			return err
		}
		spec.Ready = rp
	case "ready_delay":
		rp, err := parseReady("delay:" + val)
		if err != nil {
			return err
		}
		spec.Ready = rp

	default:
		return fmt.Errorf("unknown key %q", key)
	}
	return nil
}

func validateKeySyntax(key string) error {
	if key == "" {
		return errors.New("empty key")
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9' && i > 0) || c == '_'
		if !ok {
			return fmt.Errorf("invalid key %q", key)
		}
	}
	return nil
}

// parseValueRHS extracts either a single double-quoted literal or an unquoted
// value stripped of trailing inline `#` comments.
func parseValueRHS(rhs string) (string, error) {
	if rhs == "" {
		return "", errors.New("missing value")
	}
	if rhs[0] == '"' {
		unquoted, rest, err := consumeDoubleQuoted(rhs)
		if err != nil {
			return "", err
		}
		tail := trimHorizSpace(rest)
		if tail != "" && tail[0] != '#' {
			return "", fmt.Errorf("unexpected trailing characters %q after quoted value", tail)
		}
		return unquoted, nil
	}
	clean, err := stripInlineComment(rhs)
	if err != nil {
		return "", err
	}
	return trimHorizSpace(clean), nil
}

func parseExecRHS(rhs string) ([]string, error) {
	if rhs == "" {
		return nil, errors.New("missing exec command")
	}
	cmdLine := ""
	if rhs[0] == '"' {
		unquoted, rest, err := consumeDoubleQuoted(rhs)
		if err != nil {
			return nil, err
		}
		tail := trimHorizSpace(rest)
		if tail == "" || tail[0] == '#' {
			cmdLine = unquoted
		}
	}
	if cmdLine == "" {
		clean, err := stripInlineComment(rhs)
		if err != nil {
			return nil, err
		}
		cmdLine = trimHorizSpace(clean)
	}
	return SplitExec(cmdLine)
}

// SplitExec tokenizes an exec command string into an argv slice without a shell,
// supporting single quotes, double quotes with backslash escapes, and unquoted escapes.
func SplitExec(cmd string) ([]string, error) {
	var argv []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' {
				i++
				if i >= len(cmd) {
					return nil, errors.New("unterminated escape inside double quotes")
				}
				b, err := decodeEscapeByte(cmd[i])
				if err != nil {
					return nil, err
				}
				cur.WriteByte(b)
				continue
			}
			cur.WriteByte(c)
		default:
			if c == ' ' || c == '\t' {
				if inToken {
					argv = append(argv, cur.String())
					cur.Reset()
					inToken = false
				}
				continue
			}
			inToken = true
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '\\':
				i++
				if i >= len(cmd) {
					return nil, errors.New("trailing backslash in exec")
				}
				cur.WriteByte(cmd[i])
			default:
				cur.WriteByte(c)
			}
		}
	}

	if inSingle {
		return nil, errors.New("unterminated single quote in exec")
	}
	if inDouble {
		return nil, errors.New("unterminated double quote in exec")
	}
	if inToken {
		argv = append(argv, cur.String())
	}
	if len(argv) == 0 {
		return nil, errors.New("empty exec command")
	}
	if err := validateCleanAbsPath(argv[0], false); err != nil {
		return nil, fmt.Errorf("exec binary %q: %w", argv[0], err)
	}
	return argv, nil
}

func consumeDoubleQuoted(s string) (val string, rest string, err error) {
	if len(s) == 0 || s[0] != '"' {
		return "", s, errors.New("expected opening '\"'")
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			return b.String(), s[i+1:], nil
		}
		if c == '\\' {
			i++
			if i >= len(s) {
				return "", "", errors.New("unterminated escape sequence")
			}
			esc, derr := decodeEscapeByte(s[i])
			if derr != nil {
				return "", "", derr
			}
			b.WriteByte(esc)
			continue
		}
		b.WriteByte(c)
	}
	return "", "", errors.New("unterminated double-quoted string")
}

func decodeEscapeByte(c byte) (byte, error) {
	switch c {
	case '"':
		return '"', nil
	case '\\':
		return '\\', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	default:
		return 0, fmt.Errorf("unsupported escape sequence \\%c", c)
	}
}

func stripInlineComment(s string) (string, error) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
		case inDouble:
			if c == '\\' {
				i++
				if i >= len(s) {
					return "", errors.New("unterminated escape sequence")
				}
				continue
			}
			if c == '"' {
				inDouble = false
			}
		default:
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '#':
				return s[:i], nil
			}
		}
	}
	if inSingle || inDouble {
		return "", errors.New("unterminated quote")
	}
	return s, nil
}

func parseCSVTokens(val string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(val, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			return nil, fmt.Errorf("empty list element in %q", val)
		}
		if err := validateIdentifier(tok, 32); err != nil {
			return nil, fmt.Errorf("invalid token %q: %w", tok, err)
		}
		if !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	return out, nil
}

func parseSpread(val string) (SpreadSpec, error) {
	switch val {
	case "node", "host":
		return SpreadSpec{Mode: SpreadNode}, nil
	case "any":
		return SpreadSpec{Mode: SpreadAny}, nil
	}
	if node, ok := strings.CutPrefix(val, "pin:"); ok {
		if err := validateNodeName(node); err != nil {
			return SpreadSpec{}, fmt.Errorf("invalid spread pin node %q: %w", node, err)
		}
		return SpreadSpec{Mode: SpreadPin, Node: node}, nil
	}
	return SpreadSpec{}, fmt.Errorf("invalid spread %q (want node, any, or pin:<nodename>)", val)
}

func parseBindMount(val string, readOnly bool) (BindMount, error) {
	src, dst, ok := strings.Cut(val, ":")
	if !ok || strings.Contains(dst, ":") {
		return BindMount{}, fmt.Errorf("expected <host_abs_path>:<sandbox_abs_path>, got %q", val)
	}
	bm := BindMount{
		Source:   strings.TrimSpace(src),
		Target:   strings.TrimSpace(dst),
		ReadOnly: readOnly,
	}
	if err := validateCleanAbsPath(bm.Source, false); err != nil {
		return BindMount{}, fmt.Errorf("source %q: %w", bm.Source, err)
	}
	if err := validateCleanAbsPath(bm.Target, false); err != nil {
		return BindMount{}, fmt.Errorf("target %q: %w", bm.Target, err)
	}
	return bm, nil
}

func parseServiceBind(val string) (ServiceBind, error) {
	parts := strings.SplitN(val, ":", 3)
	if len(parts) != 3 {
		return ServiceBind{}, fmt.Errorf("expected <service>:<unix|tcp>:<target>, got %q", val)
	}
	sb := ServiceBind{
		Service: strings.TrimSpace(parts[0]),
		Proto:   strings.TrimSpace(parts[1]),
		Target:  strings.TrimSpace(parts[2]),
	}
	if err := validateServiceBind(sb); err != nil {
		return ServiceBind{}, err
	}
	return sb, nil
}

func parseSecretMount(val string) (SecretMount, error) {
	left, right, ok := strings.Cut(val, "->")
	if !ok {
		return SecretMount{}, fmt.Errorf("expected '<file>:<key> -> <fd:N|mem:/path>', got %q", val)
	}
	left = trimHorizSpace(left)
	right = trimHorizSpace(right)

	colonIdx := strings.LastIndexByte(left, ':')
	if colonIdx <= 0 || colonIdx == len(left)-1 {
		return SecretMount{}, fmt.Errorf("expected '<file>:<key>' on left side of secret, got %q", left)
	}
	sm := SecretMount{
		SourceFile: left[:colonIdx],
		Key:        left[colonIdx+1:],
	}

	kindStr, targetStr, ok := strings.Cut(right, ":")
	if !ok {
		return SecretMount{}, fmt.Errorf("expected 'fd:<N>' or 'mem:<abs_path>', got %q", right)
	}
	switch SecretTargetKind(kindStr) {
	case SecretFD:
		fd, err := strconv.Atoi(targetStr)
		if err != nil {
			return SecretMount{}, fmt.Errorf("invalid secret fd %q", targetStr)
		}
		sm.Kind = SecretFD
		sm.FD = fd
	case SecretMem:
		sm.Kind = SecretMem
		sm.Path = targetStr
	default:
		return SecretMount{}, fmt.Errorf("unsupported secret target %q (want fd or mem)", kindStr)
	}

	if err := validateSecretMount(sm); err != nil {
		return SecretMount{}, err
	}
	return sm, nil
}

func parseReady(val string) (ReadyProbe, error) {
	fields := strings.Fields(val)
	if len(fields) == 0 || len(fields) > 2 {
		return ReadyProbe{}, fmt.Errorf("expected '<unix|tcp>:<target> [timeout]' or 'delay:<duration>', got %q", val)
	}
	kindStr, target, ok := strings.Cut(fields[0], ":")
	if !ok || target == "" {
		return ReadyProbe{}, fmt.Errorf("expected '<unix|tcp|delay>:<target>', got %q", fields[0])
	}

	switch ReadyKind(kindStr) {
	case ReadyDelay:
		if len(fields) != 1 {
			return ReadyProbe{}, errors.New("delay readiness gate takes a single duration (e.g. delay:2s)")
		}
		d, err := time.ParseDuration(target)
		if err != nil {
			return ReadyProbe{}, fmt.Errorf("invalid ready delay %q: %w", target, err)
		}
		rp := ReadyProbe{Kind: ReadyDelay, Timeout: d}
		return rp, validateReadyProbe(rp)

	case ReadyUnix, ReadyTCP:
		timeout := DefaultReadyTimeout
		if len(fields) == 2 {
			d, err := time.ParseDuration(fields[1])
			if err != nil {
				return ReadyProbe{}, fmt.Errorf("invalid ready timeout %q: %w", fields[1], err)
			}
			timeout = d
		}
		rp := ReadyProbe{
			Kind:    ReadyKind(kindStr),
			Target:  target,
			Timeout: timeout,
		}
		return rp, validateReadyProbe(rp)

	default:
		return ReadyProbe{}, fmt.Errorf("unsupported readiness gate %q", kindStr)
	}
}

func trimHorizSpace(s string) string {
	return strings.Trim(s, " \t")
}

func formatValue(v string) string {
	if v == "" || trimHorizSpace(v) != v {
		return quoteString(v)
	}
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '"', '\\', '#', '\n', '\r', '\t':
			return quoteString(v)
		}
	}
	return v
}

func formatExecValue(argv []string) string {
	if len(argv) == 1 && !needsExecTokenQuote(argv[0]) {
		return formatValue(argv[0])
	}
	parts := make([]string, len(argv))
	for i, arg := range argv {
		if needsExecTokenQuote(arg) {
			parts[i] = quoteString(arg)
		} else {
			parts[i] = arg
		}
	}
	return quoteString(strings.Join(parts, " "))
}

func needsExecTokenQuote(s string) bool {
	if s == "" {
		return true
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r', '"', '\'', '\\', '#':
			return true
		}
	}
	return false
}

func quoteString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
