// Package jobfile implements the deterministic lexer, parser, validator,
// and canonical formatter for dragon's flat key=value jobfile(5) grammar.
package jobfile

import (
	"errors"
	"fmt"
	"math"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RestartPolicy controls workload supervision after process exit.
type RestartPolicy string

const (
	RestartOnFailure RestartPolicy = "on-failure"
	RestartAlways    RestartPolicy = "always"
	RestartNever     RestartPolicy = "never"
)

// SpreadMode controls replica placement across cluster nodes.
type SpreadMode string

const (
	SpreadNode SpreadMode = "node"
	// SpreadHost is retained as a backward-compatible input alias for SpreadNode.
	SpreadHost SpreadMode = "host"
	SpreadAny  SpreadMode = "any"
	SpreadPin  SpreadMode = "pin"
)

// SpreadSpec describes how replicas of a job spread across nodes.
type SpreadSpec struct {
	Mode SpreadMode
	Node string
}

func (s SpreadSpec) String() string {
	if s.Mode == SpreadPin {
		return "pin:" + s.Node
	}
	if s.Mode == "" || s.Mode == SpreadHost {
		return string(SpreadNode)
	}
	return string(s.Mode)
}

// BindMount maps a host directory or file into the workload sandbox.
type BindMount struct {
	Source   string
	Target   string
	ReadOnly bool
}

func (b BindMount) String() string {
	return b.Source + ":" + b.Target
}

// ServiceBind declares a published or consumed L4 /svc byte-stream endpoint.
type ServiceBind struct {
	Service string
	Proto   string // "unix" or "tcp"
	Target  string // absolute socket path for unix, host:port for tcp
}

func (b ServiceBind) String() string {
	return b.Service + ":" + b.Proto + ":" + b.Target
}

// SecretTargetKind selects how an unsealed secret enters a workload sandbox.
type SecretTargetKind string

const (
	SecretFD  SecretTargetKind = "fd"
	SecretMem SecretTargetKind = "mem"
)

// SecretMount binds an encrypted SOPS/age secret key to an inherited file descriptor
// or ephemeral RAM-backed path inside the sandbox.
type SecretMount struct {
	SourceFile string
	Key        string
	Kind       SecretTargetKind
	FD         int
	Path       string
}

func (m SecretMount) String() string {
	if m.Kind == SecretFD {
		return fmt.Sprintf("%s:%s -> fd:%d", m.SourceFile, m.Key, m.FD)
	}
	return fmt.Sprintf("%s:%s -> mem:%s", m.SourceFile, m.Key, m.Path)
}

// MemLockLimit configures RLIMIT_MEMLOCK for pinned DMA / RDMA / GPU pages.
type MemLockLimit struct {
	Unlimited bool
	Bytes     uint64
}

// IsSet reports whether memlock was explicitly configured.
func (m MemLockLimit) IsSet() bool {
	return m.Unlimited || m.Bytes > 0
}

func (m MemLockLimit) String() string {
	if m.Unlimited {
		return "unlimited"
	}
	if m.Bytes == 0 {
		return ""
	}
	return FormatBytes(m.Bytes)
}

// ReadyKind identifies the synchronous readiness check mechanism.
type ReadyKind string

const (
	ReadyNone  ReadyKind = ""
	ReadyUnix  ReadyKind = "unix"
	ReadyTCP   ReadyKind = "tcp"
	ReadyDelay ReadyKind = "delay"

	// DefaultReadyTimeout applies to unix and tcp readiness gates when omitted.
	DefaultReadyTimeout = 5 * time.Second
)

// ReadyProbe defines the readiness gate checked before synchronous rollout succeeds.
type ReadyProbe struct {
	Kind    ReadyKind
	Target  string
	Timeout time.Duration
}

// IsSet reports whether a readiness gate is configured.
func (r ReadyProbe) IsSet() bool {
	return r.Kind != ReadyNone
}

func (r ReadyProbe) String() string {
	switch r.Kind {
	case ReadyUnix, ReadyTCP:
		to := r.Timeout
		if to <= 0 {
			to = DefaultReadyTimeout
		}
		return fmt.Sprintf("%s:%s %s", r.Kind, r.Target, to)
	case ReadyDelay:
		return fmt.Sprintf("delay:%s", r.Timeout)
	default:
		return ""
	}
}

// Spec is the parsed, validated representation of a jobfile(5) workload stanza.
type Spec struct {
	Name    string
	Root    string
	Exec    []string
	Workdir string
	Env     []string

	OS       []string
	Arch     []string
	Replicas int
	Spread   SpreadSpec

	UID     uint32
	HasUID  bool
	GID     uint32
	HasGID  bool
	MemMax  uint64
	CPUMax  uint32
	PidsMax uint32
	NoFile  uint64
	Restart RestartPolicy
	Backoff time.Duration

	HostNet bool
	BindRO  []BindMount
	BindRW  []BindMount

	CPUSet   string
	NUMAMems string
	MemLock  MemLockLimit
	Devices  []string

	Publish []ServiceBind
	Consume []ServiceBind
	Secrets []SecretMount
	Ready   ReadyProbe
}

// DefaultSpec returns a Spec initialized with documented jobfile(5) defaults.
func DefaultSpec() Spec {
	return Spec{
		Workdir:  "/",
		Replicas: 1,
		Spread:   SpreadSpec{Mode: SpreadNode},
		Restart:  RestartOnFailure,
		Backoff:  2 * time.Second,
	}
}

// StoreHash extracts the 64-character lowercase hex SHA-256 digest when Root
// references /store/<sha256>.
func (s *Spec) StoreHash() (string, bool) {
	const prefix = "/store/"
	if !strings.HasPrefix(s.Root, prefix) {
		return "", false
	}
	hash := strings.TrimPrefix(s.Root, prefix)
	if !isHexSHA256(hash) {
		return "", false
	}
	return hash, true
}

// MatchesPlatform reports whether goos/goarch satisfies s.OS and s.Arch constraints.
func (s *Spec) MatchesPlatform(goos, goarch string) bool {
	if len(s.OS) > 0 && !slices.Contains(s.OS, strings.ToLower(goos)) {
		return false
	}
	if len(s.Arch) > 0 && !slices.Contains(s.Arch, strings.ToLower(goarch)) {
		return false
	}
	return true
}

// Validate checks required fields, path safety, resource bounds, and target collisions.
func (s *Spec) Validate() error {
	if s == nil {
		return errors.New("jobfile: nil spec")
	}
	if err := validateIdentifier(s.Name, 64); err != nil {
		return fmt.Errorf("jobfile: invalid name %q: %w", s.Name, err)
	}
	if err := validateRootPath(s.Root); err != nil {
		return fmt.Errorf("jobfile: invalid root %q: %w", s.Root, err)
	}
	if len(s.Exec) == 0 {
		return errors.New("jobfile: missing required key \"exec\"")
	}
	if err := validateCleanAbsPath(s.Exec[0], false); err != nil {
		return fmt.Errorf("jobfile: invalid exec binary %q: %w", s.Exec[0], err)
	}
	workdir := s.Workdir
	if workdir == "" {
		workdir = "/"
	}
	if err := validateCleanAbsPath(workdir, true); err != nil {
		return fmt.Errorf("jobfile: invalid workdir %q: %w", s.Workdir, err)
	}
	for _, kv := range s.Env {
		if err := validateEnvEntry(kv); err != nil {
			return fmt.Errorf("jobfile: invalid env %q: %w", kv, err)
		}
	}
	if s.Replicas < 0 || s.Replicas > 10000 {
		return fmt.Errorf("jobfile: replicas %d out of range [0, 10000]", s.Replicas)
	}
	switch s.Spread.Mode {
	case "", SpreadNode, SpreadHost, SpreadAny:
		if s.Spread.Node != "" {
			return fmt.Errorf("jobfile: spread mode %q cannot specify node %q", s.Spread.Mode, s.Spread.Node)
		}
	case SpreadPin:
		if err := validateNodeName(s.Spread.Node); err != nil {
			return fmt.Errorf("jobfile: invalid spread pin node %q: %w", s.Spread.Node, err)
		}
	default:
		return fmt.Errorf("jobfile: unsupported spread mode %q", s.Spread.Mode)
	}
	switch s.Restart {
	case "", RestartOnFailure, RestartAlways, RestartNever:
	default:
		return fmt.Errorf("jobfile: invalid restart policy %q", s.Restart)
	}
	if s.Backoff < 0 || s.Backoff > 24*time.Hour {
		return fmt.Errorf("jobfile: backoff %s out of range", s.Backoff)
	}

	mountTargets := make(map[string]struct{}, len(s.BindRO)+len(s.BindRW))
	checkBinds := func(list []BindMount, wantRO bool) error {
		for _, bm := range list {
			if bm.ReadOnly != wantRO {
				return fmt.Errorf("jobfile: bind mount %s has mismatched ReadOnly=%v", bm, bm.ReadOnly)
			}
			if err := validateCleanAbsPath(bm.Source, false); err != nil {
				return fmt.Errorf("jobfile: invalid bind source %q: %w", bm.Source, err)
			}
			if err := validateCleanAbsPath(bm.Target, false); err != nil {
				return fmt.Errorf("jobfile: invalid bind target %q: %w", bm.Target, err)
			}
			if _, dup := mountTargets[bm.Target]; dup {
				return fmt.Errorf("jobfile: duplicate bind mount target %q", bm.Target)
			}
			mountTargets[bm.Target] = struct{}{}
		}
		return nil
	}
	if err := checkBinds(s.BindRO, true); err != nil {
		return err
	}
	if err := checkBinds(s.BindRW, false); err != nil {
		return err
	}

	if s.CPUSet != "" {
		if err := ValidateIndexList(s.CPUSet, 16383); err != nil {
			return fmt.Errorf("jobfile: invalid cpuset %q: %w", s.CPUSet, err)
		}
	}
	if s.NUMAMems != "" {
		if err := ValidateIndexList(s.NUMAMems, 1023); err != nil {
			return fmt.Errorf("jobfile: invalid numa_mems %q: %w", s.NUMAMems, err)
		}
	}

	seenDev := make(map[string]struct{}, len(s.Devices))
	for _, dev := range s.Devices {
		if err := validateDevicePath(dev); err != nil {
			return fmt.Errorf("jobfile: invalid dev %q: %w", dev, err)
		}
		if _, dup := seenDev[dev]; dup {
			return fmt.Errorf("jobfile: duplicate dev %q", dev)
		}
		seenDev[dev] = struct{}{}
	}

	pubNames := make(map[string]struct{}, len(s.Publish))
	svcTargets := make(map[string]struct{}, len(s.Publish)+len(s.Consume))
	for _, p := range s.Publish {
		if err := validateServiceBind(p); err != nil {
			return fmt.Errorf("jobfile: invalid publish %q: %w", p, err)
		}
		if _, dup := pubNames[p.Service]; dup {
			return fmt.Errorf("jobfile: duplicate published service %q", p.Service)
		}
		pubNames[p.Service] = struct{}{}
		tkey := p.Proto + ":" + p.Target
		if _, dup := svcTargets[tkey]; dup {
			return fmt.Errorf("jobfile: duplicate service socket/address %q", tkey)
		}
		svcTargets[tkey] = struct{}{}
	}
	for _, c := range s.Consume {
		if err := validateServiceBind(c); err != nil {
			return fmt.Errorf("jobfile: invalid consume %q: %w", c, err)
		}
		tkey := c.Proto + ":" + c.Target
		if _, dup := svcTargets[tkey]; dup {
			return fmt.Errorf("jobfile: duplicate service socket/address %q", tkey)
		}
		svcTargets[tkey] = struct{}{}
	}

	seenFD := make(map[int]struct{}, len(s.Secrets))
	seenMem := make(map[string]struct{}, len(s.Secrets))
	for _, sec := range s.Secrets {
		if err := validateSecretMount(sec); err != nil {
			return fmt.Errorf("jobfile: invalid secret %q: %w", sec, err)
		}
		if sec.Kind == SecretFD {
			if _, dup := seenFD[sec.FD]; dup {
				return fmt.Errorf("jobfile: duplicate secret fd:%d", sec.FD)
			}
			seenFD[sec.FD] = struct{}{}
		} else {
			if _, dup := seenMem[sec.Path]; dup {
				return fmt.Errorf("jobfile: duplicate secret mem:%s", sec.Path)
			}
			seenMem[sec.Path] = struct{}{}
		}
	}

	if s.Ready.IsSet() {
		if err := validateReadyProbe(s.Ready); err != nil {
			return fmt.Errorf("jobfile: invalid ready gate: %w", err)
		}
	}
	return nil
}

// Format renders s as canonical deterministic UTF-8 jobfile(5) text.
func (s *Spec) Format() string {
	var b strings.Builder
	writeKV := func(k, v string) {
		b.WriteString(k)
		b.WriteString(" = ")
		b.WriteString(formatValue(v))
		b.WriteByte('\n')
	}

	writeKV("name", s.Name)
	writeKV("root", s.Root)
	b.WriteString("exec = ")
	b.WriteString(formatExecValue(s.Exec))
	b.WriteByte('\n')

	workdir := s.Workdir
	if workdir == "" {
		workdir = "/"
	}
	writeKV("workdir", workdir)
	for _, kv := range s.Env {
		writeKV("env", kv)
	}

	if len(s.OS) > 0 {
		writeKV("os", strings.Join(s.OS, ","))
	}
	if len(s.Arch) > 0 {
		writeKV("arch", strings.Join(s.Arch, ","))
	}
	writeKV("replicas", strconv.Itoa(s.Replicas))
	writeKV("spread", s.Spread.String())

	if s.HasUID {
		writeKV("uid", strconv.FormatUint(uint64(s.UID), 10))
	}
	if s.HasGID {
		writeKV("gid", strconv.FormatUint(uint64(s.GID), 10))
	}
	if s.MemMax > 0 {
		writeKV("mem_max", FormatBytes(s.MemMax))
	}
	if s.CPUMax > 0 {
		writeKV("cpu_max", strconv.FormatUint(uint64(s.CPUMax), 10))
	}
	if s.PidsMax > 0 {
		writeKV("pids_max", strconv.FormatUint(uint64(s.PidsMax), 10))
	}
	if s.NoFile > 0 {
		writeKV("nofile", strconv.FormatUint(uint64(s.NoFile), 10))
	}
	restart := s.Restart
	if restart == "" {
		restart = RestartOnFailure
	}
	writeKV("restart", string(restart))
	writeKV("backoff", s.Backoff.String())

	if s.HostNet {
		writeKV("host_net", "true")
	}
	for _, bm := range s.BindRO {
		writeKV("bind_ro", bm.String())
	}
	for _, bm := range s.BindRW {
		writeKV("bind_rw", bm.String())
	}

	if s.CPUSet != "" {
		writeKV("cpuset", s.CPUSet)
	}
	if s.NUMAMems != "" {
		writeKV("numa_mems", s.NUMAMems)
	}
	if s.MemLock.IsSet() {
		writeKV("memlock", s.MemLock.String())
	}
	for _, dev := range s.Devices {
		writeKV("dev", dev)
	}

	for _, pub := range s.Publish {
		writeKV("publish", pub.String())
	}
	for _, con := range s.Consume {
		writeKV("consume", con.String())
	}
	for _, sec := range s.Secrets {
		writeKV("secret", sec.String())
	}
	if s.Ready.IsSet() {
		writeKV("ready", s.Ready.String())
	}
	return b.String()
}

// ParseBytes parses a positive byte quantity with optional K/M/G/T binary suffixes.
func ParseBytes(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty byte size")
	}
	idx := 0
	for idx < len(s) && s[idx] >= '0' && s[idx] <= '9' {
		idx++
	}
	if idx == 0 {
		return 0, fmt.Errorf("missing numeric prefix in %q", raw)
	}
	base, err := strconv.ParseUint(s[:idx], 10, 64)
	if err != nil {
		return 0, err
	}
	if base == 0 {
		return 0, errors.New("byte size must be greater than zero")
	}

	var mult uint64 = 1
	switch strings.ToUpper(strings.TrimSpace(s[idx:])) {
	case "", "B":
		mult = 1
	case "K", "KB", "KIB":
		mult = 1 << 10
	case "M", "MB", "MIB":
		mult = 1 << 20
	case "G", "GB", "GIB":
		mult = 1 << 30
	case "T", "TB", "TIB":
		mult = 1 << 40
	default:
		return 0, fmt.Errorf("unsupported byte unit %q", s[idx:])
	}
	if base > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size %q overflows int64 ceiling", raw)
	}
	return base * mult, nil
}

// FormatBytes renders n using the largest exact power-of-1024 unit suffix.
func FormatBytes(n uint64) string {
	type unit struct {
		suffix string
		size   uint64
	}
	for _, u := range []unit{
		{"T", 1 << 40},
		{"G", 1 << 30},
		{"M", 1 << 20},
		{"K", 1 << 10},
	} {
		if n >= u.size && n%u.size == 0 {
			return strconv.FormatUint(n/u.size, 10) + u.suffix
		}
	}
	return strconv.FormatUint(n, 10)
}

// ValidateIndexList verifies Linux cpuset/NUMA range lists such as "0-15" or "0,2,4-7".
func ValidateIndexList(spec string, maxIndex int) error {
	if spec == "" {
		return errors.New("empty index list")
	}
	for _, part := range strings.Split(spec, ",") {
		if part == "" {
			return errors.New("empty range element")
		}
		loStr, hiStr, hasDash := strings.Cut(part, "-")
		lo, err := parseNonNegInt(loStr, maxIndex)
		if err != nil {
			return err
		}
		if hasDash {
			if strings.Contains(hiStr, "-") {
				return fmt.Errorf("malformed range %q", part)
			}
			hi, err := parseNonNegInt(hiStr, maxIndex)
			if err != nil {
				return err
			}
			if hi < lo {
				return fmt.Errorf("descending range %d-%d", lo, hi)
			}
		}
	}
	return nil
}

func parseNonNegInt(s string, maxVal int) (int, error) {
	if s == "" {
		return 0, errors.New("missing index")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-numeric index %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > maxVal {
		return 0, fmt.Errorf("index %q out of bounds [0, %d]", s, maxVal)
	}
	return v, nil
}

func validateIdentifier(s string, maxLen int) error {
	if s == "" {
		return errors.New("empty identifier")
	}
	if len(s) > maxLen {
		return fmt.Errorf("exceeds %d bytes", maxLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !alnum {
			return errors.New("must start with an ASCII letter or digit")
		}
		if !alnum && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

func validateNodeName(s string) error {
	if s == "" || s == "." || s == ".." || len(s) > 128 {
		return errors.New("invalid node identifier")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

func validateCleanAbsPath(p string, allowRoot bool) error {
	if p == "" || p[0] != '/' {
		return errors.New("must be an absolute path starting with '/'")
	}
	if strings.IndexByte(p, 0) >= 0 {
		return errors.New("contains NUL byte")
	}
	if !allowRoot && p == "/" {
		return errors.New("cannot be '/'")
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path must be clean (want %q)", path.Clean(p))
	}
	return nil
}

func validateRootPath(p string) error {
	if err := validateCleanAbsPath(p, true); err != nil {
		return err
	}
	if p == "/store" || strings.HasPrefix(p, "/store/") {
		hash := strings.TrimPrefix(p, "/store/")
		if !isHexSHA256(hash) {
			return errors.New("/store root must be /store/<64-char lowercase hex sha256>")
		}
	}
	return nil
}

func validateDevicePath(p string) error {
	if err := validateCleanAbsPath(p, false); err != nil {
		return err
	}
	if !strings.HasPrefix(p, "/dev/") {
		return errors.New("device path must reside under /dev/")
	}
	return nil
}

func validateEnvEntry(kv string) error {
	k, _, ok := strings.Cut(kv, "=")
	if !ok || k == "" {
		return errors.New("expected KEY=VALUE")
	}
	if strings.IndexByte(kv, 0) >= 0 {
		return errors.New("contains NUL byte")
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		alpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		digit := c >= '0' && c <= '9'
		if (i == 0 && !alpha) || (!alpha && !digit) {
			return fmt.Errorf("invalid environment variable name %q", k)
		}
	}
	return nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("missing host in host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid TCP port %q", portStr)
	}
	return nil
}

func validateServiceBind(sb ServiceBind) error {
	if err := validateIdentifier(sb.Service, 128); err != nil {
		return fmt.Errorf("service name: %w", err)
	}
	switch sb.Proto {
	case "unix":
		return validateCleanAbsPath(sb.Target, false)
	case "tcp":
		return validateHostPort(sb.Target)
	default:
		return fmt.Errorf("unsupported service protocol %q", sb.Proto)
	}
}

func validateSecretMount(sm SecretMount) error {
	if sm.SourceFile == "" || strings.IndexByte(sm.SourceFile, 0) >= 0 {
		return errors.New("empty secret source path")
	}
	if path.Clean(sm.SourceFile) != sm.SourceFile {
		return fmt.Errorf("unclean secret source path %q", sm.SourceFile)
	}
	for _, seg := range strings.Split(sm.SourceFile, "/") {
		if seg == ".." || seg == "." {
			return errors.New("secret source path cannot contain '.' or '..'")
		}
	}
	if strings.TrimSpace(sm.Key) == "" || strings.ContainsAny(sm.Key, " \t\r\n\x00") {
		return fmt.Errorf("invalid secret key %q", sm.Key)
	}
	switch sm.Kind {
	case SecretFD:
		if sm.FD < 3 || sm.FD > 1024 {
			return fmt.Errorf("secret fd %d out of range [3, 1024]", sm.FD)
		}
	case SecretMem:
		if err := validateCleanAbsPath(sm.Path, false); err != nil {
			return fmt.Errorf("secret mem path: %w", err)
		}
	default:
		return fmt.Errorf("unsupported secret target kind %q", sm.Kind)
	}
	return nil
}

func validateReadyProbe(r ReadyProbe) error {
	switch r.Kind {
	case ReadyUnix:
		if err := validateCleanAbsPath(r.Target, false); err != nil {
			return err
		}
		if r.Timeout <= 0 || r.Timeout > time.Hour {
			return fmt.Errorf("ready timeout %s out of range", r.Timeout)
		}
	case ReadyTCP:
		if err := validateHostPort(r.Target); err != nil {
			return err
		}
		if r.Timeout <= 0 || r.Timeout > time.Hour {
			return fmt.Errorf("ready timeout %s out of range", r.Timeout)
		}
	case ReadyDelay:
		if r.Target != "" {
			return errors.New("delay readiness gate takes no socket/address target")
		}
		if r.Timeout <= 0 || r.Timeout > time.Hour {
			return fmt.Errorf("ready delay %s out of range", r.Timeout)
		}
	default:
		return fmt.Errorf("unsupported readiness kind %q", r.Kind)
	}
	return nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
