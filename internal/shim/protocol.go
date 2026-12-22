// Package shim implements dragon's detached per-process workload supervisor,
// 256 KiB stdio ring buffers, readiness prober, and /run UNIX control protocol.
package shim

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/sandbox"
)

const (
	// DefaultProcDir is the default host directory holding per-shim ctl sockets.
	DefaultProcDir = "/run/dragon/proc"
	// DefaultStopGrace is the default SIGTERM grace window before SIGKILL.
	DefaultStopGrace = 5 * time.Second
	// EventsRingSize bounds the per-shim transition event circular buffer.
	EventsRingSize = 32 << 10
	// MaxSocketPathBytes bounds UNIX domain socket paths below BSD/Linux sun_path limits.
	MaxSocketPathBytes = 100
	// maxControlLineBytes bounds single-line UNIX control commands and status headers.
	maxControlLineBytes = 2048
	// maxDataFrameBytes bounds SPEC/NS/SNAPSHOT responses read over the UNIX control socket.
	maxDataFrameBytes = 2 << 20
)

// Stream names exposed over the shim control socket.
const (
	StreamStdout = "stdout"
	StreamStderr = "stderr"
	StreamEvents = "events"
)

// State represents the dragonfs(4) /proc/<id>/status lifecycle state.
type State string

const (
	StateAlloc    State = "alloc"
	StateFetching State = "fetching"
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopping State = "stopping"
	StateExited   State = "exited"
	StateFailed   State = "failed"
)

// IsTerminal reports whether s is a completed lifecycle state.
func (s State) IsTerminal() bool {
	return s == StateExited || s == StateFailed
}

func validState(s State) bool {
	switch s {
	case StateAlloc, StateFetching, StateStarting, StateRunning, StateStopping, StateExited, StateFailed:
		return true
	default:
		return false
	}
}

// Status holds the fixed-column telemetry fields for /proc/<id>/status.
type Status struct {
	ID       string
	Job      string
	State    State
	PID      int
	UpSec    int64
	Restarts int
	ExitCode int
	RSSMB    uint64
	MaxMemMB uint64
	Root     string
}

// FormatLine renders Status as the canonical 1-line dragonfs(4) /proc/<id>/status record.
func (s Status) FormatLine() string {
	return fmt.Sprintf(
		"id=%s job=%s state=%s pid=%d up=%d restarts=%d exit=%d rss_mb=%d max_mem_mb=%d root=%s",
		s.ID,
		s.Job,
		s.State,
		s.PID,
		s.UpSec,
		s.Restarts,
		s.ExitCode,
		s.RSSMB,
		s.MaxMemMB,
		s.Root,
	)
}

// ParseStatusLine parses a single-line /proc/<id>/status record.
func ParseStatusLine(line string) (Status, error) {
	var st Status
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return st, errors.New("shim: empty status line")
	}
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return st, fmt.Errorf("shim: malformed status token %q", f)
		}
		switch k {
		case "id":
			st.ID = v
		case "job":
			st.Job = v
		case "state":
			st.State = State(v)
		case "pid":
			n, err := strconv.Atoi(v)
			if err != nil {
				return st, fmt.Errorf("shim: invalid pid %q", v)
			}
			st.PID = n
		case "up":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("shim: invalid up %q", v)
			}
			st.UpSec = n
		case "restarts":
			n, err := strconv.Atoi(v)
			if err != nil {
				return st, fmt.Errorf("shim: invalid restarts %q", v)
			}
			st.Restarts = n
		case "exit":
			n, err := strconv.Atoi(v)
			if err != nil {
				return st, fmt.Errorf("shim: invalid exit %q", v)
			}
			st.ExitCode = n
		case "rss_mb":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("shim: invalid rss_mb %q", v)
			}
			st.RSSMB = n
		case "max_mem_mb":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return st, fmt.Errorf("shim: invalid max_mem_mb %q", v)
			}
			st.MaxMemMB = n
		case "root":
			st.Root = v
		}
	}
	if st.ID == "" || st.Job == "" || !validState(st.State) || st.Root == "" {
		return st, fmt.Errorf("shim: incomplete status line %q", line)
	}
	return st, nil
}

// WaitStatus holds the terminal exit summary yielded by /proc/<id>/wait.
type WaitStatus struct {
	ID       string
	ExitCode int
	Reason   string
}

// FormatLine renders WaitStatus as "<id> <exitcode> <reason>".
func (w WaitStatus) FormatLine() string {
	reason := strings.TrimSpace(w.Reason)
	if reason == "" {
		reason = "exited"
	}
	return fmt.Sprintf("%s %d %s", w.ID, w.ExitCode, reason)
}

// ParseWaitLine parses "<id> <exitcode> <reason>".
func ParseWaitLine(line string) (WaitStatus, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 3 {
		return WaitStatus{}, fmt.Errorf("shim: malformed wait line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return WaitStatus{}, fmt.Errorf("shim: invalid wait exit code %q", fields[1])
	}
	return WaitStatus{
		ID:       fields[0],
		ExitCode: code,
		Reason:   strings.Join(fields[2:], "_"),
	}, nil
}

// BootstrapSecret serializes an unsealed secret over the anonymous bootstrap stdin pipe.
type BootstrapSecret struct {
	SourceFile string `json:"source_file"`
	Key        string `json:"key"`
	Kind       string `json:"kind"`
	FD         int    `json:"fd,omitempty"`
	Path       string `json:"path,omitempty"`
	Data       []byte `json:"data"`
}

// BootstrapConfig configures a newly spawned dragon shim process over stdin.
type BootstrapConfig struct {
	ID         string            `json:"id"`
	JobName    string            `json:"job_name,omitempty"`
	SpecText   string            `json:"spec_text"`
	Mode       sandbox.Mode      `json:"mode,omitempty"`
	ProcDir    string            `json:"proc_dir,omitempty"`
	StoreDir   string            `json:"store_dir,omitempty"`
	RunDir     string            `json:"run_dir,omitempty"`
	CgroupRoot string            `json:"cgroup_root,omitempty"`
	Stager     string            `json:"stager,omitempty"`
	StopGrace  time.Duration     `json:"stop_grace,omitempty"`
	Secrets    []BootstrapSecret `json:"secrets,omitempty"`
}

// EncodeSecrets converts sandbox SecretPayloads into serializable BootstrapSecrets.
func EncodeSecrets(in []sandbox.SecretPayload) []BootstrapSecret {
	if len(in) == 0 {
		return nil
	}
	out := make([]BootstrapSecret, len(in))
	for i, sp := range in {
		buf := make([]byte, len(sp.Data))
		copy(buf, sp.Data)
		out[i] = BootstrapSecret{
			SourceFile: sp.Mount.SourceFile,
			Key:        sp.Mount.Key,
			Kind:       string(sp.Mount.Kind),
			FD:         sp.Mount.FD,
			Path:       sp.Mount.Path,
			Data:       buf,
		}
	}
	return out
}

// DecodeSecrets converts BootstrapSecrets back into sandbox SecretPayloads.
func DecodeSecrets(in []BootstrapSecret) []sandbox.SecretPayload {
	if len(in) == 0 {
		return nil
	}
	out := make([]sandbox.SecretPayload, len(in))
	for i, bs := range in {
		buf := make([]byte, len(bs.Data))
		copy(buf, bs.Data)
		out[i] = sandbox.SecretPayload{
			Mount: jobfile.SecretMount{
				SourceFile: bs.SourceFile,
				Key:        bs.Key,
				Kind:       jobfile.SecretTargetKind(bs.Kind),
				FD:         bs.FD,
				Path:       bs.Path,
			},
			Data: buf,
		}
	}
	return out
}

// ZeroBootstrapSecrets overwrites all secret byte slices in cfg with zeroes.
func ZeroBootstrapSecrets(list []BootstrapSecret) {
	for i := range list {
		sandbox.ZeroBytes(list[i].Data)
	}
}

// ValidateProcID verifies that id is a safe single-segment process directory name.
func ValidateProcID(id string) error {
	if id == "" || len(id) > 64 || id == "." || id == ".." {
		return fmt.Errorf("shim: invalid proc id %q", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("shim: invalid character %q in proc id %q", c, id)
		}
	}
	return nil
}

// SocketPath returns and validates the UNIX control socket path <procDir>/<id>/ctl.
func SocketPath(procDir, id string) (string, error) {
	if err := ValidateProcID(id); err != nil {
		return "", err
	}
	if procDir == "" {
		procDir = DefaultProcDir
	}
	p := filepath.Join(procDir, id, "ctl")
	if len(p) > MaxSocketPathBytes {
		return "", fmt.Errorf("shim: socket path %q (%d bytes) exceeds %d-byte sun_path limit", p, len(p), MaxSocketPathBytes)
	}
	return p, nil
}

// ParseSignal resolves a POSIX signal name (e.g. "TERM", "SIGUSR1") or positive integer.
func ParseSignal(raw string) (syscall.Signal, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return 0, errors.New("shim: empty signal")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 || n > 64 {
			return 0, fmt.Errorf("shim: signal number %d out of range", n)
		}
		return syscall.Signal(n), nil
	}
	s = strings.TrimPrefix(s, "SIG")
	switch s {
	case "HUP":
		return syscall.SIGHUP, nil
	case "INT":
		return syscall.SIGINT, nil
	case "QUIT":
		return syscall.SIGQUIT, nil
	case "TERM":
		return syscall.SIGTERM, nil
	case "KILL":
		return syscall.SIGKILL, nil
	case "USR1":
		return syscall.SIGUSR1, nil
	case "USR2":
		return syscall.SIGUSR2, nil
	case "ALRM":
		return syscall.SIGALRM, nil
	case "PIPE":
		return syscall.SIGPIPE, nil
	case "CONT":
		return syscall.SIGCONT, nil
	case "STOP":
		return syscall.SIGSTOP, nil
	default:
		return 0, fmt.Errorf("shim: unsupported signal %q", raw)
	}
}

func readLineBounded(r io.Reader, maxBytes int) (string, error) {
	buf := make([]byte, 0, 64)
	var one [1]byte
	for len(buf) < maxBytes {
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				return strings.TrimRight(string(buf), "\r"), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("shim: control line exceeds maximum length")
}

func sanitizeReason(msg string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, strings.TrimSpace(msg))
	if clean == "" {
		return "failed"
	}
	if len(clean) > 512 {
		return clean[:512]
	}
	return clean
}

func writeOKLine(w io.Writer, rest string) error {
	if rest == "" {
		_, err := io.WriteString(w, "OK\n")
		return err
	}
	_, err := io.WriteString(w, "OK "+rest+"\n")
	return err
}

func writeErrLine(w io.Writer, reason string) error {
	_, err := io.WriteString(w, "ERR "+sanitizeReason(reason)+"\n")
	return err
}

func writeDataFrame(w io.Writer, payload []byte) error {
	if _, err := fmt.Fprintf(w, "DATA %d\n", len(payload)); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readDataFrame(r io.Reader, header string) ([]byte, error) {
	if strings.HasPrefix(header, "ERR ") {
		return nil, errors.New(strings.TrimPrefix(header, "ERR "))
	}
	lenStr, ok := strings.CutPrefix(header, "DATA ")
	if !ok {
		return nil, fmt.Errorf("shim: unexpected frame header %q", header)
	}
	n, err := strconv.Atoi(strings.TrimSpace(lenStr))
	if err != nil || n < 0 || n > maxDataFrameBytes {
		return nil, fmt.Errorf("shim: invalid DATA length %q", lenStr)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
