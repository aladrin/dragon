package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type auditReport struct {
	roRoot     bool
	tmpRW      bool
	devOK      bool
	loUp       bool
	fd3SHA256  string
	memKind    string
	memSHA256  string
	cpusAllow  string
	memsAllow  string
	cgroupLine string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: workload <serve|call|oneshot|fail> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "call":
		os.Exit(runCall(os.Args[2:]))
	case "oneshot":
		os.Exit(runOneshot(os.Args[2:]))
	case "fail":
		os.Exit(runFail(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "workload: unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("workload serve", flag.ContinueOnError)
	listenPath := fs.String("listen", "/svc/listen/echo", "UNIX socket path to bind")
	tagFlag := fs.String("tag", os.Getenv("WORKLOAD_TAG"), "Instance tag echoed in responses")
	fd3Flag := fs.Bool("fd3", false, "Read factotum secret from fd:3 and cache SHA-256 digest")
	memFlag := fs.String("mem-secret", "", "Read factotum secret from sandbox path and cache SHA-256 digest")
	loFlag := fs.Bool("check-loopback", false, "Verify 127.0.0.1 loopback TCP bind/connect inside sandbox")
	expectUID := fs.Int("expect-uid", -1, "Assert numeric effective UID when >= 0")
	expectGID := fs.Int("expect-gid", -1, "Assert numeric effective GID when >= 0")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep, err := collectAudit(*fd3Flag, *memFlag, *loFlag, *expectUID, *expectGID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workload serve audit: %v\n", err)
		return 1
	}

	if err := os.MkdirAll(filepath.Dir(*listenPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "workload serve mkdir: %v\n", err)
		return 1
	}
	_ = os.Remove(*listenPath)
	ln, err := net.Listen("unix", *listenPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workload serve listen %s: %v\n", *listenPath, err)
		return 1
	}
	_ = os.Chmod(*listenPath, 0o666)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(*listenPath)
	}()

	tag := strings.TrimSpace(*tagFlag)
	if tag == "" {
		tag = "default"
	}

	fmt.Printf(
		"state=serving os=%s arch=%s uid=%d gid=%d pid=%d tag=%s ro_root=%t tmp_rw=%t dev_ok=%t lo_up=%t fd3_sha256=%s mem_kind=%s mem_sha256=%s cpus=%s mems=%s\n",
		runtime.GOOS,
		runtime.GOARCH,
		os.Geteuid(),
		os.Getegid(),
		os.Getpid(),
		tag,
		rep.roRoot,
		rep.tmpRW,
		rep.devOK,
		rep.loUp,
		rep.fd3SHA256,
		rep.memKind,
		rep.memSHA256,
		rep.cpusAllow,
		rep.memsAllow,
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0
			}
			continue
		}
		go handleEchoConn(conn, tag, rep)
	}
}

func handleEchoConn(conn net.Conn, tag string, rep auditReport) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	req := strings.TrimSpace(line)
	sawEOF := errors.Is(err, io.EOF)
	if strings.HasPrefix(req, "HALFCLOSE ") {
		req = strings.TrimSpace(strings.TrimPrefix(req, "HALFCLOSE "))
		if !sawEOF {
			rest, rerr := io.ReadAll(br)
			if rerr == nil && len(strings.TrimSpace(string(rest))) == 0 {
				sawEOF = true
			}
		}
	}

	_, _ = fmt.Fprintf(
		conn,
		"reply=%s os=%s/%s uid=%d:%d pid=%d tag=%s eof=%t ro_root=%t tmp_rw=%t fd3_sha256=%s mem_kind=%s mem_sha256=%s\n",
		req,
		runtime.GOOS,
		runtime.GOARCH,
		os.Geteuid(),
		os.Getegid(),
		os.Getpid(),
		tag,
		sawEOF,
		rep.roRoot,
		rep.tmpRW,
		rep.fd3SHA256,
		rep.memKind,
		rep.memSHA256,
	)
}

func runCall(args []string) int {
	fs := flag.NewFlagSet("workload call", flag.ContinueOnError)
	sockPath := fs.String("connect", "/svc/echo", "Consumed /svc UNIX socket path")
	msgFlag := fs.String("msg", "ping", "Request token to send")
	halfClose := fs.Bool("halfclose", true, "Send HALFCLOSE request and test CloseWrite() EOF propagation")
	timeoutFlag := fs.Duration("timeout", 5*time.Second, "Dial and read/write timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	d := net.Dialer{Timeout: *timeoutFlag}
	conn, err := d.Dial("unix", *sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workload call dial %s: %v\n", *sockPath, err)
		return 1
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(*timeoutFlag))

	wireMsg := *msgFlag + "\n"
	if *halfClose {
		wireMsg = "HALFCLOSE " + *msgFlag + "\n"
	}
	if _, err := io.WriteString(conn, wireMsg); err != nil {
		fmt.Fprintf(os.Stderr, "workload call write: %v\n", err)
		return 1
	}
	if *halfClose {
		if uc, ok := conn.(interface{ CloseWrite() error }); ok {
			if err := uc.CloseWrite(); err != nil {
				fmt.Fprintf(os.Stderr, "workload call CloseWrite: %v\n", err)
				return 1
			}
		}
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workload call read: %v\n", err)
		return 1
	}
	text := strings.TrimSpace(string(resp))
	if text == "" {
		fmt.Fprintln(os.Stderr, "workload call: empty response from upstream service")
		return 1
	}
	fmt.Println(text)
	return 0
}

func runOneshot(args []string) int {
	fs := flag.NewFlagSet("workload oneshot", flag.ContinueOnError)
	fd3Flag := fs.Bool("fd3", false, "Read factotum secret from fd:3")
	memFlag := fs.String("mem-secret", "", "Read factotum secret from sandbox path")
	loFlag := fs.Bool("check-loopback", false, "Verify 127.0.0.1 loopback TCP bind/connect")
	expectUID := fs.Int("expect-uid", -1, "Assert numeric effective UID when >= 0")
	expectGID := fs.Int("expect-gid", -1, "Assert numeric effective GID when >= 0")
	allocMB := fs.Int("alloc-mb", 0, "Touch N MiB of heap memory before reporting")
	holdDur := fs.Duration("hold", 0, "Optional hold duration before exiting 0")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var sink []byte
	if *allocMB > 0 {
		sink = make([]byte, (*allocMB)<<20)
		for i := 0; i < len(sink); i += 4096 {
			sink[i] = byte(i >> 12)
		}
	}

	rep, err := collectAudit(*fd3Flag, *memFlag, *loFlag, *expectUID, *expectGID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workload oneshot audit: %v\n", err)
		return 1
	}

	fmt.Printf(
		"state=oneshot_ok os=%s arch=%s uid=%d gid=%d pid=%d alloc_mb=%d ro_root=%t tmp_rw=%t dev_ok=%t lo_up=%t fd3_sha256=%s mem_kind=%s mem_sha256=%s cpus=%s mems=%s cgroup=%s\n",
		runtime.GOOS,
		runtime.GOARCH,
		os.Geteuid(),
		os.Getegid(),
		os.Getpid(),
		len(sink)>>20,
		rep.roRoot,
		rep.tmpRW,
		rep.devOK,
		rep.loUp,
		rep.fd3SHA256,
		rep.memKind,
		rep.memSHA256,
		rep.cpusAllow,
		rep.memsAllow,
		rep.cgroupLine,
	)

	if *holdDur > 0 {
		time.Sleep(*holdDur)
	}
	runtime.KeepAlive(sink)
	return 0
}

func runFail(args []string) int {
	fs := flag.NewFlagSet("workload fail", flag.ContinueOnError)
	codeFlag := fs.Int("code", 42, "Non-zero exit status")
	msgFlag := fs.String("msg", "simulated fatal startup calibration error", "Diagnostic written to stderr")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmt.Fprintln(os.Stderr, *msgFlag)
	if *codeFlag <= 0 {
		return 1
	}
	return *codeFlag
}

func collectAudit(readFD3 bool, memPath string, checkLoopback bool, expectUID, expectGID int) (auditReport, error) {
	rep := auditReport{
		fd3SHA256:  "none",
		memKind:    "none",
		memSHA256:  "none",
		cpusAllow:  "n/a",
		memsAllow:  "n/a",
		cgroupLine: "n/a",
	}

	if expectUID >= 0 && os.Geteuid() != expectUID {
		return rep, fmt.Errorf("euid=%d, want %d", os.Geteuid(), expectUID)
	}
	if expectGID >= 0 && os.Getegid() != expectGID {
		return rep, fmt.Errorf("egid=%d, want %d", os.Getegid(), expectGID)
	}

	// Root "/" must reject writes under Linux MS_RDONLY or privilege-dropped OpenBSD 0555 chroot.
	roProbe := "/.dragon-ro-probe"
	if err := os.WriteFile(roProbe, []byte("probe"), 0o600); err != nil {
		rep.roRoot = true
	} else {
		_ = os.Remove(roProbe)
		if runtime.GOOS == "linux" || os.Geteuid() != 0 {
			return rep, errors.New("sandbox root '/' unexpectedly writable")
		}
	}

	// /tmp must accept temporary files.
	tmpProbe := fmt.Sprintf("/tmp/dragon-probe-%d", os.Getpid())
	payload := []byte("dragon-tmp-ok\n")
	if err := os.WriteFile(tmpProbe, payload, 0o600); err != nil {
		return rep, fmt.Errorf("write %s: %w", tmpProbe, err)
	}
	gotTmp, err := os.ReadFile(tmpProbe)
	_ = os.Remove(tmpProbe)
	if err != nil || string(gotTmp) != string(payload) {
		return rep, fmt.Errorf("verify %s failed: %v", tmpProbe, err)
	}
	rep.tmpRW = true

	// /dev/null and cryptographic entropy must function inside the sandbox.
	var rnd [16]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return rep, fmt.Errorf("crypto/rand read: %w", err)
	}
	if err := os.WriteFile("/dev/null", rnd[:], 0o666); err != nil {
		return rep, fmt.Errorf("write /dev/null: %w", err)
	}
	rep.devOK = true

	if checkLoopback {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return rep, fmt.Errorf("loopback listen 127.0.0.1:0: %w", err)
		}
		errCh := make(chan error, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr != nil {
				errCh <- aerr
				return
			}
			_, werr := io.WriteString(c, "lo-ok")
			_ = c.Close()
			errCh <- werr
		}()
		cli, derr := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if derr != nil {
			_ = ln.Close()
			return rep, fmt.Errorf("loopback dial %s: %w", ln.Addr().String(), derr)
		}
		buf, rerr := io.ReadAll(cli)
		_ = cli.Close()
		_ = ln.Close()
		if rerr != nil || string(buf) != "lo-ok" || <-errCh != nil {
			return rep, fmt.Errorf("loopback roundtrip failed (got=%q, err=%v)", string(buf), rerr)
		}
		rep.loUp = true
	}

	if readFD3 {
		f3 := os.NewFile(3, "factotum-fd3")
		if f3 == nil {
			return rep, errors.New("fd:3 unavailable")
		}
		data, err := io.ReadAll(f3)
		_ = f3.Close()
		if err != nil {
			return rep, fmt.Errorf("read fd:3: %w", err)
		}
		rep.fd3SHA256 = sha256HexAndZero(data)
	}

	if strings.TrimSpace(memPath) != "" {
		linfo, err := os.Lstat(memPath)
		if err != nil {
			return rep, fmt.Errorf("lstat %s: %w", memPath, err)
		}
		if linfo.Mode()&os.ModeNamedPipe != 0 {
			rep.memKind = "fifo"
		} else if linfo.Mode().IsRegular() {
			rep.memKind = "file"
		} else {
			rep.memKind = "other"
		}
		data, err := os.ReadFile(memPath)
		if err != nil {
			return rep, fmt.Errorf("read %s: %w", memPath, err)
		}
		rep.memSHA256 = sha256HexAndZero(data)
	}

	if rawStatus, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(rawStatus), "\n") {
			if rest, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
				rep.cpusAllow = strings.TrimSpace(rest)
			} else if rest, ok := strings.CutPrefix(line, "Mems_allowed_list:"); ok {
				rep.memsAllow = strings.TrimSpace(rest)
			}
		}
	}
	if rawCg, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		first := strings.TrimSpace(strings.Split(string(rawCg), "\n")[0])
		if first != "" {
			rep.cgroupLine = strings.ReplaceAll(first, " ", "_")
		}
	}
	return rep, nil
}

func sha256HexAndZero(b []byte) string {
	sum := sha256.Sum256(b)
	clear(b)
	return hex.EncodeToString(sum[:])
}
