package shim

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/aladrin/dragon/internal/sandbox"
)

const maxBootstrapBytes = 4 << 20

// RunDaemon implements the 'dragon shim [-proc-dir <dir>] [-ready-fd <fd>] <proc-id>'
// detached per-process supervisor entrypoint.
func RunDaemon(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)

	fs := flag.NewFlagSet("dragon shim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	procDir := fs.String("proc-dir", DefaultProcDir, "Directory holding <id>/ctl UNIX control sockets")
	readyFD := fs.Int("ready-fd", -1, "Internal handshake pipe descriptor")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: dragon shim [-proc-dir /run/dragon/proc] <proc-id>")
		return 2
	}
	procID := fs.Arg(0)

	var readyPipe *os.File
	if *readyFD >= 3 {
		readyPipe = os.NewFile(uintptr(*readyFD), "shim-ready")
	}
	reportFail := func(msg string) int {
		if readyPipe != nil {
			_ = writeErrLine(readyPipe, msg)
			_ = readyPipe.Close()
		}
		fmt.Fprintf(stderr, "dragon shim: %s\n", msg)
		return 1
	}

	if err := ValidateProcID(procID); err != nil {
		return reportFail(err.Error())
	}

	rawCfg, err := io.ReadAll(io.LimitReader(stdin, maxBootstrapBytes+1))
	if err != nil {
		return reportFail("read bootstrap config: " + err.Error())
	}
	if len(rawCfg) == 0 {
		return reportFail("empty bootstrap config on stdin")
	}
	if len(rawCfg) > maxBootstrapBytes {
		sandbox.ZeroBytes(rawCfg)
		return reportFail("bootstrap config exceeds 4 MiB ceiling")
	}

	var cfg BootstrapConfig
	unmarshalErr := json.Unmarshal(rawCfg, &cfg)
	sandbox.ZeroBytes(rawCfg)
	if unmarshalErr != nil {
		return reportFail("decode bootstrap config: " + unmarshalErr.Error())
	}
	if cfg.ID != "" && cfg.ID != procID {
		ZeroBootstrapSecrets(cfg.Secrets)
		return reportFail(fmt.Sprintf("proc id mismatch (%q != %q)", cfg.ID, procID))
	}
	cfg.ID = procID
	if *procDir != "" {
		cfg.ProcDir = *procDir
	}

	sup, err := NewSupervisor(ctx, cfg, nil)
	ZeroBootstrapSecrets(cfg.Secrets)
	if err != nil {
		return reportFail(err.Error())
	}
	defer func() { _ = sup.Close() }()

	if readyPipe != nil {
		_, _ = fmt.Fprintf(readyPipe, "READY %s\n", sup.SocketPath())
		_ = readyPipe.Close()
	} else {
		fmt.Fprintf(stdout, "READY %s\n", sup.SocketPath())
	}

	if err := sup.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "dragon shim: serve: %v\n", err)
		return 1
	}
	return 0
}
