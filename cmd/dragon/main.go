package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/aladrin/dragon"
	"github.com/aladrin/dragon/internal/sandbox"
)

func main() {
	if sandbox.MaybeRunInit() {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, strings.NewReader(""), stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "-help", "--help":
		printUsage(stdout)
		return 0
	case "version", "-v", "-version", "--version":
		printVersion(stdout)
		return 0
	case "ca":
		return runCA(args[1:], stdout, stderr)
	case "cpu":
		return runCPU(ctx, args[1:], stdout, stderr)
	case "keeper":
		return runKeeper(ctx, args[1:], stdout, stderr)
	case "shim":
		return runShim(ctx, args[1:], stdin, stdout, stderr)
	case "store":
		return runStore(ctx, args[1:], stdout, stderr)
	case "ls":
		return runLs(ctx, args[1:], stdout, stderr)
	case "cat":
		return runCat(ctx, args[1:], stdout, stderr)
	case "write":
		return runWrite(ctx, args[1:], stdin, stderr)
	case "tail":
		return runTail(ctx, args[1:], stdout, stderr)
	case "stat":
		return runStat(ctx, args[1:], stdout, stderr)
	case "mount":
		fmt.Fprintf(stderr, "dragon %s: not yet implemented\n", args[0])
		return 1
	default:
		fmt.Fprintf(stderr, "dragon: unknown command %q (run 'dragon help')\n", args[0])
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "%s — %s\n\n", dragon.VersionBanner(), dragon.RepoURL)
	_, _ = io.WriteString(w, `Usage:
  dragon <command> [arguments]

Daemon & Internal Roles:
  dragon cpu    [-config /etc/dragon/cpu.conf]      Stateless CPU server daemon
  dragon keeper [-config /etc/dragon/keeper.conf]   Fleet namespace & reconciler daemon
  dragon shim   <proc-id>                           Internal detached per-job supervisor

Built-in Zero-Mount 9P Client:
  dragon ls     [-l] [path]                         Directory listing over 9P2000
  dragon cat    <path>...                           Read file(s) to stdout
  dragon write  <path> [text | -]                   Write args or stdin to ctl/spec synchronously
  dragon tail   [-f] [-n 10] <path>                 Stream live stdout/stderr/events
  dragon stat   <path>...                           Raw 9P Dir stat metadata

VFS Mount & Packaging Helpers:
  dragon mount  <mountpoint>                        Mount keeper 9P tree via OS v9fs / FUSE helper
  dragon store  pack | verify | ls | gc             Content-addressed /store/<sha256> tools
  dragon ca     init | sign-node | sign-client      Offline Ed25519 TLS CA utility

Meta:
  dragon version                                    Print version and target platform
  dragon help                                       Show this usage summary
`)
}
