package main

import (
	"fmt"
	"io"
	"os"

	"github.com/aladrin/dragon"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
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
	case "cpu", "keeper", "shim",
		"ls", "cat", "write", "tail", "stat",
		"mount", "store", "ca":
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
  dragon ls     [-l] <path>                         Directory listing over 9P2000
  dragon cat    <path>...                           Read file(s) to stdout
  dragon write  <path> [text | -]                   Write args or stdin to ctl/spec synchronously
  dragon tail   [-f] <path>                         Stream live stdout/stderr/events
  dragon stat   <path>                              Raw 9P Dir stat metadata

VFS Mount & Packaging Helpers:
  dragon mount  <mountpoint>                        Mount keeper 9P tree via OS v9fs / FUSE helper
  dragon store  pack <dir>                          Hash & import directory into /store/<sha256>
  dragon store  gc                                  Prune unreferenced /store/<sha256> trees
  dragon ca     init | sign-node | sign-client      Offline Ed25519 TLS CA utility

Meta:
  dragon version                                    Print version and target platform
  dragon help                                       Show this usage summary
`)
}
