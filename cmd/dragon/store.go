package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/aladrin/dragon/internal/store"
)

func runStore(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printStoreUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "-help", "--help":
		printStoreUsage(stdout)
		return 0
	case "pack":
		return runStorePack(ctx, args[1:], stdout, stderr)
	case "verify":
		return runStoreVerify(args[1:], stdout, stderr)
	case "ls":
		return runStoreLs(args[1:], stdout, stderr)
	case "gc":
		fmt.Fprintln(stderr, "dragon store gc: not yet implemented")
		return 1
	default:
		fmt.Fprintf(stderr, "dragon store: unknown subcommand %q\n", args[0])
		printStoreUsage(stderr)
		return 2
	}
}

func runStorePack(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon store pack", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storeDir := fs.String("store-dir", envOr("DRAGON_STORE_DIR", store.DefaultDir), "Local /store directory ($DRAGON_STORE_DIR)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "dragon store pack: usage: dragon store pack [-store-dir /var/dragon/store] <dir>")
		return 2
	}

	st := store.New(*storeDir)
	hash, err := st.Pack(ctx, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "dragon store pack: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "/store/%s\n", hash)
	return 0
}

func runStoreVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon store verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storeDir := fs.String("store-dir", envOr("DRAGON_STORE_DIR", store.DefaultDir), "Local /store directory ($DRAGON_STORE_DIR)")
	quiet := fs.Bool("q", false, "Suppress output when verification succeeds")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	st := store.New(*storeDir)
	var hashes []string
	if fs.NArg() == 0 {
		var err error
		hashes, err = st.List()
		if err != nil {
			fmt.Fprintf(stderr, "dragon store verify: %v\n", err)
			return 1
		}
	} else {
		hashes = make([]string, 0, fs.NArg())
		for _, raw := range fs.Args() {
			h, err := store.ParseStoreRef(raw)
			if err != nil {
				fmt.Fprintf(stderr, "dragon store verify: %v\n", err)
				return 2
			}
			hashes = append(hashes, h)
		}
	}

	exitCode := 0
	for _, h := range hashes {
		if err := st.Verify(h); err != nil {
			fmt.Fprintf(stderr, "dragon store verify /store/%s: %v\n", h, err)
			exitCode = 1
			continue
		}
		if !*quiet {
			fmt.Fprintf(stdout, "/store/%s ok\n", h)
		}
	}
	return exitCode
}

func runStoreLs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon store ls", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storeDir := fs.String("store-dir", envOr("DRAGON_STORE_DIR", store.DefaultDir), "Local /store directory ($DRAGON_STORE_DIR)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon store ls: unexpected arguments: %v\n", fs.Args())
		return 2
	}

	st := store.New(*storeDir)
	hashes, err := st.List()
	if err != nil {
		fmt.Fprintf(stderr, "dragon store ls: %v\n", err)
		return 1
	}
	for _, h := range hashes {
		fmt.Fprintf(stdout, "/store/%s\n", h)
	}
	return 0
}

func printStoreUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  dragon store pack   [-store-dir /var/dragon/store] <dir>
  dragon store verify [-store-dir /var/dragon/store] [-q] [/store/<sha256>...]
  dragon store ls     [-store-dir /var/dragon/store]
  dragon store gc     [-store-dir /var/dragon/store]
`)
}
