package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aladrin/dragon/internal/jobfile"
	"github.com/aladrin/dragon/internal/keeper"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/shim"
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
		return runStoreGC(ctx, args[1:], stdout, stderr)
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

func runStoreGC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon store gc", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storeDir := fs.String("store-dir", envOr("DRAGON_STORE_DIR", store.DefaultDir), "Local /store directory ($DRAGON_STORE_DIR)")
	jobsDir := fs.String("jobs-dir", envOr("DRAGON_JOBS_DIR", keeper.DefaultJobsDir), "Local *.job directory scanned for root=/store/<sha256> ($DRAGON_JOBS_DIR)")
	procDir := fs.String("proc-dir", envOr("DRAGON_PROC_DIR", shim.DefaultProcDir), "Local shim directory scanned for active /store/<sha256> roots ($DRAGON_PROC_DIR)")
	graceFlag := fs.Duration("grace", store.DefaultGCGrace, "Minimum artifact age before pruning")
	dryRun := fs.Bool("n", false, "Dry-run: print prunable /store/<sha256> trees without removing them")
	quiet := fs.Bool("q", false, "Suppress output")
	remote := fs.Bool("remote", false, "Also query a live dragon keeper/node over 9P2000 for active /store references")

	var cliOpts clientOpts
	bindClientFlags(fs, &cliOpts)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon store gc: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *graceFlag < 0 {
		fmt.Fprintln(stderr, "dragon store gc: -grace must be >= 0")
		return 2
	}

	keep := make(map[string]struct{})
	if err := collectJobsDirStoreRefs(*jobsDir, keep); err != nil {
		fmt.Fprintf(stderr, "dragon store gc: %v\n", err)
		return 1
	}
	collectLocalShimStoreRefs(ctx, *procDir, keep)

	if *remote {
		cli, err := cliOpts.dial(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "dragon store gc: dial remote %s: %v\n", cliOpts.addr, err)
			return 1
		}
		err = collectRemote9PStoreRefs(ctx, cli, keep)
		_ = cli.Close()
		if err != nil {
			fmt.Fprintf(stderr, "dragon store gc: remote reference scan: %v\n", err)
			return 1
		}
	}

	st := store.New(*storeDir)
	res, err := st.GC(ctx, store.GCOptions{
		Keep:   keep,
		Grace:  *graceFlag,
		DryRun: *dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon store gc: %v\n", err)
		return 1
	}

	if !*quiet {
		for _, h := range res.Removed {
			if *dryRun {
				fmt.Fprintf(stdout, "/store/%s (dry-run)\n", h)
			} else {
				fmt.Fprintf(stdout, "/store/%s\n", h)
			}
		}
	}
	return 0
}

func collectJobsDirStoreRefs(jobsDir string, keep map[string]struct{}) error {
	if strings.TrimSpace(jobsDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("readdir %s: %w", jobsDir, err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".job") {
			continue
		}
		full := filepath.Join(jobsDir, e.Name())
		raw, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("read %s: %w", full, err)
		}
		spec, err := jobfile.Parse(raw)
		if err != nil {
			return fmt.Errorf("parse %s: %w", full, err)
		}
		if h, ok := spec.StoreHash(); ok {
			keep[h] = struct{}{}
		}
	}
	return nil
}

func collectLocalShimStoreRefs(ctx context.Context, procDir string, keep map[string]struct{}) {
	if strings.TrimSpace(procDir) == "" {
		return
	}
	clients, err := shim.Discover(ctx, procDir)
	if err != nil {
		return
	}
	for _, cli := range clients {
		if st, serr := cli.Status(ctx); serr == nil {
			if h, perr := store.ParseStoreRef(st.Root); perr == nil {
				keep[h] = struct{}{}
			}
		}
		if raw, rerr := cli.Spec(ctx); rerr == nil {
			if spec, jerr := jobfile.Parse(raw); jerr == nil {
				if h, ok := spec.StoreHash(); ok {
					keep[h] = struct{}{}
				}
			}
		}
	}
}

func collectRemote9PStoreRefs(ctx context.Context, cli *p9.Client, keep map[string]struct{}) error {
	// Check keeper /jobs/*/spec if exported.
	if jobs, err := cli.ReadDir(ctx, "/jobs"); err == nil {
		for _, j := range jobs {
			raw, rerr := cli.ReadFile(ctx, "/jobs/"+j.Name+"/spec")
			if rerr != nil {
				return rerr
			}
			if len(strings.TrimSpace(string(raw))) == 0 {
				continue
			}
			spec, perr := jobfile.Parse(raw)
			if perr != nil {
				return perr
			}
			if h, ok := spec.StoreHash(); ok {
				keep[h] = struct{}{}
			}
		}
	}

	// Check direct node /proc/*/status if exported.
	collectProcTreeRefs := func(procPrefix string) {
		procs, err := cli.ReadDir(ctx, procPrefix)
		if err != nil {
			return
		}
		for _, p := range procs {
			if p.Name == "clone" {
				continue
			}
			if raw, rerr := cli.ReadFile(ctx, procPrefix+"/"+p.Name+"/status"); rerr == nil {
				if st, perr := shim.ParseStatusLine(string(raw)); perr == nil {
					if h, herr := store.ParseStoreRef(st.Root); herr == nil {
						keep[h] = struct{}{}
					}
				}
			}
		}
	}
	collectProcTreeRefs("/proc")

	if nodes, err := cli.ReadDir(ctx, "/nodes"); err == nil {
		for _, n := range nodes {
			collectProcTreeRefs("/nodes/" + n.Name + "/proc")
		}
	}
	return nil
}

func printStoreUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  dragon store pack   [-store-dir /var/dragon/store] <dir>
  dragon store verify [-store-dir /var/dragon/store] [-q] [/store/<sha256>...]
  dragon store ls     [-store-dir /var/dragon/store]
  dragon store gc     [-store-dir /var/dragon/store] [-jobs-dir /etc/dragon/jobs] [-proc-dir /run/dragon/proc] [-grace 5m] [-n] [-remote]
`)
}
