package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aladrin/dragon/internal/mount"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
)

func runMount(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon mount", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts clientOpts
	bindClientFlags(fs, &opts)

	backendFlag := fs.String("backend", envOr("DRAGON_MOUNT_BACKEND", string(mount.BackendAuto)), "Mount backend: auto, v9fs, 9pfuse, or unix ($DRAGON_MOUNT_BACKEND)")
	unmountFlag := fs.Bool("u", false, "Unmount a previously mounted dragon directory or UNIX socket")
	lazyFlag := fs.Bool("lazy", false, "Perform lazy/detached unmount when used with -u")
	roFlag := fs.Bool("ro", false, "Mount read-only (v9fs backend)")
	msizeFlag := fs.Uint("msize", uint(p9.DefaultMSize), "Maximum 9P2000 frame size in bytes")
	fuseBinFlag := fs.String("9pfuse-bin", os.Getenv("DRAGON_9PFUSE_BIN"), "Optional path to 9pfuse binary ($DRAGON_9PFUSE_BIN)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "dragon mount: usage: dragon mount [flags] <mountpoint|socket>  OR  dragon mount -u [-lazy] <mountpoint|socket>")
		return 2
	}

	target := fs.Arg(0)
	if *unmountFlag {
		if err := mount.Unmount(ctx, target, *lazyFlag); err != nil {
			fmt.Fprintf(stderr, "dragon mount -u %s: %v\n", target, err)
			return 1
		}
		return 0
	}

	if *msizeFlag < uint(p9.MinMSize) || *msizeFlag > uint(p9.MaxMSize) {
		fmt.Fprintf(stderr, "dragon mount: -msize must be between %d and %d\n", p9.MinMSize, p9.MaxMSize)
		return 2
	}

	tlsCfg, err := transport.LoadClientTLS(transport.TLSFiles{
		CACertPath: opts.ca,
		CertPath:   opts.cert,
		KeyPath:    opts.key,
		ServerName: opts.sni,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon mount: %v\n", err)
		return 1
	}

	err = mount.Run(ctx, mount.Config{
		Backend:     mount.Backend(strings.TrimSpace(*backendFlag)),
		Addr:        opts.addr,
		TLS:         tlsCfg,
		Target:      target,
		Aname:       opts.aname,
		MSize:       uint32(*msizeFlag),
		ReadOnly:    *roFlag,
		DialTimeout: opts.timeout,
		FuseBin:     *fuseBinFlag,
		OnReady: func(b mount.Backend, mp string) {
			fmt.Fprintf(stdout, "addr=%s target=%s backend=%s state=mounted\n", opts.addr, mp, b)
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon mount %s: %v\n", target, err)
		return 1
	}
	return 0
}
