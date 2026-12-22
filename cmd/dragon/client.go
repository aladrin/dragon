package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
)

const (
	defaultPKICACert     = "/etc/dragon/pki/ca.crt"
	defaultPKIClientCert = "/etc/dragon/pki/client.crt"
	defaultPKIClientKey  = "/etc/dragon/pki/client.key"
	defaultDialTimeout   = 10 * time.Second
)

type clientOpts struct {
	addr    string
	ca      string
	cert    string
	key     string
	sni     string
	aname   string
	timeout time.Duration
}

func bindClientFlags(fs *flag.FlagSet, opts *clientOpts) {
	fs.StringVar(&opts.addr, "addr", envOr("DRAGON_ADDR", transport.DefaultAddr), "Target dragon daemon host:port ($DRAGON_ADDR)")
	fs.StringVar(&opts.ca, "ca", envOr("DRAGON_CA", defaultPKICACert), "Root CA certificate PEM path ($DRAGON_CA)")
	fs.StringVar(&opts.cert, "cert", envOr("DRAGON_CERT", defaultPKIClientCert), "Client certificate PEM path ($DRAGON_CERT)")
	fs.StringVar(&opts.key, "key", envOr("DRAGON_KEY", defaultPKIClientKey), "Client private key PEM path ($DRAGON_KEY)")
	fs.StringVar(&opts.sni, "sni", os.Getenv("DRAGON_SNI"), "Optional TLS ServerName override ($DRAGON_SNI)")
	fs.StringVar(&opts.aname, "aname", envOr("DRAGON_ANAME", "/"), "Remote 9P2000 attach tree ($DRAGON_ANAME)")
	fs.DurationVar(&opts.timeout, "timeout", defaultDialTimeout, "Dial and handshake timeout")
}

func (o *clientOpts) dial(ctx context.Context) (*p9.Client, error) {
	tlsCfg, err := transport.LoadClientTLS(transport.TLSFiles{
		CACertPath: o.ca,
		CertPath:   o.cert,
		KeyPath:    o.key,
		ServerName: o.sni,
	})
	if err != nil {
		return nil, err
	}
	dialCtx := ctx
	var cancel context.CancelFunc
	if o.timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	cli, _, err := transport.Dial9P(dialCtx, o.addr, tlsCfg, p9.ClientConfig{
		Aname: o.aname,
	})
	return cli, err
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runLs(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts clientOpts
	bindClientFlags(fs, &opts)
	longFlag := fs.Bool("l", false, "Long listing format")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"/"}
	}

	cli, err := opts.dial(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon ls: %v\n", err)
		return 1
	}
	defer func() { _ = cli.Close() }()

	exitCode := 0
	for i, p := range paths {
		st, err := cli.StatPath(ctx, p)
		if err != nil {
			fmt.Fprintf(stderr, "dragon ls %s: %v\n", p, err)
			exitCode = 1
			continue
		}
		if st.Qid.Type&p9.QTDIR == 0 {
			writeLsEntry(stdout, st, *longFlag)
			continue
		}

		entries, err := cli.ReadDir(ctx, p)
		if err != nil {
			fmt.Fprintf(stderr, "dragon ls %s: %v\n", p, err)
			exitCode = 1
			continue
		}
		slices.SortFunc(entries, func(a, b p9.Dir) int {
			return strings.Compare(a.Name, b.Name)
		})

		if len(paths) > 1 {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			fmt.Fprintf(stdout, "%s:\n", p)
		}
		for _, entry := range entries {
			writeLsEntry(stdout, entry, *longFlag)
		}
	}
	return exitCode
}

func writeLsEntry(w io.Writer, d p9.Dir, longFormat bool) {
	if !longFormat {
		fmt.Fprintln(w, d.Name)
		return
	}
	ts := time.Unix(int64(d.Mtime), 0).UTC().Format("2006-01-02 15:04:05")
	fmt.Fprintf(w, "%s %-8s %-8s %10d %s %s\n",
		formatPermMode(d.Mode),
		nonEmpty(d.UID, "-"),
		nonEmpty(d.GID, "-"),
		d.Length,
		ts,
		d.Name,
	)
}

func runCat(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon cat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts clientOpts
	bindClientFlags(fs, &opts)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "dragon cat: missing <path>... argument")
		return 2
	}

	cli, err := opts.dial(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon cat: %v\n", err)
		return 1
	}
	defer func() { _ = cli.Close() }()

	exitCode := 0
	for _, p := range fs.Args() {
		if _, err := cli.CopyFile(ctx, p, stdout); err != nil {
			fmt.Fprintf(stderr, "dragon cat %s: %v\n", p, err)
			exitCode = 1
		}
	}
	return exitCode
}

func runWrite(ctx context.Context, args []string, stdin io.Reader, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon write", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts clientOpts
	bindClientFlags(fs, &opts)
	noNewline := fs.Bool("n", false, "Do not append a trailing newline to positional text arguments")
	truncFlag := fs.Bool("trunc", true, "Open target file with OTRUNC")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "dragon write: usage: dragon write [flags] <path> [text... | -]")
		return 2
	}

	targetPath := fs.Arg(0)
	var payload []byte
	if fs.NArg() == 1 || (fs.NArg() == 2 && fs.Arg(1) == "-") {
		if stdin == nil {
			fmt.Fprintln(stderr, "dragon write: stdin is nil")
			return 1
		}
		data, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "dragon write: read stdin: %v\n", err)
			return 1
		}
		payload = data
	} else {
		text := strings.Join(fs.Args()[1:], " ")
		if !*noNewline && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		payload = []byte(text)
	}

	cli, err := opts.dial(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon write: %v\n", err)
		return 1
	}
	defer func() { _ = cli.Close() }()

	if err := cli.WriteFile(ctx, targetPath, payload, *truncFlag); err != nil {
		fmt.Fprintf(stderr, "dragon write %s: %v\n", targetPath, err)
		return 1
	}
	return 0
}

func runTail(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon tail", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts clientOpts
	bindClientFlags(fs, &opts)
	followFlag := fs.Bool("f", false, "Stream live updates until EOF or interrupt (sends 9P Tflush on cancel)")
	linesFlag := fs.Int("n", 10, "Number of trailing lines to output")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "dragon tail: usage: dragon tail [flags] <path>")
		return 2
	}
	if *linesFlag < 0 {
		fmt.Fprintln(stderr, "dragon tail: -n must be >= 0")
		return 2
	}

	targetPath := fs.Arg(0)
	cli, err := opts.dial(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon tail: %v\n", err)
		return 1
	}
	defer func() { _ = cli.Close() }()

	fid, err := cli.WalkPath(ctx, targetPath)
	if err != nil {
		fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, err)
		return 1
	}
	defer func() {
		clunkCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = fid.Clunk(clunkCtx)
	}()

	st, err := fid.Stat(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, err)
		return 1
	}
	if st.Qid.Type&p9.QTDIR != 0 {
		fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, p9.ErrIsDir)
		return 1
	}
	if err := fid.Open(ctx, p9.OREAD); err != nil {
		fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, err)
		return 1
	}

	if !*followFlag {
		var buf bytes.Buffer
		var offset int64
		// Live synthetic streams (/events, running /proc/<id>/stdout) report
		// Length == 0 and block after replaying buffered ring lines unless flushed.
		isStream := st.Length == 0
		for {
			readCtx := ctx
			var cancel context.CancelFunc
			if isStream {
				idle := 250 * time.Millisecond
				if buf.Len() > 0 {
					idle = 60 * time.Millisecond
				}
				readCtx, cancel = context.WithTimeout(ctx, idle)
			}
			chunk, rerr := fid.ReadChunk(readCtx, offset, fid.IOUnit())
			if cancel != nil {
				cancel()
			}
			if rerr != nil {
				if isStream && errors.Is(rerr, context.DeadlineExceeded) && ctx.Err() == nil {
					break
				}
				fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, rerr)
				return 1
			}
			if len(chunk) == 0 {
				break
			}
			buf.Write(chunk)
			offset += int64(len(chunk))
		}
		if _, werr := stdout.Write(lastNLines(buf.Bytes(), *linesFlag)); werr != nil {
			fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, werr)
			return 1
		}
		return 0
	}

	first := true
	var offset int64
	for {
		chunk, rerr := fid.ReadChunk(ctx, offset, fid.IOUnit())
		if rerr != nil {
			if errors.Is(rerr, context.Canceled) {
				return 0
			}
			fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, rerr)
			return 1
		}
		if len(chunk) == 0 {
			return 0
		}
		offset += int64(len(chunk))
		out := chunk
		if first {
			first = false
			if *linesFlag == 0 {
				out = nil
			} else if bytes.Count(out, []byte{'\n'}) > *linesFlag {
				out = lastNLines(out, *linesFlag)
			}
		}
		if len(out) > 0 {
			if _, werr := stdout.Write(out); werr != nil {
				fmt.Fprintf(stderr, "dragon tail %s: %v\n", targetPath, werr)
				return 1
			}
		}
	}
}

func runStat(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon stat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts clientOpts
	bindClientFlags(fs, &opts)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "dragon stat: missing <path>... argument")
		return 2
	}

	cli, err := opts.dial(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon stat: %v\n", err)
		return 1
	}
	defer func() { _ = cli.Close() }()

	exitCode := 0
	for _, p := range fs.Args() {
		st, err := cli.StatPath(ctx, p)
		if err != nil {
			fmt.Fprintf(stderr, "dragon stat %s: %v\n", p, err)
			exitCode = 1
			continue
		}
		fmt.Fprintf(stdout,
			"path=%s name=%s mode=%s perm=%04o type=%d dev=%d qid.type=0x%02x qid.vers=%d qid.path=0x%016x length=%d atime=%d mtime=%d uid=%s gid=%s muid=%s\n",
			p,
			st.Name,
			formatPermMode(st.Mode),
			st.Mode&0o777,
			st.Type,
			st.Dev,
			st.Qid.Type,
			st.Qid.Vers,
			st.Qid.Path,
			st.Length,
			st.Atime,
			st.Mtime,
			nonEmpty(st.UID, "-"),
			nonEmpty(st.GID, "-"),
			nonEmpty(st.MUID, "-"),
		)
	}
	return exitCode
}

func lastNLines(data []byte, n int) []byte {
	if n <= 0 || len(data) == 0 {
		return nil
	}
	end := len(data)
	if data[end-1] == '\n' {
		end--
	}
	count := 0
	for i := end - 1; i >= 0; i-- {
		if data[i] == '\n' {
			count++
			if count == n {
				return data[i+1:]
			}
		}
	}
	return data
}

func formatPermMode(mode uint32) string {
	var b [10]byte
	if mode&p9.DMDIR != 0 {
		b[0] = 'd'
	} else if mode&p9.DMSYMLINK != 0 {
		b[0] = 'l'
	} else {
		b[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		bit := uint32(1) << uint(8-i)
		if mode&bit != 0 {
			b[i+1] = rwx[i]
		} else {
			b[i+1] = '-'
		}
	}
	return string(b[:])
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
