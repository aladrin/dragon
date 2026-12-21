package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/dragon"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/transport"
	"github.com/aladrin/dragon/internal/vfs"
)

const (
	defaultPKINodeCert = "/etc/dragon/pki/node.crt"
	defaultPKINodeKey  = "/etc/dragon/pki/node.key"
)

type cpuNodeState struct {
	nodeID    string
	startedAt time.Time
	events    *vfs.Ring

	mu     sync.Mutex
	epoch  uint64
	keeper string
}

func newCPUNodeState(nodeID string) *cpuNodeState {
	now := time.Now().UTC()
	ev := vfs.NewRing(vfs.DefaultRingSize)
	_ = ev.WriteLine(fmt.Sprintf(
		"ts=%d event=boot node=%s arch=%s/%s",
		now.Unix(),
		nodeID,
		runtime.GOOS,
		runtime.GOARCH,
	))
	return &cpuNodeState{
		nodeID:    nodeID,
		startedAt: now,
		events:    ev,
		keeper:    "none",
	}
}

func (s *cpuNodeState) tree() *vfs.Tree {
	status := vfs.NewSnapshotString("status", func(_ context.Context) (string, error) {
		s.mu.Lock()
		epoch := s.epoch
		keeper := s.keeper
		s.mu.Unlock()

		uptime := int64(time.Since(s.startedAt).Seconds())
		if uptime < 0 {
			uptime = 0
		}
		return fmt.Sprintf(
			"node=%s\nstate=ready\narch=%s/%s\ncpus=%d\nepoch=%d\nkeeper=%s\nuptime_s=%d\nversion=%s\n",
			s.nodeID,
			runtime.GOOS,
			runtime.GOARCH,
			runtime.NumCPU(),
			epoch,
			keeper,
			uptime,
			dragon.Version(),
		), nil
	})

	ctl := vfs.NewLineCtlFile("ctl", func(ctx context.Context, line string) error {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return errors.New("empty control command")
		}
		switch fields[0] {
		case "claim":
			if len(fields) != 3 {
				return errors.New("usage: claim <epoch> <keeper-id>")
			}
			nextEpoch, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || nextEpoch == 0 {
				return fmt.Errorf("invalid claim epoch %q", fields[1])
			}
			keeperID := fields[2]
			if err := transport.ValidateIdentity(keeperID); err != nil {
				return fmt.Errorf("invalid keeper identity %q: %w", keeperID, err)
			}

			s.mu.Lock()
			if nextEpoch <= s.epoch {
				cur := s.epoch
				s.mu.Unlock()
				return fmt.Errorf("stale claim epoch %d <= current %d", nextEpoch, cur)
			}
			s.epoch = nextEpoch
			s.keeper = keeperID
			s.mu.Unlock()

			peerID := "unknown"
			if peer, ok := transport.PeerFromContext(ctx); ok {
				peerID = peer.Identity
			}
			_ = s.events.WriteLine(fmt.Sprintf(
				"ts=%d event=claim node=%s epoch=%d keeper=%s peer=%s",
				time.Now().UTC().Unix(),
				s.nodeID,
				nextEpoch,
				keeperID,
				peerID,
			))
			return nil

		default:
			return fmt.Errorf("unknown ctl command %q", fields[0])
		}
	})

	root := vfs.NewDir("/",
		status,
		ctl,
		vfs.NewStreamFile("events", s.events, vfs.StreamReplay),
		vfs.NewDir("proc"),
		vfs.NewDir("svc"),
		vfs.NewDir("store"),
	)
	return vfs.NewTree(root)
}

func runCPU(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon cpu", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "", "Optional key=value configuration file path")
	listenFlag := fs.String("listen", envOr("DRAGON_LISTEN", transport.DefaultAddr), "mTLS TCP listen address ($DRAGON_LISTEN)")
	nodeFlag := fs.String("node", os.Getenv("DRAGON_NODE"), "Node identity (defaults to certificate CN or hostname)")
	caFlag := fs.String("ca", envOr("DRAGON_CA", defaultPKICACert), "Root CA certificate PEM path ($DRAGON_CA)")
	certFlag := fs.String("cert", envOr("DRAGON_NODE_CERT", defaultPKINodeCert), "Node server certificate PEM path ($DRAGON_NODE_CERT)")
	keyFlag := fs.String("key", envOr("DRAGON_NODE_KEY", defaultPKINodeKey), "Node server private key PEM path ($DRAGON_NODE_KEY)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon cpu: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	if *cfgPath != "" {
		kv, err := parseKeyValueFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "dragon cpu: load config %s: %v\n", *cfgPath, err)
			return 1
		}
		applyConf := func(flagName string, dst *string) {
			if !explicit[flagName] {
				if v, ok := kv[flagName]; ok && v != "" {
					*dst = v
				}
			}
		}
		applyConf("listen", listenFlag)
		applyConf("node", nodeFlag)
		applyConf("ca", caFlag)
		applyConf("cert", certFlag)
		applyConf("key", keyFlag)
	}

	srvTLS, err := transport.LoadServerTLS(transport.TLSFiles{
		CACertPath: *caFlag,
		CertPath:   *certFlag,
		KeyPath:    *keyFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon cpu: %v\n", err)
		return 1
	}

	nodeID := strings.TrimSpace(*nodeFlag)
	if nodeID == "" && len(srvTLS.Certificates) > 0 && srvTLS.Certificates[0].Leaf != nil {
		nodeID = srvTLS.Certificates[0].Leaf.Subject.CommonName
	}
	if nodeID == "" {
		host, herr := os.Hostname()
		if herr == nil {
			nodeID = host
		}
	}
	if err := transport.ValidateIdentity(nodeID); err != nil {
		fmt.Fprintf(stderr, "dragon cpu: invalid node identity %q: %v\n", nodeID, err)
		return 1
	}

	state := newCPUNodeState(nodeID)
	defer func() { _ = state.events.Close() }()

	p9Srv := p9.NewServer(state.tree(), p9.ServerConfig{})
	muxSrv, err := transport.NewServer(transport.ServerConfig{
		TLS: srvTLS,
		P9:  p9Srv,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon cpu: %v\n", err)
		return 1
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *listenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "dragon cpu: listen %s: %v\n", *listenFlag, err)
		return 1
	}

	fmt.Fprintf(stdout, "node=%s addr=%s state=ready version=%s\n",
		nodeID,
		ln.Addr().String(),
		dragon.Version(),
	)

	if err := muxSrv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "dragon cpu: serve: %v\n", err)
		return 1
	}
	return 0
}

func parseKeyValueFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]string)
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		if key == "" {
			return nil, fmt.Errorf("line %d: empty key", lineNo)
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
