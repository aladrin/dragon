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
	"strings"
	"time"

	"github.com/aladrin/dragon"
	"github.com/aladrin/dragon/internal/keeper"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/store"
	"github.com/aladrin/dragon/internal/transport"
)

const (
	defaultPKIKeeperCert = "/etc/dragon/pki/keeper.crt"
	defaultPKIKeeperKey  = "/etc/dragon/pki/keeper.key"
)

type repeatStrings []string

func (r *repeatStrings) String() string { return strings.Join(*r, ",") }
func (r *repeatStrings) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func runKeeper(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon keeper", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "", "Optional key=value configuration file path")
	listenFlag := fs.String("listen", envOr("DRAGON_KEEPER_LISTEN", envOr("DRAGON_LISTEN", transport.DefaultAddr)), "mTLS TCP listen address ($DRAGON_KEEPER_LISTEN)")
	advFlag := fs.String("advertise", os.Getenv("DRAGON_ADVERTISE"), "Keeper host:port advertised to compute nodes for /store pulls ($DRAGON_ADVERTISE)")
	idFlag := fs.String("id", os.Getenv("DRAGON_KEEPER_ID"), "Keeper identity (defaults to certificate CN or hostname)")
	caFlag := fs.String("ca", envOr("DRAGON_CA", defaultPKICACert), "Root CA certificate PEM path ($DRAGON_CA)")
	certFlag := fs.String("cert", envOr("DRAGON_KEEPER_CERT", defaultPKIKeeperCert), "Keeper node certificate PEM path ($DRAGON_KEEPER_CERT)")
	keyFlag := fs.String("key", envOr("DRAGON_KEEPER_KEY", defaultPKIKeeperKey), "Keeper node private key PEM path ($DRAGON_KEEPER_KEY)")
	jobsDirFlag := fs.String("jobs-dir", envOr("DRAGON_JOBS_DIR", keeper.DefaultJobsDir), "Directory of *.job specifications ($DRAGON_JOBS_DIR)")
	secretsDirFlag := fs.String("secrets-dir", os.Getenv("DRAGON_SECRETS_DIR"), "Base directory for relative secret paths ($DRAGON_SECRETS_DIR, default -jobs-dir)")
	ageKeyFlag := fs.String("age-key", envOr("DRAGON_AGE_KEY", os.Getenv("SOPS_AGE_KEY_FILE")), "Hybrid PQ (ML-KEM-768+X25519) or X25519 age key file for factotum SOPS/age unsealing ($DRAGON_AGE_KEY / $SOPS_AGE_KEY_FILE)")
	storeDirFlag := fs.String("store-dir", envOr("DRAGON_STORE_DIR", store.DefaultDir), "Authoritative /store directory ($DRAGON_STORE_DIR)")
	nodesCSVFlag := fs.String("nodes", os.Getenv("DRAGON_NODES"), "Comma-separated <node-id>=<host:port> node targets ($DRAGON_NODES)")
	intervalFlag := fs.String("reconcile-interval", envOr("DRAGON_RECONCILE_INTERVAL", keeper.DefaultReconcileInterval.String()), "Background drift reconciliation interval ($DRAGON_RECONCILE_INTERVAL)")

	var nodeFlags repeatStrings
	fs.Var(&nodeFlags, "node", "Compute node target <node-id>=<host:port> (may be repeated)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon keeper: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	var confNodes []string
	if *cfgPath != "" {
		kv, multiNodes, err := parseKeeperConfigFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "dragon keeper: load config %s: %v\n", *cfgPath, err)
			return 1
		}
		confNodes = multiNodes

		applyConf := func(flagName, confKey string, dst *string) {
			if explicit[flagName] {
				return
			}
			if v, ok := kv[confKey]; ok && v != "" {
				*dst = v
				return
			}
			if v, ok := kv[flagName]; ok && v != "" {
				*dst = v
				return
			}
		}
		applyConf("listen", "listen", listenFlag)
		applyConf("advertise", "advertise_addr", advFlag)
		applyConf("advertise", "advertise", advFlag)
		applyConf("id", "keeper", idFlag)
		applyConf("id", "id", idFlag)
		applyConf("ca", "ca", caFlag)
		applyConf("cert", "cert", certFlag)
		applyConf("key", "key", keyFlag)
		applyConf("jobs-dir", "jobs_dir", jobsDirFlag)
		applyConf("secrets-dir", "secrets_dir", secretsDirFlag)
		applyConf("age-key", "age_key", ageKeyFlag)
		applyConf("store-dir", "store_dir", storeDirFlag)
		applyConf("nodes", "nodes", nodesCSVFlag)
		applyConf("reconcile-interval", "reconcile_interval", intervalFlag)
	}

	reconcileInterval, err := time.ParseDuration(strings.TrimSpace(*intervalFlag))
	if err != nil || reconcileInterval <= 0 {
		fmt.Fprintf(stderr, "dragon keeper: invalid reconcile-interval %q\n", *intervalFlag)
		return 2
	}

	var rawTargets []string
	if !explicit["nodes"] && !explicit["node"] && len(confNodes) > 0 {
		rawTargets = append(rawTargets, confNodes...)
	}
	if strings.TrimSpace(*nodesCSVFlag) != "" {
		rawTargets = append(rawTargets, strings.Split(*nodesCSVFlag, ",")...)
	}
	rawTargets = append(rawTargets, nodeFlags...)

	targets, err := parseNodeTargetSpecs(rawTargets)
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: %v\n", err)
		return 2
	}

	tlsFiles := transport.TLSFiles{
		CACertPath: *caFlag,
		CertPath:   *certFlag,
		KeyPath:    *keyFlag,
	}
	srvTLS, err := transport.LoadServerTLS(tlsFiles)
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: %v\n", err)
		return 1
	}
	cliTLS, err := transport.LoadClientTLS(tlsFiles)
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: %v\n", err)
		return 1
	}

	keeperID := strings.TrimSpace(*idFlag)
	if keeperID == "" && len(srvTLS.Certificates) > 0 && srvTLS.Certificates[0].Leaf != nil {
		keeperID = srvTLS.Certificates[0].Leaf.Subject.CommonName
	}
	if keeperID == "" {
		if host, herr := os.Hostname(); herr == nil {
			keeperID = host
		}
	}
	if err := transport.ValidateIdentity(keeperID); err != nil {
		fmt.Fprintf(stderr, "dragon keeper: invalid keeper identity %q: %v\n", keeperID, err)
		return 1
	}

	kp, err := keeper.New(keeper.Config{
		KeeperID:          keeperID,
		AdvertiseAddr:     strings.TrimSpace(*advFlag),
		JobsDir:           *jobsDirFlag,
		SecretsDir:        *secretsDirFlag,
		AgeKeyFile:        *ageKeyFlag,
		StoreDir:          *storeDirFlag,
		Nodes:             targets,
		ClientTLS:         cliTLS,
		ReconcileInterval: reconcileInterval,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: %v\n", err)
		return 1
	}
	defer func() { _ = kp.Close() }()

	muxSrv, err := transport.NewServer(transport.ServerConfig{
		TLS: srvTLS,
		P9:  p9.NewServer(kp.Tree(), p9.ServerConfig{}),
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: %v\n", err)
		return 1
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *listenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "dragon keeper: listen %s: %v\n", *listenFlag, err)
		return 1
	}

	if kp.AdvertiseAddr() == "" {
		if host, port, serr := net.SplitHostPort(ln.Addr().String()); serr == nil &&
			host != "" && host != "0.0.0.0" && host != "::" && port != "" {
			_ = kp.SetAdvertiseAddr(ln.Addr().String())
		}
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- muxSrv.Serve(ctx, ln)
	}()

	if err := kp.Start(ctx); err != nil {
		_ = ln.Close()
		<-serveErrCh
		fmt.Fprintf(stderr, "dragon keeper: start: %v\n", err)
		return 1
	}

	st := kp.Status(ctx)
	fmt.Fprintf(stdout, "keeper=%s addr=%s epoch=%d nodes=%d/%d state=ready version=%s\n",
		keeperID,
		ln.Addr().String(),
		st.Epoch,
		st.NodesUp,
		st.NodesTotal,
		dragon.Version(),
	)

	if err := <-serveErrCh; err != nil {
		fmt.Fprintf(stderr, "dragon keeper: serve: %v\n", err)
		return 1
	}
	return 0
}

func parseNodeTargetSpecs(specs []string) ([]keeper.NodeTarget, error) {
	var out []keeper.NodeTarget
	seen := make(map[string]struct{})
	for _, raw := range specs {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		name, addr, ok := strings.Cut(tok, "=")
		if !ok {
			name, addr, ok = strings.Cut(tok, "@")
		}
		if !ok {
			return nil, fmt.Errorf("invalid node target %q (expected <node-id>=<host:port>)", tok)
		}
		name = strings.TrimSpace(name)
		addr = strings.TrimSpace(addr)
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, keeper.NodeTarget{Name: name, Addr: addr})
	}
	return out, nil
}

func parseKeeperConfigFile(path string) (map[string]string, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]string)
	var nodes []string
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
			return nil, nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		if key == "" {
			return nil, nil, fmt.Errorf("line %d: empty key", lineNo)
		}
		if key == "node" {
			nodes = append(nodes, val)
			continue
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return out, nodes, nil
}
