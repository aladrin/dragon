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

	"github.com/aladrin/dragon"
	"github.com/aladrin/dragon/internal/node"
	"github.com/aladrin/dragon/internal/p9"
	"github.com/aladrin/dragon/internal/sandbox"
	"github.com/aladrin/dragon/internal/shim"
	"github.com/aladrin/dragon/internal/transport"
)

const (
	defaultPKINodeCert = "/etc/dragon/pki/node.crt"
	defaultPKINodeKey  = "/etc/dragon/pki/node.key"
)

func runNode(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon node", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "", "Optional key=value configuration file path")
	listenFlag := fs.String("listen", envOr("DRAGON_LISTEN", transport.DefaultAddr), "mTLS TCP listen address ($DRAGON_LISTEN)")
	nodeFlag := fs.String("node", os.Getenv("DRAGON_NODE"), "Node identity (defaults to certificate CN or hostname)")
	caFlag := fs.String("ca", envOr("DRAGON_CA", defaultPKICACert), "Root CA certificate PEM path ($DRAGON_CA)")
	certFlag := fs.String("cert", envOr("DRAGON_NODE_CERT", defaultPKINodeCert), "Node server certificate PEM path ($DRAGON_NODE_CERT)")
	keyFlag := fs.String("key", envOr("DRAGON_NODE_KEY", defaultPKINodeKey), "Node server private key PEM path ($DRAGON_NODE_KEY)")
	procDirFlag := fs.String("proc-dir", envOr("DRAGON_PROC_DIR", shim.DefaultProcDir), "Shim UNIX control socket directory ($DRAGON_PROC_DIR)")
	runDirFlag := fs.String("run-dir", envOr("DRAGON_RUN_DIR", sandbox.DefaultRunDir), "Per-process sandbox runtime directory ($DRAGON_RUN_DIR)")
	storeDirFlag := fs.String("store-dir", envOr("DRAGON_STORE_DIR", sandbox.DefaultStoreDir), "Content-addressed /store directory ($DRAGON_STORE_DIR)")
	storeAddrFlag := fs.String("store-addr", os.Getenv("DRAGON_STORE_ADDR"), "Optional upstream 9P2000 host:port for /store cache misses ($DRAGON_STORE_ADDR)")
	cgroupFlag := fs.String("cgroup-root", envOr("DRAGON_CGROUP_ROOT", sandbox.DefaultCgroupRoot), "Linux cgroupsv2 hierarchy root ($DRAGON_CGROUP_ROOT)")
	stagerFlag := fs.String("stager", envOr("DRAGON_STAGER", "ffs2"), "Root stager backend ($DRAGON_STAGER)")
	modeFlag := fs.String("sandbox-mode", envOr("DRAGON_SANDBOX_MODE", string(sandbox.ModeStrict)), "Sandbox isolation mode: strict or host ($DRAGON_SANDBOX_MODE)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon node: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	if *cfgPath != "" {
		kv, err := parseKeyValueFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "dragon node: load config %s: %v\n", *cfgPath, err)
			return 1
		}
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
		applyConf("node", "node", nodeFlag)
		applyConf("ca", "ca", caFlag)
		applyConf("cert", "cert", certFlag)
		applyConf("key", "key", keyFlag)
		applyConf("proc-dir", "proc_dir", procDirFlag)
		applyConf("run-dir", "run_dir", runDirFlag)
		applyConf("store-dir", "store_dir", storeDirFlag)
		applyConf("store-addr", "store_addr", storeAddrFlag)
		applyConf("cgroup-root", "cgroup_root", cgroupFlag)
		applyConf("stager", "stager", stagerFlag)
		applyConf("sandbox-mode", "sandbox_mode", modeFlag)
	}

	tlsFiles := transport.TLSFiles{
		CACertPath: *caFlag,
		CertPath:   *certFlag,
		KeyPath:    *keyFlag,
	}
	srvTLS, err := transport.LoadServerTLS(tlsFiles)
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: %v\n", err)
		return 1
	}
	cliTLS, err := transport.LoadClientTLS(tlsFiles)
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: %v\n", err)
		return 1
	}

	nodeID := strings.TrimSpace(*nodeFlag)
	if nodeID == "" && len(srvTLS.Certificates) > 0 && srvTLS.Certificates[0].Leaf != nil {
		nodeID = srvTLS.Certificates[0].Leaf.Subject.CommonName
	}
	if nodeID == "" {
		if host, herr := os.Hostname(); herr == nil {
			nodeID = host
		}
	}
	if err := transport.ValidateIdentity(nodeID); err != nil {
		fmt.Fprintf(stderr, "dragon node: invalid node identity %q: %v\n", nodeID, err)
		return 1
	}

	nd, err := node.NewNode(node.Config{
		NodeID:      nodeID,
		ProcDir:     *procDirFlag,
		RunDir:      *runDirFlag,
		StoreDir:    *storeDirFlag,
		StoreAddr:   *storeAddrFlag,
		CgroupRoot:  *cgroupFlag,
		Stager:      *stagerFlag,
		SandboxMode: sandbox.Mode(strings.TrimSpace(*modeFlag)),
		ClientTLS:   cliTLS,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: %v\n", err)
		return 1
	}
	defer func() { _ = nd.Close() }()

	adopted, err := nd.Adopt(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: adopt shims: %v\n", err)
		return 1
	}

	p9Srv := p9.NewServer(nd.Tree(), p9.ServerConfig{})
	muxSrv, err := transport.NewServer(transport.ServerConfig{
		TLS:       srvTLS,
		P9:        p9Srv,
		SVCDialer: nd.SVCDialer(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: %v\n", err)
		return 1
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *listenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "dragon node: listen %s: %v\n", *listenFlag, err)
		return 1
	}
	nd.SetSelfAddrs(*listenFlag, ln.Addr().String())

	fmt.Fprintf(stdout, "node=%s addr=%s adopted=%d state=ready version=%s\n",
		nodeID,
		ln.Addr().String(),
		adopted,
		dragon.Version(),
	)

	if err := muxSrv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "dragon node: serve: %v\n", err)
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
