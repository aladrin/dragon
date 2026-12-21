package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/aladrin/dragon/internal/transport"
)

func runCA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCAUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "-help", "--help":
		printCAUsage(stdout)
		return 0
	case "init":
		return runCAInit(args[1:], stdout, stderr)
	case "sign-node":
		return runCASign(transport.RoleNode, args[1:], stdout, stderr)
	case "sign-client":
		return runCASign(transport.RoleClient, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "dragon ca: unknown subcommand %q\n", args[0])
		printCAUsage(stderr)
		return 2
	}
}

func runCAInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dragon ca init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dirFlag := fs.String("dir", ".", "Output directory for ca.crt and ca.key when -cert/-key are unset")
	certFlag := fs.String("cert", "", "Output path for Root CA certificate PEM (default <dir>/ca.crt)")
	keyFlag := fs.String("key", "", "Output path for Root CA private key PEM (default <dir>/ca.key)")
	cnFlag := fs.String("cn", "dragon-root-ca", "Root CA X.509 Common Name")
	daysFlag := fs.Int("days", 3650, "Certificate validity period in days")
	forceFlag := fs.Bool("force", false, "Overwrite existing certificate and key files")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "dragon ca init: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *daysFlag <= 0 {
		fmt.Fprintln(stderr, "dragon ca init: -days must be > 0")
		return 2
	}

	baseDir := *dirFlag
	if baseDir == "" {
		baseDir = "."
	}
	certPath := *certFlag
	if certPath == "" {
		certPath = filepath.Join(baseDir, "ca.crt")
	}
	keyPath := *keyFlag
	if keyPath == "" {
		keyPath = filepath.Join(baseDir, "ca.key")
	}

	cert, err := transport.InitCA(transport.CAInitConfig{
		CommonName: *cnFlag,
		CertPath:   certPath,
		KeyPath:    keyPath,
		Validity:   time.Duration(*daysFlag) * 24 * time.Hour,
		Force:      *forceFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dragon ca init: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "role=ca cn=%s cert=%s key=%s expires=%s\n",
		cert.Subject.CommonName,
		certPath,
		keyPath,
		cert.NotAfter.UTC().Format(time.RFC3339),
	)
	return 0
}

func runCASign(role transport.LeafRole, args []string, stdout, stderr io.Writer) int {
	sub := "sign-" + string(role)
	fs := flag.NewFlagSet("dragon ca "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)

	dirFlag := fs.String("dir", ".", "PKI directory for default CA and leaf PEM paths")
	caCertFlag := fs.String("ca", "", "Root CA certificate PEM path (default <dir>/ca.crt)")
	caKeyFlag := fs.String("ca-key", "", "Root CA private key PEM path (default <dir>/ca.key)")
	idFlag := fs.String("id", "", "Node or client identity (may also be passed as positional argument)")
	hostsFlag := fs.String("hosts", "", "Comma-separated DNS names and IP SANs (for sign-node)")
	certFlag := fs.String("cert", "", "Output leaf certificate PEM path (default <dir>/<id>.crt)")
	keyFlag := fs.String("key", "", "Output leaf private key PEM path (default <dir>/<id>.key)")
	daysFlag := fs.Int("days", 365, "Certificate validity period in days")
	forceFlag := fs.Bool("force", false, "Overwrite existing leaf certificate and key files")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	identity := strings.TrimSpace(*idFlag)
	switch fs.NArg() {
	case 0:
	case 1:
		if identity != "" {
			fmt.Fprintf(stderr, "dragon ca %s: specify identity via -id or positional argument, not both\n", sub)
			return 2
		}
		identity = strings.TrimSpace(fs.Arg(0))
	default:
		fmt.Fprintf(stderr, "dragon ca %s: unexpected positional arguments: %v\n", sub, fs.Args())
		return 2
	}

	if identity == "" {
		fmt.Fprintf(stderr, "dragon ca %s: missing identity (pass <id> after flags or -id <id>)\n", sub)
		return 2
	}
	if *daysFlag <= 0 {
		fmt.Fprintf(stderr, "dragon ca %s: -days must be > 0\n", sub)
		return 2
	}

	baseDir := *dirFlag
	if baseDir == "" {
		baseDir = "."
	}
	caCert := *caCertFlag
	if caCert == "" {
		caCert = filepath.Join(baseDir, "ca.crt")
	}
	caKey := *caKeyFlag
	if caKey == "" {
		caKey = filepath.Join(baseDir, "ca.key")
	}
	certOut := *certFlag
	if certOut == "" {
		certOut = filepath.Join(baseDir, identity+".crt")
	}
	keyOut := *keyFlag
	if keyOut == "" {
		keyOut = filepath.Join(baseDir, identity+".key")
	}

	var hosts []string
	if *hostsFlag != "" {
		for _, part := range strings.Split(*hostsFlag, ",") {
			h := strings.TrimSpace(part)
			if h != "" {
				hosts = append(hosts, h)
			}
		}
	}

	signCfg := transport.SignConfig{
		CACertPath: caCert,
		CAKeyPath:  caKey,
		Identity:   identity,
		Hosts:      hosts,
		CertPath:   certOut,
		KeyPath:    keyOut,
		Validity:   time.Duration(*daysFlag) * 24 * time.Hour,
		Force:      *forceFlag,
	}

	var (
		certErr error
		expires time.Time
	)
	if role == transport.RoleNode {
		cert, err := transport.SignNode(signCfg)
		if err != nil {
			certErr = err
		} else {
			expires = cert.NotAfter
		}
	} else {
		cert, err := transport.SignClient(signCfg)
		if err != nil {
			certErr = err
		} else {
			expires = cert.NotAfter
		}
	}
	if certErr != nil {
		fmt.Fprintf(stderr, "dragon ca %s: %v\n", sub, certErr)
		return 1
	}

	fmt.Fprintf(stdout, "role=%s id=%s cert=%s key=%s expires=%s\n",
		role,
		identity,
		certOut,
		keyOut,
		expires.UTC().Format(time.RFC3339),
	)
	return 0
}

func printCAUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  dragon ca init        [-dir .] [-cn dragon-root-ca] [-days 3650] [-force]
  dragon ca sign-node   [-dir .] [-hosts ip,dns,...] [-days 365] [-force] <node-id>
  dragon ca sign-client [-dir .] [-days 365] [-force] <client-id>
`)
}
