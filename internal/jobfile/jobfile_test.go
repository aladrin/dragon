package jobfile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const blueprintWebJob = `
# /etc/dragon/jobs/web.job
name      = web
root      = /store/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
exec      = "/bin/webd -listen unix:/svc/listen/http -db unix:/svc/postgres"
workdir   = /

# Placement constraints
os        = linux,openbsd
arch      = amd64
replicas  = 2
spread    = node          # node ( max 1 per node ) | any | pin:<nodename>

# Resource ceilings & lifecycle
uid       = 10001
gid       = 10001
mem_max   = 256M
cpu_max   = 200           # percentage (200 = 2 cores on Linux cgroupsv2; nice/rlimit on BSD)
nofile    = 4096
restart   = on-failure    # always | on-failure | never
backoff   = 2s

# Explicit Namespace Construction (default-deny outside root)
bind_rw   = /var/dragon/volumes/web-cache:/cache

# Service Plumbing (L4 byte streams, zero CNI)
publish   = web:unix:/svc/listen/http
consume   = postgres:unix:/svc/postgres
consume   = metrics:tcp:127.0.0.1:9090

# Factotum-style SOPS/age secrets (unsealed in-memory only)
secret    = secrets/web.sops.yaml:session_key -> fd:3
secret    = secrets/web.sops.yaml:tls_key     -> mem:/run/secrets/tls.key

# Readiness Gate (checked synchronously before 'apply' returns 0)
ready     = unix:/svc/listen/http 5s
`

const blueprintHPCJob = `
# /etc/dragon/jobs/solver-gpu.job
name      = solver-gpu
root      = /store/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
exec      = "/opt/solver/bin/solve -mesh /data/mesh.bin -tag #run1"
os        = linux
arch      = amd64
spread    = pin:node0001
cpuset    = 0-15
numa_mems = 0,2-3
mem_max   = 128G
pids_max  = 1024
memlock   = unlimited
host_net  = true
bind_ro   = /var/dragon/datasets/mesh:/data
dev       = /dev/nvidia0
dev       = /dev/nvidiactl
dev       = /dev/nvidia-uvm
dev       = /dev/infiniband/uverbs0
env       = "OMP_NUM_THREADS=16"
env       = "SOLVER_BANNER=gpu #0 ready"
ready_delay = 500ms
`

func TestParseAndRoundTripBlueprintWebJob(t *testing.T) {
	spec, err := ParseString(blueprintWebJob)
	if err != nil {
		t.Fatalf("ParseString(web.job): %v", err)
	}

	hash, ok := spec.StoreHash()
	if !ok || hash != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("StoreHash() = (%q, %v)", hash, ok)
	}
	wantExec := []string{"/bin/webd", "-listen", "unix:/svc/listen/http", "-db", "unix:/svc/postgres"}
	if !reflect.DeepEqual(spec.Exec, wantExec) {
		t.Fatalf("Exec = %#v, want %#v", spec.Exec, wantExec)
	}
	if !spec.MatchesPlatform("linux", "amd64") || !spec.MatchesPlatform("openbsd", "amd64") {
		t.Fatal("expected web.job to match linux/amd64 and openbsd/amd64")
	}
	if spec.MatchesPlatform("linux", "arm64") || spec.MatchesPlatform("freebsd", "amd64") {
		t.Fatal("expected web.job not to match arm64 or freebsd")
	}
	if spec.Replicas != 2 || spec.Spread.Mode != SpreadNode {
		t.Fatalf("placement = replicas:%d spread:%+v", spec.Replicas, spec.Spread)
	}
	if !spec.HasUID || spec.UID != 10001 || !spec.HasGID || spec.GID != 10001 {
		t.Fatalf("uid/gid = (%v:%d, %v:%d)", spec.HasUID, spec.UID, spec.HasGID, spec.GID)
	}
	if spec.MemMax != 256<<20 || spec.CPUMax != 200 || spec.NoFile != 4096 {
		t.Fatalf("limits = mem:%d cpu:%d nofile:%d", spec.MemMax, spec.CPUMax, spec.NoFile)
	}
	if len(spec.Secrets) != 2 || spec.Secrets[0].FD != 3 || spec.Secrets[1].Path != "/run/secrets/tls.key" {
		t.Fatalf("secrets = %+v", spec.Secrets)
	}
	if spec.Ready.Kind != ReadyUnix || spec.Ready.Target != "/svc/listen/http" || spec.Ready.Timeout != 5*time.Second {
		t.Fatalf("ready = %+v", spec.Ready)
	}

	formatted := spec.Format()
	reparsed, err := ParseString(formatted)
	if err != nil {
		t.Fatalf("ParseString(Format()): %v\nformatted:\n%s", err, formatted)
	}
	if !reflect.DeepEqual(spec, reparsed) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", reparsed, spec)
	}
	if reparsed.Format() != formatted {
		t.Fatal("Format() is not idempotent across second pass")
	}

	aliasSpec, err := ParseString(strings.Replace(blueprintWebJob, "spread    = node", "spread    = host", 1))
	if err != nil {
		t.Fatalf("ParseString(spread=host alias): %v", err)
	}
	if aliasSpec.Spread.Mode != SpreadNode || aliasSpec.Format() != formatted {
		t.Fatalf("spread=host alias did not normalize to spread=node: %+v", aliasSpec.Spread)
	}
}

func TestParseAndRoundTripHPCJobAndParseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "solver-gpu.job")
	if err := os.WriteFile(p, []byte(blueprintHPCJob), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	spec, err := ParseFile(p)
	if err != nil {
		t.Fatalf("ParseFile(solver-gpu.job): %v", err)
	}
	if spec.Spread.Mode != SpreadPin || spec.Spread.Node != "node0001" {
		t.Fatalf("Spread = %+v", spec.Spread)
	}
	if spec.CPUSet != "0-15" || spec.NUMAMems != "0,2-3" {
		t.Fatalf("cpuset=%q numa_mems=%q", spec.CPUSet, spec.NUMAMems)
	}
	if !spec.MemLock.Unlimited || spec.MemMax != 128<<30 || spec.PidsMax != 1024 || !spec.HostNet {
		t.Fatalf("unexpected HPC limits: memlock=%+v mem=%d pids=%d host_net=%v",
			spec.MemLock, spec.MemMax, spec.PidsMax, spec.HostNet)
	}
	if len(spec.Devices) != 4 || spec.Devices[3] != "/dev/infiniband/uverbs0" {
		t.Fatalf("Devices = %#v", spec.Devices)
	}
	if len(spec.Env) != 2 || spec.Env[1] != "SOLVER_BANNER=gpu #0 ready" {
		t.Fatalf("Env = %#v", spec.Env)
	}
	if spec.Ready.Kind != ReadyDelay || spec.Ready.Timeout != 500*time.Millisecond {
		t.Fatalf("Ready = %+v", spec.Ready)
	}

	// Verify complex exec argv quoting (spaces, empty args, quotes, backslashes, hashes) round-trips losslessly.
	spec.Exec = []string{"/opt/my solver/bin", "-expr", `a == "b #1" && c\d`, ""}
	spec.MemLock = MemLockLimit{Bytes: 64 << 30}
	formatted := spec.Format()

	reparsed, err := Parse([]byte(formatted))
	if err != nil {
		t.Fatalf("Parse(HPC formatted): %v\n%s", err, formatted)
	}
	if !reflect.DeepEqual(spec, reparsed) {
		t.Fatalf("HPC round-trip mismatch:\ngot:  %+v\nwant: %+v", reparsed, spec)
	}
}

func TestValidationRejections(t *testing.T) {
	base := "name = app\nroot = /var/dragon/roots/app\nexec = /bin/app\n"

	cases := []struct {
		name    string
		body    string
		wantSub string
	}{
		{"MissingName", "root = /var/root\nexec = /bin/app\n", `missing required key "name"`},
		{"MissingRoot", "name = app\nexec = /bin/app\n", `missing required key "root"`},
		{"MissingExec", "name = app\nroot = /var/root\n", `missing required key "exec"`},
		{"UnknownKey", base + "helm_chart = foo\n", `unknown key "helm_chart"`},
		{"DuplicateScalar", base + "mem_max = 64M\nmem_max = 128M\n", "duplicate key"},
		{"DuplicateReadyAlias", base + "ready = delay:1s\nready_tcp = 127.0.0.1:80\n", "duplicate key"},
		{"BadStoreHash", "name = app\nroot = /store/notasha256\nexec = /bin/app\n", "64-char lowercase hex"},
		{"RelativeExec", "name = app\nroot = /var/root\nexec = bin/app\n", "must be an absolute path"},
		{"UncleanWorkdir", base + "workdir = /var/../etc\n", "path must be clean"},
		{"BadCPUSetRange", base + "cpuset = 8-3\n", "descending range"},
		{"BadDeviceOutsideDev", base + "dev = /etc/passwd\n", "must reside under /dev/"},
		{"DuplicateDevice", base + "dev = /dev/nvidia0\ndev = /dev/nvidia0\n", "duplicate dev"},
		{"DuplicateBindTarget", base + "bind_ro = /a:/data\nbind_rw = /b:/data\n", "duplicate bind mount target"},
		{"SecretLowFD", base + "secret = s.yaml:k -> fd:2\n", "out of range [3, 1024]"},
		{"SecretTraversal", base + "secret = ../s.yaml:k -> fd:3\n", "cannot contain '.' or '..'"},
		{"DuplicateSecretFD", base + "secret = s.yaml:a -> fd:3\nsecret = s.yaml:b -> fd:3\n", "duplicate secret fd:3"},
		{"BadTCPServicePort", base + "consume = db:tcp:127.0.0.1:99999\n", "invalid TCP port"},
		{"UnterminatedQuote", base + "env = \"FOO=bar\n", "unterminated"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseString(tc.body)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if tc.name == "UnknownKey" {
				var pe *ParseError
				if !errors.As(err, &pe) || pe.Line != 4 {
					t.Fatalf("expected *ParseError on line 4, got %T (%v)", err, err)
				}
			}
		})
	}
}
