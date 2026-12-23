<p align="center"><img src="dragon.png" alt="Dragon" width="680"></p>

<h1 align="center">Dragon</h1>

<p align="center">
  <strong>Plan 9 namespace fabric for distributed compute and workload orchestration.</strong>
</p>

---

## Overview

**Dragon** is a single static Go binary (`CGO_ENABLED=0`) that weaves Linux and BSD hosts into a Plan 9 (`9P2000`) namespace fabric for distributed compute and declarative workload orchestration. Instead of REST control planes, container runtime daemons, OCI registries, or overlay SDN meshes, Dragon exports host telemetry, process slots, live stdio ring buffers, content-addressed artifact trees, and L4 service bindings as plain UTF-8 synthetic filesystems (`dragonfs(4)`).

Operators and scripts drive a fleet through two doorways:

1. **Zero-Mount Built-In 9P Client:** `dragon ls`, `dragon cat`, `dragon write`, `dragon tail`, and `dragon stat` speak `9P2000` directly over authenticated Ed25519 mTLS 1.3 without host kernel mounts or FUSE dependencies.
2. **OS VFS & UNIX Socket Gateways:** `dragon mount` attaches any remote `dragon` tree to a local directory via Linux kernel `v9fs` (`trans=fd`), `plan9port` `9pfuse`, or a local `0600` UNIX domain `9P2000` socket.

### Key Capabilities

- **Pure-Go Static Binary (`CGO_ENABLED=0`):** Single self-contained executable verified with `go vet` and zero `runtime/cgo` linkage across `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `openbsd/arm64`, `freebsd/amd64`, `netbsd/amd64`, `dragonfly/amd64`, and `illumos/amd64`.
- **Disaggregated Roles & Hitless Upgrades:**
  - `dragon cpu` — Stateless compute node exporting `/status`, `/ctl`, `/events`, `/store`, `/svc`, and `/proc`.
  - `dragon shim` — Detached session-leader supervisor holding workload PIDs, readiness gates, and 256 KiB stdio ring buffers across `dragon cpu` restarts (`KillMode=process` on systemd; `pexp` scoping on OpenBSD `rc.d`).
  - `dragon keeper` — Fleet namespace mounter (`/nodes/<host>/...`), authoritative `/store/<sha256>` server, `factotum`-style RAM secret unsealer, `/svc` route converger, and declarative `jobfile(5)` reconciler.
- **Single-Port Ed25519 mTLS 1.3 Transport (`tcp/5640`):** A 1-line `DRAGON/1` stream preamble multiplexes `9P2000` filesystem sessions and raw full-duplex `/svc` L4 byte streams over one firewall port with peer CN identity binding and half-close (`EOF`) propagation.
- **OS-Native Sandboxing & HPC Resource Controls:**
  - **Linux (`strict`):** Mount, PID, network, IPC, and UTS namespaces (`CLONE_NEW*`), read-only `pivot_root(2)`, private `/tmp` and `/dev`, `cgroupsv2` (`memory.max`, `cpu.max`, `pids.max`), CPU/NUMA topology pinning (`cpuset.cpus`, `cpuset.mems`), `RLIMIT_MEMLOCK` for RDMA/GPU workloads, and explicit `/dev` node pass-through.
  - **OpenBSD (`strict`):** `0555` `chroot(2)` roots (with automatic ELF interpreter and shared-library runtime staging when needed), private writable `/tmp` and minimal `/dev`, `setrlimit(2)` (`RLIMIT_DATA`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`), and explicit UID/GID privilege drop.
- **Pipelined Content-Addressed `/store/<sha256>`:** CPU servers pull missing workload root trees directly over `9P2000` using `1 MiB` `msize` frames and 16-tag sliding-window `Tread` pipelining, verifying per-tree SHA-256 integrity before atomic activation.
- **Factotum-Style In-Memory Secrets (SOPS v3 / `age`):** `dragon keeper` unseals SOPS `AES-256-GCM` + X25519 `age` secrets in memory and streams them over mTLS into workload `fd:N` pipes or RAM-backed paths (`tmpfs` on Linux; single-read `0600` named FIFOs on OpenBSD). The `age` private key stays on the keeper, and secret buffers are zeroed after delivery.
- **Synchronous `9P` `Rerror` Rollout Diagnostics:** Writing `apply` to `/jobs/<name>/ctl` blocks until replicas pass readiness checks or returns the failing node, slot, exit code, and captured `stderr` reason directly as a `9P2000` `Rerror` string.
- **Monotonic Epoch Split-Brain Self-Fencing:** CPU servers track a monotonically increasing `claim <epoch> <keeper-id>` watermark; a stale keeper observing a higher node epoch transitions to `state=fenced` and rejects mutating control writes.

---

## Architecture & Synthetic Namespace (`dragonfs(4)`)

All cluster interactions map to synthetic file operations over `tcp/5640`:

```text
Admin / Script (dragon ls|cat|write|tail|stat  or  dragon mount v9fs|9pfuse|unix)
        │
        │  DRAGON/1 9P2000 (Ed25519 mTLS 1.3, tcp/5640)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ dragon keeper                                                           │
│   /status  /ctl  /events  /store/<sha256>  /svc/<name>                  │
│   /nodes/<host>/...          (live 9P2000 proxy mount of each cpu node) │
│   /jobs/<name>/{spec,ctl,status,0/...}  (jobfile(5) reconciler + proxy) │
└───────┬───────────────────────────────────────────────┬─────────────────┘
        │ DRAGON/1 9P2000                               │ DRAGON/1 9P2000
        ▼                                               ▼
┌───────────────────────────────┐               ┌───────────────────────────────┐
│ dragon cpu (Linux amd64/arm64)│  DRAGON/1 SVC │ dragon cpu (OpenBSD 8.0 amd64)│
│   /status /ctl /events /store │◄─────────────►│   /status /ctl /events /store │
│   /svc/<name>   /proc/clone   │  L4 mTLS 1.3  │   /svc/<name>   /proc/clone   │
│   /proc/<id> ──► dragon shim  │   byte splice │   /proc/<id> ──► dragon shim  │
└───────────────────────────────┘               └───────────────────────────────┘
```

### CPU Server Tree (`dragon cpu`)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/status` | `0444` | 1-line host record (`node`, `os`, `arch`, `epoch`, `keeper`, `up`, `load`, `mem_used_mb`, `mem_total_mb`, `procs`) |
| `/ctl` | `0222` | `claim <epoch> <keeper>`, `store <host:port\|none>`, `route <svc> <addr>...`, `unroute <svc>`, `gc [grace]` |
| `/events` | `0444` | Replay + live ring stream of node, `/store`, `/svc`, and process lifecycle transitions |
| `/store/<sha256>/...` | `0555` | Content-addressed immutable artifact directories |
| `/svc/<service>` | `0444` | Locally published endpoints (`<proto> <target> pid <pid>`) |
| `/proc/clone` | `0666` | Allocates a new process slot on open and reads back its numeric `<id>` |
| `/proc/<id>/spec` | `0666` | Canonical `jobfile(5)` stanza assigned to slot `<id>` |
| `/proc/<id>/ctl` | `0222` | `start`, `stop`, `kill`, `signal <SIG>`, `purge`, `job <name>`, `secret <target> <base64>` |
| `/proc/<id>/status` | `0444` | 1-line slot telemetry (`id`, `job`, `state`, `pid`, `up`, `restarts`, `exit`, `rss_mb`, `max_mem_mb`, `root`) |
| `/proc/<id>/ns` | `0444` | Resolved sandbox mode, stager, root, mounts, devices, `/svc` bindings, and secret targets |
| `/proc/<id>/stdout`, `stderr` | `0444` | 256 KiB ring-buffered process streams with `9P` `Tflush` abort support |
| `/proc/<id>/wait` | `0444` | Blocks until terminal state and yields `<id> <exitcode> <reason>` |

### Fleet Keeper Tree (`dragon keeper`)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/status` | `0444` | 1-line fleet summary (`keeper`, `epoch`, `state`, `nodes_up`, `nodes_total`, `nodes_drained`, `jobs_total`, `jobs_healthy`, `replicas_running`, `replicas_desired`) |
| `/ctl` | `0222` | `reconcile`, `reload`, `create <job>`, `drain <node>`, `undrain <node>`, `gc [grace]` |
| `/events` | `0444` | Fleet-wide event ring aggregating keeper and CPU node transitions |
| `/store/<sha256>/...` | `0555` | Authoritative artifact store pulled by CPU servers on local cache misses |
| `/nodes/<host>/...` | `0555` | Live mounted `9P2000` hierarchy of each configured CPU server |
| `/svc/<service>` | `0444` | Active fleet service routing map (`<service> -> <node>:<proc-id>, ...`) |
| `/jobs/<name>/spec` | `0666` | Declarative `jobfile(5)` specification (persisted atomically to `jobs_dir`) |
| `/jobs/<name>/ctl` | `0222` | `apply`, `start`, `restart`, `stop`, `scale <replicas>` |
| `/jobs/<name>/status` | `0444` | Replica health and node placement summary for `<name>` |
| `/jobs/<name>/<replica>/...` | `0555` | Live proxy mount into the assigned CPU server's `/proc/<id>/...` directory |

---

## Workload Specification (`jobfile(5)`)

`jobfile(5)` uses flat, line-oriented `key = value` records with `#` comments—no YAML indentation, templating DSLs, or JSON schemas:

```ini
# /etc/dragon/jobs/hpc-worker.job
name      = hpc-worker
root      = /store/031c9f45b3b649f2677c9cf5abeb4bab3d585ef651cd7e8b5852178df19b2218
exec      = "/bin/worker -listen /svc/listen/hpc -db /svc/postgres"
workdir   = /

os        = linux
arch      = amd64
replicas  = 2
spread    = fleet
restart   = on-failure

uid       = 65534
gid       = 65534
mem_max   = 4G
cpu_max   = 200
pids_max  = 128
nofile    = 4096

# Optional HPC / NUMA / device isolation keys (Linux strict sandbox)
cpuset    = 0-3
numa_mems = 0
memlock   = unlimited
dev       = /dev/null

# Protocol-blind L4 service plumbing & readiness gate
publish   = hpc:unix:/svc/listen/hpc
consume   = postgres:unix:/svc/postgres
ready     = "unix:/svc/listen/hpc 10s"

# Factotum SOPS/age secrets delivered strictly in RAM
secret    = secrets.sops.yaml:signing_key -> fd:3
secret    = secrets.sops.yaml:api_token   -> mem:/run/secrets/api_token
```

---

## Build, Install & Quickstart

### 1. Build & Verify

```sh
make build
./dragon version
make check
```

Cross-compile static binaries for heterogeneous targets:

```sh
make build GOOS=openbsd GOARCH=amd64
make build GOOS=linux   GOARCH=arm64
```

Install `/usr/local/sbin/dragon` and manual pages (`dragonfs(4)`, `jobfile(5)`, `dragon(8)`):

```sh
sudo make install
```

### 2. Bootstrap Ed25519 Cluster PKI

```sh
dragon ca init        -dir /etc/dragon/pki -cn dragon-ca
dragon ca sign-node   -dir /etc/dragon/pki -hosts "10.241.20.10,127.0.0.1,keeper01" keeper01
dragon ca sign-node   -dir /etc/dragon/pki -hosts "10.241.20.11,127.0.0.1,cpu01"    cpu01
dragon ca sign-client -dir /etc/dragon/pki admin
```

### 3. Start Daemons, Pack an Artifact & Apply a Job

Sample configurations and service supervision units are provided in [`etc/cpu.conf`](etc/cpu.conf), [`etc/keeper.conf`](etc/keeper.conf), [`etc/systemd/`](etc/systemd), and [`etc/rc.d/`](etc/rc.d).

```sh
# Pack an immutable root directory into keeper's /store/<sha256>
STORE_REF="$(dragon store pack -store-dir /var/dragon/store ./rootfs)"

# Inspect fleet status over mTLS 9P2000
dragon cat -addr 10.241.20.10:5640 /status
dragon ls  -addr 10.241.20.10:5640 /nodes

# Create and roll out a declarative job synchronously
dragon write -addr 10.241.20.10:5640 /ctl "create echo"
cat <<EOF | dragon write -addr 10.241.20.10:5640 /jobs/echo/spec -
name    = echo
root    = ${STORE_REF}
exec    = "/bin/echo-srv -listen /svc/listen/echo"
publish = echo:unix:/svc/listen/echo
ready   = "unix:/svc/listen/echo 5s"
EOF
dragon write -addr 10.241.20.10:5640 /jobs/echo/ctl apply
dragon tail -f -addr 10.241.20.10:5640 /jobs/echo/0/stdout
```

### 4. Interactive Compute Slot Allocation (`/proc/clone`) & VFS Mounts

```sh
# Allocate an interactive batch slot directly on cpu02
ID="$(dragon cat -addr 10.241.20.10:5640 /nodes/cpu02/proc/clone | tr -d ' \n')"
dragon write -addr 10.241.20.10:5640 "/nodes/cpu02/proc/${ID}/spec" - < batch.job
dragon write -addr 10.241.20.10:5640 "/nodes/cpu02/proc/${ID}/ctl" start
dragon cat   -addr 10.241.20.10:5640 "/nodes/cpu02/proc/${ID}/wait"
dragon cat   -addr 10.241.20.10:5640 "/nodes/cpu02/proc/${ID}/stdout"
dragon write -addr 10.241.20.10:5640 "/nodes/cpu02/proc/${ID}/ctl" purge

# Optional: mount the fleet namespace via Linux v9fs or a 0600 UNIX 9P2000 gateway
sudo dragon mount -backend v9fs -addr 10.241.20.10:5640 /mnt/dragon
dragon mount -backend unix -addr 10.241.20.10:5640 /tmp/dragon.sock
```

---

## Multi-OS & L2 Chaos Verification (`testbed/`)

Dragon ships a 4-VM acceptance and L2 chaos engineering harness driven by [`gorgon`](https://github.com/aladrin/gorgon) across Debian 12 `amd64` (`keeper01`, `kvm`), Rocky Linux 9 `amd64` (`cpu01`, `kvm`, `SELinux Enforcing`, `cgroupsv2`), OpenBSD 8.0 `amd64` (`cpu02`, `kvm`), and Debian 12 `arm64` UEFI (`cpu03`, cross-architecture `tcg` emulation) over an isolated `9000`-MTU userland L2 switch:

```sh
# 1. Cross-compile linux/amd64, linux/arm64, and openbsd/amd64 binaries
./testbed/bootstrap.sh build

# 2. Run the 9-stage cold-clone multi-OS & L2 chaos suite as the unprivileged gorgon user
/path/to/dragon/testbed/bootstrap.sh test
```

The 9-stage suite exercises:

1. Ephemeral Ed25519 CA bootstrap, 4-VM CoW cold boot, mTLS `9P2000` attach, and `epoch=1` node claims across Linux `amd64`, OpenBSD 8.0 `amd64`, and Linux `arm64`.
2. Synchronous `9P` `Rerror` propagation on fatal startup calibration failures.
3. Cold-cache `1 MiB` pipelined `/store` pulls, SOPS/`age` `fd:3` + RAM `mem:` secret audit, OpenBSD `0555` `chroot` + `setrlimit`, and Rocky Linux `cgroupsv2` `memory.max` + `cpuset` enforcement.
4. Cross-OS (`linux/amd64` -> `openbsd/amd64`) and cross-arch (`linux/arm64` -> `openbsd/amd64`) `/svc` L4 byte-stream splicing with half-close `EOF` verification.
5. Hitless `systemctl restart dragon-cpu` and `rcctl restart dragon_cpu` daemon restarts with live `dragon shim` PID survival.
6. Local VFS / UNIX `9P2000` socket gateway mounts and clean unmounts on Linux and OpenBSD.
7. `gorgon chaos` L2 TCP `:5640` blackhole partition detection, automatic `/svc` consumer failover, node `drain`/`undrain`, and live QMP `snapshot push`/`pop` recovery.
8. Split-brain monotonic `epoch` fencing between competing keepers and clean `epoch=3` recovery.
9. Authoritative `/store` garbage collection (`gc 0s`), switch/block telemetry readout, and leak-free VM teardown.

---

## Documentation & Manpages

- [`doc/dragon_blueprint.md`](doc/dragon_blueprint.md) — Architecture, wire protocol, security model, and phased design specification.
- [`doc/unix_philosophy.md`](doc/unix_philosophy.md) — Unix and Plan 9 engineering principles governing Dragon's module boundaries and text streams.
- [`man/dragon.8`](man/dragon.8), [`man/dragonfs.4`](man/dragonfs.4), [`man/jobfile.5`](man/jobfile.5) — `mdoc(7)` system manual pages installed by `make install`.

---

## Limitations

- **Protocol-Blind L4 `/svc` Plumbing Only:** Dragon intentionally omits L7 HTTP reverse proxying, TLS ingress termination, DNS resolution daemons, and virtual-IP `iptables`/`pf` NAT meshes. Services communicate over explicit UNIX or loopback TCP sockets spliced at L4; pair edge workloads with dedicated L7 proxies (such as HAProxy or OpenBSD `relayd`) when HTTP routing is needed.
- **OS Sandbox Capability Asymmetry:** Linux `strict` mode uses kernel namespaces (`CLONE_NEW*`), `pivot_root(2)`, `tmpfs` secret mounts, and `cgroupsv2`, whereas OpenBSD `strict` mode relies on `chroot(2)`, `setrlimit(2)`, and single-read `0600` FIFOs. Because OpenBSD does not provide per-process mount or network namespaces, directives requiring per-process bind mounts or Linux `cgroupsv2` controllers (`bind_rw`, `cpu_max`, `cpuset`, `numa_mems`, arbitrary `dev` pass-through, and network namespace isolation) apply to Linux nodes only. Other compiled UNIX targets (`freebsd`, `netbsd`, `dragonfly`, `illumos`) currently execute under `-sandbox-mode host`.
- **Active-Passive Epoch Fencing (No Embedded Consensus Quorum):** `dragon keeper` stores desired state as flat `jobfile(5)` files on disk and fences stale keepers via monotonic node claim epochs rather than running an embedded Raft or Paxos state machine. Automated failover across standby keepers is left to external supervision if required.
- **Whole-Tree `/store/<sha256>` Staging:** Content-addressed store artifacts are unpacked as complete immutable root trees without union/overlay filesystem layer sharing across distinct hashes.
- **Kernel VFS Mount Prerequisites:** Direct kernel `v9fs` mounts (`dragon mount -backend v9fs`) require Linux with `9p` and `9pnet_fd` kernel modules and `root` privileges; BSD hosts and unprivileged users access the namespace via the built-in `dragon` 9P CLI, `9pfuse`, or `-backend unix`.

## License

MIT — see [`LICENSE`](LICENSE).