<p align="center"><img src="dragon.png" alt="Dragon" width="680"></p>

<h1 align="center">Dragon</h1>

<p align="center">
  <strong>Plan 9 namespace fabric for distributed HPC compute and declarative workload orchestration.</strong>
</p>

---

## Overview

**Dragon** is a single static Go binary (`CGO_ENABLED=0`, zero external dependencies) that weaves multi-core Linux and BSD servers into a Plan 9 (`9P2000`) namespace fabric for bare-metal compute and declarative service orchestration. Instead of SQL/Raft control-plane databases, container runtime daemons (`containerd`/`runc`), OCI registries, or overlay SDN meshes, Dragon exports node hardware telemetry, isolated process slots, live stdio ring buffers, content-addressed artifact trees, and L4 service bindings as plain UTF-8 synthetic filesystems (`dragonfs(4)`).

**Hybrid Post-Quantum Security by Default:** Every cluster link and resting secret is secured with OpenBSD-aligned hybrid post-quantum cryptography from the Go standard library—enforcing `X25519MLKEM768` key exchange and dual `ML-DSA-44 + Ed25519` mutual authentication across all `9P2000` and `/svc` mTLS streams, and `ML-KEM-768 + X25519` key encapsulation for `factotum`-style `age` / SOPS secrets (with transparent classical `X25519` decryption fallback).

### Quick Orientation for Slurm & PBS Pro Administrators

If you operate **Slurm** or **PBS Pro**, Dragon's disaggregated roles and resource primitives map directly onto familiar HPC concepts (while replacing custom binary RPCs and database daemons with inspectable `9P2000` files over single-port hybrid post-quantum mTLS):

| Cluster Concept | Slurm Equivalent | PBS Pro Equivalent | Dragon Component / Interface |
| :--- | :--- | :--- | :--- |
| **Control Plane & Reconciler** | `slurmctld` | `pbs_server` + `pbs_sched` | `dragon keeper` (`/etc/dragon/keeper.conf`, `keeper01`) |
| **Compute Node Daemon (1 per host)** | `slurmd` | `pbs_mom` | `dragon node` (`/etc/dragon/node.conf`, `dragon-node.service`, `dragon_node`) |
| **Detached Task Shepherd** | `slurmstepd` | `pbs_mom` task shepherd | `dragon shim` (holds live PIDs, cgroups, and stdio rings across hitless `dragon node` restarts) |
| **Node Inventory & Autodetected Capacity** | `NodeName=node[0001-0256] CPUs=40 RealMemory=...` | `pbsnodes` `vnode` (`resources_available.ncpus`) | `node = node0001=10.241.20.11:5640` in `keeper.conf`; `cpus=40 mem_total_mb=...` autodetected in `/nodes/node0001/status` |
| **Core, NUMA, RDMA & GPU Isolation** | `cgroup.conf` + `gres.conf` (`--cpus-per-task`, `--gres=gpu`) | `cgroups` hook (`ncpus`, `mem`, `ngpus`) | `jobfile(5)`: `cpuset`, `numa_mems`, `cpu_max`, `mem_max`, `memlock = unlimited`, `dev = /dev/...` |
| **Interactive / Batch Step Dispatch** | `srun` / `salloc` | `qsub -I` / `pbsdsh` | Allocate `/nodes/node0001/proc/clone` $\rightarrow$ write `spec` $\rightarrow$ write `start` to `ctl` $\rightarrow$ read `wait` |
| **Standing Multi-Node Workload** | Persistent service / heterogeneous job | Standing job / node-pinned array | `/jobs/<name>/spec` (`replicas`, `spread = node \| any \| pin:node0001`) + write `apply` to `ctl` |
| **Node Maintenance Drain** | `scontrol update NodeName=node0001 State=DRAIN` | `pbsnodes -o node0001` | `dragon write /ctl "drain node0001"` / `"undrain node0001"` |

*(Historical note: in Bell Labs Plan 9 terminology, each `dragon node` host acts as a Plan 9 "CPU server". Dragon uses `node` exclusively for OS hosts and `cpu`/`cpus` exclusively for logical processors so host and core terminology never collide.)*

Operators and automation drive the cluster through two doorways:

1. **Zero-Mount Built-In 9P Client:** `dragon ls`, `dragon cat`, `dragon write`, `dragon tail`, and `dragon stat` speak `9P2000` directly over authenticated hybrid post-quantum mTLS without host kernel mounts or FUSE dependencies.
2. **OS VFS & UNIX Socket Gateways:** `dragon mount` attaches any remote `dragon` tree to a local directory via Linux kernel `v9fs` (`trans=fd`), `plan9port` `9pfuse`, or a local `0600` UNIX domain `9P2000` socket.

---

## Multi-Core, NUMA & Accelerator Model (e.g., 40-Core Compute Nodes)

One **`dragon node`** daemon runs per physical or virtual OS image (`node0001`)—never one daemon per core. At startup and on `/status` reads, `dragon node` autodetects online logical processors (`cpus=<N>`) and physical memory (`mem_total_mb=<M>`) without manual node-capacity boilerplate in `node.conf`:

    node=node0001 os=linux arch=amd64 cpus=40 epoch=1 keeper=keeper01 up=3600 load=2.10 mem_used_mb=4096 mem_total_mb=131072 procs=4

Workloads address a 40-core dual-socket host in three ways:

1. **Socket / Core / RDMA / GPU Pinning:** Pin execution threads to specific logical CPUs (`cpuset = 0-19`), bind memory allocations to local PCIe/socket NUMA domains (`numa_mems = 0`), unlock DMA page pinning for InfiniBand/RoCE and GPUDirect (`memlock = unlimited`), and expose explicit accelerator character devices (`dev = /dev/nvidia0`, `dev = /dev/infiniband/uverbs0`) while keeping all undeclared host devices hidden.
2. **Multi-Task Node Packing (`spread = any`):** Run multiple isolated slots concurrently on a 40-core node using `cpu_max` (`100` = 1 logical CPU quota, `400` = 4 CPUs, `4000` = 40 CPUs) and `mem_max`. `dragon keeper` automatically skips nodes whose total logical processor capacity (`cpus * 100`) or memory cannot satisfy the job's `cpu_max` / `mem_max` ceiling and ranks eligible nodes by active slot count and per-CPU normalized load (`load / cpus`).
3. **Exclusive 1-Per-Node Placement (`spread = node` or `pin:node0001`):** Place at most one replica per compute node across the fleet (`spread = node`), or target a specific hardware node (`spread = pin:node0001`).

### Key Capabilities

- **Pure-Go Static Binary (`CGO_ENABLED=0`):** Single self-contained executable verified with `go vet` and zero `runtime/cgo` linkage across `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `openbsd/arm64`, `freebsd/amd64`, `netbsd/amd64`, `dragonfly/amd64`, and `illumos/amd64`.
- **Disaggregated Daemons & Hitless Upgrades:**
  - `dragon node` — Stateless compute node daemon exporting `/status`, `/ctl`, `/events`, `/store`, `/svc`, and `/proc`.
  - `dragon shim` — Detached session-leader supervisor holding workload PIDs, readiness gates, and 256 KiB stdio ring buffers across `dragon node` restarts (`KillMode=process` on systemd; `pexp` scoping on OpenBSD `rc.d`).
  - `dragon keeper` — Fleet namespace mounter (`/nodes/<host>/...`), authoritative `/store/<sha256>` server, `factotum`-style RAM secret unsealer, `/svc` route converger, and declarative `jobfile(5)` reconciler.
- **Single-Port Hybrid Post-Quantum mTLS Transport (`tcp/5640`):** Enforces `X25519MLKEM768` key exchange and `ML-DSA-44 + Ed25519` mutual authentication before a 1-line `DRAGON/1` stream preamble multiplexes `9P2000` filesystem sessions and raw full-duplex `/svc` L4 byte streams over one firewall port with TCP half-close (`EOF`) propagation.
- **OS-Native Sandboxing:**
  - **Linux (`strict`):** Mount, PID, network, IPC, and UTS namespaces (`CLONE_NEW*`), read-only `pivot_root(2)`, private `/tmp` and `/dev`, `cgroupsv2` (`memory.max`, `cpu.max`, `pids.max`, `cpuset.cpus`, `cpuset.mems`), `RLIMIT_MEMLOCK`, and explicit `/dev` pass-through.
  - **OpenBSD (`strict`):** `0555` `chroot(2)` roots (with automatic ELF interpreter and shared-library runtime staging when needed), private writable `/tmp` and minimal `/dev`, `setrlimit(2)` (`RLIMIT_DATA`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`), and explicit UID/GID privilege drop.
- **Line-Rate Content-Addressed `/store/<sha256>`:** Compute nodes pull missing workload root trees directly over `9P2000` using `1 MiB` `msize` frames and 16-tag sliding-window `Tread` pipelining, verifying canonical tree SHA-256 integrity before atomic activation.
- **Factotum-Style In-Memory Secrets (SOPS / `age`):** `dragon keeper` unseals SOPS `AES-256-GCM` and `.age` secrets wrapped with hybrid `ML-KEM-768 + X25519` (or classical `X25519` fallback) in memory and streams them over mTLS into workload `fd:N` pipes or RAM-backed paths (`tmpfs` on Linux; single-read `0600` named FIFOs on OpenBSD). Compute nodes never hold the `age` private key, and secret buffers are zeroed after delivery.
- **Synchronous `9P` `Rerror` Rollout Diagnostics:** Writing `apply` to `/jobs/<name>/ctl` blocks until replicas pass readiness gates or returns the failing node, slot, exit code, and captured `stderr` diagnostic directly as a `9P2000` `Rerror` string.
- **Monotonic Epoch Split-Brain Self-Fencing:** Compute nodes enforce a monotonically increasing `claim <epoch> <keeper-id>` watermark; a superseded keeper observing a higher node epoch transitions to `state=fenced` and rejects mutating control writes.

---

## Architecture & Synthetic Namespace (`dragonfs(4)`)

All cluster operations map to synthetic file reads and writes over `tcp/5640`:

    Admin / Workflow Driver (dragon ls|cat|write|tail|stat  or  dragon mount v9fs|9pfuse|unix)
            │
            │  DRAGON/1 9P2000 (hybrid PQ mTLS, tcp/5640)
            ▼
    ┌───────────────────────────────────────────────────────────────────────────┐
    │ dragon keeper (keeper01)                                                  │
    │   /status  /ctl  /events  /store/<sha256>  /svc/<name>                    │
    │   /nodes/node0001/...        (live 9P2000 proxy mount of each node)       │
    │   /jobs/<name>/{spec,ctl,status,0/...}  (jobfile(5) reconciler + proxy)   │
    └───────┬─────────────────────────────────────────────────┬─────────────────┘
            │ DRAGON/1 9P2000                                 │ DRAGON/1 9P2000
            ▼                                                 ▼
    ┌─────────────────────────────────┐               ┌─────────────────────────────────┐
    │ dragon node (node0001, Linux)   │  DRAGON/1 SVC │ dragon node (node0002, OpenBSD) │
    │   /status /ctl /events /store   │◄─────────────►│   /status /ctl /events /store   │
    │   /svc/<name>   /proc/clone     │  L4 PQ mTLS   │   /svc/<name>   /proc/clone     │
    │   /proc/<id> ──► dragon shim    │   byte splice │   /proc/<id> ──► dragon shim    │
    └─────────────────────────────────┘               └─────────────────────────────────┘

### Compute Node Tree (`dragon node`)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/status` | `0444` | 1-line host record (`node`, `os`, `arch`, `cpus`, `epoch`, `keeper`, `up`, `load`, `mem_used_mb`, `mem_total_mb`, `procs`) |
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
| `/events` | `0444` | Fleet-wide event ring aggregating keeper and compute node transitions |
| `/store/<sha256>/...` | `0555` | Authoritative artifact store pulled by compute nodes on local cache misses |
| `/nodes/<host>/...` | `0555` | Live mounted `9P2000` hierarchy of each configured compute node |
| `/svc/<service>` | `0444` | Active fleet service routing map (`<service> -> <node>:<proc-id>, ...`) |
| `/jobs/<name>/spec` | `0666` | Declarative `jobfile(5)` specification (persisted atomically to `jobs_dir`) |
| `/jobs/<name>/ctl` | `0222` | `apply`, `start`, `restart`, `stop`, `scale <replicas>` |
| `/jobs/<name>/status` | `0444` | Replica health and node placement summary for `<name>` |
| `/jobs/<name>/<replica>/...` | `0555` | Live proxy mount into the hosting compute node's `/proc/<id>/...` directory |

---

## Workload Specification (`jobfile(5)`)

`jobfile(5)` uses flat, line-oriented `key = value` records with `#` comments—no YAML indentation, templating DSLs, or JSON schemas:

    # /etc/dragon/jobs/hpc-worker.job
    name      = hpc-worker
    root      = /store/031c9f45b3b649f2677c9cf5abeb4bab3d585ef651cd7e8b5852178df19b2218
    exec      = "/bin/worker -listen /svc/listen/hpc -db /svc/postgres"
    workdir   = /

    os        = linux
    arch      = amd64
    replicas  = 2
    spread    = node          # node (max 1 replica per node) | any | pin:node0001
    restart   = on-failure

    uid       = 65534
    gid       = 65534
    mem_max   = 64G
    cpu_max   = 1600          # 1600% = 16 logical CPUs quota in cgroupsv2
    pids_max  = 256
    nofile    = 65536

    # Bare-metal HPC / NUMA / RDMA / GPU isolation keys (Linux strict sandbox)
    cpuset    = 0-15
    numa_mems = 0
    memlock   = unlimited
    dev       = /dev/infiniband/uverbs0
    dev       = /dev/nvidia0

    # Protocol-blind L4 service plumbing & synchronous readiness gate
    publish   = hpc:unix:/svc/listen/hpc
    consume   = postgres:unix:/svc/postgres
    ready     = "unix:/svc/listen/hpc 10s"

    # Factotum SOPS/age secrets delivered strictly in RAM
    secret    = secrets.sops.yaml:signing_key -> fd:3
    secret    = secrets.sops.yaml:api_token   -> mem:/run/secrets/api_token

---

## Cluster Setup Guide (`keeper01` + `node0001`..`nodeNNNN`)

Use 4-digit (or wider) zero-padded node names (`node0001`, `node0002`, ...) so ASCII directory listings under `/nodes/` sort numerically across hundreds or thousands of hosts.

### 1. Build & Install the Static Binary

    make build
    ./dragon version
    make check

    # Optional cross-compilation for heterogeneous nodes:
    make build GOOS=openbsd GOARCH=amd64
    make build GOOS=linux   GOARCH=arm64

    # Install /usr/local/sbin/dragon and manpages (dragon(8), dragonfs(4), jobfile(5)):
    sudo make install

### 2. Bootstrap Hybrid Post-Quantum Cluster PKI

Run once on an offline admin workstation or head node, then distribute `ca.crt` plus each host's `node.crt`/`node.key` (and `keeper01`'s `keeper.crt`/`keeper.key` + `age.key`) with `0600` private-key permissions:

    dragon ca init        -dir /etc/dragon/pki -cn dragon-ca
    dragon ca sign-node   -dir /etc/dragon/pki -hosts "10.241.20.10,127.0.0.1,keeper01" keeper01
    dragon ca sign-node   -dir /etc/dragon/pki -hosts "10.241.20.11,127.0.0.1,node0001" node0001
    dragon ca sign-node   -dir /etc/dragon/pki -hosts "10.241.20.12,127.0.0.1,node0002" node0002
    dragon ca sign-client -dir /etc/dragon/pki admin
    dragon ca age-keygen  -dir /etc/dragon/pki

### 3. Configure & Start Compute Nodes (`node0001`, `node0002`, ...)

Template files and supervision units are shipped in [`etc/node.conf`](etc/node.conf), [`etc/systemd/dragon-node.service`](etc/systemd/dragon-node.service), and [`etc/rc.d/dragon_node`](etc/rc.d/dragon_node). If `node` is omitted from `/etc/dragon/node.conf`, `dragon node` automatically adopts the Common Name (`CN`) of its leaf certificate (`node0001`), making `/etc/dragon/node.conf` identical across every compute node in a rack:

    # /etc/dragon/node.conf
    listen       = 0.0.0.0:5640
    ca           = /etc/dragon/pki/ca.crt
    cert         = /etc/dragon/pki/node.crt
    key          = /etc/dragon/pki/node.key
    proc_dir     = /run/dragon/proc
    run_dir      = /var/dragon/run
    store_dir    = /var/dragon/store
    cgroup_root  = /sys/fs/cgroup/dragon
    sandbox_mode = strict
    stager       = ffs2

Enable the compute node daemon (open `tcp/5640` between cluster hosts):

    # Linux (systemd):
    sudo install -m 0644 etc/systemd/dragon-node.service /etc/systemd/system/dragon-node.service
    sudo systemctl daemon-reload && sudo systemctl enable --now dragon-node

    # OpenBSD (rc.d):
    doas install -m 0555 etc/rc.d/dragon_node /etc/rc.d/dragon_node
    doas rcctl enable dragon_node && doas rcctl start dragon_node

### 4. Configure & Start the Head Node (`keeper01`)

See [`etc/keeper.conf`](etc/keeper.conf), [`etc/systemd/dragon-keeper.service`](etc/systemd/dragon-keeper.service), and [`etc/rc.d/dragon_keeper`](etc/rc.d/dragon_keeper). Repeat `node = <id>=<host:port>` for each managed compute node (easily generated via `awk`/`seq` for large node ranges):

    # /etc/dragon/keeper.conf
    listen             = 0.0.0.0:5640
    advertise_addr     = 10.241.20.10:5640
    keeper             = keeper01
    ca                 = /etc/dragon/pki/ca.crt
    cert               = /etc/dragon/pki/keeper.crt
    key                = /etc/dragon/pki/keeper.key
    jobs_dir           = /etc/dragon/jobs
    secrets_dir        = /etc/dragon/jobs
    age_key            = /etc/dragon/pki/age.key
    store_dir          = /var/dragon/store
    reconcile_interval = 5s

    node               = node0001=10.241.20.11:5640
    node               = node0002=10.241.20.12:5640

Enable the keeper service:

    sudo install -m 0644 etc/systemd/dragon-keeper.service /etc/systemd/system/dragon-keeper.service
    sudo systemctl daemon-reload && sudo systemctl enable --now dragon-keeper

### 5. Pack Artifacts, Run Standing Jobs & Dispatch Batch Tasks

Set client credentials once in your shell environment (or pass `-addr`, `-ca`, `-cert`, `-key` flags explicitly):

    export DRAGON_ADDR=10.241.20.10:5640
    export DRAGON_CA=/etc/dragon/pki/ca.crt
    export DRAGON_CERT=/etc/dragon/pki/admin.crt
    export DRAGON_KEY=/etc/dragon/pki/admin.key

    # Verify fleet status and autodetected logical CPU counts across compute nodes:
    dragon cat /status
    dragon cat /nodes/node0001/status /nodes/node0002/status

    # Pack an immutable workload directory into keeper01's /store/<sha256>:
    STORE_REF="$(dragon store pack -store-dir /var/dragon/store ./rootfs)"

    # Deploy a declarative standing job synchronously:
    dragon write /ctl "create echo"
    cat <<EOF | dragon write /jobs/echo/spec -
    name    = echo
    root    = ${STORE_REF}
    exec    = "/bin/echo-srv -listen /svc/listen/echo"
    spread  = node
    publish = echo:unix:/svc/listen/echo
    ready   = "unix:/svc/listen/echo 5s"
    EOF
    dragon write /jobs/echo/ctl apply
    dragon tail -f /jobs/echo/0/stdout

Dispatch an interactive or batch compute step directly onto `node0002` (`srun` / `qsub -I` pattern) or mount the fleet into `/mnt/dragon`:

    # Allocate a compute slot on node0002, block on completion, collect stdout, and purge:
    ID="$(dragon cat /nodes/node0002/proc/clone | tr -d ' \n')"
    dragon write "/nodes/node0002/proc/${ID}/spec" - < solver-step.job
    dragon write "/nodes/node0002/proc/${ID}/ctl" start
    dragon cat   "/nodes/node0002/proc/${ID}/wait"
    dragon cat   "/nodes/node0002/proc/${ID}/stdout"
    dragon write "/nodes/node0002/proc/${ID}/ctl" purge

    # Drain a compute node for maintenance or kernel reboot, then return it to service:
    dragon write /ctl "drain node0001"
    dragon write /ctl "undrain node0001"

    # Optional: mount the fleet namespace via Linux kernel v9fs or a 0600 UNIX 9P2000 socket
    sudo dragon mount -backend v9fs /mnt/dragon
    dragon mount -backend unix /tmp/dragon.sock

---

## Running Docker & OCI Images Without a Container Daemon

Docker's packaging side—the **OCI Image** and **OCI Distribution** specifications—is genuinely solid engineering; it is the runtime daemon sprawl (`dockerd` + `containerd` + `runc` + CNI plugins + host `iptables` mutation) on every compute node that creates operational complexity.

Underneath the tooling, an OCI image on Docker Hub or GHCR is simply a JSON manifest pointing to a config JSON (`Entrypoint`, `Cmd`, `Env`, `WorkingDir`) and an ordered list of content-addressed `.tar.gz` or `.tar.zstd` filesystem layer blobs. That maps directly onto Dragon's `/store/<sha256>` rootfs tree and `jobfile(5)`—following the same pattern HPC centers use with Apptainer/Singularity or Enroot+Pyxis: let developers build standard `Dockerfile` images in CI, flatten the OCI image once at ingest on `keeper01`, and execute it across `dragon node` and `dragon shim` with zero Docker daemons anywhere near the cluster.

### Pure Unix Composition Today (`crane` or `skopeo` + `umoci`)

Tools like Google's [`crane`](https://github.com/google/go-containerregistry/tree/main/cmd/crane) (a single pure-Go static binary that speaks directly to OCI registries over HTTPS without `dockerd` or root privileges) or `skopeo` + `umoci` flatten multi-layer OCI images into a plain rootfs directory ready for `dragon store pack`:

- **`crane`:** `crane export --platform linux/amd64 <image> -` streams a flattened rootfs tarball over `stdout` while `crane config <image>` dumps the JSON `Env`, `Entrypoint`, `Cmd`, and `WorkingDir`.
- **`skopeo` + `umoci`:** `skopeo copy docker://... oci:img:tag` followed by `umoci raw unpack --rootless --image img:tag ./rootfs` deterministically merges layers and processes OCI `.wh.` whiteout deletions into a local directory.

Keeping OCI registry authentication and layer extraction in dedicated Unix filters keeps `dragon keeper`, `dragon node`, and `dragon shim` completely oblivious to registry auth quirks while letting a short shell pipeline ingest Linux OCI images immediately:

    #!/bin/sh
    # Flatten an OCI image with crane, seal it into keeper01's /store/<sha256>, and deploy
    set -eu

    IMAGE="${1:-alpine:latest}"
    PLATFORM="${2:-linux/amd64}"
    STAGE="$(mktemp -d)"
    trap 'rm -rf "${STAGE}"' EXIT

    # 1. Inspect OCI config metadata (Entrypoint, Cmd, Env, WorkingDir)
    crane config --platform "${PLATFORM}" "${IMAGE}" | jq '.config | {Entrypoint, Cmd, Env, WorkingDir}'

    # 2. Stream flattened OCI rootfs into staging (skipping root-only chown and /dev nodes)
    crane export --platform "${PLATFORM}" "${IMAGE}" - \
      | tar -C "${STAGE}" --no-same-owner --exclude='dev/*' -xf -

    # 3. Seal into Dragon's content-addressed /store/<sha256>
    STORE_REF="$(dragon store pack -store-dir /var/dragon/store "${STAGE}")"
    printf 'Packed %s (%s) -> %s\n' "${IMAGE}" "${PLATFORM}" "${STORE_REF}"

    # 4. Run or register a jobfile(5) against the unpacked OCI rootfs
    dragon write /ctl "create oci-demo"
    cat <<EOF | dragon write /jobs/oci-demo/spec -
    name    = oci-demo
    root    = ${STORE_REF}
    os      = linux
    arch    = amd64
    exec    = "/bin/sh -c 'uname -sr && cat /etc/os-release'"
    workdir = /
    env     = PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    spread  = node
    restart = never
    EOF
    dragon write /jobs/oci-demo/ctl apply
    dragon cat /jobs/oci-demo/0/stdout

### Future Roadmap: Native Pure-Go OCI Filter (`dragon-oci` / `dragon store pull`)

For zero-dependency OCI ingestion without external tools, the OCI Distribution client protocol is compact enough (~300–400 lines) to implement as a companion static Unix filter (`dragon-oci`) or `dragon store pull` subcommand using 100% Go standard library packages (`net/http`, `encoding/json`, `compress/gzip`, `archive/tar`, `crypto/sha256`) under `CGO_ENABLED=0`:

1. Perform Bearer token or Basic authentication and resolve the target `--platform` (`linux/amd64`, `linux/arm64`) manifest.
2. Stream ordered layer blobs, apply OCI `.wh.<filename>` and `.wh..wh..opq` whiteouts into a staging tree, and pack directly into `/store/<sha256>` (piping `zstd`-compressed layers through `zstd -d` or a pure-Go decoder).
3. Parse the OCI config JSON (`Entrypoint` + `Cmd`, `Env`, `WorkingDir`) and emit a ready-to-edit `jobfile(5)` stub on `stdout` pre-populated with `root = /store/<sha256>`.

---

## Multi-OS & L2 Chaos Verification (`testbed/`)

Dragon ships a 4-VM acceptance and L2 chaos engineering harness driven by [`gorgon`](https://github.com/aladrin/gorgon) across Debian `amd64` (`keeper01`, `kvm`), Rocky Linux `amd64` (`node0001`, `kvm`, `SELinux Enforcing`, `cgroupsv2`, `cpus=1`), OpenBSD `amd64` (`node0002`, `kvm`, `cpus=1`), and Debian `arm64` UEFI (`node0003`, cross-architecture `tcg` emulation, `cpus=2`) over an isolated `9000`-MTU userland L2 switch:

    # 1. Cross-compile linux/amd64, linux/arm64, and openbsd/amd64 static binaries
    ./testbed/bootstrap.sh build

    # 2. Run the 9-stage cold-clone multi-OS & L2 chaos suite as the unprivileged gorgon user
    /path/to/dragon/testbed/bootstrap.sh test

The 9-stage suite exercises:

1. Ephemeral hybrid post-quantum CA bootstrap, 4-VM CoW cold boot, mTLS `9P2000` attach, autodetected `cpus=<N>` telemetry, and `epoch=1` node claims across Linux `amd64`, OpenBSD `amd64`, and Linux `arm64`.
2. Synchronous `9P` `Rerror` propagation on fatal startup calibration failures.
3. Cold-cache `1 MiB` pipelined `/store` pulls, SOPS/`age` `fd:3` + RAM `mem:` secret audit, OpenBSD `0555` `chroot` + `setrlimit`, and Rocky Linux `cgroupsv2` `memory.max` + `cpuset` enforcement.
4. Cross-OS (`linux/amd64` $\rightarrow$ `openbsd/amd64`) and cross-arch (`linux/arm64` $\rightarrow$ `openbsd/amd64`) `/svc` L4 byte-stream splicing with half-close `EOF` verification.
5. Hitless `systemctl restart dragon-node` and `rcctl restart dragon_node` daemon restarts with live `dragon shim` PID survival.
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

- **Not a Fair-Share Batch Queue or MPI Wire Launcher:** Dragon is a namespace fabric, OS sandbox supervisor, and declarative workload reconciler—not a multi-tenant fair-share backfill queue, accounting database (`slurmdbd`), or PMIx/MPI collective wire-up ring. External batch queues or workflow scripts can drive `/nodes/<host>/proc/clone` directly when fair-share queueing is needed.
- **Single-Keeper Cell Fan-Out & Static `cpuset` Assignment:** A single `dragon keeper` maintains persistent multiplexed mTLS `9P2000` connections to its configured nodes in a flat `/nodes/<host>` directory (designed for single-rack through multi-hundred-node compute cells). Multi-thousand-node supercomputers should partition hosts across per-rack or per-cell keepers rather than attaching 10,000+ persistent TCP sessions to one keeper process. Intra-node core pinning (`cpuset`, `numa_mems`) is specified declaratively per job or `/proc/clone` slot rather than dynamically carved by a core-bitmap allocator.
- **Protocol-Blind L4 `/svc` Plumbing Only:** Dragon intentionally omits L7 HTTP reverse proxying, TLS ingress termination, DNS resolution daemons, and virtual-IP `iptables`/`pf` NAT meshes. Services communicate over explicit UNIX or loopback TCP sockets spliced at L4; pair edge workloads with dedicated L7 proxies (such as HAProxy or OpenBSD `relayd`) when HTTP routing is needed.
- **OS Sandbox Capability Asymmetry:** Linux `strict` mode uses kernel namespaces (`CLONE_NEW*`), `pivot_root(2)`, `tmpfs` secret mounts, and `cgroupsv2`, whereas OpenBSD `strict` mode relies on `chroot(2)`, `setrlimit(2)`, and single-read `0600` FIFOs. Directives requiring per-process bind mounts or Linux `cgroupsv2` controllers (`bind_rw`, `cpu_max`, `cpuset`, `numa_mems`, arbitrary `dev` pass-through, and network namespace isolation) apply to Linux nodes only. Other compiled UNIX targets (`freebsd`, `netbsd`, `dragonfly`, `illumos`) currently execute under `-sandbox-mode host`.
- **Active-Passive Epoch Fencing (No Embedded Consensus Quorum):** `dragon keeper` stores desired state as flat `jobfile(5)` files on disk and fences stale keepers via monotonic node claim epochs rather than running an embedded Raft or Paxos state machine. Automated failover across standby keepers is left to external supervision if required.
- **Whole-Tree `/store/<sha256>` Staging:** Content-addressed store artifacts are unpacked as complete immutable root trees without union/overlay filesystem layer sharing across distinct hashes.
- **Kernel VFS Mount Prerequisites:** Direct kernel `v9fs` mounts (`dragon mount -backend v9fs`) require Linux with `9p` and `9pnet_fd` kernel modules and `root` privileges; BSD hosts and unprivileged users access the namespace via the built-in `dragon` 9P CLI, `9pfuse`, or `-backend unix`.

## License

MIT — see [`LICENSE`](LICENSE).