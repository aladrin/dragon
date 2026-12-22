# dragon

`dragon` is a pure-Go (`CGO_ENABLED=0`), single-binary distributed Unix process and namespace orchestrator modeled on Plan 9. It exports cluster state, workload supervision, live stdio/event streams, service bindings, and content-addressed artifact trees as synthetic filesystems over `9P2000`.

## Design Principles

- **Everything Is a File (`9P2000`):** Workloads, logs, control files, and node telemetry are plain line-oriented UTF-8 text exposed over `dragonfs(4)`.
- **Disaggregated Roles:**
  - `dragon cpu` — Stateless compute node exporting `/status`, `/ctl`, `/events`, `/store`, `/svc`, and `/proc`.
  - `dragon shim` — Minimal detached per-process supervisor holding stdio ring buffers and `/run/dragon/proc/<id>/ctl` so `dragon cpu` upgrades remain hitless.
  - `dragon keeper` — Fleet namespace mounter (`/nodes/<host>/...`), `/store/<sha256>` artifact server, in-memory `factotum`-style SOPS/age secret unsealer, and stateless reconciler over flat `jobfile(5)` specs.
- **OS-Native Sandboxing:** Linux namespaces + `cgroupsv2` (including `cpuset`/NUMA pinning, `RLIMIT_MEMLOCK`, and explicit `/dev` pass-through) and OpenBSD `chroot(2)` + `setrlimit(2)` isolation—with zero container runtime or OCI registry daemons.
- **Protocol-Blind Service Plumbing (`/svc`):** Explicit L4 UNIX/TCP byte-stream sockets spliced over authenticated Ed25519 mTLS node links (`tcp/5640` single-port `DRAGON/1` preamble).

See [`doc/dragon_blueprint.md`](doc/dragon_blueprint.md) for the full architecture and phased implementation specification, and [`doc/unix_philosophy.md`](doc/unix_philosophy.md) for the Unix engineering principles governing module boundaries, text streams, and protocol design.

## Build & Verify

```sh
make build
./dragon version
make check
```

Cross-compile a static binary for another target (for example, OpenBSD `amd64` or `arm64`):

```sh
make build GOOS=openbsd GOARCH=amd64
```

Install to `/usr/local/sbin/dragon` (override with `PREFIX` or `DESTDIR`):

```sh
make install
```

## License

MIT — see [`LICENSE`](LICENSE).