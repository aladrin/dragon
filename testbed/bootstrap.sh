#!/bin/sh
set -eu

ACTION="${1:-test}"
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "${SRC_DIR}/.." && pwd)
DIST_DIR="${DRAGON_TESTBED_DIST:-${REPO_DIR}/dist/testbed}"
GORGON_BIN="${GORGON_BIN:-/usr/local/bin/gorgon}"
STAGE_DIR="${DRAGON_TESTBED_DIR:-${HOME}/testbeds/dragon}"

TARGETS="linux-amd64 linux-arm64 openbsd-amd64"

build_artifacts() {
	if ! command -v go >/dev/null 2>&1; then
		echo "ERROR: 'go' toolchain not in PATH (run '$0 build' as github)" >&2
		exit 1
	fi
	mkdir -p "${DIST_DIR}"
	for target in ${TARGETS}; do
		goos="${target%-*}"
		goarch="${target#*-}"
		outdir="${DIST_DIR}/${target}"
		mkdir -p "${outdir}"
		echo "==> Cross-compiling dragon & workload (${goos}/${goarch}, CGO_ENABLED=0)..."
		(
			cd "${REPO_DIR}"
			GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
				go build -trimpath -ldflags="-s -w" -o "${outdir}/dragon" ./cmd/dragon
			GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
				go build -trimpath -ldflags="-s -w" -o "${outdir}/workload" ./testbed/workload
		)
		chmod 0755 "${outdir}/dragon" "${outdir}/workload"
	done
	chmod -R a+rX "${REPO_DIR}/dist"
	echo "==> Built multi-OS testbed binaries in ${DIST_DIR}"
}

require_gorgon_user() {
	if [ "$(id -un)" = "github" ]; then
		echo "ERROR: run '$0 ${ACTION}' as the ephemeral 'gorgon' user (after '$0 build' as 'github')" >&2
		exit 1
	fi
}

require_built_artifacts() {
	for target in ${TARGETS}; do
		for bin in dragon workload; do
			if [ ! -x "${DIST_DIR}/${target}/${bin}" ]; then
				echo "ERROR: missing ${DIST_DIR}/${target}/${bin} (run '${SRC_DIR}/bootstrap.sh build' as github first)" >&2
				exit 1
			fi
		done
	done
}

random_hex() {
	head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

sha256_str() {
	printf '%s' "$1" | sha256sum | awk '{print $1}'
}

stage_workspace() {
	require_gorgon_user
	require_built_artifacts

	for tool in "${GORGON_BIN}" age-keygen sops sha256sum; do
		if ! command -v "${tool}" >/dev/null 2>&1; then
			echo "ERROR: required host tool '${tool}' not found" >&2
			exit 1
		fi
	done

	rm -rf "${STAGE_DIR}/payload" "${STAGE_DIR}/.ephemeral"
	mkdir -p "${STAGE_DIR}/scripts" "${STAGE_DIR}/.ephemeral/pki"
	chmod 0700 "${STAGE_DIR}" "${STAGE_DIR}/.ephemeral" "${STAGE_DIR}/.ephemeral/pki"

	cp "${SRC_DIR}/gorgon.yaml" "${STAGE_DIR}/gorgon.yaml"
	cp "${SRC_DIR}/scripts/setup-node.sh" "${STAGE_DIR}/scripts/setup-node.sh"
	chmod 0755 "${STAGE_DIR}/scripts/setup-node.sh"

	HOST_DRAGON="${DIST_DIR}/linux-amd64/dragon"
	PKI_DIR="${STAGE_DIR}/.ephemeral/pki"

	echo "==> Generating ephemeral hybrid PQ (ML-DSA-44 + Ed25519) cluster PKI in ${PKI_DIR}..."
	"${HOST_DRAGON}" ca init -dir "${PKI_DIR}" -cn dragon-testbed-ca -force >/dev/null
	"${HOST_DRAGON}" ca sign-node -dir "${PKI_DIR}" -hosts "10.241.20.10,127.0.0.1,keeper01" -force keeper01 >/dev/null
	"${HOST_DRAGON}" ca sign-node -dir "${PKI_DIR}" -hosts "10.241.20.10,127.0.0.1,keeper02" -force keeper02 >/dev/null
	"${HOST_DRAGON}" ca sign-node -dir "${PKI_DIR}" -hosts "10.241.20.11,127.0.0.1,node0001" -force node0001 >/dev/null
	"${HOST_DRAGON}" ca sign-node -dir "${PKI_DIR}" -hosts "10.241.20.12,127.0.0.1,node0002" -force node0002 >/dev/null
	"${HOST_DRAGON}" ca sign-node -dir "${PKI_DIR}" -hosts "10.241.20.13,127.0.0.1,node0003" -force node0003 >/dev/null
	"${HOST_DRAGON}" ca sign-client -dir "${PKI_DIR}" -force admin >/dev/null

	echo "==> Generating ephemeral age identity & SOPS v3 encrypted secret fixture..."
	AGE_KEY_FILE="${PKI_DIR}/age.key"
	age-keygen -o "${AGE_KEY_FILE}" >/dev/null 2>&1
	chmod 0600 "${AGE_KEY_FILE}"
	AGE_RCPT="$(awk '/^# public key:/ {print $4}' "${AGE_KEY_FILE}")"

	FD3_SECRET="dragon-fd3-$(random_hex)"
	MEM_SECRET="dragon-mem-$(random_hex)"
	FD3_SHA256="$(sha256_str "${FD3_SECRET}")"
	MEM_SHA256="$(sha256_str "${MEM_SECRET}")"

	printf 'FD3_SHA256=%s\nMEM_SHA256=%s\n' "${FD3_SHA256}" "${MEM_SHA256}" > "${STAGE_DIR}/.ephemeral/expected-digests.env"
	chmod 0600 "${STAGE_DIR}/.ephemeral/expected-digests.env"

	PLAIN_YAML="${STAGE_DIR}/.ephemeral/plain.yaml"
	SOPS_YAML="${STAGE_DIR}/.ephemeral/secrets.sops.yaml"
	umask 077
	cat > "${PLAIN_YAML}" <<EOF
fd3_token: "${FD3_SECRET}"
mem_token: "${MEM_SECRET}"
EOF
	sops --encrypt --age "${AGE_RCPT}" --input-type yaml --output-type yaml "${PLAIN_YAML}" > "${SOPS_YAML}"
	rm -f "${PLAIN_YAML}"
	unset FD3_SECRET MEM_SECRET

	# Assemble per-VM upload bundles.
	for spec in \
		"keeper01:linux-amd64:keeper" \
		"node0001:linux-amd64:node" \
		"node0002:openbsd-amd64:node" \
		"node0003:linux-arm64:node"
	do
		old_ifs="$IFS"
		IFS=':'
		set -- $spec
		IFS="$old_ifs"
		vm="$1"
		arch_dir="$2"
		role="$3"

		pdir="${STAGE_DIR}/payload/${vm}"
		mkdir -p "${pdir}/pki" "${pdir}/service"
		cp "${DIST_DIR}/${arch_dir}/dragon" "${pdir}/dragon"
		chmod 0755 "${pdir}/dragon"

		cp "${PKI_DIR}/ca.crt" "${pdir}/pki/ca.crt"
		cp "${PKI_DIR}/admin.crt" "${pdir}/pki/client.crt"
		cp "${PKI_DIR}/admin.key" "${pdir}/pki/client.key"

		if [ "${role}" = "keeper" ]; then
			cp "${PKI_DIR}/keeper01.crt" "${pdir}/pki/keeper.crt"
			cp "${PKI_DIR}/keeper01.key" "${pdir}/pki/keeper.key"
			cp "${PKI_DIR}/keeper02.crt" "${pdir}/pki/keeper02.crt"
			cp "${PKI_DIR}/keeper02.key" "${pdir}/pki/keeper02.key"
			cp "${AGE_KEY_FILE}" "${pdir}/pki/age.key"
			cp "${SOPS_YAML}" "${pdir}/secrets.sops.yaml"
			cp "${REPO_DIR}/etc/systemd/dragon-keeper.service" "${pdir}/service/dragon-keeper.service"

			# Include a 2 MiB payload file alongside each workload binary to exercise
			# multi-tag 1 MiB pipelined 9P2000 Tread streaming on /store cache misses.
			blob="${STAGE_DIR}/.ephemeral/pipeline-2m.bin"
			head -c 2097152 /dev/urandom > "${blob}"
			for wtarget in ${TARGETS}; do
				mkdir -p "${pdir}/workloads/${wtarget}/bin" "${pdir}/workloads/${wtarget}/share"
				cp "${DIST_DIR}/${wtarget}/workload" "${pdir}/workloads/${wtarget}/bin/workload"
				chmod 0755 "${pdir}/workloads/${wtarget}/bin/workload"
				cp "${blob}" "${pdir}/workloads/${wtarget}/share/pipeline-2m.bin"
			done
			rm -f "${blob}"
		else
			cp "${PKI_DIR}/${vm}.crt" "${pdir}/pki/node.crt"
			cp "${PKI_DIR}/${vm}.key" "${pdir}/pki/node.key"
			if [ "${arch_dir}" = "openbsd-amd64" ]; then
				cp "${REPO_DIR}/etc/rc.d/dragon_node" "${pdir}/service/dragon_node"
			else
				cp "${REPO_DIR}/etc/systemd/dragon-node.service" "${pdir}/service/dragon-node.service"
			fi
		fi
	done

	echo "==> Staged ephemeral dragon testbed into ${STAGE_DIR}"
}

clean_workspace() {
	require_gorgon_user
	if [ -f "${STAGE_DIR}/gorgon.yaml" ]; then
		(cd "${STAGE_DIR}" && "${GORGON_BIN}" destroy -f || true)
	fi
	rm -rf "${STAGE_DIR}"
	echo "==> Cleaned ephemeral dragon testbed ${STAGE_DIR}"
}

vm_root() {
	vm="$1"
	shift
	script="$*"
	escaped="$(printf '%s\n' "${script}" | sed "s/'/'\\\\''/g")"
	if [ "${vm}" = "node0002" ]; then
		"${GORGON_BIN}" ssh "${vm}" -c "doas sh -ceu '${escaped}
'" </dev/null
	else
		"${GORGON_BIN}" ssh "${vm}" -c "sudo -n sh -ceu '${escaped}
'" </dev/null
	fi
}

run_acceptance() {
	stage_workspace
	cd "${STAGE_DIR}"
	. "${STAGE_DIR}/.ephemeral/expected-digests.env"

	trap '"${GORGON_BIN}" chaos clear --network dragon-lan >/dev/null 2>&1 || true; "${GORGON_BIN}" destroy -f >/dev/null 2>&1 || true' INT TERM

	if [ -d "${STAGE_DIR}/.gorgon/machines" ]; then
		echo "==> Tearing down pre-existing VMs before cold-clone acceptance pass..."
		"${GORGON_BIN}" destroy -f || true
	fi

	echo "==> [1/9] Validating gorgon.yaml & booting 4-VM heterogeneous fleet..."
	"${GORGON_BIN}" doctor
	"${GORGON_BIN}" validate
	"${GORGON_BIN}" up
	"${GORGON_BIN}" status

	vm_root keeper01 '
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			st="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status)"
			case "$st" in
				*"epoch=1 state=active nodes_up=3 nodes_total=3"*)
					printf "  keeper /status: %s\n" "$st"
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 20 ]
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0001/status | grep -q "os=linux arch=amd64.*epoch=1 keeper=keeper01"
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0002/status | grep -q "os=openbsd arch=amd64.*epoch=1 keeper=keeper01"
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0003/status | grep -q "os=linux arch=arm64.*epoch=1 keeper=keeper01"
		/usr/local/sbin/dragon stat -addr 127.0.0.1:5640 /status /nodes/node0002/status >/dev/null
	'
	echo "  Fleet hybrid PQ mTLS 9P2000 attach & epoch=1 claim across Linux amd64, OpenBSD 8.0, and Linux arm64: OK"

	echo "==> [2/9] Verifying synchronous 9P Rerror diagnostics on failed job rollout..."
	vm_root keeper01 '
		. /etc/dragon/store-hashes.env
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "create badcal"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/badcal/spec -
name = badcal
root = ${STORE_LINUX_AMD64}
exec = "/bin/workload fail -code 42 -msg calibration-sensor-fault"
os = linux
arch = amd64
spread = pin:node0001
restart = never
ready = delay:500ms
EOF
		if /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/badcal/ctl apply 2>/tmp/badcal.err; then
			echo "expected badcal apply to fail" >&2
			exit 1
		fi
		err_txt="$(cat /tmp/badcal.err)"
		rm -f /tmp/badcal.err
		printf "  expected Rerror: %s\n" "$err_txt"
		printf "%s\n" "$err_txt" | grep -q "node0001/"
		printf "%s\n" "$err_txt" | grep -q "exited 42"
		printf "%s\n" "$err_txt" | grep -q "calibration-sensor-fault"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/badcal/ctl stop
	'

	echo "==> [3/9] Verifying 1 MiB pipelined /store pull, factotum SOPS/age secrets, OpenBSD chroot & Linux cgroupsv2..."
	# node0001 pulled STORE_LINUX_AMD64 during [2/9]; node0002 and node0003 must still have empty local stores.
	vm_root node0001 '
		[ "$(/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | wc -l | tr -d " ")" -eq 1 ]
		/usr/local/sbin/dragon store verify -q -store-dir /var/dragon/store
	'
	vm_root node0002 'test -z "$(ls -A /var/dragon/store)"'
	vm_root node0003 'test -z "$(ls -A /var/dragon/store)"'

	vm_root keeper01 "FD3_WANT='${FD3_SHA256}'; MEM_WANT='${MEM_SHA256}'"';
		. /etc/dragon/store-hashes.env
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "create echobsd"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/echobsd/spec -
name = echobsd
root = ${STORE_OPENBSD_AMD64}
exec = "/bin/workload serve -listen /svc/listen/echo -tag obsd-provider -fd3 -mem-secret /run/secrets/token -check-loopback -expect-uid 32767 -expect-gid 32767"
os = openbsd
arch = amd64
spread = pin:node0002
uid = 32767
gid = 32767
mem_max = 128M
pids_max = 64
nofile = 512
publish = echo:unix:/svc/listen/echo
ready = "unix:/svc/listen/echo 10s"
secret = secrets.sops.yaml:fd3_token -> fd:3
secret = secrets.sops.yaml:mem_token -> mem:/run/secrets/token
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/echobsd/ctl apply

		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "create hpclinux"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/hpclinux/spec -
name = hpclinux
root = ${STORE_LINUX_AMD64}
exec = "/bin/workload serve -listen /svc/listen/hpc -tag rocky-hpc -fd3 -mem-secret /run/secrets/token -check-loopback -expect-uid 65534 -expect-gid 65534"
os = linux
arch = amd64
spread = pin:node0001
uid = 65534
gid = 65534
mem_max = 128M
cpu_max = 100
pids_max = 64
nofile = 1024
cpuset = 0
numa_mems = 0
memlock = 64M
dev = /dev/null
publish = hpc:unix:/svc/listen/hpc
ready = "unix:/svc/listen/hpc 10s"
secret = secrets.sops.yaml:fd3_token -> fd:3
secret = secrets.sops.yaml:mem_token -> mem:/run/secrets/token
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/hpclinux/ctl apply

		attempt=0
		obsd_out=""
		while [ "$attempt" -lt 15 ]; do
			obsd_out="$(/usr/local/sbin/dragon tail -n 5 -addr 127.0.0.1:5640 /jobs/echobsd/0/stdout || true)"
			case "$obsd_out" in
				*"state=serving"*) break ;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 15 ]

		attempt=0
		hpc_out=""
		while [ "$attempt" -lt 15 ]; do
			hpc_out="$(/usr/local/sbin/dragon tail -n 5 -addr 127.0.0.1:5640 /jobs/hpclinux/0/stdout || true)"
			case "$hpc_out" in
				*"state=serving"*) break ;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 15 ]

		printf "  echobsd stdout:  %s\n" "$obsd_out"
		printf "  hpclinux stdout: %s\n" "$hpc_out"

		printf "%s\n" "$obsd_out" | grep -q "os=openbsd arch=amd64 uid=32767 gid=32767.*ro_root=true tmp_rw=true dev_ok=true lo_up=true"
		printf "%s\n" "$obsd_out" | grep -q "fd3_sha256=${FD3_WANT} mem_kind=fifo mem_sha256=${MEM_WANT}"

		printf "%s\n" "$hpc_out" | grep -q "os=linux arch=amd64 uid=65534 gid=65534.*ro_root=true tmp_rw=true dev_ok=true lo_up=true"
		printf "%s\n" "$hpc_out" | grep -q "fd3_sha256=${FD3_WANT} mem_kind=file mem_sha256=${MEM_WANT} cpus=0 mems=0"
	'

	vm_root node0001 '
		/usr/local/sbin/dragon store verify -q -store-dir /var/dragon/store
		test ! -e /etc/dragon/pki/age.key
		grep -qx "134217728" /sys/fs/cgroup/dragon/*/memory.max
		grep -qx "0" /sys/fs/cgroup/dragon/*/cpuset.cpus
	'
	vm_root node0002 '
		[ "$(/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | wc -l | tr -d " ")" -eq 1 ]
		/usr/local/sbin/dragon store verify -q -store-dir /var/dragon/store
		test ! -e /etc/dragon/pki/age.key
	'

	echo "==> [4/9] Verifying cross-OS & cross-arch /svc L4 byte-stream splicing (with half-close EOF)..."
	vm_root keeper01 '
		. /etc/dragon/store-hashes.env
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /svc/echo | grep -q "echo -> node0002:"

		# Interactive batch call on Rocky Linux amd64 (CLONE_NEWNET isolated) -> OpenBSD 8.0 provider
		id1="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0001/proc/clone | tr -d " \n")"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0001/proc/${id1}/spec" -
name = call-amd64
root = ${STORE_LINUX_AMD64}
exec = "/bin/workload call -connect /svc/echo -msg from-rocky-amd64 -halfclose=true -timeout 10s"
uid = 65534
gid = 65534
consume = echo:unix:/svc/echo
restart = never
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0001/proc/${id1}/ctl" start
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0001/proc/${id1}/wait" | grep -qx "${id1} 0 exited"
		reply1="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0001/proc/${id1}/stdout")"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0001/proc/${id1}/ctl" purge
		printf "  node0001 (linux/amd64) -> node0002 (openbsd/amd64): %s\n" "$reply1"
		printf "%s\n" "$reply1" | grep -q "reply=from-rocky-amd64 os=openbsd/amd64 uid=32767:32767.*tag=obsd-provider eof=true"

		# Interactive batch call on Debian arm64 UEFI (triggers 1 MiB pipelined /store pull on node0003) -> OpenBSD 8.0 provider
		id2="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0003/proc/clone | tr -d " \n")"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id2}/spec" -
name = call-arm64
root = ${STORE_LINUX_ARM64}
exec = "/bin/workload call -connect /svc/echo -msg from-debian-arm64 -halfclose=true -timeout 10s"
uid = 65534
gid = 65534
consume = echo:unix:/svc/echo
restart = never
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id2}/ctl" start
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id2}/wait" | grep -qx "${id2} 0 exited"
		reply2="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id2}/stdout")"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id2}/ctl" purge
		printf "  node0003 (linux/arm64) -> node0002 (openbsd/amd64): %s\n" "$reply2"
		printf "%s\n" "$reply2" | grep -q "reply=from-debian-arm64 os=openbsd/amd64 uid=32767:32767.*tag=obsd-provider eof=true"
	'
	vm_root node0003 '
		[ "$(/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | wc -l | tr -d " ")" -eq 1 ]
		/usr/local/sbin/dragon store verify -q -store-dir /var/dragon/store
		test ! -e /etc/dragon/pki/age.key
	'

	echo "==> [5/9] Verifying hitless dragon node daemon restarts & shim re-adoption (systemd & OpenBSD rc.d)..."
	PID_LINUX_BEFORE="$(vm_root keeper01 '/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /jobs/hpclinux/0/status' | tr ' ' '\n' | awk -F= '$1=="pid"{print $2}')"
	PID_OBSD_BEFORE="$(vm_root keeper01 '/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /jobs/echobsd/0/status' | tr ' ' '\n' | awk -F= '$1=="pid"{print $2}')"
	vm_root node0001 'systemctl restart dragon-node'
	vm_root node0002 'rcctl restart dragon_node'
	sleep 3
	vm_root keeper01 '/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl reconcile'
	PID_LINUX_AFTER="$(vm_root keeper01 '/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /jobs/hpclinux/0/status' | tr ' ' '\n' | awk -F= '$1=="pid"{print $2}')"
	PID_OBSD_AFTER="$(vm_root keeper01 '/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /jobs/echobsd/0/status' | tr ' ' '\n' | awk -F= '$1=="pid"{print $2}')"
	if [ -z "${PID_LINUX_BEFORE}" ] || [ "${PID_LINUX_BEFORE}" != "${PID_LINUX_AFTER}" ]; then
		echo "ERROR: Linux workload PID changed across dragon-node restart (${PID_LINUX_BEFORE} -> ${PID_LINUX_AFTER})" >&2
		exit 1
	fi
	if [ -z "${PID_OBSD_BEFORE}" ] || [ "${PID_OBSD_BEFORE}" != "${PID_OBSD_AFTER}" ]; then
		echo "ERROR: OpenBSD workload PID changed across dragon_node restart (${PID_OBSD_BEFORE} -> ${PID_OBSD_AFTER})" >&2
		exit 1
	fi
	echo "  Hitless shim survival verified (node0001 pid=${PID_LINUX_AFTER}, node0002 pid=${PID_OBSD_AFTER})"

	echo "==> [6/9] Verifying Doorway 2 VFS mounts (Linux v9fs / UNIX gateway & OpenBSD UNIX gateway)..."
	vm_root keeper01 '
		if grep -qw 9p /proc/filesystems; then
			mkdir -p /mnt/dragon
			/usr/local/sbin/dragon mount -backend v9fs -addr 127.0.0.1:5640 /mnt/dragon >/tmp/v9fs-mount.log 2>&1 &
			mpid=$!
			attempt=0
			while [ "$attempt" -lt 20 ]; do
				if [ -f /mnt/dragon/status ]; then
					break
				fi
				attempt=$((attempt + 1))
				sleep 1
			done
			grep -q "keeper=keeper01" /mnt/dragon/status
			grep -q "os=openbsd" /mnt/dragon/nodes/node0002/status
			/usr/local/sbin/dragon mount -u /mnt/dragon
			wait "$mpid" 2>/dev/null || true
			echo "  keeper01 Linux kernel v9fs mount/unmount: OK"
		else
			echo "  keeper01 kernel lacks 9p module; verifying UNIX 9P gateway fallback..."
		fi
		rm -f /tmp/dragon-gw.sock
		/usr/local/sbin/dragon mount -backend unix -addr 127.0.0.1:5640 /tmp/dragon-gw.sock >/tmp/unix-mount.log 2>&1 &
		upid=$!
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			if [ -S /tmp/dragon-gw.sock ]; then
				break
			fi
			attempt=$((attempt + 1))
			sleep 1
		done
		[ -S /tmp/dragon-gw.sock ]
		/usr/local/sbin/dragon mount -u /tmp/dragon-gw.sock
		kill "$upid" 2>/dev/null || true
		wait "$upid" 2>/dev/null || true
		echo "  keeper01 Linux UNIX 9P2000 gateway mount/unmount: OK"
	'
	vm_root node0002 '
		rm -f /tmp/dragon-obsd.sock
		/usr/local/sbin/dragon mount -backend unix -addr 10.241.20.10:5640 /tmp/dragon-obsd.sock >/tmp/obsd-mount.log 2>&1 &
		upid=$!
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			if [ -S /tmp/dragon-obsd.sock ]; then
				break
			fi
			attempt=$((attempt + 1))
			sleep 1
		done
		[ -S /tmp/dragon-obsd.sock ]
		/usr/local/sbin/dragon mount -u /tmp/dragon-obsd.sock
		kill "$upid" 2>/dev/null || true
		wait "$upid" 2>/dev/null || true
		echo "  node0002 OpenBSD UNIX 9P2000 gateway mount/unmount: OK"
	'

	echo "==> [7/9] Verifying L2 TCP :5640 partition failover (gorgon chaos), drain/undrain, & QMP snapshot recovery..."
	vm_root keeper01 '
		. /etc/dragon/store-hashes.env
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "create echolinux"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/echolinux/spec -
name = echolinux
root = ${STORE_LINUX_AMD64}
exec = "/bin/workload serve -listen /svc/listen/echo -tag rocky-provider"
os = linux
arch = amd64
spread = pin:node0001
uid = 65534
gid = 65534
publish = echo:unix:/svc/listen/echo
ready = "unix:/svc/listen/echo 10s"
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /jobs/echolinux/ctl apply
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /svc/echo | grep -q "node0001:"
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /svc/echo | grep -q "node0002:"
	'

	"${GORGON_BIN}" chaos set --network dragon-lan --vm node0002 --drop-tcp 5640
	vm_root keeper01 '
		. /etc/dragon/store-hashes.env
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			st="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status)"
			case "$st" in
				*"nodes_up=2 nodes_total=3"*)
					printf "  partitioned status: %s\n" "$st"
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 20 ]
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl reconcile || true

		# Consumer on arm64 node0003 transparently fails over /svc/echo to node0001 while node0002 :5640 is blackholed
		id3="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /nodes/node0003/proc/clone | tr -d " \n")"
		cat <<EOF | /usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id3}/spec" -
name = call-failover
root = ${STORE_LINUX_ARM64}
exec = "/bin/workload call -connect /svc/echo -msg failover-check -halfclose=true -timeout 10s"
uid = 65534
gid = 65534
consume = echo:unix:/svc/echo
restart = never
EOF
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id3}/ctl" start
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id3}/wait" | grep -qx "${id3} 0 exited"
		f_reply="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id3}/stdout")"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 "/nodes/node0003/proc/${id3}/ctl" purge
		printf "  partition failover reply: %s\n" "$f_reply"
		printf "%s\n" "$f_reply" | grep -q "reply=failover-check os=linux/amd64.*tag=rocky-provider eof=true"
	'

	"${GORGON_BIN}" chaos clear --network dragon-lan
	vm_root keeper01 '
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			st="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status)"
			case "$st" in
				*"nodes_up=3 nodes_total=3"*)
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 20 ]
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "drain node0003"
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status | grep -q "nodes_drained=1"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "undrain node0003"
		/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status | grep -q "nodes_drained=0"
	'

	"${GORGON_BIN}" snapshot push node0002
	vm_root node0002 'pkill -9 workload || true'
	"${GORGON_BIN}" snapshot pop node0002
	vm_root keeper01 "SNAP_PID='${PID_OBSD_AFTER}'"';
		attempt=0
		while [ "$attempt" -lt 15 ]; do
			/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl reconcile >/dev/null 2>&1 || true
			bst="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /jobs/echobsd/0/status 2>/dev/null || true)"
			case "$bst" in
				*"state=running pid=${SNAP_PID} "*)
					printf "  post-snapshot-pop echobsd/0: %s\n" "$bst"
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 15 ]
	'
	echo "  L2 blackhole failover, drain/undrain, and live QMP snapshot rollback: OK"

	echo "==> [8/9] Verifying monotonic epoch split-brain keeper self-fencing..."
	vm_root keeper01 '
		/usr/local/sbin/dragon keeper \
			-listen 127.0.0.1:15640 \
			-advertise 10.241.20.10:5640 \
			-id keeper02 \
			-ca /etc/dragon/pki/ca.crt \
			-cert /etc/dragon/pki/keeper02.crt \
			-key /etc/dragon/pki/keeper02.key \
			-jobs-dir /etc/dragon/jobs \
			-secrets-dir /etc/dragon/jobs \
			-age-key /etc/dragon/pki/age.key \
			-store-dir /var/dragon/store \
			-nodes "node0001=10.241.20.11:5640,node0002=10.241.20.12:5640,node0003=10.241.20.13:5640" \
			-reconcile-interval 1s >/tmp/keeper02.log 2>&1 &
		k2pid=$!

		attempt=0
		while [ "$attempt" -lt 20 ]; do
			st1="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status || true)"
			case "$st1" in
				*"state=fenced"*)
					printf "  stale keeper01 status: %s\n" "$st1"
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 20 ]

		if /usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl reconcile 2>/tmp/fence.err; then
			kill "$k2pid" 2>/dev/null || true
			echo "expected fenced keeper01 to reject ctl writes" >&2
			exit 1
		fi
		grep -q "fenced" /tmp/fence.err
		rm -f /tmp/fence.err

		kill "$k2pid" 2>/dev/null || true
		wait "$k2pid" 2>/dev/null || true

		systemctl restart dragon-keeper
		attempt=0
		while [ "$attempt" -lt 20 ]; do
			st3="$(/usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status 2>/dev/null || true)"
			case "$st3" in
				*"epoch=3 state=active nodes_up=3"*)
					printf "  recovered keeper01 status: %s\n" "$st3"
					break
					;;
			esac
			attempt=$((attempt + 1))
			sleep 1
		done
		[ "$attempt" -lt 20 ]
	'

	echo "==> [9/9] Verifying /store garbage collection, telemetry stats, & leak-free teardown..."
	vm_root keeper01 '
		. /etc/dragon/store-hashes.env
		mkdir -p /tmp/orphan-pkg/bin
		printf "orphan\n" > /tmp/orphan-pkg/bin/readme
		orphan_ref="$(/usr/local/sbin/dragon store pack -store-dir /var/dragon/store /tmp/orphan-pkg)"
		rm -rf /tmp/orphan-pkg
		/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | grep -qx "$orphan_ref"
		/usr/local/sbin/dragon write -addr 127.0.0.1:5640 /ctl "gc 0s"
		if /usr/local/sbin/dragon store ls -store-dir /var/dragon/store | grep -qx "$orphan_ref"; then
			echo "expected orphan store artifact $orphan_ref to be pruned" >&2
			exit 1
		fi
		/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | grep -qx "${STORE_LINUX_AMD64}"
		/usr/local/sbin/dragon store ls -store-dir /var/dragon/store | grep -qx "${STORE_OPENBSD_AMD64}"
		/usr/local/sbin/dragon store verify -q -store-dir /var/dragon/store
		echo "  authoritative /store GC pruned unreferenced artifacts while preserving live roots: OK"
	'

	"${GORGON_BIN}" stats
	"${GORGON_BIN}" destroy -f
	rm -rf "${STAGE_DIR}/.ephemeral" "${STAGE_DIR}/payload"

	if pgrep -u "$(id -u)" -f "${STAGE_DIR}/.gorgon" >/dev/null 2>&1; then
		echo "ERROR: leftover QEMU or _switchd process detected after destroy" >&2
		pgrep -u "$(id -u)" -af "${STAGE_DIR}/.gorgon" >&2
		exit 1
	fi
	echo "==> dragon multi-OS & chaos acceptance PASSED (cached golden boxes retained in ~/.gorgon.d/boxes)"
}

case "${ACTION}" in
	build) build_artifacts ;;
	stage) stage_workspace ;;
	clean) clean_workspace ;;
	test)  run_acceptance ;;
	*)
		echo "Usage: $0 [build|stage|test|clean]" >&2
		exit 1
		;;
esac
