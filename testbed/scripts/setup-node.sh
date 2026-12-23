#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
	echo "usage: $0 <keeper|node> <node-id> <node-ip>" >&2
	exit 2
fi

ROLE="$1"
NODE_ID="$2"
NODE_IP="$3"
STAGE_ROOT="/tmp/dragon-stage/payload/${NODE_ID}"
OS_NAME="$(uname -s)"

if [ ! -d "${STAGE_ROOT}" ]; then
	echo "setup-node: missing staged payload directory ${STAGE_ROOT}" >&2
	exit 1
fi

trap 'rm -rf /tmp/dragon-stage' EXIT INT TERM

ensure_host_entry() {
	ip="$1"
	host="$2"
	if ! grep -Eq "^[[:space:]]*${ip}[[:space:]]+${host}([[:space:]]|\$)" /etc/hosts 2>/dev/null; then
		printf '%s %s\n' "${ip}" "${host}" >> /etc/hosts
	fi
}

ensure_host_entry "10.241.20.10" "keeper01"
ensure_host_entry "10.241.20.11" "node0001"
ensure_host_entry "10.241.20.12" "node0002"
ensure_host_entry "10.241.20.13" "node0003"

install -d -m 0755 /usr/local/sbin /usr/local/bin
install -m 0755 "${STAGE_ROOT}/dragon" /usr/local/sbin/dragon

install -d -m 0700 /etc/dragon /etc/dragon/pki
install -d -m 0750 /etc/dragon/jobs
install -d -m 0755 /var/dragon /var/dragon/store

install -m 0644 "${STAGE_ROOT}/pki/ca.crt" /etc/dragon/pki/ca.crt
install -m 0644 "${STAGE_ROOT}/pki/client.crt" /etc/dragon/pki/client.crt
install -m 0600 "${STAGE_ROOT}/pki/client.key" /etc/dragon/pki/client.key

if [ "${OS_NAME}" = "OpenBSD" ]; then
	PROC_DIR="/var/run/dragon/proc"
	RUN_DIR="/dragon/run"
	install -d -m 0700 "${PROC_DIR}"
	install -d -m 0755 /dragon "${RUN_DIR}"
else
	PROC_DIR="/run/dragon/proc"
	RUN_DIR="/var/dragon/run"
	install -d -m 0700 "${PROC_DIR}"
	install -d -m 0755 "${RUN_DIR}"
fi

case "${ROLE}" in
	node)
		install -m 0644 "${STAGE_ROOT}/pki/node.crt" /etc/dragon/pki/node.crt
		install -m 0600 "${STAGE_ROOT}/pki/node.key" /etc/dragon/pki/node.key

		cat > /etc/dragon/node.conf <<EOF
listen       = 0.0.0.0:5640
node         = ${NODE_ID}
ca           = /etc/dragon/pki/ca.crt
cert         = /etc/dragon/pki/node.crt
key          = /etc/dragon/pki/node.key
proc_dir     = ${PROC_DIR}
run_dir      = ${RUN_DIR}
store_dir    = /var/dragon/store
cgroup_root  = /sys/fs/cgroup/dragon
sandbox_mode = strict
stager       = ffs2
EOF
		chmod 0600 /etc/dragon/node.conf
		;;

	keeper)
		install -m 0644 "${STAGE_ROOT}/pki/keeper.crt" /etc/dragon/pki/keeper.crt
		install -m 0600 "${STAGE_ROOT}/pki/keeper.key" /etc/dragon/pki/keeper.key
		install -m 0644 "${STAGE_ROOT}/pki/keeper02.crt" /etc/dragon/pki/keeper02.crt
		install -m 0600 "${STAGE_ROOT}/pki/keeper02.key" /etc/dragon/pki/keeper02.key
		install -m 0600 "${STAGE_ROOT}/pki/age.key" /etc/dragon/pki/age.key
		install -m 0600 "${STAGE_ROOT}/secrets.sops.yaml" /etc/dragon/jobs/secrets.sops.yaml

		cat > /etc/dragon/keeper.conf <<EOF
listen             = 0.0.0.0:5640
advertise_addr     = ${NODE_IP}:5640
keeper             = ${NODE_ID}
ca                 = /etc/dragon/pki/ca.crt
cert               = /etc/dragon/pki/keeper.crt
key                = /etc/dragon/pki/keeper.key
jobs_dir           = /etc/dragon/jobs
secrets_dir        = /etc/dragon/jobs
age_key            = /etc/dragon/pki/age.key
store_dir          = /var/dragon/store
reconcile_interval = 2s
node               = node0001=10.241.20.11:5640
node               = node0002=10.241.20.12:5640
node               = node0003=10.241.20.13:5640
EOF
		chmod 0600 /etc/dragon/keeper.conf

		# Pack multi-OS/multi-arch workload root trees into keeper01's authoritative /store.
		: > /etc/dragon/store-hashes.env
		for target in linux-amd64 linux-arm64 openbsd-amd64; do
			wdir="${STAGE_ROOT}/workloads/${target}"
			if [ -d "${wdir}" ]; then
				chmod 0755 "${wdir}/bin/workload"
				ref="$(/usr/local/sbin/dragon store pack -store-dir /var/dragon/store "${wdir}")"
				var_key="$(printf '%s' "${target}" | tr 'a-z-' 'A-Z_')"
				printf 'STORE_%s=%s\n' "${var_key}" "${ref}" >> /etc/dragon/store-hashes.env
			fi
		done
		chmod 0644 /etc/dragon/store-hashes.env
		;;

	*)
		echo "setup-node: unsupported role ${ROLE}" >&2
		exit 2
		;;
esac

if [ "${OS_NAME}" = "Linux" ]; then
	modprobe 9pnet_fd 2>/dev/null || true
	modprobe 9p 2>/dev/null || true

	if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
		firewall-cmd --quiet --add-port=5640/tcp || true
		firewall-cmd --quiet --permanent --add-port=5640/tcp || true
	fi

	unit_name="dragon-${ROLE}.service"
	install -m 0644 "${STAGE_ROOT}/service/${unit_name}" "/etc/systemd/system/${unit_name}"

	if command -v restorecon >/dev/null 2>&1; then
		restorecon -R /usr/local/sbin/dragon "/etc/systemd/system/${unit_name}" /etc/dragon /var/dragon >/dev/null 2>&1 || true
	fi

	systemctl daemon-reload
	systemctl enable "${unit_name}" >/dev/null 2>&1
	systemctl restart "${unit_name}"
elif [ "${OS_NAME}" = "OpenBSD" ]; then
	rc_name="dragon_${ROLE}"
	install -m 0555 "${STAGE_ROOT}/service/${rc_name}" "/etc/rc.d/${rc_name}"
	rcctl enable "${rc_name}"
	rcctl restart "${rc_name}" || rcctl start "${rc_name}"
else
	echo "setup-node: unsupported OS ${OS_NAME}" >&2
	exit 1
fi

rm -rf /tmp/dragon-stage

attempt=0
while [ "${attempt}" -lt 30 ]; do
	if /usr/local/sbin/dragon cat -addr 127.0.0.1:5640 /status >/tmp/dragon-local-status 2>/dev/null; then
		cat /tmp/dragon-local-status
		rm -f /tmp/dragon-local-status
		exit 0
	fi
	attempt=$((attempt + 1))
	sleep 1
done

echo "setup-node: timed out waiting for local dragon ${ROLE} listener on ${NODE_ID}" >&2
if [ "${OS_NAME}" = "Linux" ]; then
	journalctl -u "dragon-${ROLE}.service" -n 40 --no-pager >&2 || true
elif [ "${OS_NAME}" = "OpenBSD" ]; then
	ps auxww | grep dragon >&2 || true
fi
exit 1
