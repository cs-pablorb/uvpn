#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-stock-config-test.sh — feed a stock OpenVPN config unmodified
#
# uvpn ignores any option (and inline block) it does not support, so an
# existing stock OpenVPN config can be handed to it as-is.  This test
# builds a config full of stock directives uvpn does NOT implement
# (nobind, persist-*, cipher, auth, verb, comp-lzo, an unknown
# <tls-auth> inline block, surplus trailing args, ...) sprinkled around
# the handful uvpn does use (incl. proto), and checks that node A still
# parses it and forms a tunnel to a plain node B.  B is a mesh peer, not a
# server, so the stock "remote" + <peer-fingerprint> pair is replaced by the
# one uvpn-specific element, a <peer> block (a bare "remote" would be a
# server to pull from); the stock "client" line is ignored.
#
#   [uvpn-sca] node A  transport 10.7.0.1  VPN 10.8.0.1  (stock config)
#   [uvpn-scb] node B  transport 10.7.0.2  VPN 10.8.0.2  (plain config)
#
# Checks:
#   1. A starts despite the unsupported directives (config parse OK)
#   2. A logs that it ignored the unsupported options / block / extra args
#   3. the tunnel works both ways (the supported options took effect)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-stock-config-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
	if ! unshare -r -m -n true 2>/dev/null; then
		echo "[stock-cfg] ERROR: cannot create user namespaces"
		exit 1
	fi
	export UVPN_TEST_UNSHARED=1
	exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
	export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uvpn-sca"
B_NS="uvpn-scb"
VPN_PORT=1194
CONNECT_TIMEOUT=30
A_XPORT=10.7.0.1; B_XPORT=10.7.0.2
A_VPN=10.8.0.1;   B_VPN=10.8.0.2

A_CONF="/tmp/uvpn-stock-$$.conf"
B_CONF="/tmp/uvpn-stock-b-$$.conf"
A_LOG="/tmp/uvpn-stock-a-$$.log"
B_LOG="/tmp/uvpn-stock-b-$$.log"
A_PID=""; B_PID=""

cleanup() {
	local rc=$?
	[ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
	[ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
	sleep 0.3
	ip netns del "$A_NS" 2>/dev/null || true
	ip netns del "$B_NS" 2>/dev/null || true
	if [ $rc -eq 0 ]; then
		echo "[stock-cfg] ✓ PASSED"
	else
		echo "[stock-cfg] ✗ FAILED (exit code $rc)"
		echo; echo "=== node A config ==="; cat "$A_CONF" 2>/dev/null
		echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
		echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
	fi
	rm -f "$A_CONF" "$B_CONF" "$A_LOG" "$B_LOG"
	exit $rc
}
trap cleanup EXIT

check_prereqs() {
	[ -x "$UVPN" ] || { echo "[stock-cfg] ERROR: $UVPN not found"; return 1; }
	[ -c /dev/net/tun ] || { echo "[stock-cfg] ERROR: /dev/net/tun missing"; return 1; }
	[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
}

setup_namespaces() {
	echo "[stock-cfg] Setting up network namespaces..."
	ip netns del "$A_NS" 2>/dev/null || true
	ip netns del "$B_NS" 2>/dev/null || true
	ip netns add "$A_NS"; ip netns add "$B_NS"
	ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
	ip -n "$A_NS" addr add "$A_XPORT/24" dev vethA
	ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
	ip -n "$B_NS" addr add "$B_XPORT/24" dev vethB
	ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
	ip netns exec "$A_NS" ping -c1 -W2 "$B_XPORT" >/dev/null 2>&1 \
		|| { echo "[stock-cfg] ERROR: transport link failed"; return 1; }
}

# A stock OpenVPN-compatible client config: only dev/proto/ifconfig/keepalive/tls-crypt/
# cert/key are understood by uvpn (plus the <peer> block naming B); the rest
# must be ignored.  Credentials are given as inline blocks, the common stock
# form.
write_stock_config() {
	{
		echo "# a perfectly ordinary OpenVPN client config"
		echo "client"                          # unsupported: ignored
		echo "tls-client"
		echo "dev tun0"
		echo "proto udp"                       # uvpn understands this
		echo "nobind"
		echo "persist-key"
		echo "persist-tun"
		echo "resolv-retry infinite"
		echo "remote-cert-tls server"           # understood; mesh peer: ignored (warning)
		echo "cipher AES-256-GCM"
		echo "auth SHA256"
		echo "data-ciphers AES-256-GCM:CHACHA20-POLY1305"
		echo "tls-version-min 1.2"
		echo "comp-lzo no"
		echo "verb 3"
		echo "mute 20"
		# the 3rd token is surplus and ignored
		echo "keepalive 2 10 surplus-ignored"
		echo "ifconfig $A_VPN $B_VPN"
		echo "<tls-auth>"            # unsupported inline block
		echo "-----BEGIN OpenVPN Static key V1-----"
		echo "0123456789abcdef0123456789abcdef"
		echo "-----END OpenVPN Static key V1-----"
		echo "</tls-auth>"
		echo "key-direction 1"
		echo "<tls-crypt>"
		cat "$CERTS_DIR/tc.key"
		echo "</tls-crypt>"
		echo "<cert>"
		cat "$CERTS_DIR/nodeA.crt"
		echo "</cert>"
		echo "<key>"
		cat "$CERTS_DIR/nodeA.key"
		echo "</key>"
		echo "<peer>"                # the mesh peer B, dialed by A
		echo "name node-B"
		echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
		echo "remote $B_XPORT $VPN_PORT udp"
		echo "</peer>"
	} > "$A_CONF"
	chmod 600 "$A_CONF"
	# B's only config-file content: the <peer> block trusting A
	printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' \
		"$(cat "$CERTS_DIR/nodeA.fp")" > "$B_CONF"
	chmod 600 "$B_CONF"
}

start_nodes() {
	echo "[stock-cfg] Starting node A from the stock-style config..."
	ip netns exec "$A_NS" "$UVPN" --config "$A_CONF" >>"$A_LOG" 2>&1 &
	A_PID=$!
	echo "[stock-cfg] Starting node B (plain config)..."
	ip netns exec "$B_NS" "$UVPN" --config "$B_CONF" \
		--port "$VPN_PORT" --dev tun0 --ifconfig "$B_VPN" \
		--tls-crypt "$CERTS_DIR/tc.key" \
		--cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
		--keepalive 2 10 >>"$B_LOG" 2>&1 &
	B_PID=$!
}

data_plane() {
	echo
	echo "[stock-cfg] --- Tunnel works (supported options took effect) ---"
	local start=$SECONDS
	while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
		kill -0 "$A_PID" 2>/dev/null && kill -0 "$B_PID" 2>/dev/null \
			|| { echo "[stock-cfg] ERROR: a node died (config rejected?)"; return 1; }
		if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then
			ip netns exec "$A_NS" ping -c3 -W2 -i0.3 "$B_VPN" >/dev/null
			ip netns exec "$B_NS" ping -c3 -W2 -i0.3 "$A_VPN" >/dev/null
			echo "[stock-cfg] Tunnel up after $((SECONDS - start))s; pings OK both ways."
			return 0
		fi
		sleep 1
	done
	echo "[stock-cfg] ERROR: tunnel never came up"
	return 1
}

# Run after the tunnel is up so the startup log is fully populated.
parse_checks() {
	echo
	echo "[stock-cfg] --- Config-parse checks ---"
	grep -q "tunnel tun0 is up" "$A_LOG" \
		|| { echo "[stock-cfg] ERROR: A never brought the tunnel up"; return 1; }
	grep -q "ignoring unsupported option 'comp-lzo'" "$A_LOG" \
		|| { echo "[stock-cfg] ERROR: A did not ignore 'comp-lzo'"; return 1; }
	grep -q "ignoring unsupported option 'client'" "$A_LOG" \
		|| { echo "[stock-cfg] ERROR: A did not ignore 'client'"; return 1; }
	grep -q "ignoring unsupported <tls-auth> block" "$A_LOG" \
		|| { echo "[stock-cfg] ERROR: A did not ignore the <tls-auth> block"; return 1; }
	grep -q "ignoring extra arguments after 'keepalive'" "$A_LOG" \
		|| { echo "[stock-cfg] ERROR: A did not tolerate the surplus keepalive arg"; return 1; }
	echo "[stock-cfg] Config parsed: proto understood; unsupported option/block/extra-arg ignored."
}

echo "=================================================="
echo " uvpn stock-OpenVPN config compatibility test"
echo "=================================================="
echo

check_prereqs
setup_namespaces
write_stock_config
start_nodes
data_plane
parse_checks
