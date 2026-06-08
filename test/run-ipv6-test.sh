#!/bin/bash
# run-ipv6-test.sh — uovpn over IPv6 transport with dual-stack VPN IPs
#
# Topology: two uovpn nodes on a veth pair using an IPv6 (ULA) transport
# segment.  Node A initiates to node B via an IPv6 literal --remote.
# Each node announces BOTH an IPv4 and an IPv6 VPN address in-band
# (IV_IPV4 / IV_IPV6), so the peer installs /32 and /128 host routes and
# the kernel DCO inner-IP maps for both families.
#
#   [uovpn-v6a] transport fd00:0:0:1::1  VPN 10.9.0.1 / fd00:0:0:9::1
#   [uovpn-v6b] transport fd00:0:0:1::2  VPN 10.9.0.2 / fd00:0:0:9::2
#
# Checks performed:
#   1. the tunnel comes up over the IPv6 transport ("[addr]:port" remote)
#   2. both /128 (IPv6) and /32 (IPv4) host routes are learned in-band
#   3. data plane works for the IPv6 VPN IPs, both directions
#   4. data plane works for the IPv4 VPN IPs (over the IPv6 transport too)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-ipv6-test.sh

set -euo pipefail

if [ -z "${UOVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[ipv6] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UOVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UOVPN="$SCRIPT_DIR/../build/uovpn"
CERTS_DIR="$SCRIPT_DIR/certs"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uovpn-v6a"
B_NS="uovpn-v6b"
VPN_PORT=1194
CONNECT_TIMEOUT=30

A_XPORT=fd00:0:0:1::1
B_XPORT=fd00:0:0:1::2
A_VPN4=10.9.0.1;       B_VPN4=10.9.0.2
A_VPN6=fd00:0:0:9::1;  B_VPN6=fd00:0:0:9::2

A_LOG="/tmp/uovpn-ipv6-a-$$.log"
B_LOG="/tmp/uovpn-ipv6-b-$$.log"
A_PID=""
B_PID=""

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[ipv6] ✓ PASSED"
    else
        echo "[ipv6] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UOVPN" ] || { echo "[ipv6] ERROR: $UOVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[ipv6] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[ipv6] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[ipv6] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[ipv6] Using existing credentials in $CERTS_DIR/"
    fi
}

setup_namespaces() {
    echo "[ipv6] Setting up IPv6 network namespaces..."
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    # disable DAD so the ULA transport addresses are usable immediately
    for ns in "$A_NS" "$B_NS"; do
        ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 \
                                       net.ipv6.conf.default.accept_dad=0 >/dev/null
    done
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_XPORT/64" dev vethA nodad
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_XPORT/64" dev vethB nodad
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    sleep 0.5
    ip netns exec "$A_NS" ping -6 -c1 -W2 "$B_XPORT" >/dev/null 2>&1 \
        || { echo "[ipv6] ERROR: IPv6 transport link failed"; return 1; }
    echo "[ipv6] IPv6 transport link OK."
}

# start_node <ns> <vpn4> <vpn6> <remote-xport|-> <cert-node> <peer-fp-node> <log>
start_node() {
    local ns=$1 v4=$2 v6=$3 raddr=$4 node=$5 fp=$6 log=$7
    local remote=()
    [ "$raddr" != "-" ] && remote=(--remote "[$raddr]:$VPN_PORT")
    ip netns exec "$ns" "$UOVPN" \
        --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$v4" --ifconfig-ipv6 "$v6" \
        "${remote[@]}" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/node$fp.fp")" \
        --keepalive 2 10 \
        >>"$log" 2>&1 &
}

start_both() {
    echo "[ipv6] Starting both nodes (A initiates to B over IPv6)..."
    start_node "$A_NS" "$A_VPN4" "$A_VPN6" "$B_XPORT" A B "$A_LOG"; A_PID=$!
    start_node "$B_NS" "$B_VPN4" "$B_VPN6" "-"       B A "$B_LOG"; B_PID=$!
    echo "[ipv6] PIDs: A=$A_PID B=$B_PID"
}

both_alive() {
    kill -0 "$A_PID" 2>/dev/null || { echo "[ipv6] ERROR: node A died"; return 1; }
    kill -0 "$B_PID" 2>/dev/null || { echo "[ipv6] ERROR: node B died"; return 1; }
}

wait_for_tunnel() {
    echo "[ipv6] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ip netns exec "$A_NS" ping -6 -c1 -W1 "$B_VPN6" >/dev/null 2>&1; then
            echo "[ipv6] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[ipv6] ERROR: timeout waiting for the tunnel"
    return 1
}

route_checks() {
    echo
    echo "[ipv6] --- Host route check (learned in-band) ---"
    ip netns exec "$A_NS" ip -6 route show dev tun0 | grep -q "^$B_VPN6 " \
        || { echo "[ipv6] ERROR: A missing /128 route to $B_VPN6"; return 1; }
    ip netns exec "$B_NS" ip -6 route show dev tun0 | grep -q "^$A_VPN6 " \
        || { echo "[ipv6] ERROR: B missing /128 route to $A_VPN6"; return 1; }
    ip netns exec "$A_NS" ip route show dev tun0 | grep -q "^$B_VPN4 " \
        || { echo "[ipv6] ERROR: A missing /32 route to $B_VPN4"; return 1; }
    echo "[ipv6] /128 and /32 host routes present."
}

data_plane() {
    echo
    echo "[ipv6] --- Data plane over the IPv6 transport ---"
    echo "[ipv6] IPv6 VPN: A->B ($B_VPN6) and B->A ($A_VPN6)"
    ip netns exec "$A_NS" ping -6 -c3 -W3 -i0.3 "$B_VPN6" >/dev/null
    ip netns exec "$B_NS" ping -6 -c3 -W3 -i0.3 "$A_VPN6" >/dev/null
    echo "[ipv6] IPv4 VPN: A->B ($B_VPN4) and B->A ($A_VPN4)"
    ip netns exec "$A_NS" ping -c3 -W3 -i0.3 "$B_VPN4" >/dev/null
    ip netns exec "$B_NS" ping -c3 -W3 -i0.3 "$A_VPN4" >/dev/null
    echo "[ipv6] Data plane OK for both families."
}

echo "=================================================="
echo " uovpn IPv6 test (IPv6 transport + dual-stack VPN)"
echo "=================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_both
wait_for_tunnel
route_checks
data_plane
