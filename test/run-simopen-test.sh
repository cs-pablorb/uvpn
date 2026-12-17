#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-simopen-test.sh — simultaneous open: both peers initiate
#
# Topology: two uvpn nodes on a veth pair, EACH configured with the
# other as a <peer> with a remote (both "outbound"):
#
#   [uvpn-soa] uvpn  transport 10.0.0.1  VPN 172.16.0.1  remote: B
#   [uvpn-sob] uvpn  transport 10.0.0.2  VPN 172.16.0.2  remote: A
#
# Both fire HARD_RESET_CLIENT_V2 and both start as TLS clients — which
# cannot complete a handshake (and, with tls-crypt, cannot even decrypt
# each other, the static key's halves being direction-split).  The tie
# is broken by session id: the peer with the higher id flips to the
# server (responder) role and the responder tls-crypt key direction;
# the lower stays the client.  The decision is taken from the cleartext
# outer header, before unwrap.
#
# Checks performed:
#   1. the tunnel comes up despite both ends initiating
#   2. exactly one node flips to responder ("becoming responder")
#   3. bidirectional data plane
#   4. a SINGLE stable session per node (no flip-flop / reconnect churn:
#      exactly one peer-up event and the peer-id never climbs)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-simopen-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[simopen] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

A_NS="uvpn-soa"
B_NS="uvpn-sob"
VPN_PORT=1194
CONNECT_TIMEOUT=30

A_TRANSPORT=10.0.0.1
B_TRANSPORT=10.0.0.2
A_VPN=172.16.0.1
B_VPN=172.16.0.2

A_LOG="/tmp/uvpn-simopen-a-$$.log"
B_LOG="/tmp/uvpn-simopen-b-$$.log"
A_PID=""
B_PID=""
A_CONF="/tmp/uvpn-simopen-a-$$.conf"
B_CONF="/tmp/uvpn-simopen-b-$$.conf"

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[simopen] ✓ PASSED"
    else
        echo "[simopen] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG" "$A_CONF" "$B_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[simopen] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[simopen] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[simopen] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[simopen] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[simopen] Using existing credentials in $CERTS_DIR/"
    fi
}

setup_namespaces() {
    echo "[simopen] Setting up network namespaces..."
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_TRANSPORT/24" dev vethA
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_TRANSPORT/24" dev vethB
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    ip netns exec "$A_NS" ping -c1 -W2 "$B_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[simopen] ERROR: transport link failed"; return 1; }
    echo "[simopen] Transport link OK."
}

# start_node <ns> <local-vpn> <remote-transport> <cert-node> <logfile> <conf>
# The other node is a <peer> (config file only); the rest stays on the CLI.
start_node() {
    local ns=$1 vpn=$2 raddr=$3 node=$4 log=$5 conf=$6
    local other
    other=$([ "$node" = A ] && echo B || echo A)
    {
        echo "<peer>"
        echo "name node-$other"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$other.fp")"
        echo "remote $raddr $VPN_PORT"
        echo "</peer>"
    } > "$conf"
    chmod 600 "$conf"
    ip netns exec "$ns" "$UVPN" \
        --config "$conf" \
        --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$vpn" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --keepalive 2 10 \
        >>"$log" 2>&1 &
}

start_both() {
    echo "[simopen] Starting both nodes, each dialing the other as a <peer>..."
    start_node "$A_NS" "$A_VPN" "$B_TRANSPORT" A "$A_LOG" "$A_CONF"; A_PID=$!
    start_node "$B_NS" "$B_VPN" "$A_TRANSPORT" B "$B_LOG" "$B_CONF"; B_PID=$!
    echo "[simopen] PIDs: A=$A_PID B=$B_PID"
}

both_alive() {
    kill -0 "$A_PID" 2>/dev/null || { echo "[simopen] ERROR: node A died"; return 1; }
    kill -0 "$B_PID" 2>/dev/null || { echo "[simopen] ERROR: node B died"; return 1; }
}

wait_for_tunnel() {
    echo "[simopen] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 \
           && ip netns exec "$B_NS" ping -c1 -W1 "$A_VPN" >/dev/null 2>&1; then
            echo "[simopen] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[simopen] ERROR: timeout waiting for the tunnel"
    return 1
}

checks() {
    echo
    echo "[simopen] --- Role resolution check ---"
    local flips
    flips=$(grep -c 'becoming responder' "$A_LOG" "$B_LOG" | awk -F: '{s+=$2} END{print s}')
    if [ "$flips" -ne 1 ]; then
        echo "[simopen] ERROR: expected exactly 1 node to flip to responder, got $flips"
        return 1
    fi
    echo "[simopen] Exactly one node flipped to responder (higher session id)."

    echo
    echo "[simopen] --- Data plane (bidirectional) ---"
    ip netns exec "$A_NS" ping -c3 -W3 -i0.3 "$B_VPN" >/dev/null
    ip netns exec "$B_NS" ping -c3 -W3 -i0.3 "$A_VPN" >/dev/null
    echo "[simopen] Data plane OK in both directions."

    echo
    echo "[simopen] --- Single stable session check (no churn) ---"
    # Give any flip-flop a chance to manifest, then require exactly one
    # peer-up per node and a peer-id that never climbed past 1.
    sleep 6
    both_alive || return 1
    local n maxid
    for spec in "A $A_LOG" "B $B_LOG"; do
        set -- $spec
        n=$(grep -Ec 'peer [0-9]+ .* is up' "$2" || true)
        if [ "$n" -ne 1 ]; then
            echo "[simopen] ERROR: node $1 has $n peer-up events (expected 1 — session bounced?)"
            return 1
        fi
    done
    maxid=$(grep -hEo 'peer [0-9]+ .* is up' "$A_LOG" "$B_LOG" \
            | grep -Eo 'peer [0-9]+' | awk '{print $2}' | sort -n | tail -1)
    if [ "$maxid" != 1 ]; then
        echo "[simopen] ERROR: peer-id climbed to $maxid (expected 1 — reconnect churn)"
        return 1
    fi
    echo "[simopen] One stable session per node, no reconnect churn."
}

echo "=================================================="
echo " uvpn simultaneous-open test (both peers outbound)"
echo "=================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_both
wait_for_tunnel
checks
