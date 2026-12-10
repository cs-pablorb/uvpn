#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# bench-backends.sh — data-plane performance: kernel DCO vs userspace (udco)
#
# Two uvpn nodes on a veth pair (loopback-fast, so results are CPU-bound
# and isolate data-plane efficiency), measured with iperf3 and ping through
# the tunnel.  Three configurations:
#
#   raw veth          no tunnel — the machine/link ceiling
#   kernel DCO        data plane in the ovpn kernel module (default)
#   userspace (udco)  data plane in libdco's userspace backend
#                     (LIBDCO_BACKEND=userspace)
#
# Reported per configuration:
#   - TCP goodput (receiver side) + sender retransmits
#   - UDP unlimited-rate flood: receiver goodput + loss  (overload behaviour:
#     the kernel path has end-to-end backpressure, udco drops at the tun
#     qdisc / socket buffer instead)
#   - ping RTT (1000 packets)
#
# NOTE: receiver-side numbers are parsed from the iperf3 SERVER logs — at
# least iperf 3.21's client-side "receiver" summary wraps at 2 GiB.
#
# This is a benchmark, not a pass/fail test: it always exits 0 once the
# tunnels come up.  Knobs: BENCH_DUR (seconds per measurement, default 8),
# BENCH_ITERS (iterations per backend, default 1), UVPN_BIN, LIBDCO_BUILD.
#
# Runs UNPRIVILEGED, like the tests (unshare -r -m -n).
# Usage:  bash test/bench-backends.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[bench] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
# optional comparison row: stock OpenVPN's own userspace data plane
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uvpn-bba"
B_NS="uvpn-bbb"
VPN_PORT=1194
A_XPORT=10.66.0.1; B_XPORT=10.66.0.2
A_VPN=172.31.0.1;  B_VPN=172.31.0.2
DUR="${BENCH_DUR:-8}"
ITERS="${BENCH_ITERS:-1}"

A_PID=""; B_PID=""
SRV_LOG="/tmp/uvpn-bench-srv-$$.log"
CLI_LOG="/tmp/uvpn-bench-cli-$$.log"
A_PEERS="/tmp/uvpn-bench-A-$$.conf"   # A's <peer> node-B (dialed)
B_PEERS="/tmp/uvpn-bench-B-$$.conf"   # B's <peer> node-A (dials B)

cleanup() {
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    rm -f "$SRV_LOG" "$CLI_LOG" "$A_PEERS" "$B_PEERS"
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[bench] ERROR: $UVPN not found"; exit 1; }
    command -v iperf3 >/dev/null || { echo "[bench] ERROR: iperf3 not found"; exit 1; }
    [ -c /dev/net/tun ] || { echo "[bench] ERROR: /dev/net/tun missing"; exit 1; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
}

setup_namespaces() {
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"; ip netns add "$B_NS"
    ip link add vA netns "$A_NS" type veth peer name vB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_XPORT/24" dev vA
    ip -n "$A_NS" link set vA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_XPORT/24" dev vB
    ip -n "$B_NS" link set vB up; ip -n "$B_NS" link set lo up
    sleep 0.3
}

# bench <label> <target-ip>: run TCP, UDP-flood and ping against <target-ip>
bench() {
    local label=$1 dst=$2

    ip netns exec "$B_NS" iperf3 -s -1 -p 5301 >"$SRV_LOG" 2>&1 &
    sleep 0.5
    ip netns exec "$A_NS" iperf3 -c "$dst" -p 5301 -t "$DUR" >"$CLI_LOG" 2>&1 || true
    sleep 0.5
    local tcp_rx tcp_retr
    tcp_rx=$(grep "receiver" "$SRV_LOG" | awk '{print $(NF-2), $(NF-1)}' || true)
    tcp_retr=$(grep "sender" "$CLI_LOG" | awk '{print $(NF-1)}' || true)

    ip netns exec "$B_NS" iperf3 -s -1 -p 5302 >"$SRV_LOG" 2>&1 &
    sleep 0.5
    ip netns exec "$A_NS" iperf3 -c "$dst" -p 5302 -u -b 0 -l 1380 -t "$DUR" \
        >"$CLI_LOG" 2>&1 || true
    sleep 0.5
    local udp_rx udp_loss
    udp_rx=$(grep "receiver" "$SRV_LOG" | tail -1 | awk \
        '{for(i=1;i<=NF;i++) if($i ~ /bits\/sec/){printf "%s %s", $(i-1), $i}}' || true)
    udp_loss=$(grep "receiver" "$SRV_LOG" | tail -1 | grep -oE "\([0-9.e+-]+%\)" || true)

    local rtt
    rtt=$(ip netns exec "$A_NS" ping -c 1000 -i 0.002 -q "$dst" 2>/dev/null \
          | grep rtt | cut -d= -f2 || true)

    printf "%-20s TCP rx %-15s (retr %-7s)  UDP rx %s loss %-9s rtt%s\n" \
           "$label" "$tcp_rx" "$tcp_retr" "$udp_rx" "$udp_loss" "$rtt"
}

# run_backend <label> <env...>: bring up the tunnel with the given libdco
# backend selection and benchmark through it
run_backend() {
    local label=$1; shift

    setup_namespaces
    # mesh peers live in <peer> blocks: A dials node-B, B accepts node-A
    printf '<peer>\nname node-B\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "$B_XPORT" "$VPN_PORT" >"$A_PEERS"
    printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeA.fp")" >"$B_PEERS"
    chmod 600 "$A_PEERS" "$B_PEERS"
    ip netns exec "$A_NS" env "$@" "$UVPN" --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$A_VPN" --config "$A_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$B_NS" env "$@" "$UVPN" --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$B_VPN" --config "$B_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 10); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 \
            && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        bench "$label" "$B_VPN"
    else
        printf "%-20s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
}

# run_stock <label>: stock OpenVPN <-> stock OpenVPN, p2p TLS mode,
# userspace tun on both ends (--disable-dco) — the classic OpenVPN data
# plane, same cipher and (matched) MTU as the uvpn rows
run_stock() {
    local label=$1

    [ -n "$OPENVPN_BIN" ] || { printf "%-20s SKIP (no stock openvpn >= 2.7)\n" "$label"; return 0; }
    setup_namespaces
    ip netns exec "$B_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --tun-mtu 1416 \
        --proto udp --lport "$VPN_PORT" \
        --tls-server --dh none \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --ifconfig "$B_VPN" "$A_VPN" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM --auth SHA256 \
        --keepalive 10 60 --reneg-sec 0 \
        --disable-occ --disable-dco --verb 2 >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$A_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --tun-mtu 1416 \
        --proto udp --lport "$VPN_PORT" \
        --remote "$B_XPORT" "$VPN_PORT" \
        --tls-client --dh none \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeB.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --ifconfig "$A_VPN" "$B_VPN" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM --auth SHA256 \
        --keepalive 10 60 --reneg-sec 0 \
        --disable-occ --disable-dco --verb 2 >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 15); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 \
            && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        bench "$label" "$B_VPN"
    else
        printf "%-20s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
}

echo "=================================================="
echo " uvpn data-plane benchmark (${DUR}s per measurement)"
echo "=================================================="
check_prereqs

setup_namespaces
bench "raw veth" "$B_XPORT"

for i in $(seq 1 "$ITERS"); do
    sfx=""; [ "$ITERS" -gt 1 ] && sfx=" #$i"
    run_backend "kernel DCO$sfx"  -u LIBDCO_BACKEND
    run_backend "udco$sfx"        LIBDCO_BACKEND=userspace
    run_stock   "stock userspace$sfx"
done
