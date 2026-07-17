#!/bin/bash
# bench-mlnx-tcp.sh — uvpn TCP-transport throughput over a REAL NIC path,
# comparing Nagle (default) vs TCP_NODELAY.
#
# Like bench-mlnx.sh, this joins two netns with the host's two physically-
# interconnected Mellanox SFP ports (mlnx0/mlnx1, cabled together) so traffic
# actually crosses the card.  Unlike bench-mlnx.sh (UDP transport), every uvpn
# instance here runs with `--proto tcp`, so control AND data ride one TCP byte
# stream (src/transport.c).  The point is the A/B on Nagle's algorithm:
#
#   UVPN_TCP_NODELAY unset  -> Nagle on  (kernel default; coalesces small writes)
#   UVPN_TCP_NODELAY=1      -> TCP_NODELAY on the data-carrying sockets
#
# measured for each data-plane backend:
#   udco        uvpn userspace data plane (LIBDCO_BACKEND=userspace)
#   kernel DCO  uvpn over the ovpn kernel module (skipped if unavailable)
#
# Each config is measured with iperf3 (TCP goodput + retransmits, UDP flood
# goodput + loss) and ping RTT through the tunnel.
#
# Needs REAL root: moving a physical interface into a netns requires
# CAP_NET_ADMIN in the host netns (the unprivileged unshare path the normal
# tests use cannot do it).  The two Mellanox ports must be cabled to each other
# and otherwise unused; they are restored to the host on exit.
#
# Usage:   sudo bash test/bench-mlnx-tcp.sh
# Knobs:   MLNX0/MLNX1 (iface names), MLNX_MTU (1500), BENCH_DUR (10),
#          BENCH_ITERS (1), UVPN_BIN, LIBDCO_BUILD.

set -euo pipefail

MLNX0="${MLNX0:-mlnx0}"; MLNX1="${MLNX1:-mlnx1}"
A_NS=mlnx-a; B_NS=mlnx-b
A_XPORT=10.77.0.1; B_XPORT=10.77.0.2
A_VPN=172.31.0.1;  B_VPN=172.31.0.2
VPN_PORT=1194
DUR="${BENCH_DUR:-10}"; ITERS="${BENCH_ITERS:-1}"
MLNX_MTU="${MLNX_MTU:-1500}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && \
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

[ "$(id -u)" = 0 ] || { echo "[mlnx-tcp] ERROR: must run as root (moves physical NICs into netns)"; exit 1; }
for d in "$MLNX0" "$MLNX1"; do
    ip link show "$d" >/dev/null 2>&1 || { echo "[mlnx-tcp] ERROR: interface $d not found"; exit 1; }
done
[ -x "$UVPN" ] || { echo "[mlnx-tcp] ERROR: $UVPN not found (ninja -C build)"; exit 1; }
command -v iperf3 >/dev/null || { echo "[mlnx-tcp] ERROR: iperf3 not found"; exit 1; }
[ -c /dev/net/tun ] || { echo "[mlnx-tcp] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

A_PID=""; B_PID=""
SRV_LOG="/tmp/mlnx-tcp-srv-$$.log"; CLI_LOG="/tmp/mlnx-tcp-cli-$$.log"

teardown_ns() {
    ip -n "$A_NS" link set "$MLNX0" netns 1 2>/dev/null || true
    ip -n "$B_NS" link set "$MLNX1" netns 1 2>/dev/null || true
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip link set "$MLNX0" down 2>/dev/null || true
    ip link set "$MLNX1" down 2>/dev/null || true
}
cleanup() {
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    teardown_ns
    rm -f "$SRV_LOG" "$CLI_LOG"
}
trap cleanup EXIT

setup_link() {
    teardown_ns
    ip netns add "$A_NS"; ip netns add "$B_NS"
    ip link set "$MLNX0" netns "$A_NS"
    ip link set "$MLNX1" netns "$B_NS"
    ip -n "$A_NS" link set lo up; ip -n "$B_NS" link set lo up
    ip -n "$A_NS" link set "$MLNX0" mtu "$MLNX_MTU"
    ip -n "$B_NS" link set "$MLNX1" mtu "$MLNX_MTU"
    ip -n "$A_NS" addr add "$A_XPORT/24" dev "$MLNX0"
    ip -n "$B_NS" addr add "$B_XPORT/24" dev "$MLNX1"
    ip -n "$A_NS" link set "$MLNX0" up
    ip -n "$B_NS" link set "$MLNX1" up

    local up=0
    for _ in $(seq 1 30); do
        if ip -n "$A_NS" link show "$MLNX0" | grep -q "state UP" &&
           ip netns exec "$A_NS" ping -c1 -W1 "$B_XPORT" >/dev/null 2>&1; then
            up=1; break
        fi
        sleep 1
    done
    if [ "$up" != 1 ]; then
        echo "[mlnx-tcp] ERROR: link/ping across $MLNX0 <-> $MLNX1 did not come up"
        ip -n "$A_NS" link show "$MLNX0" || true
        exit 1
    fi
    local spd
    spd=$(ip netns exec "$A_NS" ethtool "$MLNX0" 2>/dev/null | awk -F': ' '/Speed:/{print $2}')
    echo "[mlnx-tcp] link up: $MLNX0 <-> $MLNX1, speed ${spd:-?}, mtu $MLNX_MTU"
}

clean_tun() {
    ip -n "$A_NS" link del tun0 2>/dev/null || true
    ip -n "$B_NS" link del tun0 2>/dev/null || true
}

# bench <label> <target-ip>: TCP goodput, UDP-flood goodput/loss and ping RTT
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

    printf "%-24s TCP rx %-15s (retr %-7s)  UDP rx %s loss %-9s rtt%s\n" \
           "$label" "$tcp_rx" "$tcp_retr" "$udp_rx" "$udp_loss" "$rtt"
}

# run_backend <label> <env...>: uvpn --proto tcp p2p tunnel over the mlnx link.
# The listener (B) and the connecting side (A) both use TCP transport; A dials
# B via --remote.  Extra env (LIBDCO_BACKEND, UVPN_TCP_NODELAY) is passed through
# to both uvpn processes.
run_backend() {
    local label=$1; shift
    clean_tun
    ip netns exec "$A_NS" env "$@" "$UVPN" --proto tcp --port "$VPN_PORT" \
        --dev tun0 --ifconfig "$A_VPN" --remote "$B_XPORT" "$VPN_PORT" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$B_NS" env "$@" "$UVPN" --proto tcp --port "$VPN_PORT" \
        --dev tun0 --ifconfig "$B_VPN" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeA.fp")" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 15); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        bench "$label" "$B_VPN"
    else
        printf "%-24s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
    clean_tun
}

echo "======================================================"
echo " uvpn TCP-transport benchmark over Mellanox $MLNX0<->$MLNX1"
echo " Nagle (default) vs UVPN_TCP_NODELAY=1  (${DUR}s per measurement)"
echo "======================================================"
setup_link
bench "raw mlnx" "$B_XPORT"
for i in $(seq 1 "$ITERS"); do
    sfx=""; [ "$ITERS" -gt 1 ] && sfx=" #$i"
    run_backend "udco nagle$sfx"        LIBDCO_BACKEND=userspace
    run_backend "udco nodelay$sfx"      LIBDCO_BACKEND=userspace UVPN_TCP_NODELAY=1
    run_backend "kernel nagle$sfx"      -u LIBDCO_BACKEND
    run_backend "kernel nodelay$sfx"    -u LIBDCO_BACKEND UVPN_TCP_NODELAY=1
done
