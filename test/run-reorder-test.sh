#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-reorder-test.sh — uvpn --pull to a stock --server across a link
# that REORDERS packets.
#
# A stock OpenVPN server (>= 2.6) defends its control channel with the
# stateless HMAC three-way handshake: it creates no per-client state on
# the first HARD_RESET_CLIENT, only on a later control packet whose ACK
# echoes the server's session-id "cookie".  uvpn splits the TLS
# ClientHello across several control packets and piggybacks that ACK on
# the first one only.  If the wire reorders the chunks so an ACK-less one
# arrives first, the server builds a half-open session and rejects every
# packet ("TLS Error: Unroutable control packet ... op=P_CONTROL_V1"), and
# the tunnel never comes up.  uvpn must re-ACK the server's reset on every
# control packet until the session is established.
#
# This test puts a tiny userspace UDP relay between uvpn and the server
# that delays larger datagrams more than small ones, so the second (small,
# ACK-less) ClientHello chunk overtakes the first — reproducing the
# reordering deterministically without netem/tc.
#
# NOTE: the *visible* "Unroutable" failure additionally needs a server
# whose HMAC-cookie check is buggy (OpenVPN < 2.6.15, CVE-2025-13086):
# such a server accepts the ACK-less chunk and builds a half-open session.
# A fixed server (>= 2.6.15 / 2.7+, which lib-openvpn requires) rejects the
# ACK-less chunk and waits for the cookie-carrying one, so it tolerates the
# reordering with or without uvpn's fix.  Against such a server this test
# therefore guards uvpn's general handshake-over-reordering behaviour
# rather than the specific fix (which was verified by hand against a
# locally built 2.6.14).
#
#   [uvpn-rosrv] openvpn --server   192.168.97.1:1194
#   [uvpn-rocli] uvpn --pull --remote 127.0.0.1:1195
#                 reorder-relay 127.0.0.1:1195 -> 192.168.97.1:1194
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Usage: bash test/run-reorder-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[reorder] ERROR: cannot create user namespaces"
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
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-rosrv"
CLI_NS="uvpn-rocli"
VPN_PORT=1194
RELAY_PORT=1195
CONNECT_TIMEOUT=40
SRV_TRANSPORT=192.168.97.1
CLI_TRANSPORT=192.168.97.2
VPN_NET=10.97.0.0
VPN_MASK=255.255.255.0
SRV_VPN=10.97.0.1
CLI_VPN=10.97.0.2

SRV_LOG="/tmp/uvpn-reorder-srv-$$.log"
CLI_LOG="/tmp/uvpn-reorder-cli-$$.log"
RELAY_LOG="/tmp/uvpn-reorder-relay-$$.log"
RELAY_PY="/tmp/uvpn-reorder-relay-$$.py"
CLI_CONF="/tmp/uvpn-reorder-cli-$$.conf"
SRV_PID=""; CLI_PID=""; RELAY_PID=""

cleanup() {
    local rc=$?
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[reorder] ✓ PASSED"
    else
        echo "[reorder] ✗ FAILED (exit code $rc)"
        echo "=== server (Unroutable means the reordering bug) ==="
        grep -E "Unroutable|Peer Connection Initiated" "$SRV_LOG" 2>/dev/null | tail -8
        echo "=== uvpn ==="; tail -8 "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$RELAY_LOG" "$RELAY_PY" "$CLI_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[reorder] ERROR: $UVPN not found"; return 1; }
    [ -n "$OPENVPN_BIN" ] || { echo "[reorder] ERROR: no stock OpenVPN >= 2.7.0 found"; return 1; }
    command -v python3 >/dev/null || { echo "[reorder] ERROR: python3 needed for the relay"; return 1; }
    [ -c /dev/net/tun ] || { echo "[reorder] ERROR: /dev/net/tun missing"; return 1; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
    echo "[reorder] Using $("$OPENVPN_BIN" --version | head -1)"
}

setup_namespaces() {
    echo "[reorder] Setting up namespaces..."
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
    ip link add vethS netns "$SRV_NS" type veth peer name vethC netns "$CLI_NS"
    ip -n "$SRV_NS" addr add "$SRV_TRANSPORT/24" dev vethS
    ip -n "$SRV_NS" link set vethS up; ip -n "$SRV_NS" link set lo up
    ip -n "$CLI_NS" addr add "$CLI_TRANSPORT/24" dev vethC
    ip -n "$CLI_NS" link set vethC up; ip -n "$CLI_NS" link set lo up
    ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[reorder] ERROR: transport link failed"; return 1; }
}

write_relay() {
    cat > "$RELAY_PY" <<'PY'
import socket, select, sys, heapq, time
lport = int(sys.argv[1]); saddr = sys.argv[2]; sport = int(sys.argv[3])
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.bind(("127.0.0.1", lport))
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server = (saddr, sport); client = [None]; q = []; seq = 0
now = time.monotonic
while True:
    timeout = max(0, q[0][0] - now()) if q else 1.0
    r, _, _ = select.select([cli, srv], [], [], timeout)
    for s in r:
        data, addr = s.recvfrom(65535)
        # Larger datagrams are delayed more, so a small ACK-less ClientHello
        # chunk overtakes the large first chunk that carries the ACK.
        delay = 0.04 + len(data) * 0.00025
        if s is cli:
            client[0] = addr; dst_sock, dst = srv, server
        else:
            if client[0] is None:
                continue
            dst_sock, dst = cli, client[0]
        seq += 1
        heapq.heappush(q, (now() + delay, seq, dst_sock, data, dst))
    while q and q[0][0] <= now():
        _, _, sk, data, dst = heapq.heappop(q)
        sk.sendto(data, dst)
PY
}

start_all() {
    echo "[reorder] Starting openvpn --server..."
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --proto udp --lport "$VPN_PORT" \
        --server "$VPN_NET" "$VPN_MASK" --topology subnet --dh none \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --data-ciphers AES-256-GCM \
        --keepalive 5 30 --reneg-sec 0 --disable-dco --verb 3 >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    sleep 1
    echo "[reorder] Starting reordering relay..."
    ip netns exec "$CLI_NS" python3 "$RELAY_PY" "$RELAY_PORT" \
        "$SRV_TRANSPORT" "$VPN_PORT" >>"$RELAY_LOG" 2>&1 &
    RELAY_PID=$!
    sleep 0.5
    echo "client" > "$CLI_CONF"
    echo "[reorder] Starting uvpn (--pull through the relay)..."
    ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" \
        --port "$VPN_PORT" --dev tun0 --remote "127.0.0.1" "$RELAY_PORT" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
        --keepalive 5 30 --reneg-sec 0 >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

wait_for_tunnel() {
    echo "[reorder] Waiting for the tunnel through the reordering link..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        kill -0 "$SRV_PID" 2>/dev/null && kill -0 "$CLI_PID" 2>/dev/null \
            || { echo "[reorder] ERROR: a process died"; return 1; }
        if ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1; then
            ip netns exec "$CLI_NS" ping -c3 -W2 -i0.3 "$SRV_VPN" >/dev/null
            echo "[reorder] Tunnel up after $((SECONDS - start))s despite reordering."
            return 0
        fi
        sleep 1
    done
    echo "[reorder] ERROR: tunnel never came up (reordering bug?)"
    return 1
}

echo "=================================================="
echo " uvpn pull over a packet-reordering link"
echo "=================================================="
echo
check_prereqs
setup_namespaces
write_relay
start_all
wait_for_tunnel
