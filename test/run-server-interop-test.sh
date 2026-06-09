#!/bin/bash
# run-server-interop-test.sh — uovpn as client of an OpenVPN --server
#
# Topology: two namespaces connected by a veth pair.  Stock OpenVPN
# (2.7+/git: override the binary with OPENVPN_BIN, default below) runs
# a regular multi-client server (--server, i.e. --mode server + pool +
# push), uovpn connects with --pull:
#
#   [uovpn-ossrv] openvpn --server   transport 192.168.96.1
#                                    VPN 10.96.0.1 (route-gateway)
#   [uovpn-oscli] uovpn --pull       transport 192.168.96.2
#                                    VPN assigned from the pool
#                                    (first client: 10.96.0.2)
#
# uovpn's pull support is intentionally minimal ("reduce the gaps"):
# it sends PUSH_REQUEST after key_method_2 and applies ifconfig (subnet
# topology), peer-id, cipher, route-gateway and ping/ping-restart from
# the PUSH_REPLY; everything else the server pushes is ignored.
#
# Checks performed:
#   1. handshake + push exchange complete: uovpn applies the pushed
#      address/peer-id/gateway, the server logs the connection
#   2. bidirectional data plane: ping uovpn -> server and back
#      (kernel DCO on the uovpn side, userspace tun on the server side)
#   3. rekey interop: the server's reneg-sec triggers soft resets; the
#      session must never bounce and the tunnel must keep working
#      (renegotiations skip the push exchange, as in stock)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Set UOVPN_SERVER_IPV6=1 to also enable --server-ipv6 on the server and
# verify uovpn pulls and uses the assigned IPv6 address.
#
# Usage:  bash test/run-server-interop-test.sh
#         UOVPN_SERVER_IPV6=1 bash test/run-server-interop-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UOVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[srv-interop] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UOVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

# ------------------------------------------------------------------ #
# Paths and constants                                                  #
# ------------------------------------------------------------------ #

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UOVPN="$BUILD_DIR/uovpn"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
# Interop must be validated against stock OpenVPN >= 2.7.0.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uovpn-ossrv"
CLI_NS="uovpn-oscli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60

SRV_TRANSPORT=192.168.96.1
CLI_TRANSPORT=192.168.96.2
VPN_NET=10.96.0.0
VPN_MASK=255.255.255.0
SRV_VPN=10.96.0.1               # --server always takes the first address
CLI_VPN=10.96.0.2               # first (only) pool client

# Set UOVPN_SERVER_IPV6=1 to also run --server-ipv6 and verify the pulled
# IPv6 address / data plane (the server's first v6 pool addr is ::1000).
SERVER_IPV6="${UOVPN_SERVER_IPV6:-0}"
VPN6_NET=2001:db8:96::/64
SRV_VPN6=2001:db8:96::1
CLI_VPN6=2001:db8:96::1000

SRV_RENEG=15                    # server drives the soft resets

SRV_LOG="/tmp/uovpn-srvinterop-srv-$$.log"
CLI_LOG="/tmp/uovpn-srvinterop-cli-$$.log"
CLI_CONF="/tmp/uovpn-srvinterop-cli-$$.conf"
SRV_PID=""
CLI_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3

    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[srv-interop] ✓ PASSED"
    else
        echo "[srv-interop] ✗ FAILED (exit code $rc)"
        echo
        echo "=== openvpn server log ==="
        cat "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== uovpn log ==="
        cat "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CLI_CONF"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    if [ ! -x "$UOVPN" ]; then
        echo "[srv-interop] ERROR: $UOVPN not found — run 'ninja -C build' first"
        ok=0
    fi
    if [ -z "$OPENVPN_BIN" ]; then
        echo "[srv-interop] ERROR: no stock OpenVPN >= 2.7.0 found (set OPENVPN_BIN)"
        ok=0
    fi
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 \
            || { echo "[srv-interop] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] \
        || { echo "[srv-interop] ERROR: /dev/net/tun not available"; ok=0; }

    [ "$ok" -eq 1 ] \
        && echo "[srv-interop] Using $("$OPENVPN_BIN" --version | head -1)"
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[srv-interop] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[srv-interop] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespaces                                                   #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[srv-interop] Setting up network namespaces..."

    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"
    ip netns add "$CLI_NS"

    ip link add vethS type veth peer name vethC
    ip link set vethS netns "$SRV_NS"
    ip link set vethC netns "$CLI_NS"

    ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
    ip netns exec "$SRV_NS" ip link set vethS up
    ip netns exec "$SRV_NS" ip link set lo up
    ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
    ip netns exec "$CLI_NS" ip link set vethC up
    ip netns exec "$CLI_NS" ip link set lo up

    ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[srv-interop] ERROR: transport link failed"; return 1; }
    echo "[srv-interop] Transport link OK."
}

# ------------------------------------------------------------------ #
# Start the two endpoints                                              #
# ------------------------------------------------------------------ #

start_server() {
    local v6=()
    [ "$SERVER_IPV6" = 1 ] && v6=(--server-ipv6 "$VPN6_NET")
    echo "[srv-interop] Starting openvpn --server (reneg-sec $SRV_RENEG${SERVER_IPV6:+, server-ipv6=$SERVER_IPV6})..."
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server "$VPN_NET" "$VPN_MASK" \
        "${v6[@]}" \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --keepalive 2 10 \
        --reneg-sec "$SRV_RENEG" \
        --disable-dco \
        --verb 4 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    echo "[srv-interop] openvpn server PID: $SRV_PID"
}

start_client() {
    echo "[srv-interop] Starting uovpn (pull via a stock \"client\" config line)..."
    # Enable pull through the config file's "client" directive (the stock
    # OpenVPN spelling) rather than --pull, to exercise that alias against
    # a real --server.  Everything else still comes from the command line.
    echo "client" > "$CLI_CONF"
    ip netns exec "$CLI_NS" \
        "$UOVPN" \
            --config    "$CLI_CONF" \
            --port      "$VPN_PORT" \
            --dev       tun0 \
            --remote    "$SRV_TRANSPORT:$VPN_PORT" \
            --tls-crypt "$CERTS_DIR/tc.key" \
            --cert      "$CERTS_DIR/nodeA.crt" \
            --key       "$CERTS_DIR/nodeA.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
            --keepalive 2 10 \
            --reneg-sec 0 \
        >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[srv-interop] uovpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

both_alive() {
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[srv-interop] ERROR: openvpn server died"; return 1; }
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[srv-interop] ERROR: uovpn died"; return 1; }
}

ping_both() {
    local count=$1 wait=$2
    ip netns exec "$CLI_NS" ping -c"$count" -W"$wait" -i0.3 "$SRV_VPN" >/dev/null 2>&1 \
        && ip netns exec "$SRV_NS" ping -c"$count" -W"$wait" -i0.3 "$CLI_VPN" >/dev/null 2>&1
}

wait_for_tunnel() {
    echo "[srv-interop] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ping_both 1 1; then
            echo "[srv-interop] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[srv-interop] ERROR: timeout waiting for the tunnel"
    return 1
}

push_checks() {
    echo
    echo "[srv-interop] --- Push exchange checks ---"

    if ! grep -q "pull: connected: local IP $CLI_VPN/24, remote IP $SRV_VPN, peer-id 0" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uovpn did not apply the expected pushed options"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    if ! grep -q "data channel active" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uovpn never activated the data channel"
        return 1
    fi
    if ! grep -q "Peer Connection Initiated" "$SRV_LOG"; then
        echo "[srv-interop] ERROR: server never reported the connection"
        return 1
    fi
    if [ "$SERVER_IPV6" = 1 ]; then
        if ! grep -q "pull: connected: local IP $CLI_VPN6/64, remote IP $SRV_VPN6, peer-id 0" "$CLI_LOG"; then
            echo "[srv-interop] ERROR: uovpn did not apply the pushed IPv6 ifconfig"
            grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
            return 1
        fi
        echo "[srv-interop] Push exchange OK (ifconfig $CLI_VPN/24 + ifconfig-ipv6 $CLI_VPN6/64)."
    else
        echo "[srv-interop] Push exchange OK (ifconfig $CLI_VPN/24, peer-id 0, gateway $SRV_VPN)."
    fi
}

data_plane_check() {
    echo
    echo "[srv-interop] --- Data plane (bidirectional) ---"
    echo "[srv-interop] ping uovpn -> server ($SRV_VPN)"
    ip netns exec "$CLI_NS" ping -c3 -W3 -i0.3 "$SRV_VPN" >/dev/null
    echo "[srv-interop] ping server -> uovpn ($CLI_VPN)"
    ip netns exec "$SRV_NS" ping -c3 -W3 -i0.3 "$CLI_VPN" >/dev/null
    if [ "$SERVER_IPV6" = 1 ]; then
        echo "[srv-interop] ping uovpn -> server IPv6 ($SRV_VPN6)"
        ip netns exec "$CLI_NS" ping -6 -c3 -W3 -i0.3 "$SRV_VPN6" >/dev/null
        echo "[srv-interop] ping server -> uovpn IPv6 ($CLI_VPN6)"
        ip netns exec "$SRV_NS" ping -6 -c3 -W3 -i0.3 "$CLI_VPN6" >/dev/null
    fi
    echo "[srv-interop] Data plane OK in both directions."
}

# The server's reneg-sec drives the soft resets (uovpn runs with
# reneg-sec 0).  Renegotiations must skip the push exchange and never
# bounce the session.
rekey_check() {
    echo
    echo "[srv-interop] --- Rekey interop (server reneg-sec $SRV_RENEG) ---"

    local start=$SECONDS count=0
    while :; do
        both_alive || return 1
        count=$(grep -c 'rekey complete' "$CLI_LOG" || true)
        if [ "$count" -ge 2 ] && grep -q 'rekey: peer renegotiates' "$CLI_LOG"; then
            break
        fi
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: timeout waiting for rekeys ($count/2 complete)"
            return 1
        fi
        sleep 1
    done
    echo "[srv-interop] Server-initiated rekeys observed after $((SECONDS - start))s ($count complete)."

    local ups
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 1 ]; then
        echo "[srv-interop] ERROR: session bounced during rekeys ($ups activations)"
        return 1
    fi
    ping_both 2 2 || { echo "[srv-interop] ERROR: tunnel broken after rekeys"; return 1; }
    echo "[srv-interop] Rekey interop OK: session stable, tunnel works on new keys."
}

# A reconnect must come from a FRESH source port.  A stock OpenVPN server
# keys each client session on the source address:port; if uovpn reconnected
# from the same port it could collide with the server's previous,
# not-yet-reaped session for that port and have its control packets
# rejected ("TLS Error: Unroutable control packet ... op=P_CONTROL_V1").
# Stock OpenVPN reopens its socket on every reconnect — uovpn now does the
# same.  Restart the server to force a reconnect and check the client comes
# back from a new port, recovers, and triggers no unroutable packets.
reconnect_port_check() {
    echo
    echo "[srv-interop] --- Reconnect uses a fresh source port ---"
    local before after n
    before=$(grep "Peer Connection Initiated with" "$SRV_LOG" \
             | sed -E 's/.*\]//' | sort -u)
    echo "[srv-interop] client endpoint(s) before restart: $(echo $before)"

    echo "[srv-interop] restarting the server to force a reconnect..."
    kill "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null || true
    start_server

    local start=$SECONDS
    while :; do
        kill -0 "$CLI_PID" 2>/dev/null \
            || { echo "[srv-interop] ERROR: uovpn died during reconnect"; return 1; }
        ping_both 1 1 && break
        if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: tunnel did not recover after server restart"
            return 1
        fi
        sleep 1
    done

    after=$(grep "Peer Connection Initiated with" "$SRV_LOG" \
            | sed -E 's/.*\]//' | sort -u)
    echo "[srv-interop] client endpoint(s) after restart:  $(echo $after)"
    n=$(printf '%s\n' "$after" | grep -c .)
    if [ "$n" -lt 2 ]; then
        echo "[srv-interop] ERROR: reconnect reused the source port (stale-session collision risk)"
        return 1
    fi
    if grep -q "Unroutable control packet" "$SRV_LOG"; then
        echo "[srv-interop] ERROR: server logged an 'Unroutable control packet'"
        return 1
    fi
    echo "[srv-interop] Reconnect used a fresh source port; clean recovery, no unroutable packets."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "======================================================="
echo " uovpn client <-> stock OpenVPN --server interop test"
echo "======================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
start_client
wait_for_tunnel
push_checks
data_plane_check
rekey_check
reconnect_port_check
