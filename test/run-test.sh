#!/bin/bash
# run-test.sh — end-to-end P2P connectivity test for uovpn
#
# Topology:
#
#   [ uovpn-server netns ]            [ uovpn-client netns ]
#   veth-srv  192.168.99.1/24 <-----> veth-cli  192.168.99.2/24
#   tun0      10.99.0.1/32             tun0      10.99.0.2/32
#
# Requires real root (CAP_NET_ADMIN) because the ovpn kernel module uses
# GENL_ADMIN_PERM for its netlink commands, which requires global
# CAP_NET_ADMIN — unprivileged user namespaces are not sufficient.
#
# Usage:  sudo bash test/run-test.sh
#         or: run from a root shell

set -euo pipefail

# ------------------------------------------------------------------ #
# Paths and constants                                                  #
# ------------------------------------------------------------------ #

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UOVPN="$BUILD_DIR/uovpn"
CERTS_DIR="$SCRIPT_DIR/certs"

# When uovpn is linked against an uninstalled libdco build (sibling repo),
# the dynamic linker needs to find libdco.so there.  Override with
# LIBDCO_BUILD if your libdco build directory lives elsewhere.
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SERVER_NS="uovpn-server"
CLIENT_NS="uovpn-client"
SERVER_TRANSPORT="192.168.99.1"
CLIENT_TRANSPORT="192.168.99.2"
SERVER_VPN="10.99.0.1"
CLIENT_VPN="10.99.0.2"
VPN_PORT=1194

SERVER_LOG="/tmp/uovpn-server-$$.log"
CLIENT_LOG="/tmp/uovpn-client-$$.log"

CONNECT_TIMEOUT=30

SERVER_PID=""
CLIENT_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null || true
    sleep 0.3

    ip netns del "$SERVER_NS" 2>/dev/null || true
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    # veth-srv disappears automatically when its namespace is deleted

    if [ $rc -eq 0 ]; then
        echo "[test] ✓ PASSED"
        rm -f "$SERVER_LOG" "$CLIENT_LOG"
    else
        echo "[test] ✗ FAILED (exit code $rc)"
        echo
        echo "=== Server log ==="
        cat "$SERVER_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== Client log ==="
        cat "$CLIENT_LOG" 2>/dev/null || echo "  (empty)"
        rm -f "$SERVER_LOG" "$CLIENT_LOG"
    fi
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    if [ "$(id -u)" -ne 0 ]; then
        echo "[test] ERROR: must run as root (ovpn genl requires global CAP_NET_ADMIN)"
        echo "       Run with: sudo $0"
        ok=0
    fi

    if [ ! -x "$UOVPN" ]; then
        echo "[test] ERROR: $UOVPN not found — run 'ninja -C build' first"
        ok=0
    fi

    for cmd in ip ping; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "[test] ERROR: '$cmd' not found"
            ok=0
        fi
    done

    [ "$ok" -eq 1 ]
}

# ------------------------------------------------------------------ #
# Certificate generation                                               #
# ------------------------------------------------------------------ #

ensure_certs() {
    if [ ! -f "$CERTS_DIR/tc.key" ] || \
       [ ! -f "$CERTS_DIR/server.crt" ] || \
       [ ! -f "$CERTS_DIR/client.crt" ]; then
        echo "[test] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[test] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespace setup                                              #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[test] Setting up network namespaces..."

    # Clean up any stale state from a previous run
    ip netns del "$SERVER_NS" 2>/dev/null || true
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip link del veth-srv 2>/dev/null || true

    ip netns add "$SERVER_NS"
    ip netns add "$CLIENT_NS"

    ip link add veth-srv type veth peer name veth-cli
    ip link set veth-srv netns "$SERVER_NS"
    ip link set veth-cli netns "$CLIENT_NS"

    ip netns exec "$SERVER_NS" ip addr add "$SERVER_TRANSPORT/24" dev veth-srv
    ip netns exec "$SERVER_NS" ip link set veth-srv up
    ip netns exec "$SERVER_NS" ip link set lo up

    ip netns exec "$CLIENT_NS" ip addr add "$CLIENT_TRANSPORT/24" dev veth-cli
    ip netns exec "$CLIENT_NS" ip link set veth-cli up
    ip netns exec "$CLIENT_NS" ip link set lo up

    # Sanity-check: transport-level connectivity
    ip netns exec "$CLIENT_NS" ping -c1 -W2 "$SERVER_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[test] ERROR: veth connectivity check failed"; return 1; }
    echo "[test] Transport layer OK: $SERVER_TRANSPORT <-> $CLIENT_TRANSPORT"
}

# ------------------------------------------------------------------ #
# Start uovpn processes                                               #
# ------------------------------------------------------------------ #

start_server() {
    local client_fp
    client_fp="$(cat "$CERTS_DIR/client.fp")"

    echo "[test] Starting uovpn server (netns: $SERVER_NS)..."
    ip netns exec "$SERVER_NS" \
        "$UOVPN" \
            --server \
            --port       "$VPN_PORT" \
            --dev        tun0 \
            --tls-crypt  "$CERTS_DIR/tc.key" \
            --cert       "$CERTS_DIR/server.crt" \
            --key        "$CERTS_DIR/server.key" \
            --peer-fingerprint "$client_fp" \
            --ifconfig   "$SERVER_VPN" "$CLIENT_VPN" \
            --keepalive  5 30 \
        >"$SERVER_LOG" 2>&1 &
    SERVER_PID=$!
    echo "[test] Server PID: $SERVER_PID"
}

start_client() {
    local server_fp
    server_fp="$(cat "$CERTS_DIR/server.fp")"

    echo "[test] Starting uovpn client (netns: $CLIENT_NS)..."
    ip netns exec "$CLIENT_NS" \
        "$UOVPN" \
            --remote     "$SERVER_TRANSPORT" \
            --port       "$VPN_PORT" \
            --dev        tun0 \
            --tls-crypt  "$CERTS_DIR/tc.key" \
            --cert       "$CERTS_DIR/client.crt" \
            --key        "$CERTS_DIR/client.key" \
            --peer-fingerprint "$server_fp" \
            --ifconfig   "$CLIENT_VPN" "$SERVER_VPN" \
            --keepalive  5 30 \
        >"$CLIENT_LOG" 2>&1 &
    CLIENT_PID=$!
    echo "[test] Client PID: $CLIENT_PID"
}

# ------------------------------------------------------------------ #
# Wait for both sides to report the tunnel as active                   #
# ------------------------------------------------------------------ #

wait_for_tunnel() {
    echo "[test] Waiting for VPN tunnel (up to ${CONNECT_TIMEOUT}s)..."

    local elapsed=0
    while [ "$elapsed" -lt "$CONNECT_TIMEOUT" ]; do
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            echo "[test] ERROR: server process died"
            return 1
        fi
        if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
            echo "[test] ERROR: client process died"
            return 1
        fi

        local srv_up cli_up
        srv_up=$(grep -c "tunnel tun0 is up" "$SERVER_LOG" 2>/dev/null || true)
        cli_up=$(grep -c "tunnel tun0 is up" "$CLIENT_LOG" 2>/dev/null || true)

        if [ "${srv_up:-0}" -ge 1 ] && [ "${cli_up:-0}" -ge 1 ]; then
            echo "[test] Both sides report tunnel up after ${elapsed}s"
            return 0
        fi

        sleep 1
        elapsed=$((elapsed + 1))
    done

    echo "[test] ERROR: timeout after ${CONNECT_TIMEOUT}s"
    return 1
}

# ------------------------------------------------------------------ #
# Connectivity tests                                                   #
# ------------------------------------------------------------------ #

run_connectivity_tests() {
    echo
    echo "[test] --- Connectivity tests ---"

    echo "[test] ping $SERVER_VPN from client namespace..."
    ip netns exec "$CLIENT_NS" ping -c3 -W3 -i0.5 "$SERVER_VPN"

    echo "[test] ping $CLIENT_VPN from server namespace..."
    ip netns exec "$SERVER_NS" ping -c3 -W3 -i0.5 "$CLIENT_VPN"

    echo "[test] All connectivity tests passed."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "========================================"
echo " uovpn P2P integration test"
echo "========================================"
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
sleep 0.5
start_client
wait_for_tunnel
run_connectivity_tests
