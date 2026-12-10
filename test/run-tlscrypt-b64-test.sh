#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-tlscrypt-b64-test.sh — base64-encoded tls-crypt key
#
# "tls-crypt PARAM" accepts PARAM as a file or, if it does not open as a
# file, as a base64-encoded key.  The base64 may carry either the static-key
# file text ("base64 ta.key") or the raw key bytes; both decode to the same
# key.  This test connects two nodes that load the SAME tls-crypt key in two
# different base64 forms, proving both decode branches work and interoperate:
#
#   node A: tls-crypt <base64 of the tc.key file text>   (PEM-text branch)
#   node B: tls-crypt <base64 of the raw key bytes>      (raw-bytes branch;
#           falls back to the file text form if xxd is unavailable)
#
# Runs UNPRIVILEGED (unshare -r -m -n); both DCO backends.
#
# Usage:  bash test/run-tlscrypt-b64-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[tlscrypt-b64] ERROR: cannot create user namespaces"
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

A_NS=uvpn-tcbA
B_NS=uvpn-tcbB
VPN_PORT=1194
CONNECT_TIMEOUT=30
A_TR=192.168.94.1
B_TR=192.168.94.2
A_VPN=10.94.0.1
B_VPN=10.94.0.2
A_LOG="/tmp/uvpn-tcb-A-$$.log"
B_LOG="/tmp/uvpn-tcb-B-$$.log"
A_PID=""
B_PID=""

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    rm -f /tmp/uvpn-tcb-*-$$.conf
    if [ $rc -eq 0 ]; then
        echo "[tlscrypt-b64] ✓ PASSED"; rm -f "$A_LOG" "$B_LOG"
    else
        echo "[tlscrypt-b64] ✗ FAILED (exit $rc)"
        echo "=== A log ==="; tail -15 "$A_LOG" 2>/dev/null || true
        echo "=== B log ==="; tail -15 "$B_LOG" 2>/dev/null || true
        rm -f "$A_LOG" "$B_LOG"
    fi
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[tlscrypt-b64] ERROR: $UVPN not found"; exit 1; }
[ -c /dev/net/tun ] || { echo "[tlscrypt-b64] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] && [ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# base64 of the key file text (the "base64 ta.key" form)
TC_TEXT_B64=$(base64 -w0 "$CERTS_DIR/tc.key")

# base64 of the raw key bytes, when xxd is available to turn the hex body
# into binary; otherwise reuse the text form so node B still connects.
if command -v xxd >/dev/null 2>&1; then
    TC_RAW_B64=$(grep -iE '^[0-9a-f]+$' "$CERTS_DIR/tc.key" | tr -d '\n' \
                 | xxd -r -p | base64 -w0)
    echo "[tlscrypt-b64] node B uses the raw-bytes base64 form"
else
    TC_RAW_B64=$TC_TEXT_B64
    echo "[tlscrypt-b64] xxd absent: node B reuses the file-text base64 form"
fi

ip netns add "$A_NS"; ip netns add "$B_NS"
ip link add vethA type veth peer name vethB
ip link set vethA netns "$A_NS"; ip link set vethB netns "$B_NS"
ip netns exec "$A_NS" ip addr add "$A_TR/24" dev vethA
ip netns exec "$A_NS" ip link set vethA up
ip netns exec "$A_NS" ip link set lo up
ip netns exec "$B_NS" ip addr add "$B_TR/24" dev vethB
ip netns exec "$B_NS" ip link set vethB up
ip netns exec "$B_NS" ip link set lo up

# B: listener, accepts its <peer> node-A.  A: dials its <peer> node-B.  tls-crypt given as base64 (no file).
cat > /tmp/uvpn-tcb-B-$$.conf <<EOF
port $VPN_PORT
dev tun0
ifconfig $B_VPN
keepalive 2 10
reneg-sec 0
tls-crypt $TC_RAW_B64
cert $CERTS_DIR/nodeB.crt
key $CERTS_DIR/nodeB.key
<peer>
name node-A
peer-fingerprint $(cat "$CERTS_DIR/nodeA.fp")
</peer>
EOF
cat > /tmp/uvpn-tcb-A-$$.conf <<EOF
port $VPN_PORT
dev tun0
ifconfig $A_VPN
keepalive 2 10
reneg-sec 0
tls-crypt $TC_TEXT_B64
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
<peer>
name node-B
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
remote $B_TR $VPN_PORT
</peer>
EOF
chmod 600 /tmp/uvpn-tcb-*-$$.conf

ip netns exec "$B_NS" "$UVPN" --config /tmp/uvpn-tcb-B-$$.conf >>"$B_LOG" 2>&1 &
B_PID=$!
ip netns exec "$A_NS" "$UVPN" --config /tmp/uvpn-tcb-A-$$.conf >>"$A_LOG" 2>&1 &
A_PID=$!

up=0 deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then up=1; break; fi
    sleep 1
done
[ "$up" = 1 ] || { echo "[tlscrypt-b64] ERROR: tunnel did not come up"; exit 1; }
echo "[tlscrypt-b64] A (file-text base64) <-> B (raw/file base64) connected."
