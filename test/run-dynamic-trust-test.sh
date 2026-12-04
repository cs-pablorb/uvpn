#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-dynamic-trust-test.sh — authorize / revoke an inbound mesh peer at
# RUNTIME (SIGHUP reload of the trust set), without a restart.
#
# Two uvpn nodes over a veth: S only responds (no --remote), C initiates to S
# with cert nodeC.  S's trusted peer-fingerprints are rewritten live:
#
#   1. S trusts {nodeB} only          -> C (nodeC) is REJECTED, no tunnel
#   2. reload S to add nodeC.fp        -> C is accepted, tunnel comes up
#   3. reload S to drop nodeC.fp       -> S revokes C's live session; C cannot
#                                          re-establish
#
# Exercises the verify-callback fingerprint recording + targeted revocation.
# Runs UNPRIVILEGED.  Usage: bash test/run-dynamic-trust-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[trust] ERROR: cannot create user namespaces"; exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi
mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

S_NS="uvpn-tr-s"; C_NS="uvpn-tr-c"
PORT=1194; TIMEOUT=40
S_T=192.168.90.1; C_T=192.168.90.2
S_VPN=10.8.0.1;   C_VPN=10.8.0.2

S_CONF="/tmp/uvpn-tr-s-$$.conf"
S_LOG="/tmp/uvpn-tr-s-$$.log"; C_LOG="/tmp/uvpn-tr-c-$$.log"
S_PID=""; C_PID=""

cleanup() {
    local rc=$?
    [ -n "$C_PID" ] && kill "$C_PID" 2>/dev/null || true
    [ -n "$S_PID" ] && kill "$S_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$S_NS" 2>/dev/null || true
    ip netns del "$C_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then echo "[trust] ✓ PASSED"; else
        echo "[trust] ✗ FAILED (rc=$rc)"
        echo "=== S log ==="; tail -40 "$S_LOG" 2>/dev/null
        echo "=== C log ==="; tail -20 "$C_LOG" 2>/dev/null
    fi
    rm -f "$S_CONF" "$S_LOG" "$C_LOG"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[trust] build first: ninja -C build"; exit 1; }
[ -c /dev/net/tun ] || { echo "[trust] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

echo "[trust] setting up namespaces..."
for ns in "$S_NS" "$C_NS"; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"; ip netns exec "$ns" ip link set lo up
done
ip link add veths type veth peer name vethc
ip link set veths netns "$S_NS"; ip link set vethc netns "$C_NS"
ip netns exec "$S_NS" ip addr add "$S_T/24" dev veths; ip netns exec "$S_NS" ip link set veths up
ip netns exec "$C_NS" ip addr add "$C_T/24" dev vethc; ip netns exec "$C_NS" ip link set vethc up

# write_s_config <trusted-fp-node...>  (S authenticates as nodeA, trusts the listed nodes)
write_s_config() {
    {
        echo "dev tun0"; echo "port $PORT"
        echo "tls-crypt $CERTS_DIR/tc.key"
        echo "cert $CERTS_DIR/nodeA.crt"; echo "key $CERTS_DIR/nodeA.key"
        echo "ifconfig $S_VPN 255.255.255.0"
        for n in "$@"; do echo "peer-fingerprint $(cat "$CERTS_DIR/node$n.fp")"; done
    } > "$S_CONF"
}

ping_t() { ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1; }

# --- start S (responder; initially trusts nodeB only, NOT nodeC) ---
echo "[trust] --- phase 1: S trusts {B}; C (nodeC) must be rejected ---"
write_s_config B
ip netns exec "$S_NS" "$UVPN" --config "$S_CONF" >>"$S_LOG" 2>&1 &
S_PID=$!
sleep 1

# --- start C (initiates to S, presents nodeC, trusts nodeA) ---
ip netns exec "$C_NS" "$UVPN" \
    --dev tun0 --port "$PORT" --remote "$S_T" "$PORT" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --cert "$CERTS_DIR/nodeC.crt" --key "$CERTS_DIR/nodeC.key" \
    --peer-fingerprint "$(cat "$CERTS_DIR/nodeA.fp")" \
    --ifconfig "$C_VPN" 255.255.255.0 --keepalive 2 10 --reneg-sec 0 \
    >>"$C_LOG" 2>&1 &
C_PID=$!

# give the rejected handshake a few attempts
sleep 8
if ping_t "$C_NS" "$S_VPN"; then
    echo "[trust] ERROR: C reached S while untrusted"; exit 1
fi
grep -q "matches no configured fingerprint" "$S_LOG" || {
    echo "[trust] ERROR: S did not log the rejection"; exit 1; }
echo "[trust] C correctly rejected while untrusted."

# --- phase 2: authorize nodeC on S via SIGHUP ---
echo "[trust] --- phase 2: reload S to trust {B,C}; C must connect ---"
write_s_config B C
kill -HUP "$S_PID"
t=$SECONDS
until ping_t "$C_NS" "$S_VPN"; do
    kill -0 "$C_PID" 2>/dev/null || { echo "[trust] ERROR: C died"; exit 1; }
    [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[trust] ERROR: C never connected after authorize"; exit 1; }
    sleep 1
done
echo "[trust] C connected after being authorized at runtime."

# --- phase 3: revoke nodeC on S via SIGHUP ---
echo "[trust] --- phase 3: reload S to trust {B} again; C must be revoked ---"
write_s_config B
kill -HUP "$S_PID"
t=$SECONDS
while ping_t "$C_NS" "$S_VPN"; do
    [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[trust] ERROR: C still reachable after revoke"; exit 1; }
    sleep 1
done
grep -q "peer-fingerprint revoked" "$S_LOG" || {
    echo "[trust] ERROR: S did not log the revocation"; exit 1; }
echo "[trust] C revoked at runtime; session dropped and cannot re-establish."
