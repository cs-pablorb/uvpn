#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-auto-dev-test.sh — optional --dev, auto-assigned uvpnX name
#
# With no --dev, uvpn creates the first free uvpnX interface (trying to
# create each in turn and advancing on EEXIST, so it never races a check
# against the create).  Checks:
#
#   1. no --dev, nothing pre-existing  -> uvpn0   (both DCO backends)
#   2. no --dev, uvpn0 already taken    -> uvpn1   (kernel backend only:
#      the userspace data plane creates no named kernel interface, so a
#      pre-existing uvpn0 does not collide there)
#
# Runs UNPRIVILEGED (unshare -r -m -n).
#
# Usage:  bash test/run-auto-dev-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[auto-dev] ERROR: cannot create user namespaces"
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

NS=uvpn-autodev
LOG="/tmp/uvpn-autodev-$$.log"
CONF="/tmp/uvpn-autodev-$$.conf"
PID=""

cleanup() {
    local rc=$?
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$NS" 2>/dev/null || true
    rm -f "$CONF"
    if [ $rc -eq 0 ]; then
        echo "[auto-dev] ✓ PASSED"; rm -f "$LOG"
    else
        echo "[auto-dev] ✗ FAILED (exit $rc)"; tail -20 "$LOG" 2>/dev/null || true
        rm -f "$LOG"
    fi
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[auto-dev] ERROR: $UVPN not found"; exit 1; }
[ -c /dev/net/tun ] || { echo "[auto-dev] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] && [ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

write_conf() {
    cat > "$CONF" <<EOF
port 1194
ifconfig 10.93.0.1
keepalive 2 10
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
<peer>
name node-B
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
</peer>
EOF
    chmod 600 "$CONF"
}

# start a listener (one <peer>, no remote) with NO dev directive; wait for the chosen name
# to be logged.  Echoes nothing; sets $PID.
start_nodev() {
    : > "$LOG"
    ip netns exec "$NS" "$UVPN" --config "$CONF" >>"$LOG" 2>&1 &
    PID=$!
}

wait_for_iface() {
    local want=$1 deadline=$(( $(date +%s) + 15 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        kill -0 "$PID" 2>/dev/null || { echo "[auto-dev] ERROR: uvpn exited"; return 1; }
        grep -q "using interface $want\b" "$LOG" && return 0
        sleep 0.5
    done
    echo "[auto-dev] ERROR: expected interface '$want' not selected"
    grep -i "using interface\|dco_new" "$LOG" || true
    return 1
}

write_conf

# --- Phase 1: no --dev, no collision -> uvpn0 ---
ip netns del "$NS" 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
start_nodev
wait_for_iface uvpn0
echo "[auto-dev] no --dev with nothing pre-existing -> uvpn0"
kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; PID=""

# --- Phase 2 (kernel backend only): uvpn0 taken -> uvpn1 ---
if [ "${LIBDCO_BACKEND:-kernel}" = userspace ]; then
    echo "[auto-dev] userspace backend: skipping the uvpn0-collision phase"
    exit 0
fi

ip netns del "$NS" 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
# Occupy the uvpn0 name with an unrelated link.
ip netns exec "$NS" ip link add uvpn0 type dummy
start_nodev
wait_for_iface uvpn1
echo "[auto-dev] no --dev with uvpn0 occupied -> uvpn1"
