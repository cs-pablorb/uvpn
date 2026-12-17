#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-peer-tls-crypt-test.sh — per-<peer> tls-crypt keys.
#
# Three uvpn nodes, each on its own veth to S, which only responds: B and
# C dial S.  S has a global tls-crypt key; its <peer> node-B has its own
# key (a nested <tls-crypt> block), node-C none, so it uses the global one.
# B has no global key at all: its <peer> node-A carries B's key (a file).
#
#   1. B and C both come up, each under its own key
#   2. an impostor holding B's certificate but only the global key is
#      rejected by S, the global key admitting C alone, while the real B
#      stays up
#   3. S rotates B's key (SIGHUP): B's session goes, C's stays up; B
#      reconnects once it has the new key too
#   4. S rotates the global key: C's session goes, B's stays up; C
#      reconnects once it has the new key too
#
# Runs over UDP, then over TCP (where an accepted connection's first
# packet picks the key).  Runs UNPRIVILEGED.
# Usage: bash test/run-peer-tls-crypt-test.sh [udp|tcp ...]

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[peer-tc] ERROR: cannot create user namespaces"; exit 1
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

S_NS="uvpn-ptc-s"; B_NS="uvpn-ptc-b"; C_NS="uvpn-ptc-c"
PORT=1194; IMP_PORT=1195; TIMEOUT=40
S_B=192.168.93.1; B_T=192.168.93.2
S_C=192.168.94.1; C_T=192.168.94.2
S_VPN=10.9.0.1; B_VPN=10.9.0.2; C_VPN=10.9.0.3; I_VPN=10.9.0.4

TMP="/tmp/uvpn-ptc-$$"
mkdir -p "$TMP"
S_LOG="$TMP/s.log"; B_LOG="$TMP/b.log"; C_LOG="$TMP/c.log"
I_LOG="$TMP/i.log"
S_PID=""; B_PID=""; C_PID=""; I_PID=""

stop() { [ -n "$1" ] && kill "$1" 2>/dev/null && wait "$1" 2>/dev/null || true; }

stop_all() {
    stop "$I_PID"; I_PID=""
    stop "$B_PID"; B_PID=""
    stop "$C_PID"; C_PID=""
    stop "$S_PID"; S_PID=""
}

cleanup() {
    local rc=$?
    stop_all
    for ns in "$S_NS" "$B_NS" "$C_NS"; do ip netns del "$ns" 2>/dev/null || true; done
    if [ $rc -eq 0 ]; then echo "[peer-tc] ✓ PASSED"; else
        echo "[peer-tc] ✗ FAILED (rc=$rc)"
        echo "=== S log ==="; tail -40 "$S_LOG" 2>/dev/null
        echo "=== B log ==="; tail -20 "$B_LOG" 2>/dev/null
        echo "=== C log ==="; tail -20 "$C_LOG" 2>/dev/null
        echo "=== impostor log ==="; tail -10 "$I_LOG" 2>/dev/null
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[peer-tc] build first: ninja -C build"; exit 1; }
[ -c /dev/net/tun ] || { echo "[peer-tc] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# a fresh tls-crypt key in the stock static-key format
gen_key() {
    echo "-----BEGIN OpenVPN Static key V1-----"
    openssl rand -hex 256 | fold -w32
    echo "-----END OpenVPN Static key V1-----"
}
gen_key > "$TMP/kb1.key"
gen_key > "$TMP/kb2.key"
gen_key > "$TMP/g2.key"
G1="$CERTS_DIR/tc.key"; G2="$TMP/g2.key"

echo "[peer-tc] setting up namespaces..."
for ns in "$S_NS" "$B_NS" "$C_NS"; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"; ip netns exec "$ns" ip link set lo up
done
ip link add vsb type veth peer name vb
ip link set vsb netns "$S_NS"; ip link set vb netns "$B_NS"
ip link add vsc type veth peer name vc
ip link set vsc netns "$S_NS"; ip link set vc netns "$C_NS"
ip netns exec "$S_NS" ip addr add "$S_B/24" dev vsb
ip netns exec "$S_NS" ip addr add "$S_C/24" dev vsc
ip netns exec "$S_NS" ip link set vsb up
ip netns exec "$S_NS" ip link set vsc up
ip netns exec "$B_NS" ip addr add "$B_T/24" dev vb; ip netns exec "$B_NS" ip link set vb up
ip netns exec "$C_NS" ip addr add "$C_T/24" dev vc; ip netns exec "$C_NS" ip link set vc up

fp() { cat "$CERTS_DIR/node$1.fp"; }

# write_s <global key> <B's key file> <proto>: S (nodeA) trusts node-B
# under its own key (inline) and node-C under the global one
write_s() {
    {
        echo "dev tun0"; echo "port $PORT"; echo "proto $3"
        echo "tls-crypt $1"; echo "keepalive 2 10"
        echo "cert $CERTS_DIR/nodeA.crt"; echo "key $CERTS_DIR/nodeA.key"
        echo "ifconfig $S_VPN 255.255.255.0"
        printf '<peer>\nname node-B\npeer-fingerprint %s\n<tls-crypt>\n' "$(fp B)"
        cat "$2"
        printf '</tls-crypt>\n</peer>\n'
        printf '<peer>\nname node-C\npeer-fingerprint %s\n</peer>\n' "$(fp C)"
    } > "$TMP/s.conf"
    chmod 600 "$TMP/s.conf"
}

# write_client <file> <cert node> <vpn ip> <S address> <proto> <global|own>
# <key file> [port]: a node dialing S as its <peer> node-A, the key being
# its global one or the <peer>'s own; a port runs it beside another node
write_client() {
    {
        # a second node in one namespace takes another port and tun
        if [ -n "${8:-}" ]; then echo "dev tun1"; else echo "dev tun0"; fi
        echo "port ${8:-$PORT}"; echo "proto $5"
        [ "$6" = global ] && echo "tls-crypt $7"
        echo "cert $CERTS_DIR/node$2.crt"; echo "key $CERTS_DIR/node$2.key"
        echo "ifconfig $3 255.255.255.0"
        echo "keepalive 2 10"; echo "reneg-sec 0"
        printf '<peer>\nname node-A\npeer-fingerprint %s\nremote %s %s\n' \
            "$(fp A)" "$4" "$PORT"
        [ "$6" = own ] && echo "tls-crypt $7"
        echo "</peer>"
    } > "$1"
    chmod 600 "$1"
}

ping_t() { ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1; }

wait_ping() { # <ns> <addr> <what>
    local t=$SECONDS
    until ping_t "$1" "$2"; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[peer-tc] ERROR: $3"; exit 1; }
        sleep 1
    done
}

wait_log() { # <file> <text> <count> <what>
    local t=$SECONDS
    until [ "$(grep -c "$2" "$1" || true)" -ge "$3" ]; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[peer-tc] ERROR: $4"; exit 1; }
        sleep 1
    done
}

ups() { grep -c "is up" "$1" || true; }

run_proto() {
    local proto=$1
    : > "$S_LOG"; : > "$B_LOG"; : > "$C_LOG"; : > "$I_LOG"
    echo "[peer-tc] === $proto ==="

    echo "[peer-tc] --- phase 1: B (own key) and C (global key) come up ---"
    write_s "$G1" "$TMP/kb1.key" "$proto"
    ip netns exec "$S_NS" "$UVPN" --config "$TMP/s.conf" >>"$S_LOG" 2>&1 &
    S_PID=$!
    sleep 1
    write_client "$TMP/b.conf" B "$B_VPN" "$S_B" "$proto" own "$TMP/kb1.key"
    ip netns exec "$B_NS" "$UVPN" --config "$TMP/b.conf" >>"$B_LOG" 2>&1 &
    B_PID=$!
    write_client "$TMP/c.conf" C "$C_VPN" "$S_C" "$proto" global "$G1"
    ip netns exec "$C_NS" "$UVPN" --config "$TMP/c.conf" >>"$C_LOG" 2>&1 &
    C_PID=$!
    wait_ping "$B_NS" "$S_VPN" "B never connected under its own key"
    wait_ping "$C_NS" "$S_VPN" "C never connected under the global key"
    echo "[peer-tc] B and C are up."

    echo "[peer-tc] --- phase 2: B's identity under the global key is rejected ---"
    local b_up
    b_up=$(ups "$B_LOG")
    write_client "$TMP/i.conf" B "$I_VPN" "$S_C" "$proto" global "$G1" "$IMP_PORT"
    ip netns exec "$C_NS" "$UVPN" --config "$TMP/i.conf" >>"$I_LOG" 2>&1 &
    I_PID=$!
    wait_log "$S_LOG" "not under its own tls-crypt key" 1 \
        "S did not reject the impostor"
    stop "$I_PID"; I_PID=""
    if grep -q "superseded" "$S_LOG"; then
        echo "[peer-tc] ERROR: the impostor superseded a session"; exit 1
    fi
    ping_t "$B_NS" "$S_VPN" 3 || { echo "[peer-tc] ERROR: B lost its tunnel"; exit 1; }
    [ "$(ups "$B_LOG")" = "$b_up" ] || { echo "[peer-tc] ERROR: B reconnected"; exit 1; }
    echo "[peer-tc] impostor rejected; B untouched."

    echo "[peer-tc] --- phase 3: rotate B's key: only B's session goes ---"
    local c_up
    c_up=$(ups "$C_LOG")
    write_s "$G1" "$TMP/kb2.key" "$proto"
    kill -HUP "$S_PID"
    wait_log "$S_LOG" "tls-crypt key changed" 1 "S did not revoke B"
    # B, still on the old key, cannot come back
    sleep 4
    if ping_t "$B_NS" "$S_VPN"; then
        echo "[peer-tc] ERROR: B reached S on its old key"; exit 1
    fi
    ping_t "$C_NS" "$S_VPN" 3 || { echo "[peer-tc] ERROR: C lost its tunnel"; exit 1; }
    [ "$(grep -c "tls-crypt key changed" "$S_LOG")" = 1 ] || {
        echo "[peer-tc] ERROR: S revoked more than B"; exit 1; }
    [ "$(ups "$C_LOG")" = "$c_up" ] || { echo "[peer-tc] ERROR: C reconnected"; exit 1; }
    write_client "$TMP/b.conf" B "$B_VPN" "$S_B" "$proto" own "$TMP/kb2.key"
    kill -HUP "$B_PID"
    wait_ping "$B_NS" "$S_VPN" "B never reconnected on its new key"
    echo "[peer-tc] B rotated alone; C untouched."

    echo "[peer-tc] --- phase 4: rotate the global key: only C's session goes ---"
    b_up=$(ups "$B_LOG")
    write_s "$G2" "$TMP/kb2.key" "$proto"
    kill -HUP "$S_PID"
    wait_log "$S_LOG" "tls-crypt key changed" 2 "S did not revoke C"
    sleep 4
    if ping_t "$C_NS" "$S_VPN"; then
        echo "[peer-tc] ERROR: C reached S on the old global key"; exit 1
    fi
    ping_t "$B_NS" "$S_VPN" 3 || { echo "[peer-tc] ERROR: B lost its tunnel"; exit 1; }
    [ "$(grep -c "tls-crypt key changed" "$S_LOG")" = 2 ] || {
        echo "[peer-tc] ERROR: S revoked more than C"; exit 1; }
    [ "$(ups "$B_LOG")" = "$b_up" ] || { echo "[peer-tc] ERROR: B reconnected"; exit 1; }
    write_client "$TMP/c.conf" C "$C_VPN" "$S_C" "$proto" global "$G2"
    kill -HUP "$C_PID"
    wait_ping "$C_NS" "$S_VPN" "C never reconnected on the new global key"
    echo "[peer-tc] global key rotated; B untouched."
    stop_all
}

for p in "${@:-udp tcp}"; do
    for proto in $p; do run_proto "$proto"; done
done
