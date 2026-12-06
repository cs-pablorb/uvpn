#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-remote-cert-tls-test.sh — remote-cert-tls server against a stock server
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Topology as in run-server-interop-test.sh (stock --server, uvpn --pull over
# a veth pair), with a throw-away CA issuing:
#
#   srv   keyUsage + EKU serverAuth       the real server
#   cli   keyUsage + EKU clientAuth       uvpn's own identity
#   imp   keyUsage + EKU clientAuth       ANOTHER client of the same CA
#   bare  no extensions                   an old-style CA-signed cert
#
# In CA mode any certificate the CA signed passes chain verification, so a
# fellow client (who also holds the shared tls-crypt key) can pose as the
# server.  remote-cert-tls server closes that: only a certificate with
# keyUsage and EKU serverAuth is accepted from a pulled server.
#
# Checks:
#   1. CA mode + remote-cert-tls server: the real server (srv) comes up
#   2. the server presenting a client certificate (imp) is rejected
#   3. the server presenting an extension-less certificate (bare) is
#      rejected — and, as a control, accepted WITHOUT remote-cert-tls, so
#      the option is what blocks it
#   4. fingerprint mode: pinning the bare certificate does not bypass
#      remote-cert-tls server
#
# Runs UNPRIVILEGED (unshare -r -m -n).
# Usage:  bash test/run-remote-cert-tls-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[rctls] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-rctlssrv"
CLI_NS="uvpn-rctlscli"
VPN_PORT=1194
CONNECT_TIMEOUT=20
REJECT_WAIT=8

SRV_TRANSPORT=192.168.93.1
CLI_TRANSPORT=192.168.93.2
SRV_VPN=10.93.9.1

TMP=$(mktemp -d /tmp/uvpn-rctls-XXXXXX)
SRV_LOG="$TMP/srv.log"
CLI_LOG="$TMP/cli.log"
SRV_PID=""
CLI_PID=""

cleanup() {
    local rc=$?
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[rctls] ✓ PASSED"
    else
        echo "[rctls] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -25 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log (tail) ==="; tail -25 "$CLI_LOG" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[rctls] ERROR: $UVPN not found"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[rctls] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
[ -c /dev/net/tun ] || { echo "[rctls] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# --- throw-away CA ------------------------------------------------------ #
gen_ca() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 30 -subj "/CN=rctls-ca" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout "$TMP/ca.key" -out "$TMP/ca.crt" 2>/dev/null
}

# gen_leaf <name> <extensions, or empty for none>
gen_leaf() {
    local n=$1 ext=$2
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -subj "/CN=rctls-$n" \
        -keyout "$TMP/$n.key" -out "$TMP/$n.csr" 2>/dev/null
    if [ -n "$ext" ]; then
        printf '%b' "$ext" > "$TMP/$n.ext"
        openssl x509 -req -in "$TMP/$n.csr" -CA "$TMP/ca.crt" \
            -CAkey "$TMP/ca.key" -CAcreateserial -days 30 \
            -extfile "$TMP/$n.ext" -out "$TMP/$n.crt" 2>/dev/null
    else
        openssl x509 -req -in "$TMP/$n.csr" -CA "$TMP/ca.crt" \
            -CAkey "$TMP/ca.key" -CAcreateserial -days 30 \
            -out "$TMP/$n.crt" 2>/dev/null
    fi
}

fp() {
    openssl x509 -in "$TMP/$1.crt" -fingerprint -sha256 -noout | sed 's/.*=//'
}

KU='keyUsage=critical,digitalSignature,keyEncipherment\n'
gen_ca
gen_leaf srv  "${KU}extendedKeyUsage=serverAuth\n"
gen_leaf cli  "${KU}extendedKeyUsage=clientAuth\n"
gen_leaf imp  "${KU}extendedKeyUsage=clientAuth\n"
gen_leaf bare ""

# --- namespaces --------------------------------------------------------- #
ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
ip netns exec "$SRV_NS" ip link set vethS up
ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up
ip netns exec "$CLI_NS" ip link set lo up

# start_server <cert-name>: stock --server presenting that certificate
start_server() {
    [ -n "$SRV_PID" ] && { kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; }
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server 10.93.9.0 255.255.255.0 \
        --topology subnet \
        --dh none \
        --ca "$TMP/ca.crt" \
        --cert "$TMP/$1.crt" --key "$TMP/$1.key" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --keepalive 2 10 \
        --disable-dco \
        --verb 3 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    sleep 0.5
}

# start_client <trust option...>: uvpn --pull with the given verification
start_client() {
    [ -n "$CLI_PID" ] && { kill "$CLI_PID" 2>/dev/null || true; wait "$CLI_PID" 2>/dev/null || true; }
    : > "$CLI_LOG"
    ip netns exec "$CLI_NS" "$UVPN" \
        --port "$VPN_PORT" --dev tun0 --pull \
        --remote "$SRV_TRANSPORT" "$VPN_PORT" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$TMP/cli.crt" --key "$TMP/cli.key" \
        --keepalive 2 10 --reneg-sec 0 \
        "$@" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

tunnel_up() {
    local deadline=$(( $(date +%s) + $1 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

# expect_rejected <what>: no tunnel, uvpn logged the remote-cert-tls verdict
# or OpenSSL's own purpose check refused the certificate
expect_rejected() {
    if tunnel_up "$REJECT_WAIT"; then
        echo "[rctls] ERROR: tunnel came up with $1"; exit 1
    fi
    grep -qE "remote-cert-tls server: .* rejected|unsupported certificate purpose|certificate verify failed" "$CLI_LOG" \
        || { echo "[rctls] ERROR: no certificate rejection logged for $1"; exit 1; }
}

echo "[rctls] Using $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}')"

echo "[rctls] --- 1. CA mode, server presents a server certificate ---"
start_server srv
start_client --ca "$TMP/ca.crt" --remote-cert-tls server
tunnel_up "$CONNECT_TIMEOUT" || { echo "[rctls] ERROR: real server rejected"; exit 1; }
echo "[rctls] Real server accepted."

echo "[rctls] --- 2. server presents another client's certificate ---"
start_server imp
start_client --ca "$TMP/ca.crt" --remote-cert-tls server
expect_rejected "a client certificate"
echo "[rctls] Client certificate rejected."

echo "[rctls] --- 3. server presents an extension-less certificate ---"
start_server bare
start_client --ca "$TMP/ca.crt" --remote-cert-tls server
expect_rejected "an extension-less certificate"
grep -q "remote-cert-tls server: peer certificate is not a TLS server certificate (no keyUsage)" "$CLI_LOG" \
    || { echo "[rctls] ERROR: rejection not attributed to remote-cert-tls"; exit 1; }
start_client --ca "$TMP/ca.crt"
tunnel_up "$CONNECT_TIMEOUT" \
    || { echo "[rctls] ERROR: control without remote-cert-tls did not connect"; exit 1; }
echo "[rctls] Extension-less certificate rejected (and accepted without the option)."

echo "[rctls] --- 4. fingerprint mode, pinned extension-less certificate ---"
start_client --peer-fingerprint "$(fp bare)" --remote-cert-tls server
expect_rejected "a pinned extension-less certificate"
grep -q "remote-cert-tls server: peer certificate is not a TLS server certificate" "$CLI_LOG" \
    || { echo "[rctls] ERROR: rejection not attributed to remote-cert-tls"; exit 1; }
echo "[rctls] Pinning does not bypass remote-cert-tls server."
