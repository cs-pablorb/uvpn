#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-darwin-utun-test.sh — uvpn standalone on Darwin, over utun devices
#
# Two uvpn instances on one Mac, each on its own utun device, B dialling A
# over 127.0.0.1.  Darwin has no network namespaces, and both tunnel
# addresses are local to the one host, so a ping between them never enters
# a tunnel.  Each node instead lists a network behind the other as an
# iroute, held by no interface: a ping into it leaves through one utun,
# crosses the tunnel and is captured as it arrives on the other utun.
#
#   A  utunX  10.77.0.1  fd00:77::1   iroute 10.88.0.0/24 fd00:88::/64 -> B
#   B  utunY  10.77.0.2  fd00:77::2   iroute 10.99.0.0/24 fd00:99::/64 -> A
#
# Checks:
#   1. each node got a utun device and a data channel
#   2. each node routes the other's networks to its own utun
#   3. A -> B and B -> A, IPv4 and IPv6: the echo request arrives on the
#      far utun with its source and destination intact
#   4. a 1300-byte packet crosses whole (the MTU and the utun header)
#   5. stopping the nodes takes their devices and routes away
#
# Needs root (utun devices, routes, tcpdump); runs on Darwin's bash 3.2.
# Usage:  sudo bash test/run-darwin-utun-test.sh
#
# Copyright (C) 2026 OpenVPN Inc.

set -euo pipefail

[ "$(uname -s)" = Darwin ] || { echo "[darwin-utun] SKIP: not Darwin"; exit 77; }
[ "$(id -u)" = 0 ] || { echo "[darwin-utun] ERROR: needs root"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
	export DYLD_LIBRARY_PATH="$LIBDCO_BUILD"
fi
[ -x "$UVPN" ] || { echo "[darwin-utun] ERROR: $UVPN not found"; exit 1; }

CONNECT_TIMEOUT=30
WORK=$(mktemp -d /tmp/uvpn-darwin-utun.XXXXXX)
chmod 700 "$WORK"

# Per node, as NAME_<node>: bash 3.2 has no associative arrays
PORT_A=51941 PORT_B=51942
VPN_A=10.77.0.1 VPN_B=10.77.0.2
VPN6_A=fd00:77::1 VPN6_B=fd00:77::2
# the networks behind each node, as its peer's iroutes
NET_A=10.99.0.0/24 NET_B=10.88.0.0/24
NET6_A=fd00:99::/64 NET6_B=fd00:88::/64
HOST_A=10.99.0.5 HOST_B=10.88.0.5
HOST6_A=fd00:99::5 HOST6_B=fd00:88::5
PID_A= PID_B= DEV_A= DEV_B=

# $1 of node $2
v() {
	local name="$1_$2"
	echo "${!name}"
}
peer() { if [ "$1" = A ]; then echo B; else echo A; fi; }
fail() { echo "[darwin-utun] ERROR: $*"; exit 1; }

cleanup() {
	local rc=$?
	for n in A B; do
		pid=$(v PID "$n")
		if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
	done
	sleep 1
	if [ $rc -eq 0 ]; then
		echo "[darwin-utun] ✓ PASSED"
	else
		echo "[darwin-utun] ✗ FAILED (exit code $rc)"
		for n in A B; do
			echo; echo "=== node $n log ==="
			cat "$WORK/$n.log" 2>/dev/null || true
		done
		for f in "$WORK"/cap-*.txt; do
			[ -e "$f" ] || continue
			echo; echo "=== $(basename "$f") ==="; cat "$f"
		done
	fi
	rm -rf "$WORK"
	exit $rc
}
trap cleanup EXIT

key() { awk -v k="$2" '$1 == k { print $2 }' "$WORK/$1.keys"; }
"$UVPN" --genkey > "$WORK/A.keys"
"$UVPN" --genkey > "$WORK/B.keys"
TC=$(openssl rand -base64 32)

# node $1's config
conf() {
	local n=$1 p
	p=$(peer "$n")
	{
		echo "port $(v PORT "$n")"
		echo "dev utun"
		echo "ifconfig $(v VPN "$n")"
		echo "ifconfig-ipv6 $(v VPN6 "$n")"
		echo "keepalive 2 10"
		echo "tls-crypt $TC"
		echo "privkey $(key "$n" privkey)"
		echo "pubkey $(key "$n" pubkey)"
		echo "<peer>"
		echo "name node-$p"
		echo "pubkey $(key "$p" pubkey)"
		echo "vpn-ip $(v VPN "$p")"
		echo "vpn-ip $(v VPN6 "$p")"
		echo "iroute $(v NET "$p")"
		echo "iroute $(v NET6 "$p")"
		if [ "$n" = B ]; then echo "remote 127.0.0.1 $(v PORT "$p")"; fi
		echo "</peer>"
	} > "$WORK/$n.conf"
	chmod 600 "$WORK/$n.conf"
}

start() {
	"$UVPN" --config "$WORK/$1.conf" >> "$WORK/$1.log" 2>&1 &
	printf -v "PID_$1" %s $!
}

conf A
conf B
start A
start B

# --- 1. devices and data channels --------------------------------------- #
echo "[darwin-utun] --- 1. utun devices and data channels ---"
t=$SECONDS
for n in A B; do
	until grep -E 'peer [0-9]+ .* is up' "$WORK/$n.log" > /dev/null; do
		kill -0 "$(v PID "$n")" 2>/dev/null || fail "node $n died"
		[ $((SECONDS - t)) -lt $CONNECT_TIMEOUT ] || fail "node $n: no data channel"
		sleep 1
	done
	printf -v "DEV_$n" %s \
		"$(sed -n 's/.*using interface \(utun[0-9]*\).*/\1/p' "$WORK/$n.log" | head -1)"
	dev=$(v DEV "$n")
	[ -n "$dev" ] || fail "node $n named no utun device"
	ifconfig "$dev" > /dev/null || fail "$dev is not there"
	echo "[darwin-utun] node $n: $dev, data channel up"
done
[ "$DEV_A" != "$DEV_B" ] || fail "both nodes on $DEV_A"

# --- 2. routes ----------------------------------------------------------- #
echo "[darwin-utun] --- 2. each node routes the other's networks ---"
# the interface the system sends $2 out of, of family $1
route_if() {
	route -n get "$1" "$2" 2>/dev/null | awk '/interface:/ { print $2 }'
}
for n in A B; do
	p=$(peer "$n")
	dev=$(v DEV "$n")
	got=$(route_if -inet "$(v HOST "$p")")
	[ "$got" = "$dev" ] || fail "$(v NET "$p") is not routed to $dev: '$got'"
	got=$(route_if -inet6 "$(v HOST6 "$p")")
	[ "$got" = "$dev" ] || fail "$(v NET6 "$p") is not routed to $dev: '$got'"
	echo "[darwin-utun] node $n: $(v NET "$p") and $(v NET6 "$p") -> $dev"
done

# --- 3, 4. across the tunnel --------------------------------------------- #
# $1 the sending node, $2 the family (4 or 6), $3 the payload size
# Nobody answers the ping: what counts is the capture on the far device,
# which sees the request only if it crossed the tunnel whole.
cross() {
	local n=$1 fam=$2 size=$3 p dst src cap tp fardev
	p=$(peer "$n")
	fardev=$(v DEV "$p")
	if [ "$fam" = 6 ]; then
		dst=$(v HOST6 "$p") src=$(v VPN6 "$n")
	else
		dst=$(v HOST "$p") src=$(v VPN "$n")
	fi
	cap="$WORK/cap-$n-v$fam-$size.txt"
	tcpdump -l -n -i "$fardev" -c 1 "dst host $dst" > "$cap" 2>/dev/null &
	tp=$!
	sleep 1
	if [ "$fam" = 6 ]; then
		ping6 -c 3 -i 1 -s "$size" "$dst" > /dev/null 2>&1 || true
	else
		ping -c 3 -t 4 -s "$size" "$dst" > /dev/null 2>&1 || true
	fi
	sleep 1
	kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
	grep -E "$src > $dst: ICMP6?,? *echo request" "$cap" > /dev/null \
		|| fail "$n -> $p, IPv$fam, $size bytes: no echo request $src > $dst on $fardev: $(cat "$cap")"
	if [ "$size" -gt 100 ]; then
		grep -E "length $((size + 8))" "$cap" > /dev/null \
			|| fail "$n -> $p, IPv$fam: the $size-byte request did not arrive whole: $(cat "$cap")"
	fi
	echo "[darwin-utun] $n -> $p, IPv$fam, $size bytes: arrived on $fardev"
}

echo "[darwin-utun] --- 3. A -> B and B -> A, both families ---"
for n in A B; do
	cross "$n" 4 56
	cross "$n" 6 56
done

echo "[darwin-utun] --- 4. a 1300-byte packet ---"
cross A 4 1300
cross B 6 1300

# --- 5. teardown --------------------------------------------------------- #
echo "[darwin-utun] --- 5. teardown ---"
kill "$PID_A" "$PID_B"
wait "$PID_A" 2>/dev/null || true
wait "$PID_B" 2>/dev/null || true
PID_A= PID_B=
for n in A B; do
	dev=$(v DEV "$n")
	if ifconfig "$dev" > /dev/null 2>&1; then
		fail "$dev still there after node $n stopped"
	fi
	p=$(peer "$n")
	[ "$(route_if -inet "$(v HOST "$p")")" != "$dev" ] \
		|| fail "$(v NET "$p") still routed to $dev"
done
echo "[darwin-utun] devices and routes gone."
