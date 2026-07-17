#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# rr-probe.py — minimal TCP request/response latency probe (netperf TCP_RR-style),
# dependency-free.  One transaction = send <payload> bytes, wait for the same
# number echoed back; latency is measured per transaction.
#
# TCP_NODELAY is set on the probe's OWN inner sockets, so the only Nagle in play
# is uvpn's *transport* — this isolates the UVPN_TCP_NODELAY variable (the point
# of the bench).  Small payloads over a low-RTT link show little difference;
# add link latency (netem) to expose the Nagle x delayed-ACK stall.
#
#   server: rr-probe.py server <bind_ip> <port> <payload>
#   client: rr-probe.py client <host> <port> <payload> <count>
#           -> "n=<count> mean=<ms> p50=<ms> p90=<ms> p99=<ms> tx_s=<n>"

import socket
import sys
import time


def recvn(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def server(bind, port, payload):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(1)
    conn, _ = s.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while True:
        req = recvn(conn, payload)
        if req is None:
            break
        conn.sendall(req)
    conn.close()
    s.close()


def client(host, port, payload, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    msg = b"x" * payload
    lat = []
    t0 = time.perf_counter()
    for _ in range(count):
        a = time.perf_counter()
        s.sendall(msg)
        if recvn(s, payload) is None:
            break
        lat.append(time.perf_counter() - a)
    dur = time.perf_counter() - t0
    s.close()
    if not lat:
        print("n=0 mean=- p50=- p90=- p99=- tx_s=0")
        return
    lat.sort()

    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] * 1e3

    mean = (sum(lat) / len(lat)) * 1e3
    print("n=%d mean=%.3f p50=%.3f p90=%.3f p99=%.3f tx_s=%d" % (
        len(lat), mean, pct(0.50), pct(0.90), pct(0.99), int(len(lat) / dur)))


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: rr-probe.py server|client ...")
    mode = sys.argv[1]
    if mode == "server":
        server(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    elif mode == "client":
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    else:
        sys.exit("unknown mode: " + mode)


if __name__ == "__main__":
    main()
