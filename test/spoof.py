#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# spoof.py — craft/capture control-channel datagrams for run-spoof-test.sh
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Needs CAP_NET_RAW in the current network namespace (the tests run as
# root mapped in a user namespace, which grants it for their netns).
#
#   spoof.py reset SRC SPORT DST DPORT [COUNT] [SID_HEX]
#       send COUNT forged HARD_RESET_CLIENT_V2 datagrams with source
#       SRC:SPORT (SPORT is incremented per datagram when COUNT > 1), a
#       random (or the given) 8-byte session id and random bytes where
#       the tls-crypt packet-id/tag/payload would be.
#   spoof.py keyreset KEYFILE SRC_NET DST DPORT COUNT
#       send COUNT HARD_RESET_CLIENT_V2 datagrams that authenticate under
#       the tls-crypt key in KEYFILE (a static key PEM), each with a new
#       session id and from its own host SRC_NET.(10 + i), port 1194.
#       Needs the cryptography module.
#   spoof.py replay SRC SPORT DST DPORT FILE
#       send the datagram payload stored (hex) in FILE from SRC:SPORT.
#   spoof.py sniff IFACE SRC DPORT FILE
#       wait for the first HARD_RESET_CLIENT_V2 from SRC to DPORT seen on
#       IFACE and store its UDP payload (hex) in FILE.

import hashlib
import hmac
import os
import socket
import struct
import sys
import time

P_CONTROL_HARD_RESET_CLIENT_V2 = 7


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def send_udp(src, sport, dst, dport, payload):
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0, 0x4000, 64,
                     socket.IPPROTO_UDP, 0, socket.inet_aton(src),
                     socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.sendto(ip + udp, (dst, 0))
    s.close()


def cmd_reset(src, sport, dst, dport, count="1", sid=None):
    for i in range(int(count)):
        sid_b = bytes.fromhex(sid) if sid else os.urandom(8)
        # opcode/key_id, session id, then packet-id(8) + tag(32) + payload
        pkt = bytes([P_CONTROL_HARD_RESET_CLIENT_V2 << 3]) + sid_b + \
            os.urandom(8 + 32 + 24)
        send_udp(src, int(sport) + i, dst, int(dport), pkt)


def static_key(path):
    hexdigits = ""
    inside = False
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line.startswith("-----BEGIN"):
                inside = True
            elif line.startswith("-----END"):
                break
            elif inside:
                hexdigits += line
    return bytes.fromhex(hexdigits)


def cmd_keyreset(keyfile, src_net, dst, dport, count):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    raw = static_key(keyfile)
    # the initiator's sending direction
    ke, ka = raw[128:160], raw[192:224]
    for i in range(int(count)):
        header = bytes([P_CONTROL_HARD_RESET_CLIENT_V2 << 3]) + os.urandom(8)
        pid = struct.pack("!II", 1, int(time.time()))
        payload = b"\0" + struct.pack("!I", 0)  # no ACKs, packet id 0
        tag = hmac.new(ka, header + pid + payload, hashlib.sha256).digest()
        enc = Cipher(algorithms.AES(ke), modes.CTR(tag[:16])).encryptor()
        ciph = enc.update(payload) + enc.finalize()
        send_udp("%s.%d" % (src_net, 10 + i), 1194, dst, int(dport),
                 header + pid + tag + ciph)


def cmd_replay(src, sport, dst, dport, path):
    with open(path) as f:
        send_udp(src, int(sport), dst, int(dport), bytes.fromhex(f.read()))


def cmd_sniff(iface, src, dport, path):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((iface, 0))
    want = socket.inet_aton(src)
    while True:
        frame = s.recv(65535)
        ip = frame[14:]
        if len(ip) < 28 or ip[9] != socket.IPPROTO_UDP or ip[12:16] != want:
            continue
        ihl = (ip[0] & 0x0F) * 4
        udp = ip[ihl:]
        if struct.unpack("!H", udp[2:4])[0] != int(dport):
            continue
        payload = udp[8:]
        if payload and payload[0] >> 3 == P_CONTROL_HARD_RESET_CLIENT_V2:
            with open(path + ".tmp", "w") as f:
                f.write(payload.hex())
            os.rename(path + ".tmp", path)
            return


if __name__ == "__main__":
    cmds = {"reset": cmd_reset, "keyreset": cmd_keyreset,
            "replay": cmd_replay, "sniff": cmd_sniff}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__ or "usage: spoof.py reset|keyreset|replay|sniff ...")
    cmds[sys.argv[1]](*sys.argv[2:])
