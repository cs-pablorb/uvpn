#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# gen-certs.sh — generate test credentials for the uvpn mesh test
#
# Creates, for each node N in A B C R (R = "rogue", trusted by nobody):
#   certs/nodeN.{key,crt}   self-signed certificate (EC P-256)
#   certs/nodeN.fp          SHA-256 fingerprint of the certificate
# plus:
#   certs/tc.key            512-byte tls-crypt static key (OpenVPN format)

set -euo pipefail

CERTS_DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$CERTS_DIR"

for node in A B C R; do
    echo "[gen-certs] Generating certificate for node $node..."
    openssl req -x509 \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout "$CERTS_DIR/node$node.key" \
        -out    "$CERTS_DIR/node$node.crt" \
        -days   3650 -nodes \
        -subj   "/CN=uvpn-$node" \
        2>/dev/null
    chmod 600 "$CERTS_DIR/node$node.key"

    openssl x509 -in "$CERTS_DIR/node$node.crt" -fingerprint -sha256 -noout \
        | sed 's/.*Fingerprint=/SHA256:/' \
        > "$CERTS_DIR/node$node.fp"
done

echo "[gen-certs] Generating tls-crypt static key..."
# Standard OpenVPN 2048-bit static key: 256 bytes = 512 hex chars,
# folded to 32 chars/line = 16 lines (what `openvpn --genkey` emits;
# stock OpenVPN rejects key files with a different size)
openssl rand -hex 256 \
    | fold -w 32 \
    | awk 'BEGIN { print "-----BEGIN OpenVPN Static key V1-----" }
                 { print }
           END   { print "-----END OpenVPN Static key V1-----"   }' \
    > "$CERTS_DIR/tc.key"
chmod 600 "$CERTS_DIR/tc.key"

echo
echo "[gen-certs] Done.  Credentials written to $CERTS_DIR/"
for node in A B C R; do
    echo "  Node $node fingerprint: $(cat "$CERTS_DIR/node$node.fp")"
done
