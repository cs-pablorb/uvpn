#!/bin/bash
# gen-certs.sh — generate test credentials for the uovpn mesh test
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
        -subj   "/CN=uovpn-$node" \
        2>/dev/null
    chmod 600 "$CERTS_DIR/node$node.key"

    openssl x509 -in "$CERTS_DIR/node$node.crt" -fingerprint -sha256 -noout \
        | sed 's/.*Fingerprint=/SHA256:/' \
        > "$CERTS_DIR/node$node.fp"
done

echo "[gen-certs] Generating tls-crypt static key..."
# 512 bytes = 1024 hex chars; fold to 64 chars/line = 16 lines (OpenVPN format)
openssl rand -hex 512 \
    | fold -w 64 \
    | head -16 \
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
