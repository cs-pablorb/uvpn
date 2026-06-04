#!/bin/bash
# gen-certs.sh — generate test credentials for uovpn
#
# Creates:
#   certs/server.{key,crt}   self-signed server certificate (EC P-256)
#   certs/client.{key,crt}   self-signed client certificate (EC P-256)
#   certs/tc.key             512-byte tls-crypt static key (OpenVPN format)
#   certs/server.fp          SHA-256 fingerprint of the server certificate
#   certs/client.fp          SHA-256 fingerprint of the client certificate

set -euo pipefail

CERTS_DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$CERTS_DIR"

echo "[gen-certs] Generating server certificate..."
openssl req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$CERTS_DIR/server.key" \
    -out    "$CERTS_DIR/server.crt" \
    -days   3650 -nodes \
    -subj   "/CN=uovpn-server" \
    2>/dev/null
chmod 600 "$CERTS_DIR/server.key"

echo "[gen-certs] Generating client certificate..."
openssl req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$CERTS_DIR/client.key" \
    -out    "$CERTS_DIR/client.crt" \
    -days   3650 -nodes \
    -subj   "/CN=uovpn-client" \
    2>/dev/null
chmod 600 "$CERTS_DIR/client.key"

echo "[gen-certs] Generating tls-crypt static key..."
# 512 bytes = 1024 hex chars; fold to 64 chars/line = 16 lines (OpenVPN format)
openssl rand -hex 512 \
    | fold -w 64 \
    | head -16 \
    | awk 'BEGIN { print "-----BEGIN OpenVPN Static key V1-----" }
                 { print }
           END   { print "-----END OpenVPN Static key V1-----"   }' \
    > "$CERTS_DIR/tc.key"

echo "[gen-certs] Extracting certificate fingerprints..."
openssl x509 -in "$CERTS_DIR/server.crt" -fingerprint -sha256 -noout \
    | sed 's/.*Fingerprint=/SHA256:/' \
    > "$CERTS_DIR/server.fp"

openssl x509 -in "$CERTS_DIR/client.crt" -fingerprint -sha256 -noout \
    | sed 's/.*Fingerprint=/SHA256:/' \
    > "$CERTS_DIR/client.fp"

echo
echo "[gen-certs] Done.  Credentials written to $CERTS_DIR/"
echo "  Server fingerprint: $(cat "$CERTS_DIR/server.fp")"
echo "  Client fingerprint: $(cat "$CERTS_DIR/client.fp")"
