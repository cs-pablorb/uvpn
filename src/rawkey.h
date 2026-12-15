/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — raw ML-DSA-65 key authentication (WireGuard-style)
 *
 * Instead of X.509 certificate files, a node may authenticate with a raw
 * ML-DSA-65 key given in the config (privkey), and trust peers by the
 * hash of their public key (<peer> blocks).  The OpenVPN-compatible
 * control channel is still TLS, so each node wraps its key pair in an
 * in-memory self-signed certificate; trust is decided by pinning the
 * peer's presented public key rather than validating a chain.  See
 * session.c.
 *
 * A private key is the 32-byte FIPS 204 key-generation seed; a public
 * key is referred to by the SHA-256 of its DER SubjectPublicKeyInfo.
 * Both are written as 44 base64 characters.  A value "<alg>:<base64>" is
 * reserved for naming another algorithm later.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_RAWKEY_H
#define UVPN_RAWKEY_H

#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#define RAWKEY_LEN 32
#define RAWKEY_B64_LEN 44

/* Decode the raw-key value @b64 (a privkey seed or a pubkey hash) into
 * @out.  Only the canonical 44-character form is accepted; a refusal is
 * logged against @where (e.g. "privkey").  Returns 0 or -1. */
int rawkey_decode(const char *b64, uint8_t out[RAWKEY_LEN], const char *where);

/* Encode @in as its 44-character value into @out (NUL-terminated) */
void rawkey_encode(const uint8_t in[RAWKEY_LEN], char out[RAWKEY_B64_LEN + 1]);

/* If @b64 is base64 of RAWKEY_LEN bytes in any spelling, write the one
 * spelling those bytes encode to into @out.  Returns 0, or -1 (silently)
 * if it is not. */
int rawkey_canonical(const char *b64, char out[RAWKEY_B64_LEN + 1]);

/* Rebuild the ML-DSA-65 key pair from @seed.  Returns a key the caller
 * owns, or NULL on error (logged). */
EVP_PKEY *rawkey_from_seed(const uint8_t seed[RAWKEY_LEN]);

/* The key pair of the privkey value @b64: decoded and rebuilt.  Returns
 * a key the caller owns, or NULL on error (logged). */
EVP_PKEY *rawkey_privkey_load(const char *b64);

/* The value peers pin for @pkey: SHA-256 of its DER SubjectPublicKeyInfo.
 * Returns 0 or -1. */
int rawkey_pub_hash(EVP_PKEY *pkey, uint8_t out[RAWKEY_LEN]);

/* Build an in-memory self-signed X.509 carrying @pkey, with subject and
 * issuer CN = @cn.  Returns an owned X509 (X509_free), or NULL on error. */
X509 *rawkey_self_signed_cert(EVP_PKEY *pkey, const char *cn);

/* Is @cert's public key the one pinned by @peer_pubkey_b64?  Returns 1 on
 * match, 0 on mismatch, -1 if @peer_pubkey_b64 is not a valid value. */
int rawkey_cert_pubkey_matches(X509 *cert, const char *peer_pubkey_b64);

/* One-shot --genkey: generate a key and print it to stdout as
 * ready-to-paste config directives ("privkey ..." / "pubkey ...").
 * Returns 0 on success, 1 on error. */
int rawkey_genkey_main(void);

/* One-shot --pubkey: read a privkey from stdin (alone or as a "privkey
 * <value>" line) and print the pubkey value peers pin for it.
 * Returns 0 on success, 1 on error. */
int rawkey_pubkey_main(void);

#endif /* UVPN_RAWKEY_H */
