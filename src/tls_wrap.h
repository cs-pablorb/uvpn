/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — tls-crypt control-channel packet wrapping
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_TLS_WRAP_H
#define UVPN_TLS_WRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * tls-crypt key material.
 *
 * The 512-byte static key file encodes two 128-byte key2 entries:
 *   key2[0]: bytes   0-63 = cipher key, bytes  64-127 = HMAC key
 *   key2[1]: bytes 128-191 = cipher key, bytes 192-255 = HMAC key
 *
 * Direction convention (matching OpenVPN):
 *   Client (direction=0): encrypts with key2[0], decrypts with key2[1]
 *   Server (direction=1): encrypts with key2[1], decrypts with key2[0]
 *
 * Separate enc/dec fields carry the two halves so wrap() and unwrap() can
 * use the correct key without needing to know the direction at call time.
 */
struct tls_wrap_key {
	uint8_t ka_enc[32]; /* HMAC key for outgoing (wrapping)   */
	uint8_t ke_enc[32]; /* cipher key for outgoing            */
	uint8_t ka_dec[32]; /* HMAC key for incoming (unwrapping) */
	uint8_t ke_dec[32]; /* cipher key for incoming            */
};

/*
 * tls_wrap_key_load - parse a tls-crypt key file and extract directional keys.
 *
 * @path:      path to the key file (PEM-like hex format, 512 bytes)
 * @is_server: true for the server side (direction=1), false for client (direction=0)
 * @key:       output
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load(const char *path, bool is_server,
		      struct tls_wrap_key *key);

/*
 * tls_wrap_key_load_both - load the static key in both directional variants.
 *
 * Fills @initiator_key with the direction-0 (initiator/client) view and
 * @responder_key with the direction-1 (responder/server) view, so a mesh
 * node can run sessions in either role from a single key file.
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load_both(const char *path, struct tls_wrap_key *initiator_key,
			   struct tls_wrap_key *responder_key);

/*
 * tls_wrap_key_load_both_mem - like tls_wrap_key_load_both, but parses
 * the key material from a NUL-terminated in-memory string (e.g. an
 * inline <tls-crypt> config block).
 */
int tls_wrap_key_load_both_mem(const char *data,
			       struct tls_wrap_key *initiator_key,
			       struct tls_wrap_key *responder_key);

/*
 * tls_wrap_key_load_both_auto - load from the "tls-crypt PARAM" argument.
 *
 * Tries to open PARAM as a key file; if that open fails, parses PARAM as a
 * base64-encoded key (either the static-key file text or the raw key bytes).
 * Fills both directional views like tls_wrap_key_load_both.
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load_both_auto(const char *param,
				struct tls_wrap_key *initiator_key,
				struct tls_wrap_key *responder_key);

/*
 * tls_wrap_genkey_main - one-shot --genkey-tls-crypt: generate a fresh
 * tls-crypt static key and print it to stdout in the shortest inline form:
 *
 *   tls-crypt <base64>
 *
 * (256 random bytes — the two 128-byte key2 entries tls-crypt actually
 * uses — base64-encoded, ready to paste into a config file).
 *
 * Returns 0 on success, non-zero on error.
 */
int tls_wrap_genkey_main(void);

/*
 * tls_crypt_wrap - encrypt and authenticate a control packet.
 *
 * Input layout expected in @plain / @plain_len:
 *   [opcode/key_id (1)] [session_id (8)] [payload ...]
 *
 * Output layout written to @out:
 *   [opcode/key_id (1)] [session_id (8)] [packet_id (8)]
 *   [auth_tag (32)] [encrypted payload]
 *
 * The packet-ID counter @pid is incremented on each call.
 *
 * Returns number of bytes written to @out, or -1 on error.
 */
int tls_crypt_wrap(struct tls_wrap_key *key, uint64_t *pid,
		   const uint8_t *plain, size_t plain_len, uint8_t *out,
		   size_t out_max);

/*
 * tls_crypt_unwrap - verify and decrypt an incoming tls-crypt packet.
 *
 * @pkt / @pkt_len: raw UDP payload
 * @plain_out:      output buffer (caller-allocated, must be >= pkt_len)
 * @plain_len:      number of bytes written (plaintext payload only, without
 *                  the opcode/session_id header)
 *
 * Returns 0 on success, -1 on authentication or decryption failure.
 */
int tls_crypt_unwrap(struct tls_wrap_key *key, const uint8_t *pkt,
		     size_t pkt_len, uint8_t *plain_out, size_t *plain_len);

#endif /* UVPN_TLS_WRAP_H */
