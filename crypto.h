/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — key derivation (OpenVPN PRF and key material expansion)
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UOVPN_CRYPTO_H
#define UOVPN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/*
 * Key sizes for AES-256-GCM + 8-byte nonce tail (DCO requirement)
 */
#define CIPHER_KEY_LEN  32
#define NONCE_TAIL_LEN   8

/*
 * Total key material needed per direction: cipher_key + nonce_tail.
 * Two directions × (32 + 8) = 80 bytes minimum.  We request 192 bytes
 * (generous) to avoid tight limits in the PRF.
 */
#define KEY_MATERIAL_LEN 192

/*
 * openvpn_prf - OpenVPN's TLS-1.0 PRF (P_hash using HMAC-SHA256).
 *
 * Equivalent to:
 *   P_SHA256(secret, label ‖ seed1 ‖ seed2)
 *
 * @secret / @secret_len: HMAC secret
 * @label:                NUL-terminated label string
 * @seed1 / @seed1_len:   first seed component
 * @seed2 / @seed2_len:   second seed component (may be NULL / 0)
 * @out / @out_len:       output buffer
 *
 * Returns 0 on success, -1 on error.
 */
int openvpn_prf(const uint8_t *secret, size_t secret_len,
                const char *label,
                const uint8_t *seed1, size_t seed1_len,
                const uint8_t *seed2, size_t seed2_len,
                uint8_t *out, size_t out_len);

/*
 * key_expand - derive bidirectional data-channel key material.
 *
 * Implements the two-stage OpenVPN key expansion:
 *   master  = PRF(pre_master, "OpenVPN master secret",   cr1 ‖ sr1)
 *   key_mat = PRF(master,     "OpenVPN key expansion",
 *                             cr2 ‖ sr2 ‖ client_sid ‖ server_sid)
 *
 * @pre_master:  48-byte pre-master secret (from client)
 * @client_r1:   32-byte client random-1
 * @server_r1:   32-byte server random-1
 * @client_r2:   32-byte client random-2
 * @server_r2:   32-byte server random-2
 * @client_sid:  8-byte client session ID
 * @server_sid:  8-byte server session ID
 * @key_mat:     output buffer of at least KEY_MATERIAL_LEN bytes
 *
 * Returns 0 on success, -1 on error.
 */
int key_expand(const uint8_t *pre_master,
               const uint8_t *client_r1, const uint8_t *server_r1,
               const uint8_t *client_r2, const uint8_t *server_r2,
               const uint8_t *client_sid, const uint8_t *server_sid,
               uint8_t *key_mat);

/*
 * key_material_split - extract per-direction keys from the raw key material.
 *
 * The key material layout (OpenVPN convention):
 *   keys[0] = client→server direction
 *   keys[1] = server→client direction
 *   each: cipher_key[CIPHER_KEY_LEN] ‖ nonce_tail[NONCE_TAIL_LEN]
 *
 * @key_mat:       KEY_MATERIAL_LEN bytes from key_expand()
 * @is_server:     true if we are the server side
 * @enc_key:       output: CIPHER_KEY_LEN bytes — our encryption key
 * @enc_nonce:     output: NONCE_TAIL_LEN  bytes — our encryption nonce tail
 * @dec_key:       output: CIPHER_KEY_LEN bytes — our decryption key
 * @dec_nonce:     output: NONCE_TAIL_LEN  bytes — our decryption nonce tail
 */
void key_material_split(const uint8_t *key_mat, int is_server,
                         uint8_t *enc_key,   uint8_t *enc_nonce,
                         uint8_t *dec_key,   uint8_t *dec_nonce);

#endif /* UOVPN_CRYPTO_H */
