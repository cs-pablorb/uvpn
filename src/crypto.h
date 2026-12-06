/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — data-channel key layout
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_CRYPTO_H
#define UVPN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/*
 * Key sizes for AES-256-GCM + 8-byte nonce tail (DCO requirement)
 */
#define CIPHER_KEY_LEN 32
#define NONCE_TAIL_LEN 8

/*
 * Total key material: OpenVPN's "struct key2" — two keys (one per
 * direction), each a 64-byte cipher key block plus a 64-byte HMAC key
 * block.  AEAD ciphers use the first CIPHER_KEY_LEN bytes of the cipher
 * block and take the implicit-IV nonce tail from the first
 * NONCE_TAIL_LEN bytes of the HMAC block (wire-identical to OpenVPN).
 */
#define KEY_MATERIAL_LEN 256

/*
 * key_material_split - extract per-direction keys from the raw key material.
 *
 * The key material layout (OpenVPN struct key2):
 *   keys[0] = client→server direction: cipher key block [0..63],
 *             HMAC key block [64..127]
 *   keys[1] = server→client direction: cipher key block [128..191],
 *             HMAC key block [192..255]
 * The AEAD cipher key is the first CIPHER_KEY_LEN bytes of the cipher
 * block; the nonce tail (implicit IV) is the first NONCE_TAIL_LEN bytes
 * of the HMAC block.
 *
 * @key_mat:       KEY_MATERIAL_LEN bytes from the TLS keying-material exporter
 * @is_server:     true if we are the server side
 * @enc_key:       output: CIPHER_KEY_LEN bytes — our encryption key
 * @enc_nonce:     output: NONCE_TAIL_LEN  bytes — our encryption nonce tail
 * @dec_key:       output: CIPHER_KEY_LEN bytes — our decryption key
 * @dec_nonce:     output: NONCE_TAIL_LEN  bytes — our decryption nonce tail
 */
void key_material_split(const uint8_t *key_mat, int is_server, uint8_t *enc_key,
			uint8_t *enc_nonce, uint8_t *dec_key,
			uint8_t *dec_nonce);

#endif /* UVPN_CRYPTO_H */
