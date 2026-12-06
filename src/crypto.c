// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — data-channel key layout
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include "crypto.h"

/* ------------------------------------------------------------------ */
/* Directional key split                                               */
/* ------------------------------------------------------------------ */

/*
 * key_mat is OpenVPN's struct key2: keys[0] (client→server) and keys[1]
 * (server→client), each a 64-byte cipher key block followed by a
 * 64-byte HMAC key block.  For AEAD ciphers the cipher key is the first
 * CIPHER_KEY_LEN bytes of the cipher block and the implicit-IV nonce
 * tail is the first NONCE_TAIL_LEN bytes of the HMAC block — identical
 * to stock OpenVPN's key_ctx_update_implicit_iv().
 */
void key_material_split(const uint8_t *key_mat, int is_server, uint8_t *enc_key,
			uint8_t *enc_nonce, uint8_t *dec_key,
			uint8_t *dec_nonce)
{
	const uint8_t *c2s_key = key_mat; /* keys[0].cipher */
	const uint8_t *c2s_nonce = key_mat + 64; /* keys[0].hmac   */
	const uint8_t *s2c_key = key_mat + 128; /* keys[1].cipher */
	const uint8_t *s2c_nonce = key_mat + 192; /* keys[1].hmac   */

	if (!is_server) {
		/* client: encrypt = c2s, decrypt = s2c */
		memcpy(enc_key, c2s_key, CIPHER_KEY_LEN);
		memcpy(enc_nonce, c2s_nonce, NONCE_TAIL_LEN);
		memcpy(dec_key, s2c_key, CIPHER_KEY_LEN);
		memcpy(dec_nonce, s2c_nonce, NONCE_TAIL_LEN);
	} else {
		/* server: encrypt = s2c, decrypt = c2s */
		memcpy(enc_key, s2c_key, CIPHER_KEY_LEN);
		memcpy(enc_nonce, s2c_nonce, NONCE_TAIL_LEN);
		memcpy(dec_key, c2s_key, CIPHER_KEY_LEN);
		memcpy(dec_nonce, c2s_nonce, NONCE_TAIL_LEN);
	}
}
