// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — key derivation (OpenVPN PRF and key material expansion)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "crypto.h"
#include "proto.h" /* SESSION_ID_SIZE */

/* ------------------------------------------------------------------ */
/* TLS 1.0 PRF (P_MD5 ⊕ P_SHA1)                                        */
/* ------------------------------------------------------------------ */

/*
 * The TLS 1.0 PRF (RFC 2246 §5), implemented directly with HMAC so it
 * works the same on any OpenSSL-compatible crypto library (OpenSSL and
 * wolfSSL alike) — no provider-fetched KDF/MAC objects.  The output is
 * wire-identical to stock OpenVPN's ssl_tls1_PRF().
 *
 * The largest output we ever request is KEY_MATERIAL_LEN.
 */
#define PRF_MAX_OUT KEY_MATERIAL_LEN
#define PRF_MAX_SEED 512

/*
 * P_hash(secret, seed) = HMAC(secret, A(1)‖seed) ‖ HMAC(secret, A(2)‖seed) …
 * with A(0) = seed and A(i) = HMAC(secret, A(i-1)).
 */
static int p_hash(const EVP_MD *md, const uint8_t *secret, int slen,
		  const uint8_t *seed, size_t seedlen, uint8_t *out,
		  size_t outlen)
{
	uint8_t cat[EVP_MAX_MD_SIZE + PRF_MAX_SEED];
	uint8_t a[EVP_MAX_MD_SIZE];
	uint8_t blk[EVP_MAX_MD_SIZE];
	unsigned int alen = 0, blen = 0;

	if (seedlen > PRF_MAX_SEED)
		return -1;
	/* A(1) = HMAC(secret, seed) */
	if (!HMAC(md, secret, slen, seed, seedlen, a, &alen))
		return -1;

	for (size_t done = 0; done < outlen;) {
		/* block = HMAC(secret, A(i) ‖ seed) */
		memcpy(cat, a, alen);
		memcpy(cat + alen, seed, seedlen);
		if (!HMAC(md, secret, slen, cat, alen + seedlen, blk, &blen))
			return -1;

		size_t n = outlen - done < blen ? outlen - done : blen;

		memcpy(out + done, blk, n);
		done += n;

		/* A(i+1) = HMAC(secret, A(i)); use scratch to avoid aliasing */
		uint8_t anext[EVP_MAX_MD_SIZE];
		unsigned int anextlen = 0;

		if (!HMAC(md, secret, slen, a, alen, anext, &anextlen))
			return -1;
		memcpy(a, anext, anextlen);
		alen = anextlen;
	}
	return 0;
}

static int tls1_prf(const uint8_t *secret, size_t slen, const uint8_t *seed,
		    size_t seedlen, uint8_t *out, size_t outlen)
{
	/* Split the secret in half: S1 feeds P_MD5, S2 feeds P_SHA1 (the
	 * halves overlap by one byte when slen is odd; here it is always
	 * even).
	 */
	size_t half = (slen + 1) / 2;
	const uint8_t *s1 = secret;
	const uint8_t *s2 = secret + slen - half;
	uint8_t md5[PRF_MAX_OUT];
	uint8_t sha1[PRF_MAX_OUT];

	if (outlen > PRF_MAX_OUT)
		return -1;
	if (p_hash(EVP_md5(), s1, (int)half, seed, seedlen, md5, outlen) < 0)
		return -1;
	if (p_hash(EVP_sha1(), s2, (int)half, seed, seedlen, sha1, outlen) < 0)
		return -1;
	for (size_t i = 0; i < outlen; i++)
		out[i] = md5[i] ^ sha1[i];
	return 0;
}

int openvpn_prf(const uint8_t *secret, size_t secret_len, const char *label,
		const uint8_t *seed1, size_t seed1_len, const uint8_t *seed2,
		size_t seed2_len, uint8_t *out, size_t out_len)
{
	/* Concatenate label ‖ seed1 ‖ seed2 into a single seed buffer */
	size_t llen = strlen(label);
	size_t total = llen + seed1_len + seed2_len;
	uint8_t seed[512];

	if (total > sizeof(seed))
		return -1;

	size_t pos = 0;

	memcpy(seed + pos, label, llen);
	pos += llen;
	memcpy(seed + pos, seed1, seed1_len);
	pos += seed1_len;
	if (seed2 && seed2_len)
		memcpy(seed + pos, seed2, seed2_len);

	return tls1_prf(secret, secret_len, seed, total, out, out_len);
}

/* ------------------------------------------------------------------ */
/* Two-stage key expansion                                              */
/* ------------------------------------------------------------------ */

int key_expand(const uint8_t *pre_master, const uint8_t *client_r1,
	       const uint8_t *server_r1, const uint8_t *client_r2,
	       const uint8_t *server_r2, const uint8_t *client_sid,
	       const uint8_t *server_sid, uint8_t *key_mat)
{
	/* Stage 1: master = PRF(pre_master, "OpenVPN master secret", cr1 ‖ sr1) */
	uint8_t seed1[64];

	memcpy(seed1, client_r1, 32);
	memcpy(seed1 + 32, server_r1, 32);

	uint8_t master[48];

	if (openvpn_prf(pre_master, 48, "OpenVPN master secret", seed1, 64,
			NULL, 0, master, 48) < 0)
		return -1;

	/* Stage 2: key_mat = PRF(master, "OpenVPN key expansion",
	 *                        cr2 ‖ sr2 ‖ client_sid ‖ server_sid)
	 */
	uint8_t seed2[64 + 2 * SESSION_ID_SIZE];
	size_t pos = 0;

	memcpy(seed2 + pos, client_r2, 32);
	pos += 32;
	memcpy(seed2 + pos, server_r2, 32);
	pos += 32;
	memcpy(seed2 + pos, client_sid, SESSION_ID_SIZE);
	pos += SESSION_ID_SIZE;
	memcpy(seed2 + pos, server_sid, SESSION_ID_SIZE);
	pos += SESSION_ID_SIZE;

	return openvpn_prf(master, 48, "OpenVPN key expansion", seed2, pos,
			   NULL, 0, key_mat, KEY_MATERIAL_LEN);
}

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
