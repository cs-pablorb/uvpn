/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — key derivation (OpenVPN PRF and key material expansion)
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "crypto.h"
#include "proto.h"  /* SESSION_ID_SIZE */

/* ------------------------------------------------------------------ */
/* TLS 1.0 PRF (P_MD5 ⊕ P_SHA1) via the OpenSSL TLS1-PRF KDF           */
/* ------------------------------------------------------------------ */

/*
 * The classic TLS 1.0 PRF: the secret is split in half, P_MD5 runs over
 * the first half, P_SHA1 over the second, and the outputs are XORed.
 * OpenSSL implements this in the TLS1-PRF KDF when the digest is the
 * special "MD5-SHA1" combo — the same call stock OpenVPN makes in
 * ssl_tls1_PRF(), so the derived key material is wire-identical.
 */
static int tls1_prf(const uint8_t *secret, size_t slen,
                    const uint8_t *seed,   size_t seedlen,
                    uint8_t *out, size_t outlen)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "TLS1-PRF", NULL);
    if (!kdf)
        return -1;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx)
        return -1;

    char digest[] = "MD5-SHA1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_octet_string("secret",
                                          (void *)(uintptr_t)secret, slen),
        OSSL_PARAM_construct_octet_string("seed",
                                          (void *)(uintptr_t)seed, seedlen),
        OSSL_PARAM_construct_end()
    };

    int ok = EVP_KDF_derive(ctx, out, outlen, params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok ? 0 : -1;
}

int openvpn_prf(const uint8_t *secret, size_t secret_len,
                const char *label,
                const uint8_t *seed1, size_t seed1_len,
                const uint8_t *seed2, size_t seed2_len,
                uint8_t *out, size_t out_len)
{
    /* Concatenate label ‖ seed1 ‖ seed2 into a single seed buffer */
    size_t llen = strlen(label);
    size_t total = llen + seed1_len + seed2_len;
    uint8_t seed[512];
    if (total > sizeof(seed))
        return -1;

    size_t pos = 0;
    memcpy(seed + pos, label, llen);       pos += llen;
    memcpy(seed + pos, seed1, seed1_len);  pos += seed1_len;
    if (seed2 && seed2_len)
        memcpy(seed + pos, seed2, seed2_len);

    return tls1_prf(secret, secret_len, seed, total, out, out_len);
}

/* ------------------------------------------------------------------ */
/* Two-stage key expansion                                              */
/* ------------------------------------------------------------------ */

int key_expand(const uint8_t *pre_master,
               const uint8_t *client_r1, const uint8_t *server_r1,
               const uint8_t *client_r2, const uint8_t *server_r2,
               const uint8_t *client_sid, const uint8_t *server_sid,
               uint8_t *key_mat)
{
    /* Stage 1: master = PRF(pre_master, "OpenVPN master secret", cr1 ‖ sr1) */
    uint8_t seed1[64];
    memcpy(seed1,      client_r1, 32);
    memcpy(seed1 + 32, server_r1, 32);

    uint8_t master[48];
    if (openvpn_prf(pre_master, 48,
                    "OpenVPN master secret",
                    seed1, 64, NULL, 0,
                    master, 48) < 0)
        return -1;

    /* Stage 2: key_mat = PRF(master, "OpenVPN key expansion",
     *                        cr2 ‖ sr2 ‖ client_sid ‖ server_sid) */
    uint8_t seed2[64 + 2 * SESSION_ID_SIZE];
    size_t pos = 0;
    memcpy(seed2 + pos, client_r2,  32);           pos += 32;
    memcpy(seed2 + pos, server_r2,  32);           pos += 32;
    memcpy(seed2 + pos, client_sid, SESSION_ID_SIZE); pos += SESSION_ID_SIZE;
    memcpy(seed2 + pos, server_sid, SESSION_ID_SIZE); pos += SESSION_ID_SIZE;

    return openvpn_prf(master, 48,
                       "OpenVPN key expansion",
                       seed2, pos, NULL, 0,
                       key_mat, KEY_MATERIAL_LEN);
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
void key_material_split(const uint8_t *key_mat, int is_server,
                         uint8_t *enc_key,   uint8_t *enc_nonce,
                         uint8_t *dec_key,   uint8_t *dec_nonce)
{
    const uint8_t *c2s_key   = key_mat;        /* keys[0].cipher */
    const uint8_t *c2s_nonce = key_mat + 64;   /* keys[0].hmac   */
    const uint8_t *s2c_key   = key_mat + 128;  /* keys[1].cipher */
    const uint8_t *s2c_nonce = key_mat + 192;  /* keys[1].hmac   */

    if (!is_server) {
        /* client: encrypt = c2s, decrypt = s2c */
        memcpy(enc_key,   c2s_key,   CIPHER_KEY_LEN);
        memcpy(enc_nonce, c2s_nonce, NONCE_TAIL_LEN);
        memcpy(dec_key,   s2c_key,   CIPHER_KEY_LEN);
        memcpy(dec_nonce, s2c_nonce, NONCE_TAIL_LEN);
    } else {
        /* server: encrypt = s2c, decrypt = c2s */
        memcpy(enc_key,   s2c_key,   CIPHER_KEY_LEN);
        memcpy(enc_nonce, s2c_nonce, NONCE_TAIL_LEN);
        memcpy(dec_key,   c2s_key,   CIPHER_KEY_LEN);
        memcpy(dec_nonce, c2s_nonce, NONCE_TAIL_LEN);
    }
}
