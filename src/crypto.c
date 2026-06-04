/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — key derivation (OpenVPN PRF and key material expansion)
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include <openssl/evp.h>
#include <openssl/params.h>

#include "crypto.h"
#include "proto.h"  /* SESSION_ID_SIZE */

/* ------------------------------------------------------------------ */
/* HMAC-SHA256 helper (OpenSSL 3 EVP_MAC API)                           */
/* ------------------------------------------------------------------ */

static int hmac_sha256_2(const uint8_t *key, size_t klen,
                          const uint8_t *d1, size_t l1,
                          const uint8_t *d2, size_t l2,
                          uint8_t out[32])
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) return -1;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx) return -1;

    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_end()
    };

    int ok = EVP_MAC_init(ctx, key, klen, params) == 1;
    if (ok && d1) ok = EVP_MAC_update(ctx, d1, l1) == 1;
    if (ok && d2) ok = EVP_MAC_update(ctx, d2, l2) == 1;
    size_t outlen = 32;
    if (ok) ok = EVP_MAC_final(ctx, out, &outlen, 32) == 1;
    EVP_MAC_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* TLS-1.0 P_hash (HMAC-SHA256 variant)                                */
/* ------------------------------------------------------------------ */

/*
 * P_SHA256(secret, seed, out, out_len)
 *
 * A(0) = seed
 * A(i) = HMAC(secret, A(i-1))
 * P_SHA256 = HMAC(secret, A(1) ‖ seed) ‖ HMAC(secret, A(2) ‖ seed) ‖ ...
 */
static int p_hash(const uint8_t *secret, size_t slen,
                  const uint8_t *seed,   size_t seedlen,
                  uint8_t *out, size_t outlen)
{
    uint8_t a[32]; /* A(i), SHA256 output */

    /* A(1) = HMAC(secret, seed) */
    if (hmac_sha256_2(secret, slen, seed, seedlen, NULL, 0, a) < 0)
        return -1;

    while (outlen > 0) {
        /* HMAC(secret, A(i) ‖ seed) */
        uint8_t chunk[32];
        if (hmac_sha256_2(secret, slen, a, 32, seed, seedlen, chunk) < 0)
            return -1;

        size_t copy = outlen < 32 ? outlen : 32;
        memcpy(out, chunk, copy);
        out    += copy;
        outlen -= copy;

        /* A(i+1) = HMAC(secret, A(i)) */
        if (outlen > 0) {
            if (hmac_sha256_2(secret, slen, a, 32, NULL, 0, a) < 0)
                return -1;
        }
    }
    return 0;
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

    return p_hash(secret, secret_len, seed, total, out, out_len);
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
 * key_mat layout (each "slot" = CIPHER_KEY_LEN + NONCE_TAIL_LEN = 40 bytes):
 *   slot 0: client→server cipher_key ‖ nonce_tail
 *   slot 1: server→client cipher_key ‖ nonce_tail
 *   (remaining bytes unused)
 */
void key_material_split(const uint8_t *key_mat, int is_server,
                         uint8_t *enc_key,   uint8_t *enc_nonce,
                         uint8_t *dec_key,   uint8_t *dec_nonce)
{
#define SLOT_SIZE (CIPHER_KEY_LEN + NONCE_TAIL_LEN)
    /* slot 0 = client→server, slot 1 = server→client */
    const uint8_t *c2s = key_mat;
    const uint8_t *s2c = key_mat + SLOT_SIZE;

    if (!is_server) {
        /* client: encrypt = c2s, decrypt = s2c */
        memcpy(enc_key,   c2s,                    CIPHER_KEY_LEN);
        memcpy(enc_nonce, c2s + CIPHER_KEY_LEN,   NONCE_TAIL_LEN);
        memcpy(dec_key,   s2c,                    CIPHER_KEY_LEN);
        memcpy(dec_nonce, s2c + CIPHER_KEY_LEN,   NONCE_TAIL_LEN);
    } else {
        /* server: encrypt = s2c, decrypt = c2s */
        memcpy(enc_key,   s2c,                    CIPHER_KEY_LEN);
        memcpy(enc_nonce, s2c + CIPHER_KEY_LEN,   NONCE_TAIL_LEN);
        memcpy(dec_key,   c2s,                    CIPHER_KEY_LEN);
        memcpy(dec_nonce, c2s + CIPHER_KEY_LEN,   NONCE_TAIL_LEN);
    }
#undef SLOT_SIZE
}
