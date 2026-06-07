/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — tls-crypt control-channel packet wrapping
 *
 * Wire format (tls-crypt):
 *   [opcode/key_id (1)] [session_id (8)] [packet_id (8)] [auth_tag (32)]
 *   [AES-256-CTR ciphertext of original payload]
 *
 * SIV construction:
 *   auth_tag = HMAC-SHA256(Ka, header(9) ‖ packet_id(8) ‖ plaintext_payload)
 *   IV       = auth_tag[0:16]
 *   ciph     = AES-256-CTR(Ke, IV, plaintext_payload)
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/params.h>

#include "proto.h"
#include "tls_wrap.h"

/* Packet-ID wire size: 4-byte id + 4-byte timestamp */
#define PID_SIZE  8
/* HMAC-SHA256 output size */
#define TAG_SIZE  32
/* Minimum tls-crypt packet: opcode(1) + sid(8) + pid(8) + tag(32) */
#define MIN_CRYPT_PKT (1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE)

/* ------------------------------------------------------------------ */
/* Key file parser                                                      */
/* ------------------------------------------------------------------ */

/*
 * The static key file is a base64-ish PEM wrapper around 512 hex bytes.
 * Each hex line is exactly 64 characters (32 bytes).
 * Total: 16 lines × 32 bytes = 512 bytes.
 *
 * Layout (per OpenVPN static key convention):
 *   [  0.. 63]: not used for tls-crypt (legacy HMAC section, dir 0 + 1)
 *   [ 64..127]: not used
 *   Actual tls-crypt key extraction (from tls_crypt.h comments):
 *
 * OpenVPN splits the 512 bytes into 4 × 128-byte sections:
 *   section 0 [  0..127]: ka for key_direction 0
 *   section 1 [128..255]: ke for key_direction 0
 *   section 2 [256..383]: ka for key_direction 1
 *   section 3 [384..511]: ke for key_direction 1
 *
 * We only use the first 32 bytes of each 128-byte section.
 */
/* Parse static key material from memory.  Returns 0 on success. */
static int key_data_parse(const char *data, uint8_t raw[512])
{
    int raw_len = 0;
    bool in_block = false;
    const char *p = data;

    while (*p) {
        /* Carve out one line (bounded copy; input is read-only) */
        char line[256];
        size_t l = strcspn(p, "\n");
        size_t cp = l < sizeof(line) - 1 ? l : sizeof(line) - 1;
        memcpy(line, p, cp);
        line[cp] = '\0';
        p += l;
        if (*p == '\n')
            p++;

        if (strstr(line, "-----BEGIN OpenVPN Static key")) {
            in_block = true;
            continue;
        }
        if (strstr(line, "-----END OpenVPN Static key"))
            break;
        if (!in_block)
            continue;

        size_t llen = strlen(line);
        for (size_t i = 0; i + 1 < llen && raw_len < 512; i += 2) {
            unsigned int byte;
            if (sscanf(line + i, "%02x", &byte) != 1) {
                fprintf(stderr, "tls_wrap: invalid hex in key material\n");
                return -1;
            }
            raw[raw_len++] = (uint8_t)byte;
        }
    }

    if (raw_len < 256) {
        fprintf(stderr, "tls_wrap: key material too short (%d bytes)\n",
                raw_len);
        return -1;
    }
    return 0;
}

/* Parse the static key file into its raw bytes.  Returns 0 on success. */
static int key_file_parse(const char *path, uint8_t raw[512])
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        return -1;
    }

    /* The key file is ~1.3 KB; 8 KB leaves ample headroom */
    char data[8192];
    size_t n = fread(data, 1, sizeof(data) - 1, fp);
    fclose(fp);
    data[n] = '\0';

    return key_data_parse(data, raw);
}

/*
 * key2[0]: cipher = raw[0..63],   hmac = raw[64..127]
 * key2[1]: cipher = raw[128..191], hmac = raw[192..255]
 *
 * Direction mapping per stock OpenVPN tls_crypt_init_key():
 *   tls-server: KEY_DIRECTION_NORMAL  — enc=key2[0], dec=key2[1]
 *   tls-client: KEY_DIRECTION_INVERSE — enc=key2[1], dec=key2[0]
 */
static void key_split(const uint8_t raw[512], bool is_server,
                       struct tls_wrap_key *key)
{
    const uint8_t *k0_cipher = raw;
    const uint8_t *k0_hmac   = raw + 64;
    const uint8_t *k1_cipher = raw + 128;
    const uint8_t *k1_hmac   = raw + 192;

    if (is_server) {
        memcpy(key->ke_enc, k0_cipher, 32);
        memcpy(key->ka_enc, k0_hmac,   32);
        memcpy(key->ke_dec, k1_cipher, 32);
        memcpy(key->ka_dec, k1_hmac,   32);
    } else {
        memcpy(key->ke_enc, k1_cipher, 32);
        memcpy(key->ka_enc, k1_hmac,   32);
        memcpy(key->ke_dec, k0_cipher, 32);
        memcpy(key->ka_dec, k0_hmac,   32);
    }
}

int tls_wrap_key_load(const char *path, bool is_server,
                       struct tls_wrap_key *key)
{
    uint8_t raw[512];

    if (key_file_parse(path, raw) < 0)
        return -1;
    key_split(raw, is_server, key);
    return 0;
}

int tls_wrap_key_load_both(const char *path,
                            struct tls_wrap_key *initiator_key,
                            struct tls_wrap_key *responder_key)
{
    uint8_t raw[512];

    if (key_file_parse(path, raw) < 0)
        return -1;
    key_split(raw, false, initiator_key);
    key_split(raw, true,  responder_key);
    return 0;
}

int tls_wrap_key_load_both_mem(const char *data,
                                struct tls_wrap_key *initiator_key,
                                struct tls_wrap_key *responder_key)
{
    uint8_t raw[512];

    if (key_data_parse(data, raw) < 0)
        return -1;
    key_split(raw, false, initiator_key);
    key_split(raw, true,  responder_key);
    return 0;
}

/* ------------------------------------------------------------------ */
/* AES-256-CTR helper                                                   */
/* ------------------------------------------------------------------ */

static int aes256ctr(const uint8_t *key, const uint8_t *iv,
                     const uint8_t *in, size_t len, uint8_t *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;

    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv);
    if (ok) {
        int outl = 0;
        ok = EVP_EncryptUpdate(ctx, out, &outl, in, (int)len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* HMAC-SHA256 helper (OpenSSL 3 EVP_MAC API)                           */
/* ------------------------------------------------------------------ */

static int hmac_sha256(const uint8_t *key, size_t klen,
                        const uint8_t *data1, size_t dlen1,
                        const uint8_t *data2, size_t dlen2,
                        const uint8_t *data3, size_t dlen3,
                        uint8_t *out)
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac)
        return -1;

    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx)
        return -1;

    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_end()
    };

    int ok = EVP_MAC_init(ctx, key, klen, params) == 1;
    if (ok && data1) ok = EVP_MAC_update(ctx, data1, dlen1) == 1;
    if (ok && data2) ok = EVP_MAC_update(ctx, data2, dlen2) == 1;
    if (ok && data3) ok = EVP_MAC_update(ctx, data3, dlen3) == 1;
    size_t outlen = 32;
    if (ok) ok = EVP_MAC_final(ctx, out, &outlen, 32) == 1;
    EVP_MAC_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Wrap / unwrap                                                        */
/* ------------------------------------------------------------------ */

int tls_crypt_wrap(struct tls_wrap_key *key, uint64_t *pid,
                   const uint8_t *plain, size_t plain_len,
                   uint8_t *out, size_t out_max)
{
    /*
     * plain layout: [opcode/key_id(1)][session_id(8)][payload...]
     * out layout:   [opcode/key_id(1)][session_id(8)][pid(8)][tag(32)][ciph]
     */
    if (plain_len < 1 + SESSION_ID_SIZE)
        return -1;

    size_t payload_len = plain_len - 1 - SESSION_ID_SIZE;
    size_t out_need = 1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE + payload_len;
    if (out_need > out_max)
        return -1;

    /* Header: opcode/key_id + session_id */
    const uint8_t *header = plain;
    const uint8_t *payload = plain + 1 + SESSION_ID_SIZE;

    /* Build packet ID: 4-byte counter + 4-byte timestamp (network order) */
    uint8_t pid_buf[PID_SIZE];
    (*pid)++;
    uint32_t id_net = htonl((uint32_t)(*pid & 0xFFFFFFFF));
    uint32_t ts_net = htonl((uint32_t)time(NULL));
    memcpy(pid_buf,     &id_net, 4);
    memcpy(pid_buf + 4, &ts_net, 4);

    /* auth_tag = HMAC-SHA256(Ka_enc, header(9) ‖ pid(8) ‖ payload) */
    uint8_t tag[TAG_SIZE];
    if (hmac_sha256(key->ka_enc, 32,
                    header,   1 + SESSION_ID_SIZE,
                    pid_buf,  PID_SIZE,
                    payload,  payload_len,
                    tag) < 0)
        return -1;

    /* IV = tag[0:16]; ciph = AES-256-CTR(Ke_enc, IV, payload) */
    uint8_t *ciph = out + 1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE;
    if (aes256ctr(key->ke_enc, tag, payload, payload_len, ciph) < 0)
        return -1;

    /* Assemble output */
    size_t pos = 0;
    memcpy(out + pos, header, 1 + SESSION_ID_SIZE); pos += 1 + SESSION_ID_SIZE;
    memcpy(out + pos, pid_buf, PID_SIZE);            pos += PID_SIZE;
    memcpy(out + pos, tag, TAG_SIZE);                pos += TAG_SIZE;
    /* ciph is already at out + pos */

    return (int)(out_need);
}

int tls_crypt_unwrap(struct tls_wrap_key *key,
                     const uint8_t *pkt, size_t pkt_len,
                     uint8_t *plain_out, size_t *plain_len)
{
    if (pkt_len < MIN_CRYPT_PKT)
        return -1;

    const uint8_t *header  = pkt;                        /* opcode+sid: 9 bytes */
    const uint8_t *pid_buf = pkt + 1 + SESSION_ID_SIZE;  /* 8 bytes */
    const uint8_t *tag_in  = pid_buf + PID_SIZE;          /* 32 bytes */
    const uint8_t *ciph    = tag_in  + TAG_SIZE;
    size_t ciph_len = pkt_len - MIN_CRYPT_PKT;

    /*
     * SIV: HMAC covers the plaintext, not the ciphertext.
     * Decrypt first using the received tag as the AES-CTR IV, then
     * recompute the HMAC over the decrypted plaintext and compare.
     */
    uint8_t *plain_payload = plain_out;
    if (aes256ctr(key->ke_dec, tag_in, ciph, ciph_len, plain_payload) < 0)
        return -1;

    /* Recompute HMAC over plaintext and compare with tag_in */
    uint8_t tag_check[TAG_SIZE];
    if (hmac_sha256(key->ka_dec, 32,
                    header,        1 + SESSION_ID_SIZE,
                    pid_buf,       PID_SIZE,
                    plain_payload, ciph_len,
                    tag_check) < 0)
        return -1;

    if (CRYPTO_memcmp(tag_check, tag_in, TAG_SIZE) != 0)
        return -1; /* authentication failure */

    *plain_len = ciph_len;
    return 0;
}
