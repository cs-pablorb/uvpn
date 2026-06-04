/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — P2P connection state machine
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#ifdef UOVPN_TRACE
#include <stdarg.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "libdco.h"
#include "session.h"

/* Index used to attach the session pointer to the SSL_CTX */
static int g_ssl_ctx_idx = -1;

/* ------------------------------------------------------------------ */
/* Timestamped trace logging (ms since first call)                      */
/*                                                                      */
/* Compiled in only with -DUOVPN_TRACE (meson: -Dtrace=true); otherwise */
/* every trace() call is a no-op and generates no code.                 */
/* ------------------------------------------------------------------ */

#ifdef UOVPN_TRACE
static void trace(const char *fmt, ...)
{
    static struct timespec t0;
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (t0.tv_sec == 0 && t0.tv_nsec == 0)
        t0 = now;

    long ms = (now.tv_sec - t0.tv_sec) * 1000 +
              (now.tv_nsec - t0.tv_nsec) / 1000000;

    fprintf(stderr, "[%6ld.%03lds] ", ms / 1000, ms % 1000);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
#else
#define trace(...) do { } while (0)
#endif

/* ------------------------------------------------------------------ */
/* Helpers: send a control packet over UDP                              */
/* ------------------------------------------------------------------ */

/*
 * Build and send a tls-crypt-wrapped control packet.
 *
 * @sess:       session context
 * @opcode:     control opcode (e.g. P_CONTROL_V1)
 * @key_id:     key ID (0-7)
 * @payload:    TLS ciphertext or key-exchange bytes to send (may be NULL)
 * @payload_len: length of @payload
 * @packet_id:  reliability-layer packet ID to embed in the packet header
 */
static int send_control_pkt(struct session *sess, uint8_t opcode,
                              uint8_t key_id,
                              const uint8_t *payload, size_t payload_len,
                              uint32_t packet_id)
{
    /*
     * Control packet structure before tls-crypt wrapping:
     *   [opcode/key_id(1)] [session_id(8)] [ack_block] [packet_id(4)] [payload]
     *
     * After wrapping:
     *   [opcode/key_id(1)] [session_id(8)] [wrap_pid(8)] [tag(32)] [ciph]
     */
    uint8_t plain[MAX_PKT_SIZE];
    size_t pos = 0;

    /* Header */
    plain[pos++] = pkt_header_encode(opcode, key_id);
    memcpy(plain + pos, sess->session_id, SESSION_ID_SIZE);
    pos += SESSION_ID_SIZE;

    /* ACK block: piggyback any pending ACKs */
    size_t ack_bytes = reliable_write_ack_block(
        &sess->rel_recv,
        sess->peer_session_id_known ? sess->peer_session_id
                                    : (const uint8_t *)"\0\0\0\0\0\0\0\0",
        plain + pos, sizeof(plain) - pos);
    pos += ack_bytes;

    /* Reliability-layer packet ID (4 bytes, network order) */
    uint32_t pid_net = htonl(packet_id);
    memcpy(plain + pos, &pid_net, 4);
    pos += 4;

    /* Payload */
    if (payload && payload_len) {
        if (pos + payload_len > sizeof(plain))
            return -1;
        memcpy(plain + pos, payload, payload_len);
        pos += payload_len;
    }

    /* tls-crypt wrap */
    uint8_t out[MAX_PKT_SIZE + 64];
    int out_len = tls_crypt_wrap(&sess->cfg.wrap_key, &sess->wrap_pid,
                                  plain, pos, out, sizeof(out));
    if (out_len < 0) {
        fprintf(stderr, "session: tls_crypt_wrap failed\n");
        return -1;
    }

    /* Send over UDP */
    ssize_t n = sendto(sess->cfg.udp_fd, out, (size_t)out_len, 0,
                       (const struct sockaddr *)&sess->cfg.peer_addr,
                       sess->cfg.peer_addrlen);
    if (n < 0) {
        perror("session: sendto");
        return -1;
    }
    trace("TX op=%u pid=%u payload=%zu wire=%d",
          opcode, packet_id, payload_len, out_len);
    return 0;
}

/* Send an ACK-only packet (no reliability payload, no TLS data) */
static int send_ack_pkt(struct session *sess)
{
    if (!sess->peer_session_id_known)
        return 0; /* nothing to ACK yet */

    uint8_t plain[MAX_PKT_SIZE];
    size_t pos = 0;

    plain[pos++] = pkt_header_encode(P_ACK_V1, sess->key_id);
    memcpy(plain + pos, sess->session_id, SESSION_ID_SIZE);
    pos += SESSION_ID_SIZE;

    size_t ack_bytes = reliable_write_ack_block(
        &sess->rel_recv, sess->peer_session_id,
        plain + pos, sizeof(plain) - pos);
    if (ack_bytes == 0 || plain[pos] == 0)
        return 0; /* nothing to ACK */
    pos += ack_bytes;

    uint8_t out[MAX_PKT_SIZE + 64];
    int out_len = tls_crypt_wrap(&sess->cfg.wrap_key, &sess->wrap_pid,
                                  plain, pos, out, sizeof(out));
    if (out_len < 0)
        return -1;

    sendto(sess->cfg.udp_fd, out, (size_t)out_len, 0,
           (const struct sockaddr *)&sess->cfg.peer_addr,
           sess->cfg.peer_addrlen);
    trace("TX ACK-only");
    return 0;
}

/* ------------------------------------------------------------------ */
/* Flush TLS output BIO → reliability layer → network                  */
/* ------------------------------------------------------------------ */

static void flush_tls_output(struct session *sess)
{
    /*
     * Maximum TLS bytes per UDP packet.  Each packet needs room for:
     *   plaintext framing: ack_block_max(1+8*4+8) + pkt_id(4)      = 45 bytes
     *   tls-crypt wire:    opcode(1) + sid(8) + pid(8) + tag(32)   = 49 bytes
     * i.e. 94 bytes of worst-case overhead.  Round up to 128 so the
     * wire size also stays below the 1472-byte UDP payload limit of a
     * 1500-MTU link (no IP fragmentation).
     */
    const int chunk = MAX_PKT_SIZE - 128;

    for (;;) {
        /* Check window capacity BEFORE reading from the BIO so that
         * data is never consumed without being enqueued. */
        if (reliable_send_window_full(&sess->rel_send))
            break;

        uint8_t tmp[MAX_PKT_SIZE];
        int n = BIO_read(sess->bio_out, tmp, chunk);
        if (n <= 0)
            break;

        int pid = reliable_enqueue(&sess->rel_send, tmp, (size_t)n,
                                    P_CONTROL_V1);
        if (pid < 0)
            break;

        send_control_pkt(sess, P_CONTROL_V1, sess->key_id,
                          tmp, (size_t)n, (uint32_t)pid);
    }
}

/* ------------------------------------------------------------------ */
/* Key-method 2: write/read                                             */
/* ------------------------------------------------------------------ */

/*
 * Build and write the key_method_2 TLS payload for this side.
 *
 * Format: [0x04][pre_master(48)][random1(32)][random2(32)]
 *         [options_len(2,BE)][options_str][peer_info_len(2,BE)][peer_info]
 */
static int km2_write(struct session *sess)
{
    uint8_t buf[512];
    size_t pos = 0;

    /* Literal 0x04 */
    buf[pos++] = 0x04;

    /* pre_master: client generates 48 random bytes; server sends zeros.
     * Do NOT touch sess->pre_master on the server — it already holds the
     * client's value from km2_read() and is needed for key derivation. */
    if (!sess->cfg.is_server) {
        if (RAND_bytes(sess->pre_master, 48) != 1)
            return -1;
        memcpy(buf + pos, sess->pre_master, 48);
    } else {
        memset(buf + pos, 0, 48);
    }
    pos += 48;

    /* random1 and random2 for this side */
    uint8_t *r1 = sess->cfg.is_server ? sess->server_r1 : sess->client_r1;
    uint8_t *r2 = sess->cfg.is_server ? sess->server_r2 : sess->client_r2;
    if (RAND_bytes(r1, 32) != 1 || RAND_bytes(r2, 32) != 1)
        return -1;
    memcpy(buf + pos, r1, 32); pos += 32;
    memcpy(buf + pos, r2, 32); pos += 32;

    /* Options string: announce AES-256-GCM + DATA_V2 */
    const char *opts = "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,"
                        "proto UDPv4,auth SHA256,keysize 256,"
                        "key-method 2,tls-client";
    uint16_t opts_len = (uint16_t)(strlen(opts) + 1); /* include NUL */
    uint16_t opts_net = htons(opts_len);
    memcpy(buf + pos, &opts_net, 2); pos += 2;
    memcpy(buf + pos, opts, opts_len); pos += opts_len;

    /* Peer-info: IV_PROTO with DATA_V2 support */
    const char *peerinfo = "IV_VER=2.7.0-micro\nIV_PLAT=linux\n"
                            "IV_PROTO=2\n"  /* IV_PROTO_DATA_V2 */
                            "IV_CIPHERS=AES-256-GCM:CHACHA20-POLY1305\n";
    uint16_t pi_len = (uint16_t)(strlen(peerinfo) + 1);
    uint16_t pi_net = htons(pi_len);
    memcpy(buf + pos, &pi_net, 2); pos += 2;
    memcpy(buf + pos, peerinfo, pi_len); pos += pi_len;

    int ret = SSL_write(sess->ssl, buf, (int)pos);
    return (ret > 0) ? 0 : -1;
}

/*
 * Read and parse the key_method_2 payload from the peer.
 * Extracts the peer's pre_master (client only) and random1/2 for key expansion.
 */
static int km2_read(struct session *sess)
{
    uint8_t buf[512];
    int n = SSL_read(sess->ssl, buf, sizeof(buf));
    if (n <= 0)
        return -1;

    if (n < 1 + 48 + 32 + 32 + 2)
        return -1;

    size_t pos = 0;
    if (buf[pos++] != 0x04)
        return -1;

    /* pre_master: only the client sends a real value */
    if (!sess->cfg.is_server) {
        /* We are the client; ignore server's zeros */
        pos += 48;
    } else {
        memcpy(sess->pre_master, buf + pos, 48);
        pos += 48;
    }

    /* Peer's random1 and random2 */
    uint8_t *pr1 = sess->cfg.is_server ? sess->client_r1 : sess->server_r1;
    uint8_t *pr2 = sess->cfg.is_server ? sess->client_r2 : sess->server_r2;
    memcpy(pr1, buf + pos, 32); pos += 32;
    memcpy(pr2, buf + pos, 32); pos += 32;

    /* Skip the options and peer-info strings */
    (void)buf; (void)n; /* We don't validate options for now */
    return 0;
}

/* ------------------------------------------------------------------ */
/* Key installation into DCO                                            */
/* ------------------------------------------------------------------ */

static int install_keys(struct session *sess)
{
    uint8_t key_mat[KEY_MATERIAL_LEN];

    /*
     * Both sides must agree on which session ID is the "client" one.
     * The client is always the initiating side: its own session_id IS
     * client_sid.  The server's own session_id IS server_sid.
     */
    const uint8_t *client_sid = sess->cfg.is_server
                                 ? sess->peer_session_id : sess->session_id;
    const uint8_t *server_sid = sess->cfg.is_server
                                 ? sess->session_id : sess->peer_session_id;

    if (key_expand(sess->pre_master,
                   sess->client_r1, sess->server_r1,
                   sess->client_r2, sess->server_r2,
                   client_sid, server_sid,
                   key_mat) < 0) {
        fprintf(stderr, "session: key_expand failed\n");
        return -1;
    }

    uint8_t enc_key[CIPHER_KEY_LEN], enc_nonce[NONCE_TAIL_LEN];
    uint8_t dec_key[CIPHER_KEY_LEN], dec_nonce[NONCE_TAIL_LEN];
    key_material_split(key_mat, sess->cfg.is_server,
                        enc_key, enc_nonce, dec_key, dec_nonce);

    /* Register the peer with DCO if not done yet */
    if (!sess->dco_peer_registered) {
        int ret = dco_new_peer(sess->cfg.dco, sess->dco_peer_id,
                                sess->cfg.udp_fd,
                                NULL, /* local addr: let kernel pick */
                                (const struct sockaddr *)&sess->cfg.peer_addr,
                                NULL, NULL);
        if (ret < 0) {
            fprintf(stderr, "session: dco_new_peer failed: %s\n",
                    strerror(-ret));
            return -1;
        }
        sess->dco_peer_registered = true;
    }

    /* Install primary key */
    int ret = dco_new_key(sess->cfg.dco, sess->dco_peer_id,
                           sess->key_id,
                           DCO_KEY_SLOT_PRIMARY, DCO_CIPHER_AES_GCM,
                           enc_key, CIPHER_KEY_LEN, enc_nonce,
                           dec_key, CIPHER_KEY_LEN, dec_nonce);
    if (ret < 0) {
        fprintf(stderr, "session: dco_new_key failed: %s\n", strerror(-ret));
        return -1;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* TLS peer certificate fingerprint verification callback               */
/* ------------------------------------------------------------------ */

static int verify_peer_fingerprint_cb(int preverify_ok __attribute__((unused)),
                                       X509_STORE_CTX *ctx)
{
    /* We only care about the leaf certificate (depth 0) */
    if (X509_STORE_CTX_get_error_depth(ctx) != 0)
        return 1;

    SSL *ssl = X509_STORE_CTX_get_ex_data(
        ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    SSL_CTX *ssl_ctx = SSL_get_SSL_CTX(ssl);
    struct session *sess = SSL_CTX_get_ex_data(ssl_ctx, g_ssl_ctx_idx);
    if (!sess)
        return 0;

    X509 *cert = X509_STORE_CTX_get_current_cert(ctx);
    uint8_t digest[32];
    unsigned int dlen = sizeof(digest);
    if (!X509_digest(cert, EVP_sha256(), digest, &dlen) || dlen != 32)
        return 0;

    if (CRYPTO_memcmp(digest, sess->cfg.peer_fingerprint, 32) != 0) {
        fprintf(stderr, "session: peer certificate fingerprint mismatch\n");
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Session initialisation                                               */
/* ------------------------------------------------------------------ */

int session_init(struct session *sess, const struct session_cfg *cfg)
{
    memset(sess, 0, sizeof(*sess));
    sess->cfg = *cfg;
    sess->state = SESS_INIT;
    sess->dco_peer_id = 0; /* always 0 in P2P mode */

    /* Generate our 8-byte session ID */
    if (RAND_bytes(sess->session_id, SESSION_ID_SIZE) != 1)
        return -1;

    reliable_init(&sess->rel_send);
    reliable_init(&sess->rel_recv);

    /* Allocate SSL context index once */
    if (g_ssl_ctx_idx < 0)
        g_ssl_ctx_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);

    /* Create SSL context */
    sess->ssl_ctx = SSL_CTX_new(cfg->is_server ? TLS_server_method()
                                               : TLS_client_method());
    if (!sess->ssl_ctx) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    SSL_CTX_set_ex_data(sess->ssl_ctx, g_ssl_ctx_idx, sess);

    /* Minimum TLS 1.2 */
    SSL_CTX_set_min_proto_version(sess->ssl_ctx, TLS1_2_VERSION);

    /* Load certificate and private key */
    if (cfg->cert_file &&
        SSL_CTX_use_certificate_file(sess->ssl_ctx, cfg->cert_file,
                                      SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        goto err;
    }
    if (cfg->key_file &&
        SSL_CTX_use_PrivateKey_file(sess->ssl_ctx, cfg->key_file,
                                     SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        goto err;
    }

    /* Peer verification */
    if (cfg->use_peer_fingerprint) {
        /* Custom fingerprint-based verification: no CA needed */
        SSL_CTX_set_verify(sess->ssl_ctx,
                           SSL_VERIFY_PEER |
                           SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           verify_peer_fingerprint_cb);
    } else if (cfg->ca_file) {
        if (SSL_CTX_load_verify_locations(sess->ssl_ctx,
                                           cfg->ca_file, NULL) != 1) {
            ERR_print_errors_fp(stderr);
            goto err;
        }
        SSL_CTX_set_verify(sess->ssl_ctx,
                           SSL_VERIFY_PEER |
                           SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           NULL);
    }

    /* Create the SSL object with memory BIOs */
    sess->bio_in  = BIO_new(BIO_s_mem());
    sess->bio_out = BIO_new(BIO_s_mem());
    if (!sess->bio_in || !sess->bio_out)
        goto err;

    sess->ssl = SSL_new(sess->ssl_ctx);
    if (!sess->ssl)
        goto err;

    /* BIO ownership transfers to SSL */
    BIO_up_ref(sess->bio_in);
    BIO_up_ref(sess->bio_out);
    SSL_set_bio(sess->ssl, sess->bio_in, sess->bio_out);

    if (cfg->is_server)
        SSL_set_accept_state(sess->ssl);
    else
        SSL_set_connect_state(sess->ssl);

    return 0;

err:
    session_free(sess);
    return -1;
}

void session_free(struct session *sess)
{
    if (sess->ssl) {
        SSL_free(sess->ssl);
        sess->ssl = NULL;
    }
    if (sess->ssl_ctx) {
        SSL_CTX_free(sess->ssl_ctx);
        sess->ssl_ctx = NULL;
    }
    /* BIOs are freed by SSL_free when owned by SSL */
}

/* ------------------------------------------------------------------ */
/* Initiate handshake                                                   */
/* ------------------------------------------------------------------ */

int session_start(struct session *sess)
{
    if (sess->cfg.is_server) {
        /* Server waits for the client's HARD_RESET */
        sess->state = SESS_INIT;
        return 0;
    }

    /* Client sends HARD_RESET_CLIENT_V2 */
    if (reliable_send_window_full(&sess->rel_send))
        return -1;

    /* Empty payload for HARD_RESET */
    int pid = reliable_enqueue(&sess->rel_send, NULL, 0,
                                P_CONTROL_HARD_RESET_CLIENT_V2);
    if (pid < 0)
        return -1;

    int ret = send_control_pkt(sess, P_CONTROL_HARD_RESET_CLIENT_V2,
                                sess->key_id, NULL, 0, (uint32_t)pid);
    if (ret < 0)
        return -1;

    sess->state = SESS_RESET_SENT;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Drive the TLS handshake and key-exchange state machine               */
/* ------------------------------------------------------------------ */

static void drive_state_machine(struct session *sess)
{
    int ssl_ret;

    switch (sess->state) {
    case SESS_TLS_HANDSHAKE: {
        ssl_ret = SSL_do_handshake(sess->ssl);
        flush_tls_output(sess);

        if (ssl_ret == 1) {
            /* Handshake complete */
            trace("STATE: TLS handshake complete -> KEY_EXCHANGE");
            sess->state = SESS_KEY_EXCHANGE;

            if (!sess->cfg.is_server) {
                /* Client writes key material first */
                if (km2_write(sess) < 0) {
                    sess->state = SESS_ERROR;
                    return;
                }
                flush_tls_output(sess);
            }
        } else {
            int err = SSL_get_error(sess->ssl, ssl_ret);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                ERR_print_errors_fp(stderr);
                sess->state = SESS_ERROR;
            }
        }
        break;
    }

    case SESS_KEY_EXCHANGE: {
        /* Try to read key material from the peer */
        ssl_ret = km2_read(sess);
        if (ssl_ret < 0) {
            int err = SSL_get_error(sess->ssl, ssl_ret);
            if (err != SSL_ERROR_WANT_READ)
                sess->state = SESS_ERROR;
            return;
        }

        /* Server writes its key material in response */
        if (sess->cfg.is_server) {
            if (km2_write(sess) < 0) {
                sess->state = SESS_ERROR;
                return;
            }
            flush_tls_output(sess);
        }

        /* Both sides now have enough material to derive keys */
        if (install_keys(sess) < 0) {
            sess->state = SESS_ERROR;
            return;
        }

        /* Configure DCO keepalive */
        dco_set_peer(sess->cfg.dco, sess->dco_peer_id,
                      sess->cfg.keepalive_interval,
                      sess->cfg.keepalive_timeout, 0);

        sess->state = SESS_ACTIVE;
        trace("STATE: -> ACTIVE (keys installed)");
        fprintf(stderr, "session: data channel active\n");
        break;
    }

    default:
        break;
    }
}

/* ------------------------------------------------------------------ */
/* Process one incoming reliability-layer payload                       */
/* ------------------------------------------------------------------ */

static void handle_control_payload(struct session *sess,
                                    const uint8_t *buf, size_t len,
                                    uint8_t opcode)
{
    switch (opcode) {
    case P_CONTROL_HARD_RESET_CLIENT_V2:
        if (!sess->cfg.is_server)
            break; /* unexpected */

        if (sess->state == SESS_INIT || sess->state == SESS_RESET_RCVD) {
            sess->state = SESS_RESET_RCVD;

            /* Send HARD_RESET_SERVER_V2 */
            int pid = reliable_enqueue(&sess->rel_send, NULL, 0,
                                        P_CONTROL_HARD_RESET_SERVER_V2);
            if (pid >= 0)
                send_control_pkt(sess, P_CONTROL_HARD_RESET_SERVER_V2,
                                  sess->key_id, NULL, 0, (uint32_t)pid);
        }
        break;

    case P_CONTROL_HARD_RESET_SERVER_V2:
        if (sess->cfg.is_server)
            break; /* unexpected */

        if (sess->state == SESS_RESET_SENT) {
            sess->state = SESS_TLS_HANDSHAKE;
            /* Kick off TLS */
            drive_state_machine(sess);
        }
        break;

    case P_CONTROL_V1:
        if (sess->state == SESS_RESET_RCVD) {
            /* First CONTROL_V1 from client means TLS is starting */
            sess->state = SESS_TLS_HANDSHAKE;
        }
        /* Feed TLS ciphertext into the BIO */
        BIO_write(sess->bio_in, buf, (int)len);
        drive_state_machine(sess);
        break;

    default:
        break;
    }
    (void)buf; (void)len;
}

/* ------------------------------------------------------------------ */
/* Receive a UDP packet                                                  */
/* ------------------------------------------------------------------ */

int session_recv_packet(struct session *sess,
                         const uint8_t *buf, size_t len,
                         const struct sockaddr *src, socklen_t srclen)
{
    /* tls-crypt unwrap */
    uint8_t plain[MAX_PKT_SIZE];
    size_t plain_len;

    /* The tls-crypt wire overhead is 49 bytes; anything larger than
     * MAX_PKT_SIZE + 49 cannot be ours and would overflow plain[]. */
    if (len > MAX_PKT_SIZE + 49) {
        trace("RX DROP: oversized datagram (wire=%zu)", len);
        return 0;
    }
    if (tls_crypt_unwrap(&sess->cfg.wrap_key, buf, len,
                          plain, &plain_len) < 0) {
        /* silent drop: invalid auth tag */
        trace("RX DROP: tls-crypt auth failure (wire=%zu)", len);
        return 0;
    }

    /*
     * Unwrapped layout:
     *   [opcode/key_id(1)] [peer_session_id(8)] [packet_id(4)]
     *   ... after tls_crypt_unwrap the header (opcode+sid) is still there
     *   but the tls-crypt PID/tag are gone; plain_len is the payload only.
     *
     * Wait — tls_crypt_unwrap returns the plaintext payload length (without
     * the opcode/session_id header).  We need to reconstruct the full decrypted
     * content.  Let's re-read from the original packet's opcode+session_id:
     */

    if (len < 1 + SESSION_ID_SIZE)
        return 0;

    uint8_t opcode, key_id;
    pkt_header_decode(buf[0], &opcode, &key_id);

    /* Extract peer session ID from the outer packet (not re-encrypted) */
    const uint8_t *peer_sid = buf + 1;
    if (!sess->peer_session_id_known ||
        memcmp(sess->peer_session_id, peer_sid, SESSION_ID_SIZE) != 0) {
        memcpy(sess->peer_session_id, peer_sid, SESSION_ID_SIZE);
        sess->peer_session_id_known = true;
    }

    /* Remember peer address in case it floated */
    if (src && srclen <= sizeof(sess->cfg.peer_addr)) {
        memcpy(&sess->cfg.peer_addr, src, srclen);
        sess->cfg.peer_addrlen = srclen;
    }

    /* ACK-only packets have nothing after the session ID (and ACK block) */
    if (opcode == P_ACK_V1) {
        /* The ACK block was processed in reliable_parse_ack_block below */
        /* plain is the re-decrypted payload which might just be empty */
        /* parse ack block from original plain decrypted content */
        /* Actually for P_ACK_V1 the payload from tls_crypt_unwrap is the
         * ack block + nothing — handled below */
    }

    /*
     * The unwrapped plaintext (plain, plain_len) is:
     *   [ack_count(1)] [ack_ids × n] [remote_sid(8)] [packet_id(4)] [control_payload]
     * for CONTROL packets, or just [ack_block] for ACK packets.
     */
    const uint8_t *p = plain;
    size_t remaining = plain_len;

    /* Parse ACK block (may free slots in the send window) */
    if (!reliable_parse_ack_block(&sess->rel_send, &p, &remaining))
        return 0;

    /* If the ACK freed send-window space, drain any pending BIO data now
     * rather than waiting for the next session_tick(). */
    if (sess->state == SESS_TLS_HANDSHAKE || sess->state == SESS_KEY_EXCHANGE)
        flush_tls_output(sess);

    if (opcode == P_ACK_V1)
        return 0; /* ACK-only, done */

    /* Packet ID (4 bytes) */
    if (remaining < 4)
        return 0;
    uint32_t pkt_id;
    memcpy(&pkt_id, p, 4);
    pkt_id = ntohl(pkt_id);
    p += 4; remaining -= 4;

    trace("RX op=%u pid=%u payload=%zu state=%d",
          opcode, pkt_id, remaining, sess->state);

    /* Queue ACK for this packet */
    reliable_queue_ack(&sess->rel_recv, pkt_id);

    /* Feed into receive window */
    if (!reliable_recv(&sess->rel_recv, pkt_id, p, remaining)) {
        trace("RX DROP: pid=%u duplicate or recv window full", pkt_id);
        return 0; /* duplicate or buffer full */
    }

    /* Deliver in-order payloads */
    size_t plen;
    uint8_t pop_opcode;
    const uint8_t *payload;
    while ((payload = reliable_next_inorder(&sess->rel_recv,
                                             &plen, &pop_opcode)) != NULL) {
        handle_control_payload(sess, payload, plen, opcode);
    }

    /* Send any pending ACKs */
    send_ack_pkt(sess);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Tick: retransmit + flush TLS output                                  */
/* ------------------------------------------------------------------ */

void session_tick(struct session *sess)
{
    time_t now = time(NULL);

    /* Retransmit overdue send-window entries */
    struct rel_entry *e;
    while ((e = reliable_retransmit(&sess->rel_send, now)) != NULL) {
        trace("RETX op=%u pid=%u (timeout now %ds)",
              e->opcode, e->packet_id, e->timeout);
        send_control_pkt(sess, e->opcode, sess->key_id,
                          e->buf, e->len, e->packet_id);
    }

    /* Drive any pending TLS state transitions and flush residual BIO output.
     * The flush covers the case where the send window was full during a
     * previous flush_tls_output() call and data was left in the BIO. */
    if (sess->state == SESS_TLS_HANDSHAKE ||
        sess->state == SESS_KEY_EXCHANGE) {
        flush_tls_output(sess);
        drive_state_machine(sess);
    }
}
