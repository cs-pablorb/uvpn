/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — minimal P2P OpenVPN daemon
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 *
 * Usage:
 *   uovpn [--server] --remote <ip> --port <n> --dev <ifname>
 *         --tls-crypt <key.key>
 *         { --cert <c.pem> --key <k.pem> { --ca <ca.crt> |
 *                                          --peer-fingerprint SHA256:XX:... } }
 *         [--ifconfig <local_vpn_ip> <remote_vpn_ip>]
 *         [--keepalive <interval> <timeout>]
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "libdco.h"
#include "session.h"

/* ------------------------------------------------------------------ */
/* Globals / signal handling                                            */
/* ------------------------------------------------------------------ */

static volatile int g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* ------------------------------------------------------------------ */
/* Fingerprint parser                                                   */
/* ------------------------------------------------------------------ */

static int parse_fingerprint(const char *str, uint8_t out[32])
{
    /* Accept "SHA256:AB:CD:..." or "AB:CD:..." */
    if (strncasecmp(str, "SHA256:", 7) == 0)
        str += 7;

    int n = 0;
    while (*str && n < 32) {
        unsigned int b;
        if (sscanf(str, "%02x", &b) != 1)
            return -1;
        out[n++] = (uint8_t)b;
        str += 2;
        if (*str == ':') str++;
    }
    return (n == 32) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* TUN address configuration via ip(8)                                  */
/* ------------------------------------------------------------------ */

static int configure_tun(const char *ifname,
                           const char *local_vpn, const char *remote_vpn)
{
    if (!local_vpn || !remote_vpn)
        return 0;

    char cmd[256];
    /* Point-to-point address assignment */
    snprintf(cmd, sizeof(cmd),
             "ip addr add %s peer %s dev %s", local_vpn, remote_vpn, ifname);
    if (system(cmd) != 0) {
        fprintf(stderr, "uovpn: failed: %s\n", cmd);
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "ip link set dev %s up", ifname);
    if (system(cmd) != 0) {
        fprintf(stderr, "uovpn: failed: %s\n", cmd);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* DCO callbacks                                                        */
/* ------------------------------------------------------------------ */

static void on_peer_del(uint32_t peer_id, dco_del_peer_reason_t reason,
                         void *user_data)
{
    (void)user_data;
    fprintf(stderr, "uovpn: peer %u deleted (reason %d) — exiting\n",
            peer_id, (int)reason);
    g_stop = 1;
}

static void on_key_swap_needed(uint32_t peer_id, int key_id, void *user_data)
{
    /* Full renegotiation is not implemented in this minimal version.
     * Log the request; the connection will eventually time out if the peer
     * insists on a rekey. */
    (void)peer_id; (void)key_id; (void)user_data;
    fprintf(stderr, "uovpn: key swap requested (not supported) — "
                    "peer will initiate renegotiation\n");
}

/* ------------------------------------------------------------------ */
/* Argument parsing                                                     */
/* ------------------------------------------------------------------ */

struct args {
    bool        is_server;
    const char *remote;
    int         port;
    const char *dev;
    const char *tls_crypt_file;
    const char *cert_file;
    const char *key_file;
    const char *ca_file;
    bool        use_fingerprint;
    uint8_t     peer_fingerprint[32];
    const char *local_vpn;
    const char *remote_vpn;
    int         keepalive_interval;
    int         keepalive_timeout;
};

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [--server] --remote IP --port N --dev IFACE\n"
        "          --tls-crypt FILE --cert FILE --key FILE\n"
        "          { --ca FILE | --peer-fingerprint SHA256:XX:... }\n"
        "          [--ifconfig LOCAL REMOTE]\n"
        "          [--keepalive INTERVAL TIMEOUT]\n",
        prog);
}

static int parse_args(int argc, char **argv, struct args *a)
{
    memset(a, 0, sizeof(*a));
    a->port               = 1194;
    a->keepalive_interval = 10;
    a->keepalive_timeout  = 60;

    for (int i = 1; i < argc; i++) {
#define NEXTARG(dst) do { \
    if (++i >= argc) { fprintf(stderr, "missing arg for %s\n", argv[i-1]); return -1; } \
    (dst) = argv[i]; } while (0)

        if (!strcmp(argv[i], "--server")) {
            a->is_server = true;
        } else if (!strcmp(argv[i], "--remote")) {
            NEXTARG(a->remote);
        } else if (!strcmp(argv[i], "--port")) {
            const char *s; NEXTARG(s);
            a->port = atoi(s);
        } else if (!strcmp(argv[i], "--dev")) {
            NEXTARG(a->dev);
        } else if (!strcmp(argv[i], "--tls-crypt")) {
            NEXTARG(a->tls_crypt_file);
        } else if (!strcmp(argv[i], "--cert")) {
            NEXTARG(a->cert_file);
        } else if (!strcmp(argv[i], "--key")) {
            NEXTARG(a->key_file);
        } else if (!strcmp(argv[i], "--ca")) {
            NEXTARG(a->ca_file);
        } else if (!strcmp(argv[i], "--peer-fingerprint")) {
            const char *fp; NEXTARG(fp);
            if (parse_fingerprint(fp, a->peer_fingerprint) < 0) {
                fprintf(stderr, "invalid fingerprint: %s\n", fp);
                return -1;
            }
            a->use_fingerprint = true;
        } else if (!strcmp(argv[i], "--ifconfig")) {
            NEXTARG(a->local_vpn);
            NEXTARG(a->remote_vpn);
        } else if (!strcmp(argv[i], "--keepalive")) {
            const char *s; NEXTARG(s); a->keepalive_interval = atoi(s);
            NEXTARG(s);                a->keepalive_timeout  = atoi(s);
        } else {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            return -1;
        }
#undef NEXTARG
    }

    if (!a->dev || !a->tls_crypt_file || !a->cert_file || !a->key_file) {
        fprintf(stderr, "uovpn: --dev, --tls-crypt, --cert and --key are required\n");
        return -1;
    }
    if (!a->ca_file && !a->use_fingerprint) {
        fprintf(stderr, "uovpn: one of --ca or --peer-fingerprint is required\n");
        return -1;
    }
    if (!a->is_server && !a->remote) {
        fprintf(stderr, "uovpn: --remote is required in client mode\n");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* UDP socket setup                                                     */
/* ------------------------------------------------------------------ */

static int create_udp_socket(const struct args *a,
                              struct sockaddr_storage *peer_addr,
                              socklen_t *peer_addrlen)
{
    struct addrinfo hints = { .ai_socktype = SOCK_DGRAM };
    struct addrinfo *res  = NULL;
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%d", a->port);

    /* Resolve remote (or bind address for server) */
    const char *node = a->is_server ? NULL : a->remote;
    int err = getaddrinfo(node, port_str, &hints, &res);
    if (err) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(err));
        return -1;
    }

    int fd = socket(res->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    if (a->is_server) {
        /* Bind to the listen port */
        struct sockaddr_in6 any6 = {
            .sin6_family = AF_INET6,
            .sin6_port   = htons((uint16_t)a->port),
        };
        struct sockaddr_in any4 = {
            .sin_family = AF_INET,
            .sin_port   = htons((uint16_t)a->port),
        };
        const struct sockaddr *bind_sa;
        socklen_t bind_len;
        if (res->ai_family == AF_INET6) {
            bind_sa  = (struct sockaddr *)&any6;
            bind_len = sizeof(any6);
        } else {
            bind_sa  = (struct sockaddr *)&any4;
            bind_len = sizeof(any4);
        }
        if (bind(fd, bind_sa, bind_len) < 0) {
            perror("bind");
            close(fd);
            freeaddrinfo(res);
            return -1;
        }
        /* peer_addr will be filled when first packet arrives */
        memset(peer_addr, 0, sizeof(*peer_addr));
        *peer_addrlen = 0;
    } else {
        /* Client: save the remote address */
        memcpy(peer_addr, res->ai_addr, res->ai_addrlen);
        *peer_addrlen = (socklen_t)res->ai_addrlen;
    }

    freeaddrinfo(res);
    return fd;
}

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    struct args a;
    if (parse_args(argc, argv, &a) < 0) {
        usage(argv[0]);
        return 1;
    }

    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    /* DCO callbacks */
    struct dco_callbacks dco_cbs = {
        .peer_del       = on_peer_del,
        .key_swap_needed = on_key_swap_needed,
    };

    /* Create the ovpn interface and initialise libdco */
    dco_context_t *dco = dco_new(a.dev, DCO_MODE_P2P, &dco_cbs, NULL);
    if (!dco) {
        fprintf(stderr, "uovpn: dco_new(%s) failed: %s\n",
                a.dev, strerror(errno));
        return 1;
    }

    /* Open UDP socket */
    struct sockaddr_storage peer_addr;
    socklen_t peer_addrlen;
    int udp_fd = create_udp_socket(&a, &peer_addr, &peer_addrlen);
    if (udp_fd < 0) {
        dco_free(dco);
        return 1;
    }

    /* Load tls-crypt key (direction: client=0, server=1) */
    struct tls_wrap_key wrap_key;
    if (tls_wrap_key_load(a.tls_crypt_file, a.is_server, &wrap_key) < 0) {
        fprintf(stderr, "uovpn: failed to load tls-crypt key\n");
        close(udp_fd);
        dco_free(dco);
        return 1;
    }

    /* Build session configuration */
    struct session_cfg cfg = {
        .is_server          = a.is_server,
        .udp_fd             = udp_fd,
        .peer_addr          = peer_addr,
        .peer_addrlen       = peer_addrlen,
        .cert_file          = a.cert_file,
        .key_file           = a.key_file,
        .ca_file            = a.ca_file,
        .use_peer_fingerprint = a.use_fingerprint,
        .wrap_key           = wrap_key,
        .dco                = dco,
        .keepalive_interval = a.keepalive_interval,
        .keepalive_timeout  = a.keepalive_timeout,
    };
    if (a.use_fingerprint)
        memcpy(cfg.peer_fingerprint, a.peer_fingerprint, 32);

    struct session sess;
    if (session_init(&sess, &cfg) < 0) {
        fprintf(stderr, "uovpn: session_init failed\n");
        close(udp_fd);
        dco_free(dco);
        return 1;
    }

    /* Kick off the handshake (client sends HARD_RESET; server waits) */
    if (session_start(&sess) < 0) {
        fprintf(stderr, "uovpn: session_start failed\n");
        goto out;
    }

    /* Event loop */
    struct pollfd fds[2];
    fds[0].fd     = udp_fd;
    fds[0].events = POLLIN;
    fds[1].fd     = dco_get_fd(dco);
    fds[1].events = POLLIN;

    bool tun_configured = false;

    while (!g_stop) {
        int timeout_ms = 1000; /* 1-second tick */
        int n = poll(fds, 2, timeout_ms);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }

        /* Incoming UDP (control plane) */
        if (fds[0].revents & POLLIN) {
            /* Larger than MAX_PKT_SIZE so an oversized datagram is
             * delivered intact (and dropped by the auth check) instead
             * of being silently truncated by recvfrom(). */
            uint8_t pkt[MAX_PKT_SIZE + 512];
            struct sockaddr_storage src;
            socklen_t srclen = sizeof(src);
            ssize_t len = recvfrom(udp_fd, pkt, sizeof(pkt), 0,
                                   (struct sockaddr *)&src, &srclen);
            if (len > 0) {
                /* For server: learn peer address from first packet */
                if (a.is_server && sess.cfg.peer_addrlen == 0) {
                    memcpy(&sess.cfg.peer_addr, &src, srclen);
                    sess.cfg.peer_addrlen = srclen;
                }
                session_recv_packet(&sess, pkt, (size_t)len,
                                     (struct sockaddr *)&src, srclen);
            }
        }

        /* DCO kernel events (data plane) */
        if (fds[1].revents & POLLIN)
            dco_process_events(dco);

        /* Periodic tick: retransmit, drive state machine */
        session_tick(&sess);

        /* Configure TUN address once the session becomes active */
        if (!tun_configured && session_is_active(&sess)) {
            tun_configured = true;
            configure_tun(a.dev, a.local_vpn, a.remote_vpn);
            fprintf(stderr, "uovpn: tunnel %s is up\n", a.dev);
        }

        if (sess.state == SESS_ERROR) {
            fprintf(stderr, "uovpn: session error — exiting\n");
            break;
        }
    }

out:
    session_free(&sess);
    close(udp_fd);
    dco_free(dco);
    return 0;
}
