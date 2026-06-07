/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — minimal mesh-capable OpenVPN daemon
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 *
 * Every instance binds --port and accepts inbound connections; it
 * additionally initiates one session per --remote.  Peers exchange
 * their VPN IP (IV_IPV4/IV_IPV6) and the peer-id to stamp on data
 * packets (IV_ID) in-band during the key exchange.
 *
 * Configuration comes from the command line and/or an OpenVPN-style
 * config file (--config FILE) with inline <cert>/<key>/... blocks; see
 * config.c and usage() for the option list.
 *
 * Note: configure each peer pair in ONE direction only (exactly one of
 * the two nodes lists the other as a remote); simultaneous connect
 * creates two redundant sessions.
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
#include <time.h>
#include <unistd.h>

#include "libdco.h"
#include "config.h"
#include "session.h"

#define MAX_SESSIONS       32
#define HANDSHAKE_TIMEOUT  30   /* seconds before a stalled session dies */
#define BACKOFF_INITIAL    1    /* reconnect backoff, seconds            */
#define BACKOFF_MAX        60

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
/* Remote endpoint resolution                                           */
/* ------------------------------------------------------------------ */

/*
 * Resolve "<host>[:<port>]" into a sockaddr.  IPv6 literals use the
 * bracket form "[::1]:1194"; a bare colon-containing token without
 * brackets is treated as an IPv6 literal only if it has more than one
 * colon, otherwise as host:port.
 *
 * @family is the bound socket's family: on a dual-stack AF_INET6
 * socket, IPv4 destinations must resolve to v4-mapped IPv6 addresses.
 */
static int resolve_remote(const char *spec, int default_port, int family,
                           struct sockaddr_storage *addr, socklen_t *addrlen)
{
    char host[256];
    char port_str[8];

    snprintf(port_str, sizeof(port_str), "%d", default_port);

    if (spec[0] == '[') {
        /* [v6]:port or [v6] */
        const char *end = strchr(spec, ']');
        if (!end || (size_t)(end - spec - 1) >= sizeof(host))
            return -1;
        memcpy(host, spec + 1, (size_t)(end - spec - 1));
        host[end - spec - 1] = '\0';
        if (end[1] == ':' && end[2] != '\0')
            snprintf(port_str, sizeof(port_str), "%s", end + 2);
    } else {
        const char *first = strchr(spec, ':');
        const char *last  = strrchr(spec, ':');
        if (first && first == last) {
            /* exactly one colon: host:port */
            size_t hlen = (size_t)(first - spec);
            if (hlen >= sizeof(host))
                return -1;
            memcpy(host, spec, hlen);
            host[hlen] = '\0';
            snprintf(port_str, sizeof(port_str), "%s", first + 1);
        } else {
            /* no colon (v4/hostname) or 2+ colons (bare v6 literal) */
            snprintf(host, sizeof(host), "%s", spec);
        }
    }

    struct addrinfo hints = {
        .ai_socktype = SOCK_DGRAM,
        .ai_family   = family,
        .ai_flags    = family == AF_INET6 ? AI_V4MAPPED : 0,
    };
    struct addrinfo *res  = NULL;
    int err = getaddrinfo(host, port_str, &hints, &res);
    if (err) {
        fprintf(stderr, "uovpn: cannot resolve %s: %s\n",
                spec, gai_strerror(err));
        return -1;
    }

    memcpy(addr, res->ai_addr, res->ai_addrlen);
    *addrlen = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

/* ------------------------------------------------------------------ */
/* UDP socket setup: always bind the listen port                        */
/* ------------------------------------------------------------------ */

static int create_udp_socket(int port, int *family)
{
    /* Dual-stack IPv6 socket with v4 fallback */
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        int off = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

        struct sockaddr_in6 any6 = {
            .sin6_family = AF_INET6,
            .sin6_port   = htons((uint16_t)port),
        };
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0) {
            *family = AF_INET6;
            return fd;
        }
        close(fd);
    }

    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in any4 = {
        .sin_family = AF_INET,
        .sin_port   = htons((uint16_t)port),
    };
    if (bind(fd, (struct sockaddr *)&any4, sizeof(any4)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    *family = AF_INET;
    return fd;
}

/* ------------------------------------------------------------------ */
/* Local TUN configuration (once, at startup)                           */
/* ------------------------------------------------------------------ */

static int configure_local_tun(const struct args *a)
{
    char cmd[256];

    if (a->local_vpn4) {
        snprintf(cmd, sizeof(cmd), "ip addr add %s/32 dev %s",
                 a->local_vpn4, a->dev);
        if (system(cmd) != 0) {
            fprintf(stderr, "uovpn: failed: %s\n", cmd);
            return -1;
        }
    }
    if (a->local_vpn6) {
        snprintf(cmd, sizeof(cmd), "ip addr add %s/128 dev %s",
                 a->local_vpn6, a->dev);
        if (system(cmd) != 0) {
            fprintf(stderr, "uovpn: failed: %s\n", cmd);
            return -1;
        }
    }
    snprintf(cmd, sizeof(cmd), "ip link set dev %s up", a->dev);
    if (system(cmd) != 0) {
        fprintf(stderr, "uovpn: failed: %s\n", cmd);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Application context: session table + reconnect bookkeeping           */
/* ------------------------------------------------------------------ */

struct remote_slot {
    const char *spec;       /* "<host>[:<port>]" from the CLI */
    int         slot;       /* index into slots[], -1 when down */
    int         backoff;    /* current reconnect backoff, seconds */
    time_t      retry_at;   /* 0 = no retry scheduled */

    /* Pull mode: every pulled remote gets a dedicated P2P ovpn device
     * and UDP socket.  Stock servers assign peer-ids independently
     * (the first client is always 0) and stamp them on the data
     * packets they send us, so several servers on one MP device would
     * collide in the kernel's RX peer-id lookup; a per-server P2P
     * device sidesteps that — and is what a stock client does too. */
    dco_context_t *dco;       /* NULL when not in pull mode */
    int            udp_fd;    /* -1 when not in pull mode */
    char           ifname[16];
};

struct app_ctx;

/* dco_new() user-data: which app context and (for a pulled remote's
 * dedicated device) which remote a DCO event belongs to */
struct dco_ep {
    struct app_ctx *ctx;
    int             remote;   /* -1 = the main (mesh) MP device */
};

struct app_ctx {
    struct session *slots[MAX_SESSIONS];   /* NULL = free */
    bool            was_active[MAX_SESSIONS];

    struct remote_slot remotes[MAX_REMOTES];
    int                remote_count;

    uint32_t next_peer_id;

    /* shared immutable config */
    const struct args  *args;
    int                 udp_fd;
    int                 udp_family;   /* AF_INET or AF_INET6 (dual-stack) */
    dco_context_t      *dco;
    struct tls_wrap_key initiator_key, responder_key;

    struct dco_ep main_ep;
    struct dco_ep remote_eps[MAX_REMOTES];
};

static int find_free_slot(const struct app_ctx *ctx)
{
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (!ctx->slots[i])
            return i;
    return -1;
}

static int slot_of_remote(const struct app_ctx *ctx, int slot)
{
    for (int i = 0; i < ctx->remote_count; i++)
        if (ctx->remotes[i].slot == slot)
            return i;
    return -1;
}

/*
 * Create a session in a free slot.  @remote is the index of the
 * initiating remote (-1 for responder sessions): in pull mode it
 * selects the remote's dedicated P2P device and socket.
 * Returns the slot index, -1 on error.
 */
static int session_create(struct app_ctx *ctx, bool is_initiator,
                           const struct sockaddr *peer, socklen_t plen,
                           int remote)
{
    int slot = find_free_slot(ctx);
    if (slot < 0) {
        fprintf(stderr, "uovpn: session table full (%d), dropping peer\n",
                MAX_SESSIONS);
        return -1;
    }

    struct session *sess = calloc(1, sizeof(*sess));
    if (!sess)
        return -1;

    const struct remote_slot *rs =
        (remote >= 0 && ctx->args->pull) ? &ctx->remotes[remote] : NULL;

    struct session_cfg cfg = {
        .is_initiator           = is_initiator,
        .udp_fd                 = rs ? rs->udp_fd : ctx->udp_fd,
        .peer_addrlen           = plen,
        .cert_file              = ctx->args->cert_file,
        .cert_inline            = ctx->args->cert_inline,
        .key_file               = ctx->args->key_file,
        .key_inline             = ctx->args->key_inline,
        .ca_file                = ctx->args->ca_file,
        .ca_inline              = ctx->args->ca_inline,
        .peer_fingerprints      = ctx->args->fp_count ? ctx->args->fps : NULL,
        .peer_fingerprint_count = ctx->args->fp_count,
        .wrap_key               = is_initiator ? ctx->initiator_key
                                               : ctx->responder_key,
        .dco                    = rs ? rs->dco : ctx->dco,
        .dco_peer_id            = ctx->next_peer_id++,
        .ifname                 = rs ? rs->ifname : ctx->args->dev,
        .local_vpn_ip4          = ctx->args->local_vpn4,
        .local_vpn_ip6          = ctx->args->local_vpn6,
        .static_peer_vpn4       = ctx->args->peer_vpn4,
        .keepalive_interval     = ctx->args->keepalive_interval,
        .keepalive_timeout      = ctx->args->keepalive_timeout,
        .reneg_sec              = ctx->args->reneg_sec,
        .pull                   = rs != NULL,
        .dco_p2p                = rs != NULL,
    };
    memcpy(&cfg.peer_addr, peer, plen);

    if (session_init(sess, &cfg) < 0 || session_start(sess) < 0) {
        session_free(sess);
        free(sess);
        return -1;
    }

    ctx->slots[slot] = sess;
    ctx->was_active[slot] = false;
    return slot;
}

/*
 * Destroy the session in @slot.  @from_kernel: the kernel already
 * removed the DCO peer (peer_del notification).
 * The slot is cleared BEFORE dco_del_peer runs so that the kernel's
 * REASON_USERSPACE echo finds no matching slot.
 */
static void session_destroy(struct app_ctx *ctx, int slot, bool from_kernel)
{
    struct session *sess = ctx->slots[slot];
    if (!sess)
        return;

    ctx->slots[slot] = NULL;
    ctx->was_active[slot] = false;

    session_teardown(sess, from_kernel);
    session_free(sess);
    free(sess);
}

/* Schedule a reconnect for the remote owning @slot (if any) */
static void schedule_reconnect(struct app_ctx *ctx, int slot)
{
    int r = slot_of_remote(ctx, slot);
    if (r < 0)
        return; /* responder session: the peer will re-initiate */

    struct remote_slot *rs = &ctx->remotes[r];
    rs->slot     = -1;
    rs->retry_at = time(NULL) + rs->backoff;
    fprintf(stderr, "uovpn: will reconnect to %s in %ds\n",
            rs->spec, rs->backoff);
    rs->backoff = rs->backoff * 2 > BACKOFF_MAX ? BACKOFF_MAX
                                                : rs->backoff * 2;
}

/* Connect (or reconnect) remote @r; returns 0 on success */
static int remote_connect(struct app_ctx *ctx, int r)
{
    struct remote_slot *rs = &ctx->remotes[r];
    struct sockaddr_storage addr;
    socklen_t addrlen;

    if (resolve_remote(rs->spec, ctx->args->port, ctx->udp_family,
                       &addr, &addrlen) < 0)
        return -1;

    int slot = session_create(ctx, true,
                               (struct sockaddr *)&addr, addrlen, r);
    if (slot < 0)
        return -1;

    rs->slot     = slot;
    rs->retry_at = 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* DCO callbacks                                                        */
/* ------------------------------------------------------------------ */

/*
 * Resolve a DCO event to a session slot.  Events from a pulled
 * remote's dedicated device can only belong to that remote's session;
 * events from the main MP device are matched by peer-id among the
 * sessions bound to it (pulled sessions may reuse small
 * server-assigned ids, so they must not be considered here).
 */
static int ep_slot(const struct dco_ep *ep, uint32_t peer_id)
{
    const struct app_ctx *ctx = ep->ctx;

    if (ep->remote >= 0) {
        int slot = ctx->remotes[ep->remote].slot;
        if (slot >= 0 && ctx->slots[slot] &&
            ctx->slots[slot]->cfg.dco_peer_id == peer_id)
            return slot;
        return -1;
    }

    for (int i = 0; i < MAX_SESSIONS; i++)
        if (ctx->slots[i] && ctx->slots[i]->cfg.dco == ctx->dco &&
            ctx->slots[i]->cfg.dco_peer_id == peer_id)
            return i;
    return -1;
}

static void on_peer_del(uint32_t peer_id, dco_del_peer_reason_t reason,
                         void *user_data)
{
    struct dco_ep *ep = user_data;
    struct app_ctx *ctx = ep->ctx;

    int slot = ep_slot(ep, peer_id);
    if (slot < 0)
        return; /* already torn down (e.g. our own dco_del_peer echo) */

    fprintf(stderr, "uovpn: kernel deleted peer %u (reason %d)\n",
            peer_id, (int)reason);

    session_destroy(ctx, slot, true);
    schedule_reconnect(ctx, slot);
}

/* The kernel asks for a key rotation (data-channel packet-id space for
 * the current key is running out): renegotiate ahead of the timer. */
static void on_key_swap_needed(uint32_t peer_id, int key_id, void *user_data)
{
    struct dco_ep *ep = user_data;
    (void)key_id;

    int slot = ep_slot(ep, peer_id);
    if (slot < 0)
        return;

    fprintf(stderr, "uovpn: kernel requests key rotation for peer %u\n",
            peer_id);
    session_rekey_start(ep->ctx->slots[slot]);
}

static void on_peer_float(uint32_t peer_id,
                           const struct sockaddr *addr, socklen_t addrlen,
                           void *user_data)
{
    struct dco_ep *ep = user_data;
    struct app_ctx *ctx = ep->ctx;

    int slot = ep_slot(ep, peer_id);
    if (slot < 0 || addrlen > sizeof(ctx->slots[slot]->cfg.peer_addr))
        return;

    memcpy(&ctx->slots[slot]->cfg.peer_addr, addr, addrlen);
    ctx->slots[slot]->cfg.peer_addrlen = addrlen;
}

/* ------------------------------------------------------------------ */
/* Inbound packet demux                                                 */
/* ------------------------------------------------------------------ */

/*
 * Compare two socket addresses by (family, address, port), normalizing
 * v4-mapped IPv6 to plain IPv4 so that a resolved "192.168.99.2" and the
 * kernel-reported "::ffff:192.168.99.2" compare equal.  A raw memcmp
 * would be defeated by flowinfo/scope_id and the mapped form.
 */
static void sockaddr_norm(const struct sockaddr *sa,
                           int *family, const uint8_t **ip, size_t *iplen,
                           uint16_t *port)
{
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            *family = AF_INET;
            *ip     = s6->sin6_addr.s6_addr + 12;
            *iplen  = 4;
        } else {
            *family = AF_INET6;
            *ip     = s6->sin6_addr.s6_addr;
            *iplen  = 16;
        }
        *port = s6->sin6_port;
    } else {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        *family = AF_INET;
        *ip     = (const uint8_t *)&s4->sin_addr;
        *iplen  = 4;
        *port   = s4->sin_port;
    }
}

static bool sockaddr_equal(const struct sockaddr_storage *a, socklen_t alen,
                            const struct sockaddr *b, socklen_t blen)
{
    if (alen == 0 || blen == 0)
        return false;

    int fa, fb;
    const uint8_t *ipa, *ipb;
    size_t la, lb;
    uint16_t pa, pb;

    sockaddr_norm((const struct sockaddr *)a, &fa, &ipa, &la, &pa);
    sockaddr_norm(b, &fb, &ipb, &lb, &pb);

    return fa == fb && la == lb && pa == pb && memcmp(ipa, ipb, la) == 0;
}

/*
 * Find the session a datagram belongs to, or create a responder
 * session for a fresh HARD_RESET.  Returns the slot index or -1.
 *
 * Wire cleartext: buf[0] = opcode/key_id, buf[1..8] = sender session-id.
 */
static int demux(struct app_ctx *ctx, const uint8_t *buf, size_t len,
                  const struct sockaddr *src, socklen_t srclen)
{
    if (len < 1 + SESSION_ID_SIZE)
        return -1;

    uint8_t opcode, key_id;
    pkt_header_decode(buf[0], &opcode, &key_id);
    const uint8_t *sender_sid = buf + 1;

    /* 1. Match by the peer's session-id (survives address float) */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        struct session *s = ctx->slots[i];
        if (s && s->peer_session_id_known &&
            memcmp(s->peer_session_id, sender_sid, SESSION_ID_SIZE) == 0)
            return i;
    }

    /* 2. Match by source address (nascent handshake, sid not yet known) */
    int addr_slot = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        struct session *s = ctx->slots[i];
        if (s && sockaddr_equal(&s->cfg.peer_addr, s->cfg.peer_addrlen,
                                src, srclen)) {
            addr_slot = i;
            break;
        }
    }

    if (opcode != P_CONTROL_HARD_RESET_CLIENT_V2)
        return addr_slot; /* -1 = stray packet, dropped by caller */

    /*
     * HARD_RESET_CLIENT_V2 from this address.
     *
     * - matching slot with an unknown peer sid: same nascent handshake
     *   retransmitting — deliver to it.
     * - matching slot with a DIFFERENT known sid (checked in step 1):
     *   the remote restarted — recycle the old session.
     * - no slot: brand-new inbound connection.
     */
    if (addr_slot >= 0) {
        struct session *s = ctx->slots[addr_slot];
        if (!s->peer_session_id_known)
            return addr_slot;

        fprintf(stderr, "uovpn: peer restart detected, recycling session\n");
        session_destroy(ctx, addr_slot, false);
        schedule_reconnect(ctx, addr_slot);
    }

    return session_create(ctx, false, src, srclen, -1);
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

    static struct app_ctx ctx;
    ctx.args         = &a;
    ctx.next_peer_id = 1;
    ctx.remote_count = a.remote_count;
    ctx.main_ep      = (struct dco_ep){ .ctx = &ctx, .remote = -1 };
    for (int i = 0; i < a.remote_count; i++) {
        ctx.remotes[i].spec    = a.remotes[i];
        ctx.remotes[i].slot    = -1;
        ctx.remotes[i].backoff = BACKOFF_INITIAL;
        ctx.remotes[i].dco     = NULL;
        ctx.remotes[i].udp_fd  = -1;
        ctx.remote_eps[i]      = (struct dco_ep){ .ctx = &ctx, .remote = i };
    }

    /* DCO callbacks */
    struct dco_callbacks dco_cbs = {
        .peer_del        = on_peer_del,
        .peer_float      = on_peer_float,
        .key_swap_needed = on_key_swap_needed,
    };

    /* Create the ovpn interface in multi-peer mode */
    ctx.dco = dco_new(a.dev, DCO_MODE_MP, &dco_cbs, &ctx.main_ep);
    if (!ctx.dco && errno == EEXIST) {
        /* A previous instance crashed without cleaning up: its ovpn
         * interface (with stale peers and keys) is still around.
         * Delete and recreate it — but only if it really is an ovpn
         * link, never someone else's interface. */
        fprintf(stderr, "uovpn: stale %s interface found (previous crash?),"
                        " recreating\n", a.dev);
        char cmd[192];
        snprintf(cmd, sizeof(cmd),
                 "ip -d link show dev %s | grep -qw ovpn"
                 " && ip link del dev %s", a.dev, a.dev);
        if (system(cmd) == 0)
            ctx.dco = dco_new(a.dev, DCO_MODE_MP, &dco_cbs, &ctx.main_ep);
    }
    if (!ctx.dco) {
        fprintf(stderr, "uovpn: dco_new(%s) failed: %s\n",
                a.dev, strerror(errno));
        return 1;
    }

    ctx.udp_fd = create_udp_socket(a.port, &ctx.udp_family);
    if (ctx.udp_fd < 0)
        goto err_dco;

    /* Load the tls-crypt key in both directional variants */
    int kret = a.tls_crypt_inline
        ? tls_wrap_key_load_both_mem(a.tls_crypt_inline,
                                      &ctx.initiator_key, &ctx.responder_key)
        : tls_wrap_key_load_both(a.tls_crypt_file,
                                  &ctx.initiator_key, &ctx.responder_key);
    if (kret < 0) {
        fprintf(stderr, "uovpn: failed to load tls-crypt key\n");
        goto err_udp;
    }

    /* Local VPN address + link up (per-peer routes come later) */
    if (configure_local_tun(&a) < 0)
        goto err_udp;
    fprintf(stderr, "uovpn: tunnel %s is up\n", a.dev);

    /* Pull mode: a dedicated P2P ovpn device + UDP socket per remote
     * (see struct remote_slot for the peer-id collision rationale) */
    for (int i = 0; a.pull && i < ctx.remote_count; i++) {
        struct remote_slot *rs = &ctx.remotes[i];
        char cmd[64];
        int fam;

        snprintf(rs->ifname, sizeof(rs->ifname), "%sp%d", a.dev, i);
        rs->dco = dco_new(rs->ifname, DCO_MODE_P2P, &dco_cbs,
                          &ctx.remote_eps[i]);
        if (!rs->dco) {
            fprintf(stderr, "uovpn: dco_new(%s) failed: %s\n",
                    rs->ifname, strerror(errno));
            goto err_pull;
        }
        rs->udp_fd = create_udp_socket(0, &fam); /* ephemeral port */
        if (rs->udp_fd < 0)
            goto err_pull;
        snprintf(cmd, sizeof(cmd), "ip link set dev %s up", rs->ifname);
        if (system(cmd) != 0) {
            fprintf(stderr, "uovpn: failed: %s\n", cmd);
            goto err_pull;
        }
        fprintf(stderr, "uovpn: tunnel %s is up (pull, remote %s)\n",
                rs->ifname, rs->spec);
    }

    /* Initiate a session per configured remote */
    for (int i = 0; i < ctx.remote_count; i++) {
        if (remote_connect(&ctx, i) < 0) {
            /* schedule a retry rather than aborting */
            ctx.remotes[i].retry_at = time(NULL) + ctx.remotes[i].backoff;
            fprintf(stderr, "uovpn: initial connect to %s failed, retrying\n",
                    ctx.remotes[i].spec);
        }
    }

    /* Event loop: main socket + main DCO fd, then per pulled remote
     * its socket and DCO fd */
    struct pollfd fds[2 + 2 * MAX_REMOTES];
    int nfds = 0;
    fds[nfds].fd     = ctx.udp_fd;
    fds[nfds++].events = POLLIN;
    fds[nfds].fd     = dco_get_fd(ctx.dco);
    fds[nfds++].events = POLLIN;
    const int rfd_base = nfds;
    for (int i = 0; a.pull && i < ctx.remote_count; i++) {
        fds[nfds].fd     = ctx.remotes[i].udp_fd;
        fds[nfds++].events = POLLIN;
        fds[nfds].fd     = dco_get_fd(ctx.remotes[i].dco);
        fds[nfds++].events = POLLIN;
    }

    while (!g_stop) {
        int n = poll(fds, (nfds_t)nfds, 1000 /* 1-second tick */);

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
            ssize_t len = recvfrom(ctx.udp_fd, pkt, sizeof(pkt), 0,
                                   (struct sockaddr *)&src, &srclen);
            if (len > 0) {
                int slot = demux(&ctx, pkt, (size_t)len,
                                  (struct sockaddr *)&src, srclen);
                if (slot >= 0)
                    session_recv_packet(ctx.slots[slot], pkt, (size_t)len,
                                         (struct sockaddr *)&src, srclen);
            }
        }

        /* DCO kernel events (may destroy slots via on_peer_del) */
        if (fds[1].revents & POLLIN)
            dco_process_events(ctx.dco);

        /* Per-remote sockets and DCO events (pull mode).  No demux
         * needed: each socket talks to exactly one server. */
        for (int i = 0; a.pull && i < ctx.remote_count; i++) {
            struct remote_slot *rs = &ctx.remotes[i];

            if (fds[rfd_base + 2 * i].revents & POLLIN) {
                uint8_t pkt[MAX_PKT_SIZE + 512];
                struct sockaddr_storage src;
                socklen_t srclen = sizeof(src);
                ssize_t len = recvfrom(rs->udp_fd, pkt, sizeof(pkt), 0,
                                       (struct sockaddr *)&src, &srclen);
                if (len > 0 && rs->slot >= 0)
                    session_recv_packet(ctx.slots[rs->slot],
                                         pkt, (size_t)len,
                                         (struct sockaddr *)&src, srclen);
            }
            if (fds[rfd_base + 2 * i + 1].revents & POLLIN)
                dco_process_events(rs->dco);
        }

        /* Per-second housekeeping */
        time_t now = time(NULL);

        for (int i = 0; i < MAX_SESSIONS; i++) {
            struct session *s = ctx.slots[i];
            if (!s)
                continue;

            session_tick(s);

            /* ACTIVE transition: log + reset the remote's backoff */
            if (!ctx.was_active[i] && session_is_active(s)) {
                ctx.was_active[i] = true;
                fprintf(stderr, "uovpn: peer %u (%s) is up\n",
                        s->cfg.dco_peer_id,
                        s->peer_vpn4_set ? s->peer_vpn4_str :
                        s->peer_vpn6_set ? s->peer_vpn6_str : "no VPN IP");
                int r = slot_of_remote(&ctx, i);
                if (r >= 0)
                    ctx.remotes[r].backoff = BACKOFF_INITIAL;
            }

            /* Failed or stalled sessions */
            if (s->state == SESS_ERROR ||
                session_handshake_stalled(s, now, HANDSHAKE_TIMEOUT)) {
                fprintf(stderr, "uovpn: session for peer %u %s\n",
                        s->cfg.dco_peer_id,
                        s->state == SESS_ERROR ? "failed"
                                               : "timed out during handshake");
                session_destroy(&ctx, i, false);
                schedule_reconnect(&ctx, i);
            }
        }

        /* Reconnect scheduler */
        for (int i = 0; i < ctx.remote_count; i++) {
            struct remote_slot *rs = &ctx.remotes[i];
            if (rs->slot < 0 && rs->retry_at != 0 && now >= rs->retry_at) {
                fprintf(stderr, "uovpn: reconnecting to %s\n", rs->spec);
                if (remote_connect(&ctx, i) < 0) {
                    rs->retry_at = now + rs->backoff;
                    rs->backoff  = rs->backoff * 2 > BACKOFF_MAX
                                       ? BACKOFF_MAX : rs->backoff * 2;
                }
            }
        }
    }

    fprintf(stderr, "uovpn: shutting down\n");
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (ctx.slots[i])
            session_destroy(&ctx, i, false);

err_pull:
    for (int i = 0; i < ctx.remote_count; i++) {
        if (ctx.remotes[i].udp_fd >= 0)
            close(ctx.remotes[i].udp_fd);
        if (ctx.remotes[i].dco)
            dco_free(ctx.remotes[i].dco);
    }
err_udp:
    close(ctx.udp_fd);
err_dco:
    dco_free(ctx.dco);
    return 0;
}
