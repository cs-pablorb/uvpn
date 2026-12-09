// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — minimal mesh-capable OpenVPN daemon
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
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
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/rand.h>
#include <openssl/ssl.h> /* OPENSSL_cleanse (OpenSSL and wolfSSL compat) */

#include "libdco.h"
#include "config.h"
#include "clock.h"
#include "log.h"
#include "platform.h"
#include "proto.h"
#include "rawkey.h"
#include "session.h"
#include "tls_wrap.h"
#include "transport.h"
#include "version.h" /* UVPN_GIT, generated at build time */

#ifndef UVPN_VERSION
#define UVPN_VERSION "dev"
#endif
#ifndef UVPN_GIT
#define UVPN_GIT "unknown"
#endif

#ifndef MAX_SESSIONS
#define MAX_SESSIONS 65536 /* libdco udco's peer limit (wireguard-go's) */
#endif
_Static_assert(MAX_SESSIONS > 0 && MAX_SESSIONS <= (1 << 20),
	       "MAX_SESSIONS out of range");
/* seconds before a stalled session dies (one source of truth in session.h) */
#define HANDSHAKE_TIMEOUT UVPN_HANDSHAKE_WINDOW
#define BACKOFF_INITIAL 1 /* reconnect backoff, seconds            */
#define BACKOFF_MAX 60

/* Inbound (responder) sessions are admitted before the peer has proven
 * anything, so they are rationed: at most PREAUTH_PER_HOST not yet
 * authenticated ones per source host, and one that has not delivered a
 * single valid control packet within PREAUTH_TIMEOUT (an idle TCP
 * connection) is reaped.  See admit_responder().
 */
#define PREAUTH_PER_HOST 4
#define PREAUTH_TIMEOUT 5 /* seconds */
/* ... and at most PREAUTH_MAX of them in all, whatever the table size */
#ifndef PREAUTH_MAX
#define PREAUTH_MAX 256
#endif

#define AUTH_USER_MAX 128
#define AUTH_PASS_MAX 256

/* ------------------------------------------------------------------ */
/* Globals / signal handling                                            */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_reload;

/* Self-pipe for delivering an off-band crtext challenge response into the
 * poll loop from another thread (the embedding uvpn_submit_cr_response API).
 * The write side is a single atomic write of the NUL-terminated text.
 */
static int g_crresp_pipe[2] = { -1, -1 };

/* Global auth-user-pass credentials, loaded once at startup
 * (auth_creds_load): the default for every pulled remote without its own
 * <connection> credentials, kept for the process lifetime because every
 * (re)connect of such a remote needs them, wiped when uvpn_main returns.
 */
static char g_auth_user[AUTH_USER_MAX];
static char g_auth_pass[AUTH_PASS_MAX];

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		g_reload = 1; /* re-read config, diff, apply the delta */
	else
		g_stop = 1;
	/* SIGHUP/SIGINT interrupt poll() with EINTR, so the loop notices the
	 * flag on its next iteration without any extra wakeup machinery.
	 */
}

/* ------------------------------------------------------------------ */
/* Remote endpoint resolution                                           */
/* ------------------------------------------------------------------ */

/*
 * Resolve a remote into a sockaddr.  @host is a bare IP literal or
 * hostname (no brackets, no embedded port) and @port is the UDP port —
 * exactly as OpenVPN's space-separated "remote HOST PORT" provides them,
 * so an IPv6 literal like "2001:db8::1" is passed through verbatim.
 *
 * @family is the bound socket's family: on a dual-stack AF_INET6
 * socket, IPv4 destinations must resolve to v4-mapped IPv6 addresses.
 */
static int resolve_remote(const char *host, int port, int family, int socktype,
			  struct sockaddr_storage *addr, socklen_t *addrlen)
{
	char port_str[8];

	snprintf(port_str, sizeof(port_str), "%d", port);

	struct addrinfo hints = {
		.ai_socktype = socktype,
		.ai_family = family,
		.ai_flags = family == AF_INET6 ? AI_V4MAPPED : 0,
	};
	struct addrinfo *res = NULL;
	int err = getaddrinfo(host, port_str, &hints, &res);

	if (err && family == AF_INET6) {
		/* Android's bionic rejects AI_V4MAPPED (EAI_BADFLAGS) and
		 * other libcs may simply not implement it: resolve
		 * unconstrained and v4-map an IPv4 result by hand below.
		 */
		hints.ai_family = AF_UNSPEC;
		hints.ai_flags = 0;
		err = getaddrinfo(host, port_str, &hints, &res);
	}
	if (err) {
		plogmsg(host, "cannot resolve: %s\n", gai_strerror(err));
		return -1;
	}

	if (family == AF_INET6 && res->ai_family == AF_INET) {
		/* manual ::ffff:a.b.c.d mapping for the dual-stack socket */
		const struct sockaddr_in *v4 =
			(const struct sockaddr_in *)res->ai_addr;
		struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)addr;

		memset(v6, 0, sizeof(*v6));
		v6->sin6_family = AF_INET6;
		v6->sin6_port = v4->sin_port;
		v6->sin6_addr.s6_addr[10] = 0xff;
		v6->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&v6->sin6_addr.s6_addr[12], &v4->sin_addr, 4);
		*addrlen = sizeof(*v6);
		freeaddrinfo(res);
		return 0;
	}

	memcpy(addr, res->ai_addr, res->ai_addrlen);
	*addrlen = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);
	return 0;
}

/* ------------------------------------------------------------------ */
/* UDP socket setup: always bind the listen port                        */
/* ------------------------------------------------------------------ */

/* Size the transport socket's send/receive buffers.  The userspace data plane
 * (udco) carries data packets over this socket; the ~200 KB default rmem/wmem
 * overflows on a fast link and the kernel drops datagrams (seen as TCP
 * retransmits / UDP loss).  SO_*BUFFORCE bypasses the net.core.*mem_max cap
 * when we hold CAP_NET_ADMIN (uvpn's netns), falling back to the capped
 * SO_*BUF.  Only the udco data plane rides this socket (the kernel backend
 * keeps data off it), so this is a udco throughput/loss knob and harmless
 * otherwise.  Tunable via UVPN_UDP_BUF (bytes; 0 disables). */
static void set_udp_buffers(int fd)
{
	const char *env = getenv("UVPN_UDP_BUF");
	int sz = env ? atoi(env) : (4 * 1024 * 1024);

	if (sz <= 0)
		return;
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof(sz)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sz, sizeof(sz)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
}

static int create_udp_socket(int port, int *family)
{
	/* Dual-stack IPv6 socket with v4 fallback */
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd >= 0) {
		int off = 0;

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

		struct sockaddr_in6 any6 = {
			.sin6_family = AF_INET6,
			.sin6_port = htons((uint16_t)port),
		};
		int one = 1;

		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0) {
			*family = AF_INET6;
			set_udp_buffers(fd);
			platform->socket_created(fd);
			return fd;
		}
		close(fd);
	}

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		logmsg("socket: %s\n", strerror(errno));
		return -1;
	}
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in any4 = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)port),
	};
	if (bind(fd, (struct sockaddr *)&any4, sizeof(any4)) < 0) {
		logmsg("bind: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	set_udp_buffers(fd);
	platform->socket_created(fd);
	*family = AF_INET;
	return fd;
}

/* ------------------------------------------------------------------ */
/* Local TUN configuration (once, at startup)                           */
/* ------------------------------------------------------------------ */

static int configure_local_tun(const struct args *a)
{
	if (a->local_vpn4 && platform->addr_add(a->dev, a->local_vpn4, 32) != 0)
		return -1;
	if (a->local_vpn6 &&
	    platform->addr_add(a->dev, a->local_vpn6, 128) != 0)
		return -1;
	return platform->link_up(a->dev);
}

/* ------------------------------------------------------------------ */
/* Application context: session table + reconnect bookkeeping           */
/* ------------------------------------------------------------------ */

struct remote_slot {
	bool used; /* slot occupied (runtime add/remove reuses free slots) */
	bool owned; /* creds were heap-allocated by a runtime add (free them) */
	const char *host; /* remote host (IP literal or hostname) */
	int port; /* remote UDP port */
	int proto; /* enum uvpn_proto, resolved (per-remote or global) */
	char label[80]; /* "host:port" / "[host]:port", for log messages */
	int slot; /* index into slots[], -1 when down */
	int backoff; /* current reconnect backoff, seconds */
	time_t retry_at; /* 0 = no retry scheduled */

	/* Pull mode: every pulled remote gets a dedicated UDP socket.
	 * Stock servers assign peer-ids independently (the first client is
	 * always 0) and stamp them on the data packets they send us, so the
	 * kernel needs the receiving socket to tell same-rx_id server peers
	 * apart on the shared MP device.
	 */
	int udp_fd; /* -1 when not in pull mode */

	/* Credentials this remote's sessions present, resolved once at
	 * startup: a <connection> block's own field where set, otherwise the
	 * global default.  Bare remotes resolve entirely to the globals.
	 */
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	const uint8_t (*fps)[32];
	int fp_count;
	struct tls_wrap_key initiator_key, responder_key;
	/* auth-user-pass sent to this (pulled) server: its <connection>'s own
	 * or the global one; empty = none.  Wiped by remote_free_creds.
	 */
	char auth_user[AUTH_USER_MAX];
	char auth_pass[AUTH_PASS_MAX];
};

/*
 * Session slots grow on demand up to MAX_SESSIONS.  Per-slot bookkeeping
 * (struct slot_meta) carries the hash-chain links and list positions that
 * keep the per-packet and per-wakeup paths independent of the table size:
 *
 *   by_peer_id  dco_peer_id -> slot  (DCO callbacks, slot_of_session)
 *   by_sid      peer session id -> slot  (control-packet demux)
 *   nascent     shared-socket sessions whose peer session id is not known
 *               yet (demux by source address)
 *   tcp         slots with a TCP connection, in slot order (poll set,
 *               reaping)
 *   touched     slots that saw activity since the last tick
 *   preauth     responder sessions not yet authenticated (admission)
 *
 * The session-id hash is keyed per process: the id is chosen by the peer.
 */
enum { SL_NASCENT, SL_TCP, SL_TOUCHED, SL_PREAUTH, SL_COUNT };

struct slot_meta {
	bool was_active;
	bool cr_seen; /* counted in app_ctx.cr_count */
	bool sid_indexed; /* linked in by_sid */
	int pos[SL_COUNT]; /* index in the list, -1 = absent */
	uint32_t next_pid, next_sid; /* hash chains, slot + 1, 0 = end */
};

struct slot_list {
	int *items;
	int n;
};

static bool session_preauth(const struct session *s);

struct app_ctx {
	struct session **slots; /* [cap], NULL = free */
	struct conn **conns; /* [cap] per-session transport; NULL = none */
	struct slot_meta *meta; /* [cap] */
	int cap; /* slots allocated: a power of two, grows to MAX_SESSIONS */
	int nsessions;
	int free_hint; /* every slot below it is in use */
	uint32_t *pid_head, *sid_head; /* [cap] hash buckets, slot + 1 */
	struct slot_list lists[SL_COUNT];
	int *touch_spare; /* [cap] the touched list's second buffer */
	uint64_t sid_k0, sid_k1; /* session-id hash key */
	/* the main loop's poll set, [2 + MAX_REMOTES + cap + 2].  A pass of
	 * the loop uses one set throughout, and may create sessions; so a
	 * grow allocates a new set in next[], adopted at the start of the
	 * next pass, and never frees the one in use.
	 */
	struct poll_set {
		struct pollfd *fds;
		int *pfd_remote, *pfd_conn;
	} pset, pset_next;
	int cr_count; /* sessions awaiting a crtext response */

	struct remote_slot remotes[MAX_REMOTES];
	int remote_count;

	uint32_t next_peer_id;

	/* shared immutable config */
	const struct args *args;
	int proto; /* enum uvpn_proto: this instance's listener transport */
	int udp_fd; /* shared UDP socket (UDP listener mode); -1 in TCP mode */
	int tcp_listen_fd; /* TCP listener (TCP mode); -1 in UDP mode */
	int udp_family; /* AF_INET or AF_INET6 (dual-stack); also resolve family */
	ldco_context_t *dco;
	struct tls_wrap_key initiator_key, responder_key;

	/* Per-poll traffic accumulator: zeroed before each stats poll, then
	 * summed across the active peers by on_peer_stats()
	 */
	uint64_t stats_rx_bytes, stats_tx_bytes;
	uint64_t stats_rx_pkts, stats_tx_pkts;
};

static uint32_t mix32(uint32_t h)
{
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

/* Hash bucket of @key; ctx->cap is a power of two */
static uint32_t slot_bucket(const struct app_ctx *ctx, uint32_t key)
{
	return mix32(key) & (uint32_t)(ctx->cap - 1);
}

#define SIP_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIP_ROUND()                                                    \
	do {                                                           \
		v0 += v1; v1 = SIP_ROTL(v1, 13); v1 ^= v0;             \
		v0 = SIP_ROTL(v0, 32);                                 \
		v2 += v3; v3 = SIP_ROTL(v3, 16); v3 ^= v2;             \
		v0 += v3; v3 = SIP_ROTL(v3, 21); v3 ^= v0;             \
		v2 += v1; v1 = SIP_ROTL(v1, 17); v1 ^= v2;             \
		v2 = SIP_ROTL(v2, 32);                                 \
	} while (0)

/* SipHash-2-4 of the 8-byte session id under the per-process key */
static uint32_t sid_key(const struct app_ctx *ctx, const uint8_t *sid)
{
	uint64_t m, v0 = 0x736f6d6570736575ull ^ ctx->sid_k0,
		    v1 = 0x646f72616e646f6dull ^ ctx->sid_k1,
		    v2 = 0x6c7967656e657261ull ^ ctx->sid_k0,
		    v3 = 0x7465646279746573ull ^ ctx->sid_k1;
	const uint64_t b = (uint64_t)SESSION_ID_SIZE << 56;

	_Static_assert(SESSION_ID_SIZE == 8, "session id is one SipHash word");
	memcpy(&m, sid, 8);
	v3 ^= m;
	SIP_ROUND();
	SIP_ROUND();
	v0 ^= m;
	v3 ^= b;
	SIP_ROUND();
	SIP_ROUND();
	v0 ^= b;
	v2 ^= 0xff;
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	return (uint32_t)(v0 ^ v1 ^ v2 ^ v3);
}

/* Lists are unordered (O(1) swap removal) except the TCP list, which
 * stays in slot order so its sockets are served in the order the fixed
 * table served them; it changes only on TCP connect and teardown.
 */
static void list_add(struct app_ctx *ctx, int l, int slot)
{
	struct slot_list *sl = &ctx->lists[l];
	int p = sl->n;

	if (ctx->meta[slot].pos[l] >= 0)
		return;
	if (l == SL_TCP) {
		while (p > 0 && sl->items[p - 1] > slot) {
			sl->items[p] = sl->items[p - 1];
			ctx->meta[sl->items[p]].pos[l] = p;
			p--;
		}
	}
	sl->items[p] = slot;
	ctx->meta[slot].pos[l] = p;
	sl->n++;
}

static void list_del(struct app_ctx *ctx, int l, int slot)
{
	struct slot_list *sl = &ctx->lists[l];
	int p = ctx->meta[slot].pos[l];

	if (p < 0)
		return;
	ctx->meta[slot].pos[l] = -1;
	sl->n--;
	if (l == SL_TCP) {
		for (; p < sl->n; p++) {
			sl->items[p] = sl->items[p + 1];
			ctx->meta[sl->items[p]].pos[l] = p;
		}
		return;
	}
	if (p < sl->n) {
		int last = sl->items[sl->n];

		sl->items[p] = last;
		ctx->meta[last].pos[l] = p;
	}
}

static void pid_link(struct app_ctx *ctx, int slot)
{
	uint32_t b = slot_bucket(ctx, ctx->slots[slot]->cfg.dco_peer_id);

	ctx->meta[slot].next_pid = ctx->pid_head[b];
	ctx->pid_head[b] = (uint32_t)slot + 1;
}

static void sid_link(struct app_ctx *ctx, int slot)
{
	uint32_t b = slot_bucket(ctx,
				 sid_key(ctx, ctx->slots[slot]->peer_session_id));

	ctx->meta[slot].next_sid = ctx->sid_head[b];
	ctx->sid_head[b] = (uint32_t)slot + 1;
	ctx->meta[slot].sid_indexed = true;
}

/* Remove @slot from a chain starting at @head, linked through @next_of */
static void chain_del(struct app_ctx *ctx, uint32_t *head, int slot, bool sid)
{
	uint32_t *link = head;

	while (*link && *link != (uint32_t)slot + 1) {
		struct slot_meta *m = &ctx->meta[*link - 1];

		link = sid ? &m->next_sid : &m->next_pid;
	}
	if (*link)
		*link = sid ? ctx->meta[slot].next_sid :
			      ctx->meta[slot].next_pid;
}

static void poll_set_free(struct poll_set *ps)
{
	free(ps->fds);
	free(ps->pfd_remote);
	free(ps->pfd_conn);
	memset(ps, 0, sizeof(*ps));
}

/* Double the slot table, re-linking the hash chains; 0 or -1 */
static int slots_grow(struct app_ctx *ctx)
{
	int old = ctx->cap, cap = old ? old * 2 : 64;

	if (old >= MAX_SESSIONS)
		return -1;
	if (!old && RAND_bytes((unsigned char *)&ctx->sid_k0,
			       sizeof(ctx->sid_k0)) != 1)
		return -1;
	if (!old && RAND_bytes((unsigned char *)&ctx->sid_k1,
			       sizeof(ctx->sid_k1)) != 1)
		return -1;

	struct session **slots = realloc(ctx->slots, cap * sizeof(*slots));

	if (!slots)
		return -1;
	ctx->slots = slots;

	struct conn **conns = realloc(ctx->conns, cap * sizeof(*conns));

	if (!conns)
		return -1;
	ctx->conns = conns;

	struct slot_meta *meta = realloc(ctx->meta, cap * sizeof(*meta));

	if (!meta)
		return -1;
	ctx->meta = meta;

	for (int l = 0; l < SL_COUNT; l++) {
		int *items = realloc(ctx->lists[l].items, cap * sizeof(*items));

		if (!items)
			return -1;
		ctx->lists[l].items = items;
	}

	int *spare = realloc(ctx->touch_spare, cap * sizeof(*spare));

	if (!spare)
		return -1;
	ctx->touch_spare = spare;

	size_t nfds = 2 + MAX_REMOTES + (size_t)cap + 2;
	struct poll_set ps = {
		.fds = malloc(nfds * sizeof(*ps.fds)),
		.pfd_remote = malloc(nfds * sizeof(int)),
		.pfd_conn = malloc(nfds * sizeof(int)),
	};

	if (!ps.fds || !ps.pfd_remote || !ps.pfd_conn) {
		poll_set_free(&ps);
		return -1;
	}
	poll_set_free(&ctx->pset_next); /* an unadopted one from this pass */
	ctx->pset_next = ps;

	uint32_t *pid_head = calloc(cap, sizeof(*pid_head));
	uint32_t *sid_head = calloc(cap, sizeof(*sid_head));

	if (!pid_head || !sid_head) {
		free(pid_head);
		free(sid_head);
		return -1;
	}

	for (int i = old; i < cap; i++) {
		ctx->slots[i] = NULL;
		ctx->conns[i] = NULL;
		memset(&ctx->meta[i], 0, sizeof(ctx->meta[i]));
		for (int l = 0; l < SL_COUNT; l++)
			ctx->meta[i].pos[l] = -1;
	}
	free(ctx->pid_head);
	free(ctx->sid_head);
	ctx->pid_head = pid_head;
	ctx->sid_head = sid_head;
	ctx->cap = cap;
	for (int i = 0; i < old; i++) {
		if (!ctx->slots[i])
			continue;
		pid_link(ctx, i);
		if (ctx->meta[i].sid_indexed)
			sid_link(ctx, i);
	}
	return 0;
}

static void slots_free(struct app_ctx *ctx)
{
	free(ctx->slots);
	free(ctx->conns);
	free(ctx->meta);
	free(ctx->pid_head);
	free(ctx->sid_head);
	for (int l = 0; l < SL_COUNT; l++)
		free(ctx->lists[l].items);
	free(ctx->touch_spare);
	ctx->touch_spare = NULL;
	poll_set_free(&ctx->pset);
	poll_set_free(&ctx->pset_next);
	ctx->slots = NULL;
	ctx->conns = NULL;
	ctx->meta = NULL;
	ctx->pid_head = ctx->sid_head = NULL;
	memset(ctx->lists, 0, sizeof(ctx->lists));
	ctx->cap = ctx->nsessions = ctx->free_hint = ctx->cr_count = 0;
}

/* The lowest free slot (growing the table if needed), or -1 when full */
static int find_free_slot(struct app_ctx *ctx)
{
	if (ctx->nsessions >= MAX_SESSIONS)
		return -1;
	for (;;) {
		for (int i = ctx->free_hint; i < ctx->cap; i++) {
			if (!ctx->slots[i]) {
				ctx->free_hint = i;
				return i;
			}
		}
		ctx->free_hint = ctx->cap;
		if (slots_grow(ctx) < 0)
			return -1;
	}
}

/* Keep cr_count and the preauth list in step with the session's state */
static void sync_state(struct app_ctx *ctx, int slot)
{
	struct session *s = ctx->slots[slot];
	bool pending = s && s->cr_pending;

	if (pending != ctx->meta[slot].cr_seen) {
		ctx->cr_count += pending ? 1 : -1;
		ctx->meta[slot].cr_seen = pending;
	}
	if (s && session_preauth(s))
		list_add(ctx, SL_PREAUTH, slot);
	else
		list_del(ctx, SL_PREAUTH, slot);
}

static int cmp_int(const void *a, const void *b)
{
	int x = *(const int *)a, y = *(const int *)b;

	return (x > y) - (x < y);
}

static void touch(struct app_ctx *ctx, int slot)
{
	if (slot >= 0 && slot < ctx->cap && ctx->slots[slot])
		list_add(ctx, SL_TOUCHED, slot);
}

/* After a session in @slot processed a packet: index its peer session id
 * once it is known and mark the slot for this wakeup's tick. */
static void after_recv(struct app_ctx *ctx, int slot)
{
	struct session *s = ctx->slots[slot];

	if (!s)
		return;
	if (s->peer_session_id_known && !ctx->meta[slot].sid_indexed) {
		sid_link(ctx, slot);
		list_del(ctx, SL_NASCENT, slot);
	}
	sync_state(ctx, slot);
	touch(ctx, slot);
}

static int slot_of_remote(const struct app_ctx *ctx, int slot)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot == slot)
			return i;
	return -1;
}

/* A free remote slot for a runtime add, or -1 if the table is full. */
static int find_free_remote(const struct app_ctx *ctx)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (!ctx->remotes[i].used)
			return i;
	return -1;
}

/* ------------------------------------------------------------------ */
/* auth-user-pass credentials (two lines: username, password)           */
/* ------------------------------------------------------------------ */

static void auth_creds_parse(const char *text, char *user, char *pass)
{
	/* first line: username, second line: password */
	const char *nl = strchr(text, '\n');

	if (!nl)
		return;
	size_t ulen = (size_t)(nl - text);

	if (ulen >= AUTH_USER_MAX)
		ulen = AUTH_USER_MAX - 1;
	memcpy(user, text, ulen);
	user[ulen] = '\0';

	const char *pw = nl + 1;
	size_t plen = strcspn(pw, "\r\n");

	if (plen >= AUTH_PASS_MAX)
		plen = AUTH_PASS_MAX - 1;
	memcpy(pass, pw, plen);
	pass[plen] = '\0';
}

/* Load credentials from @inline_text (wins) or @file into @user/@pass
 * (AUTH_USER_MAX / AUTH_PASS_MAX).  Nothing configured is fine (0); a
 * configured source yielding no username is an error. */
static int auth_creds_load(const char *file, const char *inline_text,
			   char *user, char *pass)
{
	if (inline_text) {
		auth_creds_parse(inline_text, user, pass);
	} else if (file) {
		FILE *f = fopen(file, "r");
		char buf[512];
		size_t n;

		if (!f) {
			logmsg("uvpn: cannot open auth-user-pass file %s\n",
			       file);
			return -1;
		}
		n = fread(buf, 1, sizeof(buf) - 1, f);
		fclose(f);
		buf[n] = '\0';
		auth_creds_parse(buf, user, pass);
		OPENSSL_cleanse(buf, sizeof(buf));
	}
	if ((inline_text || file) && !user[0]) {
		logmsg("uvpn: auth-user-pass: no credentials found (need two lines: user, pass)\n");
		return -1;
	}
	return 0;
}

/*
 * Fill @rs from a <connection> descriptor @cc: each cert/key/ca field is
 * inline > file > global default (ctx->args), the tls-crypt key is the
 * connection's own (file or base64) or the global one, and the result is
 * validated.  A bare `remote` is just a @cc with only host/port set, so this
 * one helper serves bare remotes, <connection> blocks, and runtime adds
 * alike.  Returns 0, or -1 on a missing/incomplete credential set (logged).
 */
static int setup_remote(struct app_ctx *ctx, struct remote_slot *rs,
			const struct conn_creds *cc)
{
	const struct args *a = ctx->args;
	bool have_global_tc = a->tls_crypt_file || a->tls_crypt_inline;

	rs->host = cc->host;
	rs->port = cc->port ? cc->port : a->port;
	/* per-remote proto wins, else the global --proto, else UDP */
	rs->proto = cc->proto != UVPN_PROTO_UNSET ? cc->proto :
		    a->proto != UVPN_PROTO_UNSET	  ? a->proto :
							    UVPN_PROTO_UDP;
	snprintf(rs->label, sizeof(rs->label),
		 strchr(rs->host, ':') ? "[%s]:%d" : "%s:%d", rs->host, rs->port);
	rs->slot = -1;
	rs->backoff = BACKOFF_INITIAL;
	rs->udp_fd = -1;

	if (cc->cert_inline || cc->cert_file) {
		rs->cert_inline = cc->cert_inline;
		rs->cert_file = cc->cert_inline ? NULL : cc->cert_file;
	} else {
		rs->cert_inline = a->cert_inline;
		rs->cert_file = a->cert_file;
	}
	if (cc->key_inline || cc->key_file) {
		rs->key_inline = cc->key_inline;
		rs->key_file = cc->key_inline ? NULL : cc->key_file;
	} else {
		rs->key_inline = a->key_inline;
		rs->key_file = a->key_file;
	}
	if (cc->ca_inline || cc->ca_file) {
		rs->ca_inline = cc->ca_inline;
		rs->ca_file = cc->ca_inline ? NULL : cc->ca_file;
	} else {
		rs->ca_inline = a->ca_inline;
		rs->ca_file = a->ca_file;
	}
	if (cc->fp_count) {
		rs->fps = cc->fps;
		rs->fp_count = cc->fp_count;
	} else {
		rs->fps = a->fp_count ? a->fps : NULL;
		rs->fp_count = a->fp_count;
	}

	if (cc->tls_crypt) {
		if (tls_wrap_key_load_both_auto(cc->tls_crypt,
						&rs->initiator_key,
						&rs->responder_key) < 0) {
			logmsg("uvpn: %s: failed to load tls-crypt key\n",
			       rs->label);
			return -1;
		}
	} else if (have_global_tc) {
		rs->initiator_key = ctx->initiator_key;
		rs->responder_key = ctx->responder_key;
	} else {
		logmsg("uvpn: %s: tls-crypt required (no global default)\n",
		       rs->label);
		return -1;
	}

	/* auth-user-pass: the connection's own, else the global default */
	if (cc->auth_user_pass_inline || cc->auth_user_pass_file) {
		if (auth_creds_load(cc->auth_user_pass_file,
				    cc->auth_user_pass_inline, rs->auth_user,
				    rs->auth_pass) < 0) {
			logmsg("uvpn: %s: bad auth-user-pass\n", rs->label);
			return -1;
		}
	} else {
		memcpy(rs->auth_user, g_auth_user, sizeof(rs->auth_user));
		memcpy(rs->auth_pass, g_auth_pass, sizeof(rs->auth_pass));
	}

	/* X.509 credential checks only apply in cert mode; raw-key (privkey)
	 * authenticates with the global keypair + <peer> list, so a remote
	 * carries no cert/key/ca of its own there.
	 */
	if (!a->privkey_b64) {
		if ((!rs->cert_file && !rs->cert_inline) ||
		    (!rs->key_file && !rs->key_inline)) {
			logmsg("uvpn: %s: cert and key are required\n",
			       rs->label);
			return -1;
		}
		if (!rs->ca_file && !rs->ca_inline && rs->fp_count == 0) {
			logmsg("uvpn: %s: ca or peer-fingerprint is required\n",
			       rs->label);
			return -1;
		}
	}
	return 0;
}

static char *own_str(const char *s)
{
	return s ? strdup(s) : NULL;
}

/*
 * Deep-copy a runtime-added remote's retained credential strings so they
 * outlive the reload's temporary config buffer (startup remotes instead point
 * into the process-lifetime config buffer and are never owned).  The tls-crypt
 * material is already loaded into the slot's keys by setup_remote, so only the
 * fields a (re)connect re-reads need owning: host and cert/key/ca and the
 * fingerprint table.  Freed by remote_free_creds on removal.
 */
static void remote_own_creds(struct remote_slot *rs)
{
	rs->host = own_str(rs->host);
	rs->cert_file = own_str(rs->cert_file);
	rs->cert_inline = own_str(rs->cert_inline);
	rs->key_file = own_str(rs->key_file);
	rs->key_inline = own_str(rs->key_inline);
	rs->ca_file = own_str(rs->ca_file);
	rs->ca_inline = own_str(rs->ca_inline);
	if (rs->fp_count) {
		uint8_t (*fps)[32] = malloc((size_t)rs->fp_count * 32);

		if (fps) {
			memcpy(fps, rs->fps, (size_t)rs->fp_count * 32);
			rs->fps = fps;
		} else {
			rs->fp_count = 0;
			rs->fps = NULL;
		}
	}
	rs->owned = true;
}

static void remote_free_creds(struct remote_slot *rs)
{
	OPENSSL_cleanse(rs->auth_user, sizeof(rs->auth_user));
	OPENSSL_cleanse(rs->auth_pass, sizeof(rs->auth_pass));
	if (!rs->owned)
		return; /* startup creds live in the config buffer; never freed */
	free((void *)rs->host);
	free((void *)rs->cert_file);
	free((void *)rs->cert_inline);
	free((void *)rs->key_file);
	free((void *)rs->key_inline);
	free((void *)rs->ca_file);
	free((void *)rs->ca_inline);
	free((void *)rs->fps);
	rs->owned = false;
}

/*
 * Create a session in a free slot.  @remote is the index of the
 * initiating remote (-1 for responder sessions): in pull mode it
 * selects the remote's dedicated P2P device and socket.  @conn is the
 * TCP transport (already connected/accepted) for a TCP session, or NULL
 * for UDP (which uses the shared/per-remote datagram socket).  On success
 * the session owns @conn; on failure session_create frees it.
 * Returns the slot index, -1 on error.
 */
static int on_pre_activate(struct session *sess, void *arg);
static bool on_shared_socket(const struct app_ctx *ctx, int slot);

static int session_create(struct app_ctx *ctx, bool is_initiator,
			  const struct sockaddr *peer, socklen_t plen,
			  int remote, struct conn *conn)
{
	int slot = find_free_slot(ctx);

	if (slot < 0) {
		logmsg(
			"uvpn: session table full (%d), dropping peer\n",
			MAX_SESSIONS);
		if (conn) {
			conn_free(conn);
			free(conn);
		}
		return -1;
	}

	struct session *sess = calloc(1, sizeof(*sess));

	if (!sess) {
		if (conn) {
			conn_free(conn);
			free(conn);
		}
		return -1;
	}

	/* An initiated remote (remote >= 0) carries its own resolved
	 * credentials and tls-crypt keys (per-<connection> overrides merged
	 * over the globals at startup); an inbound responder (remote < 0) uses
	 * the global defaults.  A pulled remote additionally talks over its own
	 * UDP socket (the kernel needs it to tell same-rx_id servers apart).
	 */
	const struct remote_slot *cr = remote >= 0 ? &ctx->remotes[remote] : NULL;
	const struct remote_slot *rs =
		(remote >= 0 && ctx->args->pull) ? &ctx->remotes[remote] : NULL;

	struct session_cfg cfg = {
		.is_initiator = is_initiator,
		/* TCP: the connected stream fd; UDP: the shared/per-remote
		 * datagram socket.  conn is non-NULL only for TCP.
		 */
		.udp_fd = conn ? conn->fd : (rs ? rs->udp_fd : ctx->udp_fd),
		.tcp = conn != NULL,
		.conn = conn,
		.peer_addrlen = plen,
		/* an initiated remote logs under its configured host[:port]; a
		 * responder (remote < 0) logs under its source address
		 */
		.peer_spec = remote >= 0 ? ctx->remotes[remote].label : NULL,
		.cert_file = cr ? cr->cert_file : ctx->args->cert_file,
		.cert_inline = cr ? cr->cert_inline : ctx->args->cert_inline,
		.key_file = cr ? cr->key_file : ctx->args->key_file,
		.key_inline = cr ? cr->key_inline : ctx->args->key_inline,
		.ca_file = cr ? cr->ca_file : ctx->args->ca_file,
		.ca_inline = cr ? cr->ca_inline : ctx->args->ca_inline,
		.peer_fingerprints = cr ? cr->fps :
			(ctx->args->fp_count ? ctx->args->fps : NULL),
		.peer_fingerprint_count = cr ? cr->fp_count : ctx->args->fp_count,
		/* only a server we pull from must prove it is a server */
		.remote_cert_tls_server = rs && ctx->args->remote_cert_tls_server,
		/* raw-key (mesh) auth stays global; it cannot be combined with
		 * per-remote <connection> credentials
		 */
		.privkey_b64 = ctx->args->privkey_b64,
		.pubkey_b64 = ctx->args->pubkey_b64,
		.peers = ctx->args->peer_count ? ctx->args->peers : NULL,
		.peer_count = ctx->args->peer_count,
		/* both directions; session_init selects the active one by role,
		 * and a simultaneous-open role flip reselects it
		 */
		.wrap_key_initiator = cr ? cr->initiator_key : ctx->initiator_key,
		.wrap_key_responder = cr ? cr->responder_key : ctx->responder_key,
		.dco = ctx->dco,
		.dco_peer_id = ctx->next_peer_id++,
		.ifname = ctx->args->dev,
		.local_vpn_ip4 = ctx->args->local_vpn4,
		.local_vpn_ip6 = ctx->args->local_vpn6,
		.static_peer_vpn4 = ctx->args->peer_vpn4,
		.static_peer_vpn6 = ctx->args->peer_vpn6,
		.keepalive_interval = ctx->args->keepalive_interval,
		.keepalive_timeout = ctx->args->keepalive_timeout,
		.reneg_sec = ctx->args->reneg_sec,
		.pull = rs != NULL,
		.redirect_gw4 = ctx->args->redirect_gw4,
		.redirect_gw6 = ctx->args->redirect_gw6,
		/* credentials go to a server we pull from, nobody else */
		.auth_user = rs && rs->auth_user[0] ? rs->auth_user : NULL,
		.auth_pass = rs && rs->auth_user[0] ? rs->auth_pass : NULL,
		.pre_activate = on_pre_activate,
		.hook_arg = ctx,
	};
	memcpy(&cfg.peer_addr, peer, plen);

	if (session_init(sess, &cfg) < 0 || session_start(sess) < 0) {
		session_free(sess);
		free(sess);
		if (conn) {
			conn_free(conn);
			free(conn);
		}
		return -1;
	}

	ctx->slots[slot] = sess;
	ctx->conns[slot] = conn; /* NULL for UDP */
	if (conn)
		conn->owner_slot = slot;
	ctx->meta[slot].was_active = false;
	ctx->meta[slot].sid_indexed = false;
	ctx->meta[slot].cr_seen = false;
	ctx->nsessions++;
	pid_link(ctx, slot);
	if (conn)
		list_add(ctx, SL_TCP, slot);
	if (!sess->peer_session_id_known && on_shared_socket(ctx, slot))
		list_add(ctx, SL_NASCENT, slot);
	after_recv(ctx, slot);
	return slot;
}

/*
 * Destroy the session in @slot.  @from_kernel: the kernel already
 * removed the DCO peer (peer_del notification).
 * The slot is cleared BEFORE ldco_del_peer runs so that the kernel's
 * REASON_USERSPACE echo finds no matching slot.
 */
static void session_destroy(struct app_ctx *ctx, int slot, bool from_kernel)
{
	struct session *sess = ctx->slots[slot];

	if (!sess)
		return;

	chain_del(ctx, &ctx->pid_head[slot_bucket(ctx, sess->cfg.dco_peer_id)],
		  slot, false);
	if (ctx->meta[slot].sid_indexed)
		chain_del(ctx,
			  &ctx->sid_head[slot_bucket(ctx,
						     sid_key(ctx, sess->peer_session_id))],
			  slot, true);
	ctx->meta[slot].sid_indexed = false;
	for (int l = 0; l < SL_COUNT; l++)
		if (l != SL_TCP)
			list_del(ctx, l, slot);
	if (ctx->meta[slot].cr_seen) {
		ctx->cr_count--;
		ctx->meta[slot].cr_seen = false;
	}
	ctx->slots[slot] = NULL;
	ctx->meta[slot].was_active = false;
	ctx->nsessions--;
	if (slot < ctx->free_hint)
		ctx->free_hint = slot;

	/* Teardown sends EXIT through the conn (still open), then drops the
	 * DCO peer; only afterwards do we close the transport.
	 */
	session_teardown(sess, from_kernel);
	session_free(sess);
	free(sess);

	if (ctx->conns[slot]) {
		conn_free(ctx->conns[slot]);
		free(ctx->conns[slot]);
		ctx->conns[slot] = NULL;
	}
	list_del(ctx, SL_TCP, slot);
}

/* Schedule a reconnect for the remote owning @slot (if any) */
static void schedule_reconnect(struct app_ctx *ctx, int slot)
{
	int r = slot_of_remote(ctx, slot);

	if (r < 0)
		return; /* responder session: the peer will re-initiate */

	struct remote_slot *rs = &ctx->remotes[r];

	rs->slot = -1;
	rs->retry_at = now_secs() + rs->backoff;
	plogmsg(rs->label, "will reconnect in %ds\n", rs->backoff);
	rs->backoff = rs->backoff * 2 > BACKOFF_MAX ? BACKOFF_MAX :
						      rs->backoff * 2;
}

/* Connect (or reconnect) remote @r; returns 0 on success */
static int remote_connect(struct app_ctx *ctx, int r)
{
	struct remote_slot *rs = &ctx->remotes[r];
	struct sockaddr_storage addr;
	socklen_t addrlen;
	bool tcp = rs->proto == UVPN_PROTO_TCP;

	plogmsg(rs->label, "connecting\n");

	if (resolve_remote(rs->host, rs->port, ctx->udp_family,
			   tcp ? SOCK_STREAM : SOCK_DGRAM, &addr, &addrlen) < 0)
		return -1;

	/* TCP gets its own connecting socket per remote (a stream socket can
	 * neither be the shared listener nor be reused across peers); UDP
	 * sessions ride the shared (or pull per-remote) datagram socket.
	 */
	struct conn *conn = NULL;

	if (tcp) {
		conn = calloc(1, sizeof(*conn));
		if (!conn)
			return -1;
		if (conn_tcp_connect(conn, (struct sockaddr *)&addr, addrlen) <
		    0) {
			free(conn);
			return -1;
		}
	}

	int slot = session_create(ctx, true, (struct sockaddr *)&addr, addrlen,
				  r, conn);
	if (slot < 0)
		return -1; /* session_create freed conn on failure */

	rs->slot = slot;
	rs->retry_at = 0;
	return 0;
}

/* Format a remote's stable identity ("[host]:port" / "host:port"), the key by
 * which a reload matches a desired remote against a running one. */
static void remote_label(char *out, size_t n, const char *host, int port)
{
	snprintf(out, n, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, port);
}

/* Add one initiated remote described by @cc at runtime: take a free slot,
 * resolve its (owned) credentials, open a per-remote socket in pull mode, and
 * connect.  No effect on existing links. */
static void reload_add_remote(struct app_ctx *ctx, const struct conn_creds *cc,
			      bool *keep)
{
	int idx = find_free_remote(ctx);

	if (idx < 0) {
		logmsg("uvpn: reload: remote table full, cannot add %s\n",
		       cc->host);
		return;
	}

	struct remote_slot *rs = &ctx->remotes[idx];

	memset(rs, 0, sizeof(*rs));
	if (setup_remote(ctx, rs, cc) < 0) {
		memset(rs, 0, sizeof(*rs));
		return;
	}
	remote_own_creds(rs);
	rs->used = true;
	keep[idx] = true;

	if (ctx->args->pull) {
		int fam;

		rs->udp_fd = create_udp_socket(0, &fam);
		if (rs->udp_fd < 0) {
			logmsg("uvpn: reload: socket for %s failed\n", rs->label);
			remote_free_creds(rs);
			memset(rs, 0, sizeof(*rs));
			return;
		}
	}

	plogmsg(rs->label, "reload: added\n");
	if (remote_connect(ctx, idx) < 0)
		rs->retry_at = now_secs() + rs->backoff;
}

static bool fp_present(const uint8_t (*fps)[32], int n, const uint8_t *fp)
{
	for (int i = 0; i < n; i++)
		if (memcmp(fps[i], fp, 32) == 0)
			return true;
	return false;
}

static bool str_eq_null(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* @pe (from the running config) is still trusted, with the same VPN IP
 * pins — a changed pin revokes the live session like a removed <peer>
 * (it may hold an address it is no longer allowed). */
static bool peer_present(const struct peer_id *peers, int n,
			 const struct peer_id *pe)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(peers[i].name, pe->name) &&
		    !strcmp(peers[i].pubkey_b64, pe->pubkey_b64) &&
		    str_eq_null(peers[i].vpn_ip4, pe->vpn_ip4) &&
		    str_eq_null(peers[i].vpn_ip6, pe->vpn_ip6))
			return true;
	return false;
}

/* Drop the live session in @slot because its authenticating credential was
 * revoked; an initiated remote is left free to reconnect (and fail until
 * re-trusted), an inbound responder simply will not re-establish. */
static void revoke_session(struct app_ctx *ctx, int slot, const char *why)
{
	plogmsg(ctx->slots[slot]->peer_name, "reload: %s, dropping session\n",
		why);
	session_destroy(ctx, slot, false);
	schedule_reconnect(ctx, slot); /* no-op for responder sessions */
}

/*
 * Reconcile the inbound mesh trust set (peer-fingerprints and raw-key <peer>s)
 * with the new config: a credential dropped from the config revokes any live
 * session that authenticated against it, then the new trust set is adopted so
 * future inbound handshakes use it.  The trust strings live in the (leaked,
 * process-lifetime) config buffer, like the startup ones.
 */
static void reload_trust(struct app_ctx *ctx, const struct args *na)
{
	struct args *la = (struct args *)ctx->args;

	for (int i = 0; i < la->fp_count; i++) {
		if (fp_present(na->fps, na->fp_count, la->fps[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			struct session *ss = ctx->slots[s];

			if (ss && ss->matched_fp_set &&
			    memcmp(ss->matched_fp, la->fps[i], 32) == 0)
				revoke_session(ctx, s, "peer-fingerprint revoked");
		}
	}
	for (int i = 0; i < la->peer_count; i++) {
		if (peer_present(na->peers, na->peer_count, &la->peers[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			struct session *ss = ctx->slots[s];

			if (ss && ss->rawkey_mode && ss->matched_peer_name[0] &&
			    !strcmp(ss->matched_peer_name, la->peers[i].name))
				revoke_session(ctx, s, "<peer> revoked");
		}
	}

	memcpy(la->fps, na->fps, sizeof(la->fps));
	la->fp_count = na->fp_count;
	memcpy(la->peers, na->peers, sizeof(la->peers));
	la->peer_count = na->peer_count;
}

/*
 * Re-read the configuration and apply the difference to the running topology:
 * remotes present only in the new config are added, remotes gone from it are
 * torn down (EXIT notify + per-session route/peer cleanup), and remotes present
 * in both (matched by label) are left strictly untouched.  A parse failure
 * keeps the current topology intact.  Inbound trust is reconciled separately.
 * Runs in the poll-loop thread (the only safe mutation point), so no locking.
 */
static void apply_reload(struct app_ctx *ctx, int argc, char **argv)
{
	struct args na;

	if (parse_args(argc, argv, &na) < 0) {
		logmsg("uvpn: reload: config parse failed, keeping current topology\n");
		return;
	}
	logmsg("uvpn: reload: reconciling topology\n");

	bool keep[MAX_REMOTES] = { false };
	int ndesired = na.remote_count + na.connection_count;

	for (int d = 0; d < ndesired; d++) {
		struct conn_creds bare;
		const struct conn_creds *cc;

		if (d < na.remote_count) {
			bare = (struct conn_creds){
				.host = na.remotes[d],
				.port = na.remote_ports[d],
				.proto = na.remote_protos[d],
			};
			cc = &bare;
		} else {
			cc = &na.connections[d - na.remote_count];
		}

		char label[80];
		int found = -1;

		remote_label(label, sizeof(label), cc->host,
			     cc->port ? cc->port : na.port);
		for (int i = 0; i < MAX_REMOTES; i++)
			if (ctx->remotes[i].used &&
			    !strcmp(ctx->remotes[i].label, label)) {
				found = i;
				break;
			}
		if (found >= 0) {
			keep[found] = true; /* unchanged: leave it alone */
			continue;
		}
		reload_add_remote(ctx, cc, keep);
	}

	/* Remotes no longer in the config: tear down without touching others. */
	bool removed_any = false;

	for (int i = 0; i < MAX_REMOTES; i++) {
		struct remote_slot *rs = &ctx->remotes[i];

		if (!rs->used || keep[i])
			continue;
		plogmsg(rs->label, "reload: removing\n");
		if (rs->slot >= 0)
			session_destroy(ctx, rs->slot, false);
		if (rs->udp_fd >= 0)
			close(rs->udp_fd);
		remote_free_creds(rs);
		memset(rs, 0, sizeof(*rs)); /* used = false */
		removed_any = true;
	}

	/* Reconcile the inbound mesh trust set (add/revoke peers). */
	reload_trust(ctx, &na);

	/* added remotes copied their credentials; the rest never will */
	config_wipe_inline_creds(&na);

	/* A removal shrinks the tun's address/route set; the teardown above
	 * already emitted the addr_del/route_del callbacks, so nudge the embedder
	 * to re-establish its device with what remains (a no-op for a pure add,
	 * whose new session fires configured on its own).  Runs on the poll
	 * thread, keeping the embedder's re-establish on the uvpn thread.
	 */
	if (removed_any && platform->configured)
		platform->configured(ctx->args->dev);
}

/* ------------------------------------------------------------------ */
/* DCO callbacks                                                        */
/* ------------------------------------------------------------------ */

static int slot_by_peer_id(const struct app_ctx *ctx, uint32_t peer_id)
{
	if (!ctx->cap)
		return -1;
	for (uint32_t i = ctx->pid_head[slot_bucket(ctx, peer_id)]; i;
	     i = ctx->meta[i - 1].next_pid)
		if (ctx->slots[i - 1]->cfg.dco_peer_id == peer_id)
			return (int)i - 1;
	return -1;
}

/* Route an off-band crtext response to the session awaiting one.  At most
 * one session is in a pending crtext challenge at a time (the user is acting
 * on it), so target the first such slot.
 */
static void deliver_cr_response(struct app_ctx *ctx, const char *text)
{
	for (int i = 0; i < ctx->cap; i++) {
		struct session *s = ctx->slots[i];

		if (s && s->cr_pending) {
			session_send_cr_response(s, text);
			after_recv(ctx, i);
			return;
		}
	}
}

/* Fired synchronously from each ldco_get_peer_stats() during a stats poll;
 * sums the tunnel-payload counters across the active peers.
 */
static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *st,
			  void *user_data)
{
	struct app_ctx *ctx = user_data;
	(void)peer_id;

	ctx->stats_rx_bytes += st->vpn_rx_bytes;
	ctx->stats_tx_bytes += st->vpn_tx_bytes;
	ctx->stats_rx_pkts += st->vpn_rx_packets;
	ctx->stats_tx_pkts += st->vpn_tx_packets;
}

/* "udco" when the data plane runs in userspace, "kernel" otherwise.  Reliable
 * once the backend is selected: ldco_get_version() reports "userspace" for udco.
 */
static const char *dco_backend_label(void)
{
	return strcmp(ldco_get_version(), "userspace") == 0 ? "udco" : "kernel";
}

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0)
		return; /* already torn down (e.g. our own ldco_del_peer echo) */

	plogmsg(ctx->slots[slot]->peer_name,
		"%s deleted peer %u (reason %d)\n", dco_backend_label(),
		peer_id, (int)reason);

	session_destroy(ctx, slot, true);
	schedule_reconnect(ctx, slot);
}

/* The data plane asks for a key rotation (data-channel packet-id space for
 * the current key is running out): renegotiate ahead of the timer.
 */
static void on_key_swap_needed(uint32_t peer_id, int key_id, void *user_data)
{
	struct app_ctx *ctx = user_data;
	(void)key_id;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0)
		return;

	plogmsg(ctx->slots[slot]->peer_name,
		"%s requests key rotation for peer %u\n", dco_backend_label(),
		peer_id);
	session_rekey_start(ctx->slots[slot]);
	after_recv(ctx, slot);
}

static void on_peer_float(uint32_t peer_id, const struct sockaddr *addr,
			  socklen_t addrlen, void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0 || addrlen > sizeof(ctx->slots[slot]->cfg.peer_addr))
		return;

	memcpy(&ctx->slots[slot]->cfg.peer_addr, addr, addrlen);
	ctx->slots[slot]->cfg.peer_addrlen = addrlen;
}

/* udco hands a data packet back for transmission (TCP peers only).  Route it
 * to the peer's connection, where it is length-prefixed and queued onto the
 * shared control+data stream.  Never fires for UDP peers or the kernel
 * backend.  Returns 0 on enqueue, negative errno to drop.
 */
static int on_data_tx(uint32_t peer_id, const void *buf, size_t len,
		      void *user_data)
{
	struct app_ctx *ctx = user_data;
	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0 || !ctx->conns[slot])
		return -ENOENT; /* peer torn down mid-flight */
	return conn_send(ctx->conns[slot], buf, len);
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
static void sockaddr_norm(const struct sockaddr *sa, int *family,
			  const uint8_t **ip, size_t *iplen, uint16_t *port)
{
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;

		if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
			*family = AF_INET;
			*ip = s6->sin6_addr.s6_addr + 12;
			*iplen = 4;
		} else {
			*family = AF_INET6;
			*ip = s6->sin6_addr.s6_addr;
			*iplen = 16;
		}
		*port = s6->sin6_port;
	} else {
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
		*family = AF_INET;
		*ip = (const uint8_t *)&s4->sin_addr;
		*iplen = 4;
		*port = s4->sin_port;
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

/* True if the session in @slot rides the shared UDP socket, i.e. its
 * datagrams are demuxed by session id / source address (not a pulled
 * remote's own socket, not a TCP connection).
 */
static bool on_shared_socket(const struct app_ctx *ctx, int slot)
{
	const struct session *s = ctx->slots[slot];

	return s && !ctx->conns[slot] && ctx->udp_fd >= 0 &&
	       s->cfg.udp_fd == ctx->udp_fd;
}

static bool sockaddr_same_host(const struct sockaddr_storage *a,
			       const struct sockaddr *b)
{
	int fa, fb;
	const uint8_t *ipa, *ipb;
	size_t la, lb;
	uint16_t pa, pb;

	sockaddr_norm((const struct sockaddr *)a, &fa, &ipa, &la, &pa);
	sockaddr_norm(b, &fb, &ipb, &lb, &pb);
	return fa == fb && la == lb && memcmp(ipa, ipb, la) == 0;
}

/* A responder session still short of an authenticated peer (TLS
 * handshake not completed yet) */
static bool session_preauth(const struct session *s)
{
	return !s->cfg.is_initiator && s->state < SESS_KEY_EXCHANGE;
}

/*
 * May a new inbound session from @src take a slot?  Two rations keep
 * unauthenticated peers from starving the table:
 *
 * - every configured remote that is currently down keeps a slot in
 *   reserve, so inbound traffic can never block our own (re)connects;
 * - at most PREAUTH_PER_HOST sessions per source host may be awaiting
 *   authentication at once (a TCP connection flood from one host, or a
 *   tls-crypt key holder spraying resets).
 */
static bool admit_responder(const struct app_ctx *ctx,
			    const struct sockaddr *src)
{
	int free_slots = MAX_SESSIONS - ctx->nsessions, reserved = 0,
	    preauth = 0;
	const struct slot_list *pl = &ctx->lists[SL_PREAUTH];

	for (int k = 0; k < pl->n; k++) {
		const struct session *s = ctx->slots[pl->items[k]];

		if (sockaddr_same_host(&s->cfg.peer_addr, src))
			preauth++;
	}
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot < 0)
			reserved++;

	static time_t last_log; /* rate-limit: a flood must not flood the log */
	bool log = now_secs() != last_log;

	if (free_slots <= reserved) {
		if (log)
			logmsg("uvpn: session table full (%d, %d reserved for remotes), dropping inbound peer\n",
			       MAX_SESSIONS, reserved);
	} else if (preauth >= PREAUTH_PER_HOST) {
		if (log)
			logmsg("uvpn: too many unauthenticated sessions from one host, dropping inbound peer\n");
	} else if (pl->n >= PREAUTH_MAX) {
		if (log)
			logmsg("uvpn: too many unauthenticated sessions (%d), dropping inbound peer\n",
			       PREAUTH_MAX);
	} else {
		return true;
	}
	if (log)
		last_log = now_secs();
	return false;
}

static int slot_of_session(const struct app_ctx *ctx,
			   const struct session *sess)
{
	int i = slot_by_peer_id(ctx, sess->cfg.dco_peer_id);

	return i >= 0 && ctx->slots[i] == sess ? i : -1;
}

/*
 * session_cfg.pre_activate hook: @sess has just fully authenticated on
 * its initial negotiation and is about to install its keys and routes.
 *
 * Session takeover: any other session on the shared socket with the same
 * peer transport address is a stale predecessor — the peer restarted and
 * re-initiated with a new session id — and is retired now, before the
 * newcomer's DCO peer, VPN IPs and routes go in.  Deferring this to the
 * point of authentication (rather than acting on the bare
 * HARD_RESET_CLIENT, see demux()) means neither a spoofed nor a replayed
 * reset can kill a live session.
 *
 * VPN IP uniqueness: an announced VPN IP is held by one session only.  A
 * newcomer claiming the address of another live session takes it over
 * if both authenticated as the same identity (the same peer, back from a
 * new address after a NAT rebinding or over a new TCP connection, while
 * its old session awaits the keepalive timeout); otherwise it is
 * rejected — first come, first served, and <peer> 'vpn-ip' pins make the
 * assignment authoritative.
 *
 * If a retired predecessor was an initiated remote's session, the remote
 * adopts the newcomer instead of reconnecting: the peer is already up,
 * and a reconnect would only make the far end supersede its session in
 * turn.
 */
static void retire_superseded(struct app_ctx *ctx, int old_slot, int self,
			      const char *why)
{
	struct session *old = ctx->slots[old_slot];
	int r = slot_of_remote(ctx, old_slot);

	plogmsg(old->peer_name,
		"peer %u superseded by authenticated session %u (%s)\n",
		old->cfg.dco_peer_id, ctx->slots[self]->cfg.dco_peer_id, why);
	session_destroy(ctx, old_slot, false);
	if (r < 0)
		return;
	if (slot_of_remote(ctx, self) < 0) {
		ctx->remotes[r].slot = self;
		ctx->remotes[r].retry_at = 0;
	} else {
		schedule_reconnect(ctx, old_slot);
	}
}

static bool same_identity(const struct session *a, const struct session *b)
{
	if (!a->auth_identity_set || !b->auth_identity_set)
		return false;
	if (a->auth_fp_set || b->auth_fp_set)
		return a->auth_fp_set && b->auth_fp_set &&
		       !memcmp(a->auth_fp, b->auth_fp, sizeof(a->auth_fp));
	return a->auth_peer_name[0] &&
	       !strcmp(a->auth_peer_name, b->auth_peer_name);
}

static int on_pre_activate(struct session *sess, void *arg)
{
	struct app_ctx *ctx = arg;
	int self = slot_of_session(ctx, sess);

	if (self < 0)
		return 0;

	for (int i = 0; on_shared_socket(ctx, self) && i < ctx->cap; i++) {
		struct session *old = ctx->slots[i];

		if (i != self && old && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&old->cfg.peer_addr, old->cfg.peer_addrlen,
				   (const struct sockaddr *)&sess->cfg.peer_addr,
				   sess->cfg.peer_addrlen))
			retire_superseded(ctx, i, self, "peer restart");
	}

	for (int i = 0; i < ctx->cap; i++) {
		const struct session *o = ctx->slots[i];

		if (i == self || !o ||
		    !((sess->peer_vpn4_announced && o->peer_vpn4_announced &&
		       !memcmp(&sess->peer_vpn4, &o->peer_vpn4, 4)) ||
		      (sess->peer_vpn6_announced && o->peer_vpn6_announced &&
		       !memcmp(&sess->peer_vpn6, &o->peer_vpn6, 16))))
			continue;
		if (!same_identity(sess, o)) {
			plogmsg(sess->peer_name,
				"peer %u claims a VPN IP already held by %s, rejected\n",
				sess->cfg.dco_peer_id, o->peer_name);
			return -1;
		}
		retire_superseded(ctx, i, self, "same identity, new transport");
	}
	return 0;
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

	/* 1. Match by the peer's session-id (survives address float); the
	 * lowest slot wins, as when the table was scanned in order
	 */
	int sid_slot = -1;

	if (ctx->cap) {
		for (uint32_t i = ctx->sid_head[slot_bucket(ctx,
							    sid_key(ctx, sender_sid))];
		     i; i = ctx->meta[i - 1].next_sid) {
			const struct session *s = ctx->slots[i - 1];

			if (memcmp(s->peer_session_id, sender_sid,
				   SESSION_ID_SIZE) == 0 &&
			    (sid_slot < 0 || (int)i - 1 < sid_slot))
				sid_slot = (int)i - 1;
		}
	}
	if (sid_slot >= 0)
		return sid_slot;

	/* 2. Match by source address: a nascent handshake whose peer sid is
	 * not known yet (an initiator awaiting HARD_RESET_SERVER, or a
	 * simultaneous open).  Only sessions on this shared socket qualify —
	 * pulled remotes and TCP peers have their own transport.  A session
	 * with a known sid is never matched here: anything from it carries
	 * that sid and was matched in step 1.
	 */
	int addr_slot = -1;

	for (int k = 0; k < ctx->lists[SL_NASCENT].n; k++) {
		int i = ctx->lists[SL_NASCENT].items[k];
		struct session *s = ctx->slots[i];

		if (!s->peer_session_id_known && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&s->cfg.peer_addr, s->cfg.peer_addrlen, src,
				   srclen) &&
		    (addr_slot < 0 || i < addr_slot))
			addr_slot = i;
	}

	if (addr_slot >= 0 || opcode != P_CONTROL_HARD_RESET_CLIENT_V2)
		return addr_slot; /* -1 = stray packet, dropped by caller */

	/*
	 * A HARD_RESET_CLIENT_V2 for no known session: a new inbound peer,
	 * or a known one that restarted (new sid from the same address).
	 *
	 * Nothing so far was authenticated, so verify the packet under the
	 * responder tls-crypt key before committing any state: otherwise a
	 * keyless attacker could fill the session table with spoofed resets,
	 * one per source address.  A session an authentic reset seems to
	 * supersede is NOT torn down here either — the reset may be a replay
	 * of a recorded one.  The new session runs its handshake alongside,
	 * and only once it has fully authenticated does on_pre_activate()
	 * retire the old one (the way stock promotes an untrusted session).
	 */
	uint8_t scratch[MAX_PKT_SIZE];
	size_t scratch_len;

	if (len > sizeof(scratch) + TLS_CRYPT_OVERHEAD ||
	    tls_crypt_unwrap(&ctx->responder_key, buf, len, scratch,
			     &scratch_len) < 0)
		return -1;

	if (!admit_responder(ctx, src))
		return -1;

	/* UDP responder: rides the shared datagram socket (no conn).  TCP
	 * responders are created from accept() instead, with their own conn.
	 */
	return session_create(ctx, false, src, srclen, -1, NULL);
}

/* ------------------------------------------------------------------ */
/* Batched UDP receive                                                  */
/* ------------------------------------------------------------------ */

/*
 * With the userspace data plane (udco), data packets surface on this socket.
 * ldco_rx_socket() owns the receive fast path: it batch-drains the socket,
 * decrypts and delivers data packets to the tun itself, and calls us back
 * only for the (rare) control-channel datagrams, which we demux to their
 * session.  On the kernel backend data never surfaces, so every datagram is a
 * control packet.  Keeping this loop inside libdco means every userspace
 * consumer shares one optimal implementation.
 */
struct udp_rx_cb {
	struct app_ctx *ctx;
	struct remote_slot *rs; /* pull-mode per-remote socket, NULL = shared */
};

static void on_udp_control(int fd, const uint8_t *pkt, size_t len,
			   const struct sockaddr *src, socklen_t srclen,
			   void *user_data)
{
	struct udp_rx_cb *cb = user_data;

	(void)fd;
	if (cb->rs) {
		int slot = cb->rs->slot;

		if (slot >= 0) {
			session_recv_packet(cb->ctx->slots[slot], pkt, len, src,
					    srclen);
			after_recv(cb->ctx, slot);
		}
	} else {
		int slot = demux(cb->ctx, pkt, len, src, srclen);

		if (slot >= 0) {
			session_recv_packet(cb->ctx->slots[slot], pkt, len, src,
					    srclen);
			after_recv(cb->ctx, slot);
		}
	}
}

/* Drain @fd, dispatching each datagram.  @rs != NULL is a pull-mode per-remote
 * socket (one session, no demux); NULL is the shared socket. */
static void drain_udp(struct app_ctx *ctx, int fd, struct remote_slot *rs)
{
	struct udp_rx_cb cb = { ctx, rs };

	ldco_rx_socket(ctx->dco, fd, on_udp_control, &cb);
}

/* ------------------------------------------------------------------ */
/* TCP transport: dispatch, accept, reaping                             */
/* ------------------------------------------------------------------ */

/*
 * Dispatch one complete packet pulled off a TCP stream (conn_tcp_recv
 * callback).  No demux is needed: one connection serves exactly one peer.
 * Data packets go to the DCO backend (a no-op for the kernel, where they
 * never surface); everything else is control traffic for the session.
 */
static void on_conn_pkt(void *arg, struct conn *c, uint8_t *pkt, size_t len)
{
	struct app_ctx *ctx = arg;
	uint8_t op = pkt[0] >> P_OPCODE_SHIFT;

	if (op == P_DATA_V2 || op == P_DATA_V1) {
		ldco_rx(ctx->dco, c->fd, pkt, len,
		       (struct sockaddr *)&c->peer, c->peerlen);
	} else if (c->owner_slot >= 0 && ctx->slots[c->owner_slot]) {
		session_recv_packet(ctx->slots[c->owner_slot], pkt, len,
				    (struct sockaddr *)&c->peer, c->peerlen);
		after_recv(ctx, c->owner_slot);
	}
}

/* Accept all pending inbound TCP connections, each becoming a responder
 * session on its own connection (no demux). */
static void accept_tcp(struct app_ctx *ctx)
{
	for (;;) {
		struct conn *conn = calloc(1, sizeof(*conn));

		if (!conn)
			return;

		int r = conn_tcp_accept(conn, ctx->tcp_listen_fd);

		if (r < 0) { /* -EAGAIN (drained) or a fatal accept error */
			free(conn);
			return;
		}
		if (!admit_responder(ctx, (struct sockaddr *)&conn->peer)) {
			conn_free(conn);
			free(conn);
			continue;
		}
		/* session_create takes ownership of conn (frees it on failure) */
		session_create(ctx, false, (struct sockaddr *)&conn->peer,
			       conn->peerlen, -1, conn);
	}
}

/* Tear down any TCP session whose connection has died (EOF, error, or a
 * framing violation marked it CONN_DEAD), and schedule a reconnect. */
static void reap_dead_conns(struct app_ctx *ctx)
{
	/* in slot order; session_destroy shifts the later entries down */
	for (int k = 0; k < ctx->lists[SL_TCP].n;) {
		int i = ctx->lists[SL_TCP].items[k];

		if (!ctx->conns[i] || ctx->conns[i]->state != CONN_DEAD) {
			k++;
			continue;
		}
		plogmsg(ctx->slots[i] ? ctx->slots[i]->peer_name : NULL,
			"tcp connection closed\n");
		session_destroy(ctx, i, false);
		schedule_reconnect(ctx, i);
	}
}

/* ------------------------------------------------------------------ */
/* auth-user-pass credentials (two lines: username, password)           */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */

static int uvpn_run(int argc, char **argv)
{
	struct args a;

	/* re-entry (embedded engine restart): clear a previous stop request */
	g_stop = 0;

	/* One-shot: generate a raw Ed25519 keypair and exit.  Handled before
	 * parse_args (which is strict and would reject the bare option) and
	 * before any device/socket setup. */
	if (argc == 2 && !strcmp(argv[1], "--genkey"))
		return rawkey_genkey_main();
	if (argc == 2 && !strcmp(argv[1], "--genkey-tls-crypt"))
		return tls_wrap_genkey_main();

	logmsg("uvpn " UVPN_VERSION "+" UVPN_GIT
	       " starting up — mesh OpenVPN control channel over DCO\n");

	if (parse_args(argc, argv, &a) < 0) {
		usage(argv[0]);
		return 1;
	}

	/* Raw-key mode: validate every key up front so an unparseable key is
	 * a clear startup error, not a handshake that silently never
	 * authenticates.
	 */
	if (a.privkey_b64) {
		EVP_PKEY *k = rawkey_privkey_from_b64(a.privkey_b64);

		if (!k) {
			logmsg("uvpn: privkey is not a valid base64 key\n");
			return 1;
		}
		EVP_PKEY_free(k);
		for (int i = 0; i < a.peer_count; i++) {
			EVP_PKEY *p =
				rawkey_pubkey_from_b64(a.peers[i].pubkey_b64);

			if (!p) {
				logmsg("uvpn: <peer> '%s': invalid base64 pubkey\n",
				       a.peers[i].name);
				return 1;
			}
			EVP_PKEY_free(p);
		}
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal); /* re-read config + apply topology delta */

	if (auth_creds_load(a.auth_user_pass_file, a.auth_user_pass_inline,
			    g_auth_user, g_auth_pass) < 0)
		return 1;

	if (a.tun_fd >= 0) {
		/* Managed-tun mode: the embedder created (and configures)
		 * the tunnel device; run the userspace data plane over its
		 * fd and report config via "managed-tun:" log lines instead
		 * of touching the system (see platform.h).
		 */
		platform_use_managed_tun();
		setenv("LIBDCO_BACKEND", "userspace", 1);
		ldco_userspace_set_tun_fd(a.tun_fd);
		logmsg("uvpn: managed-tun mode, fd %d\n", a.tun_fd);
	}

	static struct app_ctx ctx;

	slots_free(&ctx); /* a restarted engine starts from an empty table */
	if (slots_grow(&ctx) < 0) {
		logmsg("uvpn: out of memory\n");
		return 1;
	}
	ctx.args = &a;
	ctx.next_peer_id = 1;
	ctx.udp_fd = -1;
	ctx.tcp_listen_fd = -1;
	/* This instance's listener transport (the global --proto, default UDP) */
	ctx.proto = a.proto != UVPN_PROTO_UNSET ? a.proto : UVPN_PROTO_UDP;
	/* Load the global tls-crypt key (both directional variants).  It is
	 * the default for bare remotes and inbound responders; <connection>
	 * blocks may override it per remote.  Loaded here (before the remote
	 * table) so each remote can copy or fall back to it.
	 */
	bool have_global_tc = a.tls_crypt_file || a.tls_crypt_inline;

	if (have_global_tc) {
		int kret = a.tls_crypt_inline ?
				   tls_wrap_key_load_both_mem(a.tls_crypt_inline,
							      &ctx.initiator_key,
							      &ctx.responder_key) :
				   tls_wrap_key_load_both_auto(a.tls_crypt_file,
							       &ctx.initiator_key,
							       &ctx.responder_key);
		if (kret < 0) {
			logmsg("uvpn: failed to load tls-crypt key\n");
			return 1;
		}
	}

	/* Build the initiated-remote table.  Bare `remote`s use the global
	 * credentials and tls-crypt key; <connection> blocks use their own,
	 * inheriting the globals for any field they omit.  The two forms are
	 * mutually exclusive (checked in parse_args), so exactly one of these
	 * loops contributes; the combined count never exceeds MAX_REMOTES.
	 * Label is "[host]:port" for an IPv6 literal, "host:port" otherwise.
	 */
	/* Bare `remote`s and <connection> blocks both resolve through
	 * setup_remote() (a bare remote is a conn_creds with only host/port).
	 */
	ctx.remote_count = 0;
	for (int i = 0; i < a.remote_count; i++) {
		struct conn_creds bare = {
			.host = a.remotes[i],
			.port = a.remote_ports[i],
			.proto = a.remote_protos[i],
		};
		struct remote_slot *rs = &ctx.remotes[ctx.remote_count];

		if (setup_remote(&ctx, rs, &bare) < 0)
			return 1;
		rs->used = true;
		ctx.remote_count++;
	}
	for (int j = 0; j < a.connection_count; j++) {
		struct remote_slot *rs = &ctx.remotes[ctx.remote_count];

		if (setup_remote(&ctx, rs, &a.connections[j]) < 0)
			return 1;
		rs->used = true;
		ctx.remote_count++;
	}
	/* every remote now holds its own copy of its credentials */
	config_wipe_inline_creds(&a);

	/* DCO callbacks.  data_tx is registered unconditionally: it only ever
	 * fires for udco TCP peers (the kernel backend and UDP peers never call
	 * it), so a single registration serves every transport/backend mix.
	 */
	struct ldco_callbacks dco_cbs = {
		.peer_del = on_peer_del,
		.peer_float = on_peer_float,
		.key_swap_needed = on_key_swap_needed,
		.peer_stats = on_peer_stats,
		.data_tx = on_data_tx,
	};

	/* Create the ovpn interface in multi-peer mode */
	if (a.dev) {
		ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs, &ctx);
		if (!ctx.dco && errno == EEXIST) {
			/* A previous instance crashed without cleaning up: its
			 * ovpn interface (with stale peers and keys) is still
			 * around.  Delete and recreate it, but only if it really
			 * is an ovpn link, never someone else's interface.
			 */
			logmsg(
				"uvpn: stale %s interface found (previous crash?), recreating\n",
				a.dev);
			char cmd[192];

			snprintf(cmd, sizeof(cmd),
				 "ip -d link show dev %s | grep -qw ovpn && ip link del dev %s",
				 a.dev, a.dev);
			if (system(cmd) == 0)
				ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs,
						  &ctx);
		}
	} else {
		/* No --dev: use the first uvpnX name that is free.  Try to
		 * create each in turn and advance on EEXIST rather than
		 * checking availability first (which would race with another
		 * instance grabbing the name between check and create).  A
		 * name in use is left alone (it may be another live uvpn).
		 */
		static char devname[IFNAMSIZ];

		for (int i = 0; i < 256; i++) {
			snprintf(devname, sizeof(devname), "uvpn%d", i);
			a.dev = devname;
			ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs, &ctx);
			if (ctx.dco || errno != EEXIST)
				break;
		}
		if (ctx.dco)
			logmsg("uvpn: using interface %s\n", a.dev);
	}
	if (!ctx.dco) {
		logmsg("uvpn: ldco_new(%s) failed: %s\n", a.dev,
			strerror(errno));
		return 1;
	}

	/* Bind the listener for this instance's transport.  TCP and UDP use
	 * different socket types, so exactly one of udp_fd / tcp_listen_fd is
	 * created; ctx.udp_family is the address family used for resolving
	 * remotes (dual-stack AF_INET6 with v4-mapping, or AF_INET fallback).
	 */
	if (ctx.proto == UVPN_PROTO_TCP) {
		ctx.tcp_listen_fd = conn_tcp_listen(a.port, &ctx.udp_family);
		if (ctx.tcp_listen_fd < 0)
			goto err_dco;
	} else {
		ctx.udp_fd = create_udp_socket(a.port, &ctx.udp_family);
		if (ctx.udp_fd < 0)
			goto err_dco;
	}

	/* (tls-crypt keys were loaded with the remote table, above.) */

	/* Local VPN address + link up (per-peer routes come later) */
	if (configure_local_tun(&a) < 0)
		goto err_udp;
	logmsg("uvpn: tunnel %s is up (%s data plane)\n", a.dev, dco_backend_label());

	/* Pull mode: a dedicated UDP socket per remote (see struct
	 * remote_slot for the peer-id collision rationale).  A TCP remote
	 * needs none: its own connection is already per-remote.
	 */
	for (int i = 0; a.pull && i < ctx.remote_count; i++) {
		struct remote_slot *rs = &ctx.remotes[i];
		int fam;

		if (rs->proto == UVPN_PROTO_TCP)
			continue;
		rs->udp_fd = create_udp_socket(0, &fam); /* ephemeral port */
		if (rs->udp_fd < 0)
			goto err_pull;
	}

	/* Initiate a session per configured remote */
	for (int i = 0; i < ctx.remote_count; i++) {
		if (remote_connect(&ctx, i) < 0) {
			/* schedule a retry rather than aborting */
			ctx.remotes[i].retry_at =
				now_secs() + ctx.remotes[i].backoff;
			plogmsg(ctx.remotes[i].label,
				"initial connect failed, retrying\n");
		}
	}

	/* Self-pipe for off-band crtext responses from uvpn_submit_cr_response */
	if (pipe2(g_crresp_pipe, O_NONBLOCK | O_CLOEXEC) < 0)
		g_crresp_pipe[0] = g_crresp_pipe[1] = -1; /* feature unavailable */

	/* Event loop: the listener + DCO fd, then per pulled remote its
	 * dedicated UDP socket, then per TCP session its stream socket, and
	 * last the crtext self-pipe + (while a challenge is pending) stdin.
	 * Rebuilt every iteration (cheap) so reload/connect/teardown changes
	 * appear without disturbing the others.  pfd_remote[] maps a poll slot
	 * to a pull-remote index, pfd_conn[] to a session slot (TCP conn).
	 */
	struct pollfd *fds;
	int *pfd_remote, *pfd_conn;

	time_t last_stats_at = 0; /* cumulative-counter poll cadence */
	time_t last_tick_at = 0; /* last full session_tick pass */

	while (!g_stop) {
		if (g_reload) {
			g_reload = 0;
			apply_reload(&ctx, argc, argv);
		}

		int nfds = 0;

		/* adopt the poll set a grow in the last pass allocated */
		if (ctx.pset_next.fds) {
			poll_set_free(&ctx.pset);
			ctx.pset = ctx.pset_next;
			memset(&ctx.pset_next, 0, sizeof(ctx.pset_next));
		}
		fds = ctx.pset.fds;
		pfd_remote = ctx.pset.pfd_remote;
		pfd_conn = ctx.pset.pfd_conn;

		/* fds[0]: the listener (UDP datagram socket or TCP acceptor) */
		fds[nfds].fd = ctx.proto == UVPN_PROTO_TCP ? ctx.tcp_listen_fd :
							     ctx.udp_fd;
		fds[nfds].events = POLLIN;
		pfd_remote[nfds] = -1;
		pfd_conn[nfds] = -1;
		nfds++;
		fds[nfds].fd = ldco_get_fd(ctx.dco);
		fds[nfds].events = POLLIN;
		pfd_remote[nfds] = -1;
		pfd_conn[nfds] = -1;
		nfds++;
		for (int i = 0; i < MAX_REMOTES; i++) {
			if (!ctx.remotes[i].used || ctx.remotes[i].udp_fd < 0)
				continue; /* udp_fd >= 0 only for pull remotes */
			fds[nfds].fd = ctx.remotes[i].udp_fd;
			fds[nfds].events = POLLIN;
			pfd_remote[nfds] = i;
			pfd_conn[nfds] = -1;
			nfds++;
		}
		for (int k = 0; k < ctx.lists[SL_TCP].n; k++) {
			int i = ctx.lists[SL_TCP].items[k];
			struct conn *c = ctx.conns[i];

			if (!c || !c->tcp || c->state == CONN_DEAD)
				continue;
			fds[nfds].fd = c->fd;
			fds[nfds].events = POLLIN |
					   (conn_want_write(c) ? POLLOUT : 0);
			pfd_remote[nfds] = -1;
			pfd_conn[nfds] = i;
			nfds++;
		}

		/* crtext response sources: the embedding self-pipe (always) and,
		 * while a session awaits a challenge answer, stdin (CLI use).
		 */
		int crresp_idx = -1, stdin_idx = -1;

		if (g_crresp_pipe[0] >= 0) {
			fds[nfds].fd = g_crresp_pipe[0];
			fds[nfds].events = POLLIN;
			pfd_remote[nfds] = pfd_conn[nfds] = -1;
			crresp_idx = nfds++;
		}
		if (ctx.cr_count > 0) {
			fds[nfds].fd = STDIN_FILENO;
			fds[nfds].events = POLLIN;
			pfd_remote[nfds] = pfd_conn[nfds] = -1;
			stdin_idx = nfds++;
		}

		int n = poll(fds, (nfds_t)nfds, 1000 /* 1-second tick */);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s\n", strerror(errno));
			break;
		}

		/* fds[0]: the listener.  TCP accepts new connections; UDP reads
		 * the shared control-plane socket and demuxes.
		 */
		if (fds[0].revents & POLLIN) {
			if (ctx.proto == UVPN_PROTO_TCP)
				accept_tcp(&ctx);
			else
				drain_udp(&ctx, ctx.udp_fd, NULL);
		}

		/* DCO kernel events (may destroy slots via on_peer_del) */
		if (fds[1].revents & POLLIN)
			ldco_process_events(ctx.dco);

		/* Per-remote (pull UDP) and per-session (TCP) sockets. */
		for (int k = 2; k < nfds; k++) {
			if (pfd_remote[k] >= 0) {
				/* Pull-mode UDP socket: one server, no demux. */
				struct remote_slot *rs =
					&ctx.remotes[pfd_remote[k]];

				if (!(fds[k].revents & POLLIN))
					continue;
				drain_udp(&ctx, rs->udp_fd, rs);
			} else if (pfd_conn[k] >= 0) {
				/* TCP connection: connect completion, queued-TX
				 * flush, and framed RX.  A peer dco event above
				 * may have freed this conn (slot now NULL).
				 */
				struct conn *c = ctx.conns[pfd_conn[k]];
				short re = fds[k].revents;

				if (!c)
					continue;
				if (re & (POLLERR | POLLHUP | POLLNVAL)) {
					if (c->state == CONN_CONNECTING)
						conn_tcp_connected(c);
					else
						c->state = CONN_DEAD;
				}
				if (c->state != CONN_DEAD && (re & POLLOUT)) {
					if (c->state == CONN_CONNECTING)
						conn_tcp_connected(c);
					else
						conn_flush(c);
				}
				if (c->state == CONN_OPEN && (re & POLLIN))
					conn_tcp_recv(c, on_conn_pkt, &ctx);
			}
		}

		/* crtext challenge response: from the embedding self-pipe, or
		 * from stdin for CLI use.  The text is delivered to the session
		 * awaiting a response, which sends it as CR_RESPONSE.
		 */
		if (crresp_idx >= 0 && (fds[crresp_idx].revents & POLLIN)) {
			char text[512];
			ssize_t r = read(g_crresp_pipe[0], text, sizeof(text) - 1);

			if (r > 0) {
				text[r] = '\0';
				deliver_cr_response(&ctx, text);
			}
		}
		if (stdin_idx >= 0 && (fds[stdin_idx].revents & POLLIN)) {
			char line[512];
			ssize_t r = read(STDIN_FILENO, line, sizeof(line) - 1);

			if (r > 0) {
				line[r] = '\0';
				line[strcspn(line, "\r\n")] = '\0';
				if (line[0])
					deliver_cr_response(&ctx, line);
			}
		}

		/* Housekeeping.  Every session is ticked once per second (its
		 * timers have one-second resolution); in between, only the
		 * sessions that saw activity this wakeup need their state
		 * machine driven.  The touched list is taken as a snapshot
		 * (and emptied) first, so the pass may destroy sessions freely.
		 */
		time_t now = now_secs();
		bool full_pass = now != last_tick_at;
		struct slot_list *tl = &ctx.lists[SL_TOUCHED];
		int *snap = tl->items, nsnap = tl->n;

		tl->items = ctx.touch_spare;
		ctx.touch_spare = snap;
		tl->n = 0;
		for (int k = 0; k < nsnap; k++)
			ctx.meta[snap[k]].pos[SL_TOUCHED] = -1;
		qsort(snap, nsnap, sizeof(*snap), cmp_int); /* slot order */

		last_tick_at = now;
		for (int k = 0; k < (full_pass ? ctx.cap : nsnap); k++) {
			int i = full_pass ? k : snap[k];
			struct session *s = ctx.slots[i];

			if (!s)
				continue;

			session_tick(s);
			sync_state(&ctx, i);

			/* ACTIVE transition: log + reset the remote's backoff */
			if (!ctx.meta[i].was_active && session_is_active(s)) {
				ctx.meta[i].was_active = true;
				plogmsg(s->peer_name, "peer %u (%s) is up\n",
					s->cfg.dco_peer_id,
					s->peer_vpn4_set ? s->peer_vpn4_str :
					s->peer_vpn6_set ? s->peer_vpn6_str :
							   "no VPN IP");
				int r = slot_of_remote(&ctx, i);

				if (r >= 0)
					ctx.remotes[r].backoff =
						BACKOFF_INITIAL;
			}

			/* Failed or stalled sessions */
			bool idle = !s->cfg.is_initiator &&
				    s->state == SESS_INIT &&
				    now - s->created_at >= PREAUTH_TIMEOUT;

			if (s->state == SESS_ERROR || idle ||
			    session_handshake_stalled(s, now,
						      HANDSHAKE_TIMEOUT)) {
				const char *why =
					s->state == SESS_ERROR ? "failed" :
					idle ? "sent nothing valid, dropped" :
					s->pending_auth_until ?
						"off-band auth timed out" :
						"timed out during handshake";

				plogmsg(s->peer_name,
					"session for peer %u %s\n",
					s->cfg.dco_peer_id, why);
				session_destroy(&ctx, i, false);
				schedule_reconnect(&ctx, i);
			}
		}

		/* Traffic counters every 2s: poll each active peer (the
		 * stats callback fires synchronously and accumulates), then
		 * report the tunnel total for the embedder's UI.
		 */
		if (now - last_stats_at >= 2) {
			last_stats_at = now;
			ctx.stats_rx_bytes = ctx.stats_tx_bytes = 0;
			ctx.stats_rx_pkts = ctx.stats_tx_pkts = 0;
			bool any = false;

			for (int i = 0; i < ctx.cap; i++) {
				struct session *s = ctx.slots[i];

				if (s && session_is_active(s)) {
					ldco_get_peer_stats(ctx.dco,
							   s->cfg.dco_peer_id);
					any = true;
				}
			}
			if (any)
				platform->stats(ctx.stats_rx_bytes,
						ctx.stats_tx_bytes,
						ctx.stats_rx_pkts,
						ctx.stats_tx_pkts);
		}

		/* Reap TCP sessions whose connection died (EOF/error/bad
		 * framing during recv, flush, or a control send this tick).
		 */
		reap_dead_conns(&ctx);

		/* Reconnect scheduler */
		for (int i = 0; i < MAX_REMOTES; i++) {
			struct remote_slot *rs = &ctx.remotes[i];

			if (rs->used && rs->slot < 0 && rs->retry_at != 0 &&
			    now >= rs->retry_at) {
				if (remote_connect(&ctx, i) < 0) {
					rs->retry_at = now + rs->backoff;
					rs->backoff =
						rs->backoff * 2 > BACKOFF_MAX ?
							BACKOFF_MAX :
							rs->backoff * 2;
				}
			}
		}
	}

	logmsg("uvpn: shutting down\n");
	for (int i = 0; i < ctx.cap; i++)
		if (ctx.slots[i])
			session_destroy(&ctx, i, false);

	if (g_crresp_pipe[0] >= 0)
		close(g_crresp_pipe[0]);
	if (g_crresp_pipe[1] >= 0)
		close(g_crresp_pipe[1]);
	/* a late uvpn_submit_cr_response must not write the user's answer
	 * into whatever fd reuses the number */
	g_crresp_pipe[0] = g_crresp_pipe[1] = -1;

err_pull:
	for (int i = 0; i < MAX_REMOTES; i++) {
		if (ctx.remotes[i].udp_fd >= 0)
			close(ctx.remotes[i].udp_fd);
		remote_free_creds(&ctx.remotes[i]);
	}
err_udp:
	if (ctx.udp_fd >= 0)
		close(ctx.udp_fd);
	if (ctx.tcp_listen_fd >= 0)
		close(ctx.tcp_listen_fd);
err_dco:
	ldco_free(ctx.dco);
	slots_free(&ctx);
	return 0;
}

/*
 * Engine entry point (the daemon's main(), and the embedders' restartable
 * engine thread).  The global credentials never outlive a run: they are
 * wiped on entry (whatever a previous run left behind) and on every exit
 * path, so a profile without auth-user-pass can never send the previous
 * profile's credentials to a different server.
 */
int uvpn_main(int argc, char **argv)
{
	OPENSSL_cleanse(g_auth_user, sizeof(g_auth_user));
	OPENSSL_cleanse(g_auth_pass, sizeof(g_auth_pass));

	int ret = uvpn_run(argc, argv);

	OPENSSL_cleanse(g_auth_user, sizeof(g_auth_user));
	OPENSSL_cleanse(g_auth_pass, sizeof(g_auth_pass));
	return ret;
}

/* Embedding API (JNI bridge): ask the main loop to exit cleanly — sessions
 * are torn down (sending the EXIT notify) and the DCO context freed.
 * Async-signal-safe and callable from any thread.
 */
void uvpn_request_stop(void)
{
	g_stop = 1;
}

/* Embedding API (JNI bridge): ask the main loop to re-read its config and
 * apply the topology delta (add/remove servers & peers) without disturbing
 * unchanged links.  The embedder rewrites the config file first, then calls
 * this.  Callable from any thread; the loop picks it up within one tick.
 */
void uvpn_request_reload(void)
{
	g_reload = 1;
}

/* Embedding API (JNI bridge): hand a crtext challenge response (the plaintext
 * the user typed, e.g. a TOTP code) to the running daemon, which sends it as
 * CR_RESPONSE on the pending session's control channel.  Callable from any
 * thread: a single atomic write to the self-pipe the poll loop drains.
 */
void uvpn_submit_cr_response(const char *text)
{
	if (g_crresp_pipe[1] < 0 || !text)
		return;
	size_t len = strlen(text) + 1; /* include the NUL as the record sep */

	if (len > 512)
		return;
	(void)!write(g_crresp_pipe[1], text, len);
}

#ifndef UVPN_NO_MAIN
int main(int argc, char **argv)
{
	return uvpn_main(argc, argv);
}
#endif
