// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — transport abstraction (UDP datagram / TCP byte stream)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 *
 * TCP carries every packet (control and data) over one byte stream with a
 * 2-byte big-endian length prefix, exactly as stock OpenVPN and the ovpn
 * kernel module do.  uvpn owns the stream: it prepends the prefix on send
 * (the kernel adds none on its sendmsg control path; only its in-kernel data
 * path frames), strips it on receive, and serialises control + data writes
 * through one ordered send queue so the stream never interleaves a partial
 * frame.  Data packets either ride this same queue (udco hands them back via
 * the libdco data_tx callback) or are framed and sent entirely by the kernel
 * (kernel backend), in which case they never surface here.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>

#include "log.h"
#include "platform.h"
#include "transport.h"

/* Nagle's algorithm coalesces small writes, adding latency and interacting
 * badly with delayed ACKs on a control/data stream that uvpn already frames
 * itself.  Whether disabling it helps bulk throughput is workload-dependent,
 * so it is a benchmarkable knob (UVPN_TCP_NODELAY=1) rather than hard-coded;
 * unset keeps the kernel default (Nagle on).  Applied to the data-carrying
 * sockets only (the listener carries none). */
static void conn_tcp_apply_nodelay(int fd)
{
	const char *env = getenv("UVPN_TCP_NODELAY");

	if (!env || !*env || *env == '0')
		return;
	int one = 1;

	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0)
		logmsg("tcp setsockopt(TCP_NODELAY): %s\n", strerror(errno));
}

void conn_init_udp(struct conn *c, int fd, const struct sockaddr *peer,
		   socklen_t peerlen)
{
	memset(c, 0, sizeof(*c));
	c->tcp = false;
	c->owns_fd = false;
	c->state = CONN_OPEN;
	c->fd = fd;
	c->owner_slot = -1;
	if (peer && peerlen <= sizeof(c->peer)) {
		memcpy(&c->peer, peer, peerlen);
		c->peerlen = peerlen;
	}
}

int conn_tcp_listen(int port, int *family)
{
	/* Dual-stack IPv6 listener with a v4 fallback, mirroring the UDP
	 * socket setup (create_udp_socket in main.c).
	 */
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd >= 0) {
		int off = 0;
		int one = 1;

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

		struct sockaddr_in6 any6 = {
			.sin6_family = AF_INET6,
			.sin6_port = htons((uint16_t)port),
		};

		if (bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0 &&
		    listen(fd, 64) == 0) {
			*family = AF_INET6;
			platform->socket_created(fd);
			return fd;
		}
		close(fd);
	}

	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		logmsg("tcp socket: %s\n", strerror(errno));
		return -1;
	}
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in any4 = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)port),
	};

	if (bind(fd, (struct sockaddr *)&any4, sizeof(any4)) < 0 ||
	    listen(fd, 64) < 0) {
		logmsg("tcp bind/listen: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	platform->socket_created(fd);
	*family = AF_INET;
	return fd;
}

int conn_tcp_connect(struct conn *c, const struct sockaddr *addr,
		     socklen_t alen)
{
	int fd = socket(addr->sa_family,
			SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0) {
		logmsg("tcp socket: %s\n", strerror(errno));
		return -1;
	}
	if (addr->sa_family == AF_INET6) {
		int off = 0; /* allow connecting to v4-mapped destinations */

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
	}
	conn_tcp_apply_nodelay(fd);

	memset(c, 0, sizeof(*c));
	c->tcp = true;
	c->owns_fd = true;
	c->fd = fd;
	c->owner_slot = -1;
	if (alen <= sizeof(c->peer)) {
		memcpy(&c->peer, addr, alen);
		c->peerlen = alen;
	}

	platform->socket_created(fd);

	if (connect(fd, addr, alen) == 0) {
		c->state = CONN_OPEN;
	} else if (errno == EINPROGRESS) {
		c->state = CONN_CONNECTING;
	} else {
		logmsg("tcp connect: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	return 0;
}

int conn_tcp_accept(struct conn *c, int listen_fd)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);
	int fd = accept4(listen_fd, (struct sockaddr *)&ss, &sl,
			 SOCK_NONBLOCK | SOCK_CLOEXEC);

	if (fd < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return -EAGAIN;
		return -1;
	}

	conn_tcp_apply_nodelay(fd);
	memset(c, 0, sizeof(*c));
	c->tcp = true;
	c->owns_fd = true;
	c->state = CONN_OPEN;
	c->fd = fd;
	c->owner_slot = -1;
	if (sl <= sizeof(c->peer)) {
		memcpy(&c->peer, &ss, sl);
		c->peerlen = sl;
	}
	platform->socket_created(fd);
	return 0;
}

int conn_tcp_connected(struct conn *c)
{
	int err = 0;
	socklen_t el = sizeof(err);

	if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
		c->state = CONN_DEAD;
		return -1;
	}
	c->state = CONN_OPEN;
	return conn_flush(c); /* push any HARD_RESET queued while connecting */
}

int conn_flush(struct conn *c)
{
	if (!c->tcp || c->state != CONN_OPEN)
		return 0;

	while (c->txoff < c->txlen) {
		ssize_t n = send(c->fd, c->txbuf + c->txoff,
				 c->txlen - c->txoff, MSG_NOSIGNAL);

		if (n > 0) {
			c->txoff += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			c->want_write = true;
			return 0;
		}
		c->state = CONN_DEAD;
		return -1;
	}
	c->txoff = c->txlen = 0;
	c->want_write = false;
	return 0;
}

int conn_send(struct conn *c, const uint8_t *pkt, size_t len)
{
	if (!c->tcp) {
		ssize_t n = sendto(c->fd, pkt, len, 0,
				   (const struct sockaddr *)&c->peer,
				   c->peerlen);

		return n < 0 ? -1 : 0;
	}

	if (len == 0 || len > MAX_PKT_SIZE) {
		c->state = CONN_DEAD;
		return -1;
	}

	/* Compact any already-drained head so the buffer can grow downward. */
	if (c->txoff) {
		memmove(c->txbuf, c->txbuf + c->txoff, c->txlen - c->txoff);
		c->txlen -= c->txoff;
		c->txoff = 0;
	}

	size_t need = c->txlen + 2 + len;

	if (need > CONN_TXBUF_MAX) {
		logmsg("tcp send queue overflow, dropping peer\n");
		c->state = CONN_DEAD;
		return -1;
	}
	if (need > c->txcap) {
		size_t cap = c->txcap ? c->txcap : 4096;

		while (cap < need)
			cap *= 2;
		uint8_t *nb = realloc(c->txbuf, cap);

		if (!nb) {
			c->state = CONN_DEAD;
			return -1;
		}
		c->txbuf = nb;
		c->txcap = cap;
	}

	c->txbuf[c->txlen++] = (uint8_t)(len >> 8);
	c->txbuf[c->txlen++] = (uint8_t)(len & 0xff);
	memcpy(c->txbuf + c->txlen, pkt, len);
	c->txlen += len;

	if (c->state == CONN_OPEN)
		return conn_flush(c);
	return 0; /* still connecting: flushed once established */
}

int conn_tcp_recv(struct conn *c, conn_recv_cb cb, void *arg)
{
	for (;;) {
		ssize_t n = recv(c->fd, c->rxbuf + c->rxlen,
				 sizeof(c->rxbuf) - c->rxlen, 0);

		if (n == 0) {
			c->state = CONN_DEAD; /* peer closed */
			return -1;
		}
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			c->state = CONN_DEAD;
			return -1;
		}
		c->rxlen += (size_t)n;

		/* Slice out every complete length-prefixed frame. */
		size_t off = 0;

		while (c->rxlen - off >= 2) {
			size_t plen = ((size_t)c->rxbuf[off] << 8) |
				      c->rxbuf[off + 1];

			if (plen == 0 || plen > MAX_PKT_SIZE) {
				c->state = CONN_DEAD; /* bad framing */
				return -1;
			}
			if (c->rxlen - off < 2 + plen)
				break; /* partial packet, wait for more */
			cb(arg, c, c->rxbuf + off + 2, plen);
			off += 2 + plen;
		}
		if (off) {
			memmove(c->rxbuf, c->rxbuf + off, c->rxlen - off);
			c->rxlen -= off;
		}
		/* A complete valid frame always fits, so a full buffer with no
		 * progress can only be garbage: fail closed.
		 */
		if (c->rxlen == sizeof(c->rxbuf)) {
			c->state = CONN_DEAD;
			return -1;
		}
	}
}

bool conn_want_write(const struct conn *c)
{
	return c->tcp && (c->state == CONN_CONNECTING || c->want_write);
}

void conn_free(struct conn *c)
{
	if (!c)
		return;
	if (c->owns_fd && c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	free(c->txbuf);
	c->txbuf = NULL;
	c->txcap = c->txoff = c->txlen = 0;
}
