/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — transport abstraction (UDP datagram / TCP byte stream)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 *
 * A struct conn is a session's link to its peer.  UDP and TCP share one send
 * seam (conn_send); a UDP conn borrows the shared (or per-remote) datagram
 * socket and just sendto()s, while a TCP conn owns its connected/accepted
 * stream socket and adds OpenVPN's framing: every packet (control AND data)
 * is carried with a 2-byte big-endian length prefix on one stream, so the
 * conn owns RX reassembly and a backpressure-aware, single-writer send queue.
 */
#ifndef UVPN_TRANSPORT_H
#define UVPN_TRANSPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "proto.h" /* MAX_PKT_SIZE */

/*
 * RX reassembly buffer.  Sized to hold several maximum frames so one recv()
 * can batch coalesced packets.  A valid frame is always <= 2 + MAX_PKT_SIZE,
 * so a complete frame always fits and the extract+compact loop can never
 * stall (a frame that cannot fit has an out-of-range length and is rejected).
 */
#define CONN_RXBUF_SIZE (6 * (2 + MAX_PKT_SIZE))
/* Cap the TX backlog; a peer that will not drain this much is declared dead. */
#define CONN_TXBUF_MAX (1u << 20)

enum conn_state {
	CONN_CONNECTING, /* TCP: non-blocking connect() in flight */
	CONN_OPEN,
	CONN_DEAD, /* fatal transport error; reaped by the main loop */
};

struct conn {
	bool tcp;
	bool owns_fd; /* close fd in conn_free (TCP yes, borrowed UDP no) */
	enum conn_state state;
	int fd;
	int owner_slot; /* session slot this conn belongs to */

	struct sockaddr_storage peer; /* UDP sendto dest / TCP connected peer */
	socklen_t peerlen;

	/* TCP RX reassembly: a length-prefixed stream is accumulated here and
	 * sliced into complete packets.
	 */
	size_t rxlen;
	uint8_t rxbuf[CONN_RXBUF_SIZE];

	/* TCP TX queue: framed bytes [txoff, txlen) await the socket. */
	uint8_t *txbuf;
	size_t txcap, txoff, txlen;
	bool want_write;
};

/* Per-complete-packet dispatch callback used by conn_tcp_recv(). */
typedef void (*conn_recv_cb)(void *arg, struct conn *c, uint8_t *pkt,
			     size_t len);

/* Initialise a UDP conn around an existing, borrowed datagram socket. */
void conn_init_udp(struct conn *c, int fd, const struct sockaddr *peer,
		   socklen_t peerlen);

/* Create a dual-stack TCP listener bound to @port (mirrors the UDP socket
 * setup).  Returns the listening fd and sets *family, or -1 on error. */
int conn_tcp_listen(int port, int *family);

/* Start a non-blocking TCP connect to @addr, filling @c (state CONNECTING,
 * or OPEN if it completed at once).  Returns 0, -1 on error. */
int conn_tcp_connect(struct conn *c, const struct sockaddr *addr,
		     socklen_t alen);

/* Accept one inbound connection on @listen_fd into @c (state OPEN).  Returns
 * 0 on success, -EAGAIN when nothing is pending, -1 on a fatal accept error. */
int conn_tcp_accept(struct conn *c, int listen_fd);

/* Finish a non-blocking connect (call on POLLOUT while CONNECTING).  Returns
 * 0 when established (state -> OPEN, any queued TX flushed), -1 on failure. */
int conn_tcp_connected(struct conn *c);

/* Send one packet to the peer.  UDP: one datagram.  TCP: length-prefixed and
 * appended to the send queue, then flushed best-effort.  Returns 0 on
 * success, -1 on a fatal transport error (conn marked CONN_DEAD). */
int conn_send(struct conn *c, const uint8_t *pkt, size_t len);

/* Drain queued TCP TX bytes (call on POLLOUT).  Returns 0, -1 fatal. */
int conn_flush(struct conn *c);

/* Read available bytes from a TCP conn and dispatch each complete packet via
 * @cb.  Returns 0 while the connection is alive, -1 when it has closed or
 * erred (EOF / reset / protocol violation) and must be torn down. */
int conn_tcp_recv(struct conn *c, conn_recv_cb cb, void *arg);

/* Does this TCP conn currently want POLLOUT (connecting or with queued TX)? */
bool conn_want_write(const struct conn *c);

/* Release a conn: close the fd if owned and free the TX queue. */
void conn_free(struct conn *c);

#endif /* UVPN_TRANSPORT_H */
