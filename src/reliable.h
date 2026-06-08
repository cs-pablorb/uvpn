/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — reliability layer (ARQ) for the control channel
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UOVPN_RELIABLE_H
#define UOVPN_RELIABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "proto.h"

/* Send window capacity */
#define REL_SEND_CAPACITY   6
/* Receive window capacity */
#define REL_RECV_CAPACITY   12
/* Maximum ACKs we append to one outgoing packet */
#define REL_MAX_ACKS        8

/* Initial retransmission timeout (seconds) */
#define REL_INITIAL_TIMEOUT 2
/* Maximum retransmission timeout (seconds) */
#define REL_MAX_TIMEOUT     60

/* A single slot in the send or receive window */
struct rel_entry {
    bool      active;
    uint32_t  packet_id;
    uint8_t   opcode;           /* control opcode of the (send or recv) packet */
    uint8_t   buf[MAX_PKT_SIZE];
    size_t    len;
    time_t    next_retx;        /* only used in send window */
    int       timeout;          /* current retransmission timeout, seconds */
};

/* Pending ACKs to be written into the next outgoing packet */
struct rel_ack_queue {
    int      n;
    uint32_t ids[REL_MAX_ACKS];
};

struct reliable {
    /* Send side */
    struct rel_entry  send[REL_SEND_CAPACITY];
    uint32_t          send_next_id;   /* next packet_id to assign */

    /* Receive side */
    struct rel_entry  recv[REL_RECV_CAPACITY];
    uint32_t          recv_next_id;   /* next in-order id expected */

    /* Pending ACKs to piggyback on outgoing packets */
    struct rel_ack_queue pending_acks;
};

void reliable_init(struct reliable *rel);

/*
 * reliable_enqueue - copy payload into a send slot and assign a packet_id.
 * Returns the assigned packet_id, or -1 if the send window is full.
 */
int reliable_enqueue(struct reliable *rel, const uint8_t *buf, size_t len,
                      uint8_t opcode);

/*
 * reliable_process_acks - remove send-window entries acknowledged by the peer.
 * @ack_ids: array of acknowledged packet IDs from the remote
 * @n:       number of entries in @ack_ids
 */
void reliable_process_acks(struct reliable *rel, const uint32_t *ack_ids, int n);

/*
 * reliable_recv - hand an incoming packet to the receive window.
 * Returns true if the packet was new and the next in-order payload (or NULL
 * for an out-of-order packet that was buffered) is written to @out / @out_len.
 *
 * The caller must process in-order delivery: call repeatedly with
 * reliable_next_inorder() until it returns NULL.
 */
bool reliable_recv(struct reliable *rel, uint32_t packet_id, uint8_t opcode,
                   const uint8_t *buf, size_t len);

/*
 * reliable_next_inorder - return the next in-order received payload, if any.
 * The returned pointer is valid until the next call.  Returns NULL when no
 * in-order packet is ready.
 */
const uint8_t *reliable_next_inorder(struct reliable *rel, size_t *len_out,
                                      uint8_t *opcode_out);

/*
 * reliable_retransmit - return a send-window entry whose deadline has passed.
 * Returns NULL when nothing needs retransmission.  Bumps the timeout on return.
 * Call in a loop until NULL.
 */
struct rel_entry *reliable_retransmit(struct reliable *rel, time_t now);

/*
 * reliable_send_window_full - true when no more outgoing slots are available.
 */
bool reliable_send_window_full(const struct reliable *rel);

/*
 * reliable_queue_ack - remember that we need to ACK @packet_id in the next
 * outgoing control packet.
 */
void reliable_queue_ack(struct reliable *rel, uint32_t packet_id);

/*
 * reliable_write_ack_block - serialise pending ACKs into @out.
 * Format: ack_count(1) [packet_id(4) × n] remote_session_id(8)
 * Returns number of bytes written.
 */
size_t reliable_write_ack_block(struct reliable *rel,
                                 const uint8_t *remote_sid,
                                 uint8_t *out, size_t out_max);

/*
 * reliable_parse_ack_block - parse the ACK block at the start of an incoming
 * control packet.  Advances *buf / *len past the ACK block.
 * Returns true on success.
 */
bool reliable_parse_ack_block(struct reliable *rel, const uint8_t **buf,
                               size_t *len);

#endif /* UOVPN_RELIABLE_H */
