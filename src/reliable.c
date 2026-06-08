/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — reliability layer (ARQ) for the control channel
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#include <arpa/inet.h>
#include <string.h>

#include "reliable.h"

void reliable_init(struct reliable *rel)
{
    memset(rel, 0, sizeof(*rel));
}

bool reliable_send_window_full(const struct reliable *rel)
{
    for (int i = 0; i < REL_SEND_CAPACITY; i++)
        if (!rel->send[i].active)
            return false;
    return true;
}

int reliable_enqueue(struct reliable *rel, const uint8_t *buf, size_t len,
                      uint8_t opcode)
{
    if (len > MAX_PKT_SIZE)
        return -1; /* would not fit a slot buffer */

    for (int i = 0; i < REL_SEND_CAPACITY; i++) {
        struct rel_entry *e = &rel->send[i];
        if (e->active)
            continue;

        e->active    = true;
        e->packet_id = rel->send_next_id++;
        e->opcode    = opcode;
        e->len       = len;
        memcpy(e->buf, buf, len);
        e->timeout   = REL_INITIAL_TIMEOUT;
        e->next_retx = time(NULL) + e->timeout;
        return (int)e->packet_id;
    }
    return -1; /* window full */
}

void reliable_process_acks(struct reliable *rel, const uint32_t *ack_ids,
                             int n)
{
    for (int a = 0; a < n; a++) {
        for (int i = 0; i < REL_SEND_CAPACITY; i++) {
            if (rel->send[i].active &&
                rel->send[i].packet_id == ack_ids[a]) {
                rel->send[i].active = false;
                break;
            }
        }
    }
}

bool reliable_recv(struct reliable *rel, uint32_t packet_id, uint8_t opcode,
                   const uint8_t *buf, size_t len)
{
    /* Defensive: never copy more than a slot holds (callers already cap
     * to MAX_PKT_SIZE, but keep the primitive self-contained). */
    if (len > MAX_PKT_SIZE)
        return false;

    /* Already delivered (duplicate) */
    if (packet_id < rel->recv_next_id)
        return false;

    /* Check for duplicate in the buffer */
    for (int i = 0; i < REL_RECV_CAPACITY; i++)
        if (rel->recv[i].active && rel->recv[i].packet_id == packet_id)
            return false;

    /* Find a free slot */
    for (int i = 0; i < REL_RECV_CAPACITY; i++) {
        struct rel_entry *e = &rel->recv[i];
        if (e->active)
            continue;
        e->active    = true;
        e->packet_id = packet_id;
        e->opcode    = opcode;
        e->len       = len;
        memcpy(e->buf, buf, len);
        return true;
    }
    return false; /* receive buffer full — drop */
}

const uint8_t *reliable_next_inorder(struct reliable *rel, size_t *len_out,
                                      uint8_t *opcode_out)
{
    for (int i = 0; i < REL_RECV_CAPACITY; i++) {
        struct rel_entry *e = &rel->recv[i];
        if (e->active && e->packet_id == rel->recv_next_id) {
            *len_out    = e->len;
            *opcode_out = e->opcode;
            rel->recv_next_id++;
            e->active = false;
            return e->buf;
        }
    }
    return NULL;
}

struct rel_entry *reliable_retransmit(struct reliable *rel, time_t now)
{
    for (int i = 0; i < REL_SEND_CAPACITY; i++) {
        struct rel_entry *e = &rel->send[i];
        if (!e->active || now < e->next_retx)
            continue;
        /* Exponential backoff */
        e->timeout = e->timeout * 2;
        if (e->timeout > REL_MAX_TIMEOUT)
            e->timeout = REL_MAX_TIMEOUT;
        e->next_retx = now + e->timeout;
        return e;
    }
    return NULL;
}

void reliable_queue_ack(struct reliable *rel, uint32_t packet_id)
{
    struct rel_ack_queue *q = &rel->pending_acks;
    if (q->n >= REL_MAX_ACKS)
        return; /* drop oldest? for now just ignore — sender will retransmit */
    q->ids[q->n++] = packet_id;
}

size_t reliable_write_ack_block(struct reliable *rel,
                                 const uint8_t *remote_sid,
                                 uint8_t *out, size_t out_max)
{
    struct rel_ack_queue *q = &rel->pending_acks;
    size_t need = 1u + (size_t)q->n * 4u + SESSION_ID_SIZE;
    if (need > out_max || q->n == 0) {
        /* Write a zero-ack block (ack_count=0, no session_id needed) */
        if (out_max >= 1) {
            out[0] = 0;
            q->n = 0;
            return 1;
        }
        return 0;
    }

    size_t pos = 0;
    out[pos++] = (uint8_t)q->n;
    for (int i = 0; i < q->n; i++) {
        uint32_t id_net = htonl(q->ids[i]);
        memcpy(out + pos, &id_net, 4);
        pos += 4;
    }
    memcpy(out + pos, remote_sid, SESSION_ID_SIZE);
    pos += SESSION_ID_SIZE;
    q->n = 0;
    return pos;
}

bool reliable_parse_ack_block(struct reliable *rel, const uint8_t **buf,
                               size_t *len)
{
    if (*len < 1)
        return false;

    uint8_t n_acks = (*buf)[0];
    (*buf)++;
    (*len)--;

    if (n_acks == 0)
        return true;

    /* Each ACK is 4 bytes + trailing 8-byte remote session ID */
    size_t need = (size_t)n_acks * 4u + SESSION_ID_SIZE;
    if (*len < need)
        return false;

    uint32_t ack_ids[REL_MAX_ACKS];
    int n = (n_acks > REL_MAX_ACKS) ? REL_MAX_ACKS : (int)n_acks;
    for (int i = 0; i < n; i++) {
        uint32_t id_net;
        memcpy(&id_net, *buf + i * 4, 4);
        ack_ids[i] = ntohl(id_net);
    }

    reliable_process_acks(rel, ack_ids, n);

    *buf += need;
    *len -= need;
    return true;
}
