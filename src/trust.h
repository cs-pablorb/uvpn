/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — trust lists: peer-fingerprints and <peer> blocks, indexed
 *
 * A handshake finds its peer by lookup, not by a scan of the list, so a
 * list of thousands costs a handshake no more than a list of one.
 */
#ifndef UVPN_TRUST_H
#define UVPN_TRUST_H

#include <stdbool.h>
#include <stdint.h>

#include <openssl/x509.h>

struct peer_id;

/*
 * A list of SHA-256 fingerprints, on the heap.  fp_list_sort sorts it and
 * drops repeats, making it a set, which fp_list_has and fp_list_same need.
 */
struct fp_list {
	uint8_t (*fp)[32];
	int count;
	int cap;
};

/* Append @fp; -1 when out of memory or past @max entries */
int fp_list_add(struct fp_list *l, const uint8_t fp[32], int max);
void fp_list_sort(struct fp_list *l);
bool fp_list_has(const struct fp_list *l, const uint8_t fp[32]);
/* the same set: both sorted */
bool fp_list_same(const struct fp_list *x, const struct fp_list *y);
/* @dst = a copy of @src (emptied first); -1 when out of memory */
int fp_list_copy(struct fp_list *dst, const struct fp_list *src);
void fp_list_free(struct fp_list *l);

struct peer_ref {
	uint8_t hash[32];
	int peer; /* index in peer_table.list */
};

struct peer_name_ref {
	const char *name;
	int peer;
};

/*
 * The <peer> blocks, in config order, and their indexes: by_hash holds
 * each one's SHA-256, of its DER SubjectPublicKeyInfo for a raw-key one,
 * else its certificate fingerprint; by_name holds each one's name.
 */
struct peer_table {
	struct peer_id *list;
	int count;
	int cap;
	struct peer_ref *by_hash;
	int nhash;
	int nkey; /* raw-key ones among them */
	struct peer_name_ref *by_name;
};

/* A new zeroed entry at the end; NULL when out of memory or full (@max) */
struct peer_id *peer_table_add(struct peer_table *t, int max);
/* Build the name index; -1 on a name used twice (logged) */
int peer_table_index_names(struct peer_table *t);
/*
 * Build the hash index, decoding each pubkey once; -1 on one that is not
 * a valid key (logged).  peer_table_match needs it.
 */
int peer_table_index_keys(struct peer_table *t);
/*
 * The first <peer>, in config order, that @cert matches: by its public
 * key, or by @digest, the SHA-256 of the certificate.  NULL if none.
 */
const struct peer_id *peer_table_match(const struct peer_table *t,
				       X509 *cert, const uint8_t digest[32]);
/* Whether @pe alone accepts @cert (@digest as above) */
bool peer_id_matches(const struct peer_id *pe, X509 *cert,
		     const uint8_t digest[32]);
const struct peer_id *peer_table_by_name(const struct peer_table *t,
					 const char *name);
void peer_table_free(struct peer_table *t);

#endif /* UVPN_TRUST_H */
