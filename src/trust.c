// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — trust lists: peer-fingerprints and <peer> blocks, indexed
 *
 * See trust.h for the contract.
 */
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "config.h"
#include "log.h"
#include "rawkey.h"
#include "trust.h"

/* Make room for one more element of @size in @*arr; -1 past @max */
static int grow(void **arr, int *cap, int count, size_t size, int max)
{
	if (count < *cap)
		return 0;
	if (count >= max)
		return -1;

	int ncap = *cap ? *cap * 2 : 16;

	if (ncap > max)
		ncap = max;

	void *n = realloc(*arr, (size_t)ncap * size);

	if (!n)
		return -1;
	*arr = n;
	*cap = ncap;
	return 0;
}

static int fp_cmp(const void *a, const void *b)
{
	return memcmp(a, b, 32);
}

int fp_list_add(struct fp_list *l, const uint8_t fp[32], int max)
{
	if (grow((void **)&l->fp, &l->cap, l->count, 32, max) < 0)
		return -1;
	memcpy(l->fp[l->count++], fp, 32);
	return 0;
}

void fp_list_sort(struct fp_list *l)
{
	int n = 0;

	if (l->count < 2)
		return;
	qsort(l->fp, (size_t)l->count, 32, fp_cmp);
	for (int i = 0; i < l->count; i++)
		if (!n || memcmp(l->fp[n - 1], l->fp[i], 32))
			memmove(l->fp[n++], l->fp[i], 32);
	l->count = n;
}

bool fp_list_has(const struct fp_list *l, const uint8_t fp[32])
{
	return l->count &&
	       bsearch(fp, l->fp, (size_t)l->count, 32, fp_cmp) != NULL;
}

bool fp_list_same(const struct fp_list *x, const struct fp_list *y)
{
	if (x->count != y->count)
		return false;
	return !x->count || !memcmp(x->fp, y->fp, (size_t)x->count * 32);
}

int fp_list_copy(struct fp_list *dst, const struct fp_list *src)
{
	fp_list_free(dst);
	if (!src->count)
		return 0;
	dst->fp = malloc((size_t)src->count * 32);
	if (!dst->fp)
		return -1;
	memcpy(dst->fp, src->fp, (size_t)src->count * 32);
	dst->count = dst->cap = src->count;
	return 0;
}

void fp_list_free(struct fp_list *l)
{
	free(l->fp);
	memset(l, 0, sizeof(*l));
}

struct peer_id *peer_table_add(struct peer_table *t, int max)
{
	if (grow((void **)&t->list, &t->cap, t->count, sizeof(*t->list),
		 max) < 0)
		return NULL;

	struct peer_id *pe = &t->list[t->count++];

	memset(pe, 0, sizeof(*pe));
	return pe;
}

/* by hash, then by position: the first of equal keys is the first in the
 * config */
static int ref_cmp(const void *a, const void *b)
{
	const struct peer_ref *x = a, *y = b;
	int c = memcmp(x->hash, y->hash, 32);

	return c ? c : (x->peer > y->peer) - (x->peer < y->peer);
}

static int name_cmp(const void *a, const void *b)
{
	const struct peer_name_ref *x = a, *y = b;

	return strcmp(x->name, y->name);
}

static void drop_keys(struct peer_table *t)
{
	free(t->by_hash);
	t->by_hash = NULL;
	t->nhash = t->nkey = 0;
}

int peer_table_index_names(struct peer_table *t)
{
	free(t->by_name);
	t->by_name = NULL;
	if (!t->count)
		return 0;
	t->by_name = malloc((size_t)t->count * sizeof(*t->by_name));
	if (!t->by_name) {
		logmsg("config: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++)
		t->by_name[i] = (struct peer_name_ref){ t->list[i].name, i };
	qsort(t->by_name, (size_t)t->count, sizeof(*t->by_name), name_cmp);
	for (int i = 1; i < t->count; i++)
		if (!strcmp(t->by_name[i - 1].name, t->by_name[i].name)) {
			logmsg("uvpn: duplicate <peer> name '%s'\n",
			       t->by_name[i].name);
			free(t->by_name);
			t->by_name = NULL;
			return -1;
		}
	return 0;
}

int peer_table_index_keys(struct peer_table *t)
{
	drop_keys(t);
	if (!t->count)
		return 0;
	t->by_hash = malloc((size_t)t->count * sizeof(*t->by_hash));
	if (!t->by_hash) {
		logmsg("uvpn: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++) {
		const struct peer_id *pe = &t->list[i];
		struct peer_ref *r = &t->by_hash[t->nhash++];

		r->peer = i;
		if (pe->has_fp) {
			memcpy(r->hash, pe->fp, 32);
			continue;
		}

		EVP_PKEY *k = pe->pubkey_b64 ?
				      rawkey_pubkey_from_b64(pe->pubkey_b64) :
				      NULL;
		int ok = k && rawkey_pubkey_hash(k, r->hash);

		t->nkey++;

		EVP_PKEY_free(k);
		if (!ok) {
			logmsg("uvpn: <peer> '%s': invalid base64 pubkey\n",
			       pe->name);
			drop_keys(t);
			return -1;
		}
	}
	qsort(t->by_hash, (size_t)t->nhash, sizeof(*t->by_hash), ref_cmp);
	return 0;
}

/* The first entry of @refs[0..n) with @hash, or -1 */
static int ref_find(const struct peer_ref *refs, int n, const uint8_t *hash)
{
	int lo = 0, hi = n;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;

		if (memcmp(refs[mid].hash, hash, 32) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < n && !memcmp(refs[lo].hash, hash, 32) ? lo : -1;
}

/* The first <peer> of kind @fp whose hash is @hash, if it comes before
 * <peer> @best (-1: none yet); else @best */
static int first_match(const struct peer_table *t, const uint8_t *hash,
		       bool fp, int best)
{
	for (int r = ref_find(t->by_hash, t->nhash, hash);
	     r >= 0 && r < t->nhash && !memcmp(t->by_hash[r].hash, hash, 32);
	     r++) {
		int p = t->by_hash[r].peer;

		if (best >= 0 && p >= best)
			break;
		if (t->list[p].has_fp == fp)
			return p;
	}
	return best;
}

const struct peer_id *peer_table_match(const struct peer_table *t,
				       X509 *cert, const uint8_t digest[32])
{
	int best = first_match(t, digest, true, -1);
	uint8_t h[32];

	/* equal hashes of canonical DER: the same key.  Decoding the key is
	 * most of a handshake's cost, so only when a raw key may match */
	if (t->nkey && rawkey_pubkey_hash(X509_get0_pubkey(cert), h))
		best = first_match(t, h, false, best);
	return best >= 0 ? &t->list[best] : NULL;
}

bool peer_id_matches(const struct peer_id *pe, X509 *cert,
		     const uint8_t digest[32])
{
	return pe->has_fp ?
		       CRYPTO_memcmp(digest, pe->fp, 32) == 0 :
		       rawkey_cert_pubkey_matches(cert, pe->pubkey_b64) == 1;
}

const struct peer_id *peer_table_by_name(const struct peer_table *t,
					 const char *name)
{
	int lo = 0, hi = t->by_name ? t->count : 0;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;
		int c = strcmp(t->by_name[mid].name, name);

		if (!c)
			return &t->list[t->by_name[mid].peer];
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

void peer_table_free(struct peer_table *t)
{
	drop_keys(t);
	free(t->by_name);
	free(t->list);
	memset(t, 0, sizeof(*t));
}
