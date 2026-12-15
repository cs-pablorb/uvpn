// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of a session's <peer> trust: matching a presented
 * certificate by public key or fingerprint, and vetting the VPN IPs the
 * matched peer claims against its pins.  The session source is included so
 * its static helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#include "src/session.c"

#include "unit.h"

/* A fresh ML-DSA-65 key */
static EVP_PKEY *new_key(void)
{
	uint8_t seed[RAWKEY_LEN];

	if (RAND_bytes(seed, sizeof(seed)) != 1)
		exit(2);
	return rawkey_from_seed(seed);
}

/* The pubkey value pinning @k, malloc'd */
static char *pin_of(EVP_PKEY *k)
{
	uint8_t h[RAWKEY_LEN];
	char *b64 = malloc(RAWKEY_B64_LEN + 1);

	if (!b64 || rawkey_pub_hash(k, h) < 0)
		exit(2);
	rawkey_encode(h, b64);
	return b64;
}

/* A self-signed certificate of a fresh key (in @key, if not NULL) */
static X509 *new_cert(const char *cn, EVP_PKEY **key)
{
	EVP_PKEY *k = new_key();
	X509 *x = k ? rawkey_self_signed_cert(k, cn) : NULL;

	if (!x)
		exit(2);
	if (key)
		*key = k;
	else
		EVP_PKEY_free(k);
	return x;
}

static void fingerprint(X509 *x, uint8_t out[32])
{
	unsigned int n = 32;

	if (!X509_digest(x, EVP_sha256(), out, &n) || n != 32)
		exit(2);
}

static struct session *new_session(const struct peer_id *peers,
				   const int *count)
{
	struct session *s = calloc(1, sizeof(*s));

	if (!s)
		exit(2);
	snprintf(s->peer_name, sizeof(s->peer_name), "test");
	s->cfg.peers = peers;
	s->cfg.peer_count = count;
	return s;
}

static void test_peer_entry_accept(void)
{
	EVP_PKEY *k;
	X509 *raw = new_cert("raw", &k);
	char *raw_pub = pin_of(k);
	/* certificate nodes, trusted by fingerprint (a), by public key (b),
	 * or not at all (c) */
	X509 *ca = new_cert("a", NULL), *cb = new_cert("b", NULL),
	     *cc = new_cert("c", NULL);
	char *b_pub = pin_of(X509_get0_pubkey(cb));
	struct peer_id peers[3] = {
		{ .name = "raw", .pubkey_b64 = raw_pub },
		{ .name = "node-a", .has_fp = true },
		/* an X.509 peer pinned by its certificate's public key */
		{ .name = "node-b", .pubkey_b64 = b_pub },
	};
	int count = 3;
	struct session *s;
	uint8_t fp_a[32];

	CHECK(k && raw_pub && raw && b_pub);
	fingerprint(ca, fp_a);
	memcpy(peers[1].fp, fp_a, 32);

	s = new_session(peers, &count);
	CHECK(peer_entry_accept(s, raw) == 1);
	CHECK(!strcmp(s->matched_peer_name, "raw") && !s->matched_fp_set);
	free(s);

	s = new_session(peers, &count);
	CHECK(peer_entry_accept(s, ca) == 1);
	CHECK(!strcmp(s->matched_peer_name, "node-a"));
	/* a fingerprint match records it, for revocation on reload */
	CHECK(s->matched_fp_set && !memcmp(s->matched_fp, fp_a, 32));
	free(s);

	s = new_session(peers, &count);
	CHECK(peer_entry_accept(s, cb) == 1);
	CHECK(!strcmp(s->matched_peer_name, "node-b") && !s->matched_fp_set);
	free(s);

	/* unknown certificate */
	s = new_session(peers, &count);
	unit_log_reset();
	CHECK(peer_entry_accept(s, cc) == 0);
	CHECK(!s->matched_peer_name[0]);
	CHECK_LOG("test: peer matches no configured <peer>");
	CHECK(peer_entry_accept(s, NULL) == 0);
	free(s);

	/* the count is read live: a reload that shrinks the table hides
	 * the entries past it */
	s = new_session(peers, &count);
	count = 1;
	CHECK(peer_entry_accept(s, ca) == 0);
	CHECK(peer_entry_accept(s, raw) == 1);
	free(s);
	count = 3;

	/* no <peer> list at all */
	s = new_session(peers, NULL);
	CHECK(peer_entry_accept(s, raw) == 0);
	free(s);

	/* the first matching entry names the session */
	struct peer_id twice[2] = {
		{ .name = "by-key", .pubkey_b64 = b_pub },
		{ .name = "by-fp", .has_fp = true },
	};
	int two = 2;

	fingerprint(cb, twice[1].fp);
	s = new_session(twice, &two);
	CHECK(peer_entry_accept(s, cb) == 1);
	CHECK(!strcmp(s->matched_peer_name, "by-key") && !s->matched_fp_set);
	free(s);

	X509_free(raw);
	X509_free(ca);
	X509_free(cb);
	X509_free(cc);
	EVP_PKEY_free(k);
	free(raw_pub);
	free(b_pub);
}

static struct peer_id pin_peers[3] = {
	{ .name = "pinned", .vpn_ip4 = "10.0.0.2", .vpn_ip6 = "fd00::2" },
	{ .name = "free" },
	{ .name = "v4only", .vpn_ip4 = "10.0.0.3" },
};
static int pin_count = 3;

static int claim(const char *peer, const char *ip4, const char *ip6,
		 struct vpn_claim *c)
{
	struct session *s = new_session(pin_peers, &pin_count);
	int ret;

	s->cfg.local_vpn_ip4 = "10.0.0.1";
	s->cfg.local_vpn_ip6 = "fd00::1";
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "%s",
		 peer);
	memset(c, 0, sizeof(*c));
	c->has4 = ip4 && inet_pton(AF_INET, ip4, &c->a4) == 1;
	c->has6 = ip6 && inet_pton(AF_INET6, ip6, &c->a6) == 1;
	unit_log_reset();
	ret = vpn_claim_resolve(s, c);
	free(s);
	return ret;
}

static void test_vpn_claim_unacceptable(void)
{
	struct vpn_claim c;
	const char *bad4[] = { "0.1.2.3", "127.0.0.1", "224.0.0.1",
			       "255.255.255.255", "10.0.0.1" /* ours */ };
	const char *bad6[] = { "::", "::1", "ff02::1", "fe80::1",
			       "::ffff:10.0.0.9", "fd00::1" /* ours */ };

	for (size_t i = 0; i < sizeof(bad4) / sizeof(bad4[0]); i++) {
		CHECK(claim("free", bad4[i], NULL, &c) < 0);
		CHECK_LOG("peer claims unacceptable VPN IP");
	}
	for (size_t i = 0; i < sizeof(bad6) / sizeof(bad6[0]); i++) {
		CHECK(claim("free", NULL, bad6[i], &c) < 0);
		CHECK_LOG("peer claims unacceptable VPN IP");
	}
}

static void test_vpn_claim_pins(void)
{
	struct vpn_claim c;
	struct in_addr want4;
	struct in6_addr want6;

	/* unpinned or unmatched: any acceptable address */
	CHECK(claim("free", "10.0.0.9", "fd00::9", &c) == 0);
	CHECK(claim("", "10.0.0.9", NULL, &c) == 0);

	CHECK(claim("pinned", "10.0.0.2", "fd00::2", &c) == 0);
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) < 0);
	CHECK_LOG("peer claims a VPN IP not pinned to <peer> 'pinned'");
	CHECK(claim("pinned", NULL, "fd00::9", &c) < 0);

	/* a pinned address left unannounced is adopted */
	CHECK(claim("pinned", NULL, NULL, &c) == 0);
	inet_pton(AF_INET, "10.0.0.2", &want4);
	inet_pton(AF_INET6, "fd00::2", &want6);
	CHECK(c.has4 && !memcmp(&c.a4, &want4, sizeof(want4)));
	CHECK(c.has6 && !memcmp(&c.a6, &want6, sizeof(want6)));

	/* a family without a pin cannot be claimed */
	CHECK(claim("v4only", "10.0.0.3", "fd00::3", &c) < 0);
	CHECK(claim("v4only", "10.0.0.3", NULL, &c) == 0);
	CHECK(c.has4 && !c.has6);
}

static void test_vpn_claim_live_count(void)
{
	struct vpn_claim c;

	/* a reload dropped the entry: no stale pin is read (its session is
	 * revoked by the reload) */
	pin_count = 2;
	CHECK(claim("v4only", "10.0.0.9", NULL, &c) == 0);
	pin_count = 0;
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) == 0);
	pin_count = 3;
	CHECK(claim("pinned", "10.0.0.9", NULL, &c) < 0);
}

static void test_rekey_identity(void)
{
	struct session *s = new_session(NULL, NULL);

	/* the first handshake fixes the identity */
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "a");
	s->matched_fp_set = true;
	memset(s->matched_fp, 1, 32);
	CHECK(session_check_identity(s) == 0);
	CHECK(s->auth_identity_set && !strcmp(s->auth_peer_name, "a"));
	CHECK(session_check_identity(s) == 0); /* same peer on rekey */

	/* another fingerprint under the same name */
	s->matched_fp[0] = 2;
	unit_log_reset();
	CHECK(session_check_identity(s) < 0);
	CHECK_LOG("presented a different identity on rekey");
	/* a key instead of the fingerprint */
	memset(s->matched_fp, 1, 32);
	s->matched_fp_set = false;
	CHECK(session_check_identity(s) < 0);
	/* another <peer> */
	s->matched_fp_set = true;
	snprintf(s->matched_peer_name, sizeof(s->matched_peer_name), "b");
	CHECK(session_check_identity(s) < 0);
	free(s);
}

int main(void)
{
	unit_init();
	/* the tests making keys need ML-DSA-65, which only OpenSSL builds
	 * have */
	EVP_PKEY *probe = new_key();

	if (probe) {
		RUN(test_peer_entry_accept);
	} else {
		printf("SKIP: the tests making keys (no ML-DSA-65)\n");
	}
	EVP_PKEY_free(probe);
	RUN(test_vpn_claim_unacceptable);
	RUN(test_vpn_claim_pins);
	RUN(test_vpn_claim_live_count);
	RUN(test_rekey_identity);
	return unit_done();
}
