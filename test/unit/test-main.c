// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of the link table: failover alternatives, <pull> and
 * <peer> links, the identity and trust each session gets, reload planning
 * and the inbound gate.  The daemon's source is included so its static
 * helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define UVPN_NO_MAIN
#include "src/main.c"

#include "unit.h"

static struct args A, NA;
static struct app_ctx C;

static int parse_into(struct args *a, const char *text)
{
	char *argv[] = { "uvpn", "--config", (char *)unit_write_file(text),
			 NULL };
	int ret = parse_args(3, argv, a);

	unlink(argv[2]);
	return ret;
}

/* A context running config @text, its links set up (never connected) as
 * at startup */
static void start(const char *text)
{
	memset(&C, 0, sizeof(C));
	if (parse_into(&A, text) < 0) {
		fprintf(stderr, "  bad test config:\n%s%s", text, unit_log);
		exit(2);
	}
	C.args = &A;
	C.have_global_tc = A.tls_crypt_file || A.tls_crypt_inline;
	if (start_links(&C) < 0) {
		fprintf(stderr, "  setup failed:\n%s", unit_log);
		exit(2);
	}
}

static int find_link(const char *label)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (C.remotes[i].used && !strcmp(C.remotes[i].label, label))
			return i;
	return -1;
}

#define TC "tls-crypt tc.key\n"
#define RAWKEY "privkey PRIV\npubkey PUB\n"
#define X509_ID "cert node.crt\nkey node.key\n"
#define FP_A                                                                  \
	"57:4E:43:8A:37:34:C1:79:E0:63:0C:EB:DE:F0:56:C7:D2:AD:59:FA:77:6B:" \
	"FC:6C:72:F8:A5:49:ED:54:B6:56"
#define FP_B                                                                  \
	"11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:" \
	"11:11:11:11:11:11:11:11:11:11"

/* A raw-key mesh with an X.509 server and three <peer>s: one dialed with
 * two alternatives, one dialed by fingerprint, one that dials us */
#define MIXED                                                              \
	TC RAWKEY X509_ID "ca ca.crt\nifconfig 10.0.0.1\n"                    \
		       "<pull>\nname office\nremote 192.0.2.1\n"           \
		       "auth-user-pass\n<auth-user-pass>\nu\np\n"          \
		       "</auth-user-pass>\n</pull>\n"                      \
		       "<peer>\nname node-b\npubkey PUB_B\n"               \
		       "remote 192.0.2.7 1195\nremote 2001:db8::7 tcp\n"   \
		       "</peer>\n"                                         \
		       "<peer>\nname node-c\npeer-fingerprint " FP_A "\n"  \
		       "remote 192.0.2.8\n</peer>\n"                       \
		       "<peer>\nname node-d\npubkey PUB_D\n</peer>\n"

static void test_remote_label(void)
{
	char b[80];

	remote_label(b, sizeof(b), "192.0.2.1", 1194);
	CHECK(!strcmp(b, "192.0.2.1:1194"));
	remote_label(b, sizeof(b), "2001:db8::1", 443);
	CHECK(!strcmp(b, "[2001:db8::1]:443"));
	remote_label(b, sizeof(b), "vpn.example", 1);
	CHECK(!strcmp(b, "vpn.example:1"));
}

static void test_resolve_alt(void)
{
	struct args a = { .port = 1194, .proto = UVPN_PROTO_UNSET };
	struct remote_addr in = { .host = "h" }, out;

	/* nothing set: the global port, UDP */
	resolve_alt(&out, &in, UVPN_PROTO_UNSET, &a);
	CHECK(!strcmp(out.host, "h") && out.port == 1194 &&
	      out.proto == UVPN_PROTO_UDP);
	/* the global proto, then the block's, then the remote's own win */
	a.proto = UVPN_PROTO_TCP;
	resolve_alt(&out, &in, UVPN_PROTO_UNSET, &a);
	CHECK(out.proto == UVPN_PROTO_TCP);
	resolve_alt(&out, &in, UVPN_PROTO_UDP, &a);
	CHECK(out.proto == UVPN_PROTO_UDP);
	in.proto = UVPN_PROTO_TCP;
	in.port = 443;
	resolve_alt(&out, &in, UVPN_PROTO_UDP, &a);
	CHECK(out.proto == UVPN_PROTO_TCP && out.port == 443);
}

static void test_peer_link(void)
{
	struct peer_id pe = {
		.name = "node-b",
		.pubkey_b64 = "P",
		.remotes = { { .host = "h1", .port = 1 }, { .host = "h2" } },
		.remote_count = 2,
	};
	struct conn_creds cc;

	CHECK(peer_link(&pe, &cc));
	CHECK(!strcmp(cc.name, "node-b"));
	CHECK(cc.remote_count == 2);
	CHECK(!strcmp(cc.remotes[1].host, "h2") && cc.remotes[0].port == 1);
	/* no credentials of its own: the link uses the globals */
	CHECK(!cc.cert_file && !cc.tls_crypt && !cc.fp_count);

	pe.remote_count = 0;
	CHECK(!peer_link(&pe, &cc)); /* it dials us */
}

static void test_setup_links(void)
{
	start(MIXED);

	int s = find_link("office"), b = find_link("node-b"),
	    c = find_link("node-c");

	/* node-d dials us: no link */
	CHECK(s >= 0 && b >= 0 && c >= 0 && find_link("node-d") < 0);
	CHECK(C.remotes[s].server && !C.remotes[s].has_peer);
	CHECK(!strcmp(C.remotes[s].auth_user, "u"));

	struct remote_slot *rb = &C.remotes[b];

	CHECK(!rb->server && rb->has_peer);
	CHECK(!strcmp(rb->peer.name, "node-b"));
	CHECK(!strcmp(rb->peer.pubkey_b64, "PUB_B"));
	CHECK(rb->alt_count == 2);
	CHECK(rb->alts[0].port == 1195 && rb->alts[0].proto == UVPN_PROTO_UDP);
	CHECK(rb->alts[1].port == 1194 && rb->alts[1].proto == UVPN_PROTO_TCP);
	CHECK(!strcmp(rb->addr, "192.0.2.7:1195"));
	/* a mesh peer never gets the server credentials */
	CHECK(!rb->auth_user[0]);
	CHECK(C.remotes[c].peer.has_fp && C.remotes[c].peer.fp[0] == 0x57);
}

static void test_setup_remote_requirements(void)
{
	struct conn_creds cc = { .remotes = { { .host = "h" } },
				 .remote_count = 1 };
	struct remote_slot rs;

	/* a server is X.509 even on a raw-key node... */
	start(TC RAWKEY "<peer>\nname n\npubkey P\n</peer>\n");
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&C, &rs, &cc, true) < 0);
	CHECK_LOG("cert and key are required");
	/* ...while a mesh link presents the raw key */
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, false) == 0);

	/* a server needs a ca or fingerprint, a mesh link its <peer>s */
	start(TC X509_ID "<peer>\nname n\npubkey P\n</peer>\n");
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&C, &rs, &cc, true) < 0);
	CHECK_LOG("ca or peer-fingerprint is required");
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, false) == 0);
	cc.fp_count = 1;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, true) == 0);
	CHECK(rs.fps == (const uint8_t(*)[32])cc.fps && rs.fp_count == 1);

	/* a block's trust replaces the global one whole */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote h\n");
	cc = (struct conn_creds){ .remotes = { { .host = "h" } },
				  .remote_count = 1, .ca_file = "own" };
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, true) == 0);
	CHECK(!strcmp(rs.ca_file, "own") && !rs.fps && !rs.fp_count);
	cc.ca_file = NULL;
	cc.fp_count = 1;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, true) == 0);
	CHECK(!rs.ca_file && !rs.ca_inline && rs.fp_count == 1);
	CHECK(rs.fps == (const uint8_t(*)[32])cc.fps);
	cc.fp_count = 0;
	memset(&rs, 0, sizeof(rs));
	CHECK(setup_remote(&C, &rs, &cc, true) == 0);
	CHECK(!strcmp(rs.ca_file, "c") && rs.fp_count == 1);
	CHECK(rs.fps == (const uint8_t(*)[32])A.fps);

	/* and tls-crypt, the block's own or the global one */
	start(TC X509_ID "ca c\nremote h\n");
	A.tls_crypt_file = NULL;
	memset(&rs, 0, sizeof(rs));
	unit_log_reset();
	CHECK(setup_remote(&C, &rs, &cc, true) < 0);
	CHECK_LOG("tls-crypt required (no global default)");
}

static void test_remote_retry(void)
{
	struct remote_slot rs = {
		.alts = { { .host = "a", .port = 1 },
			  { .host = "b", .port = 2 },
			  { .host = "c", .port = 3 } },
		.alt_count = 3,
		.order = { 0, 1, 2 },
		.backoff = 4,
	};
	time_t t0 = now_secs();

	remote_select(&rs, 0);
	CHECK(!strcmp(rs.addr, "a:1"));
	/* the next alternative at once, without backing off */
	remote_retry(&rs);
	CHECK(rs.cur == 1 && !strcmp(rs.addr, "b:2"));
	CHECK(rs.retry_at - t0 <= BACKOFF_INITIAL + 1 && rs.backoff == 4);
	remote_retry(&rs);
	CHECK(rs.cur == 2 && rs.backoff == 4);
	/* back off only on wrapping around, doubling up to the cap */
	remote_retry(&rs);
	CHECK(rs.cur == 0 && !strcmp(rs.addr, "a:1"));
	CHECK(rs.retry_at - t0 >= 4 && rs.backoff == 8);

	/* the failover order, not the configured one */
	rs.order[0] = 2;
	rs.order[1] = 0;
	rs.order[2] = 1;
	remote_select(&rs, 0);
	CHECK(!strcmp(rs.addr, "c:3"));
	remote_retry(&rs);
	CHECK(rs.cur == 1 && !strcmp(rs.addr, "a:1"));
	CHECK(remote_cur(&rs) == &rs.alts[0]);

	rs.alt_count = 1;
	rs.order[0] = 0;
	rs.backoff = BACKOFF_MAX;
	remote_retry(&rs);
	CHECK(rs.cur == 0 && rs.backoff == BACKOFF_MAX);
	CHECK(rs.retry_at - t0 >= BACKOFF_MAX);
}

static void test_remote_random(void)
{
	char conf[1024];
	size_t n = snprintf(conf, sizeof(conf), TC X509_ID "ca c\n");
	bool shuffled = false;

	for (int i = 0; i < MAX_ALTS; i++)
		n += snprintf(conf + n, sizeof(conf) - n, "remote h%d\n", i);
	snprintf(conf + n, sizeof(conf) - n, "remote-random\n");

	for (int t = 0; t < 8; t++) {
		bool seen[MAX_ALTS] = { false };
		const struct remote_slot *rs;
		struct conn_creds cc;

		start(conf);
		rs = &C.remotes[0];
		CHECK(rs->alt_count == MAX_ALTS);
		/* a permutation of the alternatives... */
		for (int i = 0; i < MAX_ALTS; i++) {
			CHECK(rs->order[i] >= 0 && rs->order[i] < MAX_ALTS);
			CHECK(!seen[rs->order[i]]);
			seen[rs->order[i]] = true;
			if (rs->order[i] != i)
				shuffled = true;
		}
		/* ...which keeps them, and the label, in config order: a
		 * reload still recognises the link */
		CHECK(!strcmp(rs->alts[0].host, "h0"));
		CHECK(!strcmp(rs->label, "h0:1194"));
		cc = (struct conn_creds){ .remote_count = MAX_ALTS };
		memcpy(cc.remotes, A.remotes, sizeof(cc.remotes));
		CHECK(remote_matches(rs, &cc, true, &A));
	}
	CHECK(shuffled); /* identity 8 times in a row: (1/16!)^8 */

	start(TC X509_ID "ca c\nremote h0\nremote h1\nremote h2\n");
	for (int i = 0; i < 3; i++)
		CHECK(C.remotes[0].order[i] == i);
}

static void test_remote_matches(void)
{
	start(MIXED);

	const struct remote_slot *rb = &C.remotes[find_link("node-b")];
	struct conn_creds cc;

	CHECK(peer_link(&A.peers[0], &cc));
	CHECK(remote_matches(rb, &cc, false, &A));
	CHECK(!remote_matches(rb, &cc, true, &A)); /* not a server */
	cc.name = "node-x";
	CHECK(!remote_matches(rb, &cc, false, &A)); /* renamed */
	peer_link(&A.peers[0], &cc);
	cc.remotes[1].proto = UVPN_PROTO_UDP;
	CHECK(!remote_matches(rb, &cc, false, &A)); /* proto changed */
	peer_link(&A.peers[0], &cc);
	cc.remotes[0] = A.peers[0].remotes[1];
	cc.remotes[1] = A.peers[0].remotes[0];
	CHECK(!remote_matches(rb, &cc, false, &A)); /* reordered */
	peer_link(&A.peers[0], &cc);
	cc.remote_count = 1;
	CHECK(!remote_matches(rb, &cc, false, &A)); /* one dropped */
	/* the block proto applies to the alternatives that set none */
	peer_link(&A.peers[0], &cc);
	cc.proto = UVPN_PROTO_TCP;
	CHECK(!remote_matches(rb, &cc, false, &A));
}

static void test_session_trust_server(void)
{
	struct session_cfg cfg = { 0 };
	int s;

	start(MIXED "peer-fingerprint " FP_A "\nremote-cert-tls server\n"
		    "<pull>\nname own\nremote 192.0.2.2\ncert own.crt\n"
		    "key own.key\nca own-ca.crt\npeer-fingerprint " FP_B
		    "\n</pull>\n");
	s = find_link("office");
	session_cfg_trust(&C, s, &cfg);
	/* X.509 and its own trust: no mesh identity, peers or addresses */
	CHECK(!strcmp(cfg.cert_file, "node.crt") && !cfg.privkey_b64);
	CHECK(!cfg.pubkey_b64);
	CHECK(!cfg.peers && !cfg.peer_count);
	CHECK(cfg.peer_fingerprint_count == 1 && cfg.peer_fingerprints);
	CHECK(cfg.peer_fingerprints[0][0] == 0x57);
	CHECK(!strcmp(cfg.ca_file, "ca.crt"));
	CHECK(!cfg.local_vpn_ip4 && !cfg.local_vpn_ip6);
	CHECK(!cfg.static_peer_vpn4);
	CHECK(cfg.pull && cfg.remote_cert_tls_server);
	CHECK(cfg.auth_user && !strcmp(cfg.auth_user, "u"));

	/* a block's own credentials win over the globals */
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, find_link("own"), &cfg);
	CHECK(!strcmp(cfg.cert_file, "own.crt"));
	CHECK(!strcmp(cfg.key_file, "own.key"));
	CHECK(!strcmp(cfg.ca_file, "own-ca.crt"));
	CHECK(cfg.peer_fingerprint_count == 1);
	CHECK(cfg.peer_fingerprints[0][0] == 0x11);
	CHECK(!cfg.auth_user && !cfg.auth_pass); /* no auth-user-pass */
	/* a block's fingerprints are the config's, not a transient copy */
	CHECK(C.remotes[find_link("own")].fps ==
	      (const uint8_t(*)[32])A.pulls[1].fps);
}

static void test_session_trust_peer_link(void)
{
	struct session_cfg cfg = { 0 };
	int b;

	start(MIXED "peer-fingerprint " FP_A "\nremote-cert-tls server\n");
	b = find_link("node-b");
	session_cfg_trust(&C, b, &cfg);
	/* the raw key, trusting only the dialed <peer> */
	CHECK(cfg.privkey_b64 && !strcmp(cfg.pubkey_b64, "PUB"));
	CHECK(cfg.peers == &C.remotes[b].peer);
	CHECK(cfg.peer_count && *cfg.peer_count == 1);
	/* the servers' fingerprint is no mesh trust anchor */
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!strcmp(cfg.local_vpn_ip4, "10.0.0.1"));
	CHECK(!cfg.pull && !cfg.remote_cert_tls_server && !cfg.auth_user);
}

static void test_session_trust_responder(void)
{
	struct session_cfg cfg = { 0 };

	start(MIXED "peer-fingerprint " FP_A "\n");
	session_cfg_trust(&C, -1, &cfg);
	/* every <peer>, counted live */
	CHECK(cfg.peers == A.peers && cfg.peer_count == &A.peer_count);
	CHECK(*cfg.peer_count == 3);
	A.peer_count = 1;
	CHECK(*cfg.peer_count == 1);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(cfg.privkey_b64 && !cfg.pull && !cfg.auth_user);
	CHECK(!strcmp(cfg.cert_file, "node.crt"));
}

static void test_session_trust_x509_mesh(void)
{
	struct session_cfg cfg = { 0 };

	/* an X.509 node: the server by its fingerprint, mesh peers by <peer>
	 * only, never by the server's fingerprint or CA */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote 192.0.2.9\n"
		      "<peer>\nname n\npeer-fingerprint " FP_B "\n</peer>\n");
	session_cfg_trust(&C, find_link("192.0.2.9:1194"), &cfg);
	CHECK(cfg.pull && !cfg.peers && !cfg.peer_count);
	CHECK(cfg.peer_fingerprint_count == 1);
	CHECK(cfg.peer_fingerprints == (const uint8_t(*)[32])A.fps);
	CHECK(!strcmp(cfg.ca_file, "c"));
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peers == A.peers && *cfg.peer_count == 1);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!cfg.ca_file && !cfg.ca_inline && !cfg.privkey_b64);
	CHECK(!strcmp(cfg.cert_file, "node.crt"));
}

static void test_session_trust_keys_and_addresses(void)
{
	struct session_cfg cfg = { 0 };
	int b;

	start(TC RAWKEY X509_ID "ca c\nifconfig 10.0.0.1 10.0.0.2\n"
				"ifconfig-ipv6 fd00::1/64 fd00::2\n"
				"<peer>\nname node-b\npubkey P\nremote h\n"
				"</peer>\n");
	b = find_link("node-b");
	/* tell the link's tls-crypt keys from the global ones */
	memset(&C.initiator_key, 0x11, sizeof(C.initiator_key));
	memset(&C.responder_key, 0x22, sizeof(C.responder_key));
	memset(&C.remotes[b].initiator_key, 0x33,
	       sizeof(C.remotes[b].initiator_key));
	memset(&C.remotes[b].responder_key, 0x44,
	       sizeof(C.remotes[b].responder_key));

	session_cfg_trust(&C, b, &cfg);
	CHECK(!memcmp(&cfg.wrap_key_initiator, &C.remotes[b].initiator_key,
		      sizeof(cfg.wrap_key_initiator)));
	CHECK(!memcmp(&cfg.wrap_key_responder, &C.remotes[b].responder_key,
		      sizeof(cfg.wrap_key_responder)));
	CHECK(!strcmp(cfg.local_vpn_ip6, "fd00::1/64"));
	CHECK(!strcmp(cfg.static_peer_vpn4, "10.0.0.2"));
	CHECK(!strcmp(cfg.static_peer_vpn6, "fd00::2"));

	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(!memcmp(&cfg.wrap_key_initiator, &C.initiator_key,
		      sizeof(cfg.wrap_key_initiator)));
	CHECK(!memcmp(&cfg.wrap_key_responder, &C.responder_key,
		      sizeof(cfg.wrap_key_responder)));
	CHECK(!strcmp(cfg.key_file, "node.key") && !cfg.key_inline);
	CHECK(!strcmp(cfg.static_peer_vpn4, "10.0.0.2"));
}

static void test_session_trust_bare_server(void)
{
	struct session_cfg cfg = { 0 };
	const struct remote_slot *rs;

	/* bare remotes are one server: failover alternatives, no 'pull' */
	start(TC X509_ID "ca c\nremote 192.0.2.1\nremote 192.0.2.2 443 tcp\n");
	CHECK(C.remote_count == 1);
	rs = &C.remotes[0];
	CHECK(rs->server && !rs->has_peer && rs->alt_count == 2);
	CHECK(!strcmp(rs->label, "192.0.2.1:1194"));
	CHECK(rs->alts[1].port == 443 && rs->alts[1].proto == UVPN_PROTO_TCP);
	session_cfg_trust(&C, 0, &cfg);
	CHECK(cfg.pull && !cfg.remote_cert_tls_server && !cfg.auth_user);
	CHECK(!strcmp(cfg.ca_file, "c"));

	/* so are <connection> blocks, each block's proto applying to its
	 * own remotes */
	start(TC X509_ID "ca c\nproto udp\n"
			 "<connection>\nremote 192.0.2.1\nproto tcp\n</connection>\n"
			 "<connection>\nremote 192.0.2.2 1195\n"
			 "remote 192.0.2.3 1196 tcp\n</connection>\n");
	CHECK(C.remote_count == 1);
	rs = &C.remotes[0];
	CHECK(rs->server && rs->alt_count == 3);
	CHECK(rs->alts[0].proto == UVPN_PROTO_TCP && rs->alts[0].port == 1194);
	CHECK(rs->alts[1].proto == UVPN_PROTO_UDP && rs->alts[1].port == 1195);
	CHECK(rs->alts[2].proto == UVPN_PROTO_TCP);
}

static void test_session_trust_rawkey_without_peers(void)
{
	struct session_cfg cfg = { 0 };

	/* with no <peer> left (the parser refuses a raw-key node without one,
	 * a reload may empty an X.509 node's list), mesh sessions trust
	 * nobody rather than the server's CA or fingerprints */
	start(TC RAWKEY X509_ID "ca c\npeer-fingerprint " FP_A "\n"
				"remote 192.0.2.9\n"
				"<peer>\nname n\npubkey P\n</peer>\n");
	A.peer_count = 0;
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peer_count && *cfg.peer_count == 0);
	CHECK(!cfg.peer_fingerprints && !cfg.peer_fingerprint_count);
	CHECK(!cfg.ca_file && !cfg.ca_inline);

	start(TC X509_ID "ca c\nremote h\n<peer>\nname n\npubkey P\n"
			 "remote 192.0.2.7\n</peer>\n");
	A.peer_count = 0;
	memset(&cfg, 0, sizeof(cfg));
	session_cfg_trust(&C, -1, &cfg);
	CHECK(cfg.peer_count && *cfg.peer_count == 0 && !cfg.ca_file);
	CHECK(!cfg.peer_fingerprint_count);
	/* a <peer> link still trusts its own copy of its peer */
	memset(&cfg, 0, sizeof(cfg));
	int ln = find_link("n");

	CHECK(ln >= 0);
	if (ln < 0)
		return;
	session_cfg_trust(&C, ln, &cfg);
	CHECK(cfg.peers == &C.remotes[ln].peer);
	CHECK(*cfg.peer_count == 1 && !cfg.ca_file);
}

static void test_inbound_enabled(void)
{
	start(TC RAWKEY "<peer>\nname n\npubkey P\n</peer>\n");
	CHECK(inbound_enabled(&C));
	C.have_global_tc = false; /* nothing to unwrap with */
	CHECK(!inbound_enabled(&C));
	start(TC X509_ID "<peer>\nname n\npubkey P\n</peer>\n");
	CHECK(inbound_enabled(&C));

	/* only a <peer> may dial us: never by the servers' anchors */
	start(TC X509_ID "ca c\npeer-fingerprint " FP_A "\nremote h\n");
	CHECK(!inbound_enabled(&C));
	start(TC X509_ID "<pull>\nremote h\nca c\n</pull>\n");
	CHECK(!inbound_enabled(&C));
	start(TC RAWKEY X509_ID "ca c\nremote h\n<peer>\nname n\npubkey P\n"
				"</peer>\n");
	A.peer_count = 0; /* a reload emptied the list */
	CHECK(!inbound_enabled(&C));
}

static void test_peer_present(void)
{
	struct peer_id p[2] = {
		{ .name = "a", .pubkey_b64 = "PA", .vpn_ip4 = "10.0.0.2" },
		{ .name = "b", .fp = { 1, 2 }, .has_fp = true },
	};
	struct peer_id q;

	q = p[0];
	CHECK(peer_present(p, 2, &q));
	q.pubkey_b64 = "PX";
	CHECK(!peer_present(p, 2, &q)); /* key changed */
	q = p[0];
	q.vpn_ip4 = NULL;
	CHECK(!peer_present(p, 2, &q)); /* pin dropped */
	q = p[0];
	q.vpn_ip6 = "fd00::2";
	CHECK(!peer_present(p, 2, &q)); /* pin added */
	q = p[0];
	q.name = "c";
	CHECK(!peer_present(p, 2, &q));

	q = p[1];
	CHECK(peer_present(p, 2, &q));
	q.fp[1] = 3;
	CHECK(!peer_present(p, 2, &q)); /* fingerprint changed */
	/* a fingerprint swapped for a key, under the same name */
	q = (struct peer_id){ .name = "b", .pubkey_b64 = "PB" };
	CHECK(!peer_present(p, 2, &q));
	CHECK(!peer_present(p, 1, &p[1])); /* beyond the live count */
}

static void test_link_adopts(void)
{
	struct session *s = calloc(1, sizeof(*s));
	struct remote_slot rs = { 0 };

	snprintf(s->auth_peer_name, sizeof(s->auth_peer_name), "node-b");
	CHECK(link_adopts(&rs, s)); /* any session for a plain remote */
	rs.has_peer = true;
	rs.peer.name = "node-b";
	CHECK(link_adopts(&rs, s));
	rs.peer.name = "node-c";
	CHECK(!link_adopts(&rs, s)); /* another peer at the same address */
	free(s);
}

static void test_reload_plan_unchanged(void)
{
	bool keep[MAX_REMOTES] = { false };
	struct reload_plan p;

	start(MIXED);
	CHECK(parse_into(&NA, MIXED) == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 3);
	for (int d = 0; d < p.n; d++)
		CHECK(!p.add[d]);
	for (int i = 0; i < 3; i++)
		CHECK(keep[i]);
	/* desired order: servers, then the dialed <peer>s */
	CHECK(p.server[0] && !p.peer[0]);
	CHECK(!p.server[1] && p.peer[1] == &NA.peers[0]);
	CHECK(p.peer[2] == &NA.peers[1]);
	/* kept links now trust the reloaded <peer> */
	CHECK(C.remotes[find_link("node-b")].peer.name == NA.peers[0].name);
}

static void test_reload_plan_changes(void)
{
	bool keep[MAX_REMOTES] = { false };
	struct reload_plan p;

	start(MIXED);
	/* node-b's key changes (kept, refreshed), node-c stops being dialed
	 * (dropped), node-d starts being dialed (added) */
	CHECK(parse_into(&NA, TC RAWKEY X509_ID
			 "ca ca.crt\n"
			 "<pull>\nname office\nremote 192.0.2.1\n</pull>\n"
			 "<peer>\nname node-b\npubkey PUB_B2\n"
			 "remote 192.0.2.7 1195\nremote 2001:db8::7 tcp\n"
			 "</peer>\n"
			 "<peer>\nname node-c\npeer-fingerprint " FP_A "\n"
			 "</peer>\n"
			 "<peer>\nname node-d\npubkey PUB_D\n"
			 "remote 192.0.2.9\n</peer>\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 3);
	CHECK(!p.add[0] && !p.add[1] && p.add[2]);
	CHECK(p.peer[2] == &NA.peers[2] && !p.server[2]);
	CHECK(keep[find_link("office")] && keep[find_link("node-b")]);
	CHECK(!keep[find_link("node-c")]);
	CHECK(!strcmp(C.remotes[find_link("node-b")].peer.pubkey_b64,
		      "PUB_B2"));
}

static void test_reload_plan_kinds(void)
{
	bool keep[MAX_REMOTES] = { false };
	struct reload_plan p;

	/* the server never stands in for a <peer> link with the same label
	 * and address */
	start(TC RAWKEY X509_ID "ca c\nremote 192.0.2.7\n"
				"<peer>\nname n\npubkey P\n</peer>\n");
	CHECK(parse_into(&NA, TC RAWKEY "<peer>\nname 192.0.2.7:1194\n"
					"pubkey P\nremote 192.0.2.7\n</peer>\n") ==
	      0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 1 && p.add[0] && p.peer[0]);
	CHECK(!keep[0]);

	/* nor does a server stand in for a mesh peer */
	memset(keep, 0, sizeof(keep));
	start(TC X509_ID "ca c\n<pull>\nname x\nremote 192.0.2.7\n</pull>\n");
	CHECK(parse_into(&NA, TC X509_ID "<peer>\nname x\npubkey P\n"
				      "remote 192.0.2.7\n</peer>\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 1 && p.add[0] && !keep[0]);
}

/* A config of 15 <pull>s, one dialed <peer>, then 15 that dial us: a full
 * link table with non-dialed <peer>s after the last link */
static const char *full_table(void)
{
	static char conf[16384];
	size_t n = 0;

	n += snprintf(conf + n, sizeof(conf) - n, TC RAWKEY X509_ID "ca c\n");
	for (int i = 0; i < MAX_REMOTES - 1; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<pull>\nremote 192.0.2.%d\n</pull>\n", i + 1);
	for (int i = 0; i < MAX_PEERS; i++)
		n += snprintf(conf + n, sizeof(conf) - n,
			      "<peer>\nname p%d\npubkey P\n%s</peer>\n", i,
			      i ? "" : "remote 198.51.100.1\n");
	return conf;
}

static void test_reload_plan_full_table(void)
{
	bool keep[MAX_REMOTES] = { false };
	struct reload_plan p;

	start(full_table());
	CHECK(C.remote_count == MAX_REMOTES);
	CHECK(parse_into(&NA, full_table()) == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == MAX_REMOTES);
	for (int d = 0; d < MAX_REMOTES; d++)
		CHECK(!p.add[d] && keep[d]);
	CHECK(p.peer[MAX_REMOTES - 1] == &NA.peers[0]);
}

static void test_reload_plan_blocks(void)
{
	bool keep[MAX_REMOTES] = { false };
	struct reload_plan p;

	/* the server's remotes: listed bare or in <connection>s, the same
	 * link; one more is a new one */
	start(TC X509_ID "ca c\nremote h1\nremote h2\n");
	CHECK(C.remotes[0].server);
	CHECK(parse_into(&NA, TC X509_ID "ca c\n<connection>\nremote h1\n"
					 "</connection>\n<connection>\n"
					 "remote h2\n</connection>\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 1 && !p.add[0] && p.server[0] && keep[0]);
	memset(keep, 0, sizeof(keep));
	CHECK(parse_into(&NA, TC X509_ID "ca c\nremote h1\nremote h2\n"
					 "remote h3\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 1 && p.add[0] && !keep[0]);

	/* reordered blocks are still the same links */
	memset(keep, 0, sizeof(keep));
	start(TC X509_ID "ca c\n<pull>\nname s1\nremote h1\n</pull>\n"
			 "<pull>\nname s2\nremote h2\n</pull>\n");
	CHECK(parse_into(&NA, TC X509_ID "ca c\n"
					 "<pull>\nname s2\nremote h2\n</pull>\n"
					 "<pull>\nname s1\nremote h1\n</pull>\n") ==
	      0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 2 && !p.add[0] && !p.add[1] && keep[0] && keep[1]);

	/* a running link matches one desired link only */
	memset(keep, 0, sizeof(keep));
	start(TC X509_ID "ca c\n<pull>\nremote h1\n</pull>\n");
	CHECK(parse_into(&NA, TC X509_ID "ca c\n<pull>\nremote h1\n</pull>\n"
					 "<pull>\nremote h1\n</pull>\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 2 && !p.add[0] && p.add[1]);

	/* changed alternatives replace the link */
	memset(keep, 0, sizeof(keep));
	start(TC X509_ID "ca c\n<pull>\nname s\nremote h1\nremote h2\n"
			 "</pull>\n");
	CHECK(parse_into(&NA, TC X509_ID "ca c\n<pull>\nname s\nremote h1\n"
					 "remote h3\n</pull>\n") == 0);
	reload_plan(&C, &NA, &p, keep);
	CHECK(p.n == 1 && p.add[0] && !keep[0]);
}

int main(void)
{
	unit_init();
	RUN(test_remote_label);
	RUN(test_resolve_alt);
	RUN(test_peer_link);
	RUN(test_setup_links);
	RUN(test_setup_remote_requirements);
	RUN(test_remote_retry);
	RUN(test_remote_random);
	RUN(test_remote_matches);
	RUN(test_session_trust_server);
	RUN(test_session_trust_peer_link);
	RUN(test_session_trust_responder);
	RUN(test_session_trust_x509_mesh);
	RUN(test_session_trust_keys_and_addresses);
	RUN(test_session_trust_bare_server);
	RUN(test_session_trust_rawkey_without_peers);
	RUN(test_inbound_enabled);
	RUN(test_peer_present);
	RUN(test_link_adopts);
	RUN(test_reload_plan_unchanged);
	RUN(test_reload_plan_changes);
	RUN(test_reload_plan_kinds);
	RUN(test_reload_plan_full_table);
	RUN(test_reload_plan_blocks);
	return unit_done();
}
