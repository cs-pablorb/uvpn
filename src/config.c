/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — configuration parsing (command line and config file)
 *
 * The config file uses OpenVPN's format: one option per line (without
 * the "--" prefix), whitespace-separated arguments, '#' or ';' comments,
 * and inline credential blocks:
 *
 *   <cert>
 *   -----BEGIN CERTIFICATE-----
 *   ...
 *   -----END CERTIFICATE-----
 *   </cert>
 *
 * Supported blocks: <ca> <cert> <key> <tls-crypt> <peer-fingerprint>
 * (the latter holding one fingerprint per line, as in OpenVPN 2.6).
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "config.h"

#define MAX_CONFIG_DEPTH 5   /* nested "config" includes */
#define MAX_LINE_TOKENS  8

void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [--config FILE] [OPTIONS]\n"
        "\n"
        "Options (as --opt on the command line, or one 'opt args' per\n"
        "line in a config file):\n"
        "  config FILE                 load options from FILE\n"
        "  port N                      UDP port to bind (default 1194)\n"
        "  dev IFACE                   ovpn interface name\n"
        "  remote HOST[:PORT]          peer to connect to (repeatable;\n"
        "                              'remote HOST PORT' also accepted)\n"
        "  tls-crypt FILE              tls-crypt static key\n"
        "  cert FILE | key FILE        own certificate / private key\n"
        "  ca FILE                     CA bundle for peer verification\n"
        "  peer-fingerprint SHA256:..  acceptable peer cert (repeatable)\n"
        "  ifconfig VPN_IPV4 [PEER]    local VPN IPv4 (announced in-band);\n"
        "                              optional peer VPN IPv4 for peers\n"
        "                              that announce none (OpenVPN p2p)\n"
        "  ifconfig-ipv6 VPN_IPV6 [PEER]  local VPN IPv6 (announced\n"
        "                              in-band); optional peer VPN IPv6\n"
        "                              for peers that announce none\n"
        "  keepalive INTERVAL TIMEOUT  data-channel keepalive (seconds)\n"
        "  reneg-sec N                 renegotiate data keys every N\n"
        "                              seconds (default 3600, 0 = off)\n"
        "  pull                        request and apply server-pushed\n"
        "                              options (connect to OpenVPN\n"
        "                              servers in --mode server); each\n"
        "                              remote talks over its own UDP\n"
        "                              socket\n"
        "\n"
        "In a config file, ca/cert/key/tls-crypt/peer-fingerprint may be\n"
        "given inline as OpenVPN-style <tag>...</tag> blocks.\n",
        prog);
}

static int parse_fingerprint(const char *str, uint8_t out[32])
{
    /* Accept "SHA256:AB:CD:..." or "AB:CD:..." */
    if (strncasecmp(str, "SHA256:", 7) == 0)
        str += 7;

    int n = 0;
    while (*str && n < 32) {
        unsigned int b;
        if (sscanf(str, "%02x", &b) != 1)
            return -1;
        out[n++] = (uint8_t)b;
        str += 2;
        if (*str == ':') str++;
    }
    return (n == 32) ? 0 : -1;
}

static int add_fingerprint(struct args *a, const char *str)
{
    if (a->fp_count >= MAX_FPS) {
        fprintf(stderr, "config: too many fingerprints (max %d)\n", MAX_FPS);
        return -1;
    }
    if (parse_fingerprint(str, a->fps[a->fp_count]) < 0) {
        fprintf(stderr, "config: invalid fingerprint: %s\n", str);
        return -1;
    }
    a->fp_count++;
    return 0;
}

static int add_remote(struct args *a, const char *spec)
{
    if (a->remote_count >= MAX_REMOTES) {
        fprintf(stderr, "config: too many remotes (max %d)\n", MAX_REMOTES);
        return -1;
    }
    a->remotes[a->remote_count++] = spec;
    return 0;
}

static bool is_number(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++)
        if (!isdigit((unsigned char)*s))
            return false;
    return true;
}

static int config_load_depth(const char *path, struct args *a, int depth);

/*
 * Apply one option with its arguments.
 *
 * @opt:   option name without the "--" prefix
 * @rest:  following tokens that MAY belong to this option
 * @nrest: how many of them are available
 * @depth: config-file include depth (for the "config" option)
 *
 * Returns the number of tokens consumed from @rest, or -1 on error.
 */
static int apply_option(struct args *a, const char *opt,
                         char *const *rest, int nrest, int depth)
{
#define NEED(n) do { \
    if (nrest < (n)) { \
        fprintf(stderr, "config: missing argument for '%s'\n", opt); \
        return -1; \
    } } while (0)

    if (!strcmp(opt, "config")) {
        NEED(1);
        if (config_load_depth(rest[0], a, depth + 1) < 0)
            return -1;
        return 1;
    } else if (!strcmp(opt, "remote")) {
        NEED(1);
        /* "remote HOST PORT" (OpenVPN style): merge into HOST:PORT */
        if (nrest >= 2 && is_number(rest[1])) {
            char *spec;
            int r = strchr(rest[0], ':')
                  ? asprintf(&spec, "[%s]:%s", rest[0], rest[1])
                  : asprintf(&spec, "%s:%s", rest[0], rest[1]);
            if (r < 0 || add_remote(a, spec) < 0)
                return -1;
            return 2;
        }
        return add_remote(a, rest[0]) < 0 ? -1 : 1;
    } else if (!strcmp(opt, "port")) {
        NEED(1);
        a->port = atoi(rest[0]);
        return 1;
    } else if (!strcmp(opt, "dev")) {
        NEED(1);
        a->dev = rest[0];
        return 1;
    } else if (!strcmp(opt, "tls-crypt")) {
        NEED(1);
        a->tls_crypt_file = rest[0];
        return 1;
    } else if (!strcmp(opt, "cert")) {
        NEED(1);
        a->cert_file = rest[0];
        return 1;
    } else if (!strcmp(opt, "key")) {
        NEED(1);
        a->key_file = rest[0];
        return 1;
    } else if (!strcmp(opt, "ca")) {
        NEED(1);
        a->ca_file = rest[0];
        return 1;
    } else if (!strcmp(opt, "peer-fingerprint")) {
        NEED(1);
        return add_fingerprint(a, rest[0]) < 0 ? -1 : 1;
    } else if (!strcmp(opt, "ifconfig")) {
        NEED(1);
        a->local_vpn4 = rest[0];
        /* Optional second address: the peer's VPN IPv4, as in OpenVPN's
         * p2p "--ifconfig local remote".  Static fallback for peers
         * that announce no IV_IPV4 (e.g. stock OpenVPN). */
        struct in_addr dummy;
        if (nrest >= 2 && inet_pton(AF_INET, rest[1], &dummy) == 1) {
            a->peer_vpn4 = rest[1];
            return 2;
        }
        return 1;
    } else if (!strcmp(opt, "ifconfig-ipv6")) {
        NEED(1);
        a->local_vpn6 = rest[0];
        /* Optional second address: the peer's VPN IPv6 (OpenVPN p2p
         * "--ifconfig-ipv6 local remote").  Static fallback for peers
         * that announce no IV_IPV6. */
        struct in6_addr dummy6;
        if (nrest >= 2 && inet_pton(AF_INET6, rest[1], &dummy6) == 1) {
            a->peer_vpn6 = rest[1];
            return 2;
        }
        return 1;
    } else if (!strcmp(opt, "keepalive")) {
        NEED(2);
        a->keepalive_interval = atoi(rest[0]);
        a->keepalive_timeout  = atoi(rest[1]);
        return 2;
    } else if (!strcmp(opt, "reneg-sec")) {
        NEED(1);
        a->reneg_sec = atoi(rest[0]);
        return 1;
    } else if (!strcmp(opt, "pull")) {
        a->pull = 1;
        return 0;
    }

    fprintf(stderr, "config: unknown option: %s\n", opt);
    return -1;
#undef NEED
}

/* ------------------------------------------------------------------ */
/* Config file                                                          */
/* ------------------------------------------------------------------ */

/* Store an inline block's content in the right args field */
static int store_inline(struct args *a, const char *tag, char *content)
{
    if (!strcmp(tag, "ca")) {
        a->ca_inline = content;
    } else if (!strcmp(tag, "cert")) {
        a->cert_inline = content;
    } else if (!strcmp(tag, "key")) {
        a->key_inline = content;
    } else if (!strcmp(tag, "tls-crypt")) {
        a->tls_crypt_inline = content;
    } else if (!strcmp(tag, "peer-fingerprint")) {
        /* One fingerprint per line (OpenVPN 2.6 block form) */
        char *save = NULL;
        for (char *l = strtok_r(content, "\n", &save); l;
             l = strtok_r(NULL, "\n", &save)) {
            while (isspace((unsigned char)*l))
                l++;
            if (*l == '\0')
                continue;
            if (add_fingerprint(a, l) < 0)
                return -1;
        }
    } else {
        fprintf(stderr, "config: unknown inline block <%s>\n", tag);
        return -1;
    }
    return 0;
}

static int config_load_depth(const char *path, struct args *a, int depth)
{
    if (depth >= MAX_CONFIG_DEPTH) {
        fprintf(stderr, "config: include depth limit reached at %s\n", path);
        return -1;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        return -1;
    }

    /* Read the whole file.  The buffer is intentionally never freed:
     * option arguments and inline blocks point straight into it and are
     * used for the whole process lifetime. */
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (size < 0 || size > 1024 * 1024) {
        fprintf(stderr, "config: %s: unreasonable file size\n", path);
        fclose(fp);
        return -1;
    }

    char *buf = malloc((size_t)size + 1);
    if (!buf || fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        fprintf(stderr, "config: failed to read %s\n", path);
        free(buf);
        fclose(fp);
        return -1;
    }
    buf[size] = '\0';
    fclose(fp);

    int lineno = 0;
    char *p = buf;

    while (*p) {
        /* Carve out one line */
        char *line = p;
        char *nl = strchr(p, '\n');
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = line + strlen(line);
        }
        lineno++;

        /* Trim */
        while (isspace((unsigned char)*line))
            line++;
        size_t llen = strlen(line);
        while (llen > 0 && isspace((unsigned char)line[llen - 1]))
            line[--llen] = '\0';

        /* Skip blanks and comments */
        if (llen == 0 || line[0] == '#' || line[0] == ';')
            continue;

        /* Inline block opener: "<tag>" */
        if (line[0] == '<' && line[1] != '/' && line[llen - 1] == '>') {
            char tag[32];
            if (llen - 2 >= sizeof(tag)) {
                fprintf(stderr, "%s:%d: bad tag\n", path, lineno);
                return -1;
            }
            memcpy(tag, line + 1, llen - 2);
            tag[llen - 2] = '\0';

            /* Content runs from the next line to the "</tag>" line */
            char closing[40];
            snprintf(closing, sizeof(closing), "</%s>", tag);

            char *content = p;
            char *end = NULL;
            for (char *q = p; (q = strstr(q, closing)) != NULL; q++) {
                if (q == content || q[-1] == '\n') {
                    end = q;
                    break;
                }
            }
            if (!end) {
                fprintf(stderr, "%s:%d: unterminated <%s> block\n",
                        path, lineno, tag);
                return -1;
            }

            *end = '\0';
            p = end + strlen(closing);
            if (*p == '\n')
                p++;
            /* Count the block's lines for accurate error reporting */
            for (char *q = content; *q; q++)
                if (*q == '\n')
                    lineno++;
            lineno++; /* the closing tag line */

            if (store_inline(a, tag, content) < 0)
                return -1;
            continue;
        }

        /* Regular "opt arg..." line */
        char *tokens[MAX_LINE_TOKENS];
        int ntok = 0;
        char *save = NULL;
        for (char *t = strtok_r(line, " \t", &save);
             t && ntok < MAX_LINE_TOKENS; t = strtok_r(NULL, " \t", &save))
            tokens[ntok++] = t;

        int used = apply_option(a, tokens[0], tokens + 1, ntok - 1, depth);
        if (used < 0) {
            fprintf(stderr, "%s:%d: in option '%s'\n", path, lineno, tokens[0]);
            return -1;
        }
        if (used != ntok - 1) {
            fprintf(stderr, "%s:%d: trailing arguments after '%s'\n",
                    path, lineno, tokens[0]);
            return -1;
        }
    }

    return 0;
}

int config_load(const char *path, struct args *a)
{
    return config_load_depth(path, a, 0);
}

/* ------------------------------------------------------------------ */
/* Command line                                                         */
/* ------------------------------------------------------------------ */

int parse_args(int argc, char **argv, struct args *a)
{
    memset(a, 0, sizeof(*a));
    a->port               = 1194;
    a->keepalive_interval = 10;
    a->keepalive_timeout  = 60;
    a->reneg_sec          = 3600;

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--", 2) != 0) {
            fprintf(stderr, "uovpn: unexpected argument: %s\n", argv[i]);
            return -1;
        }

        const char *opt = argv[i] + 2;
        int used = apply_option(a, opt, argv + i + 1, argc - i - 1, 0);
        if (used < 0)
            return -1;
        i += used;
    }

    if (!a->dev ||
        (!a->tls_crypt_file && !a->tls_crypt_inline) ||
        (!a->cert_file && !a->cert_inline) ||
        (!a->key_file && !a->key_inline)) {
        fprintf(stderr, "uovpn: dev, tls-crypt, cert and key are required\n");
        return -1;
    }
    if (!a->ca_file && !a->ca_inline && a->fp_count == 0) {
        fprintf(stderr, "uovpn: one of ca or peer-fingerprint is required\n");
        return -1;
    }
    if (!a->local_vpn4 && !a->local_vpn6 && !a->pull)
        fprintf(stderr, "uovpn: warning: no ifconfig — peers will have no "
                        "route to this node\n");
    return 0;
}
