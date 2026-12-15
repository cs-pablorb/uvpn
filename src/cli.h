/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — helpers for the one-shot command-line tools.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_CLI_H
#define UVPN_CLI_H

#include <openssl/rand.h>

/* Fill @buf with @len random bytes for a new secret key: from OpenSSL's
 * private generator, which wolfSSL lacks.  Returns 1 on success. */
static inline int cli_secret_bytes(unsigned char *buf, int len)
{
#ifdef UVPN_WOLFSSL
	return RAND_bytes(buf, len);
#else
	return RAND_priv_bytes(buf, len);
#endif
}

#endif /* UVPN_CLI_H */
