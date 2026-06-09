// SPDX-License-Identifier: MPL-2.0
/*
 * uovpn — timestamped logging to stderr
 *
 * Copyright (C) 2026 Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include "log.h"

static void vlogmsg(const char *peer, const char *fmt, va_list ap)
{
	struct timespec ts;
	struct tm tm;
	char buf[24];

	clock_gettime(CLOCK_REALTIME, &ts);
	localtime_r(&ts.tv_sec, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
	fprintf(stderr, "%s.%03ld ", buf, ts.tv_nsec / 1000000);
	if (peer)
		fprintf(stderr, "%s: ", peer);

	vfprintf(stderr, fmt, ap);
}

void logmsg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlogmsg(NULL, fmt, ap);
	va_end(ap);
}

void plogmsg(const char *peer, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlogmsg(peer, fmt, ap);
	va_end(ap);
}
