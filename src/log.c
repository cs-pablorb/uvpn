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

void logmsg(const char *fmt, ...)
{
	struct timespec ts;
	struct tm tm;
	char buf[24];
	va_list ap;

	clock_gettime(CLOCK_REALTIME, &ts);
	localtime_r(&ts.tv_sec, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
	fprintf(stderr, "%s.%03ld ", buf, ts.tv_nsec / 1000000);

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}
