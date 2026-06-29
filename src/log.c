// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — timestamped logging to stderr (or an embedder-provided sink)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include "log.h"

/* Optional sink: when set, every formatted line goes there instead of
 * stderr (the JNI bridge forwards lines to logcat / the app).
 */
static log_sink_fn g_sink;
static void *g_sink_data;

void log_set_sink(log_sink_fn fn, void *user_data)
{
	g_sink = fn;
	g_sink_data = user_data;
}

static void vlogmsg(const char *peer, const char *fmt, va_list ap)
{
	struct timespec ts;
	struct tm tm;
	char buf[24];

	if (g_sink) {
		char line[512];
		int n = 0;

		if (peer)
			n = snprintf(line, sizeof(line), "%s: ", peer);
		vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
		g_sink(line, g_sink_data);
		return;
	}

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
