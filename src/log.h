/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uovpn — timestamped logging to stderr
 *
 * Every line is prefixed with a wall-clock timestamp
 * ("YYYY-MM-DD HH:MM:SS.mmm ") so the relative timing of events
 * (handshakes, rekeys, reconnects) can be read straight off the log.
 * The format string carries its own trailing '\n', exactly as the
 * fprintf(stderr, ...) calls it replaces did.
 */

#ifndef UOVPN_LOG_H
#define UOVPN_LOG_H

void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* UOVPN_LOG_H */
