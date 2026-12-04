#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# teardown.sh — kill any leftover uvpn test processes
#
# run-test.sh cleans up automatically on exit, but if it was killed
# ungracefully this script can clean up the stragglers.
#
# The test's network namespaces live inside its private user/mount
# namespaces; they disappear automatically once the processes holding
# them are gone, so killing the stragglers is all that is needed.

pkill -f 'uvpn.*--config'    2>/dev/null || true
pkill -f 'uvpn.*--tls-crypt' 2>/dev/null || true

echo "Remaining uvpn processes (if any):"
pgrep -a uvpn 2>/dev/null || echo "  none"
