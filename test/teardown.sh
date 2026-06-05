#!/bin/bash
# teardown.sh — kill any leftover uovpn test processes
#
# run-test.sh cleans up automatically on exit, but if it was killed
# ungracefully this script can clean up the stragglers.
#
# The test's network namespaces live inside its private user/mount
# namespaces; they disappear automatically once the processes holding
# them are gone, so killing the stragglers is all that is needed.

pkill -f 'uovpn.*--config'    2>/dev/null || true
pkill -f 'uovpn.*--tls-crypt' 2>/dev/null || true

echo "Remaining uovpn processes (if any):"
pgrep -a uovpn 2>/dev/null || echo "  none"
