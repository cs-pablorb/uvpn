#!/bin/bash
# teardown.sh — kill any leftover uovpn test processes
#
# run-test.sh cleans up automatically on exit, but if it was killed
# ungracefully this script can clean up the stragglers.

pkill -f 'uovpn.*--server' 2>/dev/null || true
pkill -f 'uovpn.*--remote' 2>/dev/null || true

# Namespace holder processes spawned by run-test.sh are anonymous and
# die automatically when their parent process group is gone.  If any
# are still lingering, the simplest way to find them is:
echo "Remaining uovpn processes (if any):"
pgrep -a uovpn 2>/dev/null || echo "  none"
