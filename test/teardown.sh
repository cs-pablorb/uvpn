#!/bin/bash
# teardown.sh — kill any leftover uovpn test processes and namespaces
#
# run-test.sh cleans up automatically on exit, but if it was killed
# ungracefully this script can clean up the stragglers.

pkill -f 'uovpn.*--tls-crypt' 2>/dev/null || true

for ns in uovpn-A uovpn-B uovpn-C uovpn-R uovpn-sw; do
    ip netns del "$ns" 2>/dev/null || true
done

echo "Remaining uovpn processes (if any):"
pgrep -a uovpn 2>/dev/null || echo "  none"
