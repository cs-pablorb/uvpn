#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-peers-ca-test.sh — run-many-peers-test.sh with trust mode "ca"
UVPN_MANY_PEERS_AUTH=ca exec bash "$(dirname "$0")/run-many-peers-test.sh" "$@"
