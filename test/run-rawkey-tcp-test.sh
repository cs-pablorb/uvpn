#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-rawkey-tcp-test.sh — the raw-key test over the TCP transport
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Usage:  bash test/run-rawkey-tcp-test.sh

RAWKEY_PROTO=tcp exec bash "$(dirname "$0")/run-rawkey-test.sh" "$@"
