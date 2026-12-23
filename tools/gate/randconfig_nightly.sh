#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
set -eu
cd "$(dirname "$0")/../.."
if [ -e "$HOME/azos-out/pipeline/STOP-LAUNCH" ]; then
    echo "STOP-LAUNCH: randconfig held"
    exit 1
fi
export CARGO_NET_OFFLINE=true MODULE_PUBKEY_PATH=none
exec nice -n 15 tools/build/build_slot.sh l1 "${PYTHON:-python3}" tools/gate/randconfig_nightly.py "$@"
