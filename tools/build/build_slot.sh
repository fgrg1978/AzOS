#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The host's one build scheduler (see build_slot.py): build_slot.sh land|agent|l1 CMD... | --status | --self-test
here="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = --self-test ]; then exec python3 "$here/test_build_slot.py"; fi
exec python3 "$here/build_slot.py" "$@"
