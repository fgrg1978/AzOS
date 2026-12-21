# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 150
if lint "neverallow presets"; then
    printf "  %-26s" "neverallow presets..."
    if out="$(python3 tests/host/gate-tools-tests/test_check_neverallow.py 2>&1 \
        && python3 tools/lint/check_neverallow.py 2>&1 \
        && python3 tools/lint/check_neverallow.py --canary 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1; printf '%s\n' "$out" | tail -n 12 | sed 's/^/      /'
    fi
fi
