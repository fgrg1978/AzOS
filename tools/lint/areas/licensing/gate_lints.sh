# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: unsafe_budget 100
# Every tracked source file carries its SPDX licence header (tools/lint/spdx_headers.py;
# run it without --check to add the missing ones).
if lint "spdx headers"; then
    printf "  %-26s" "spdx headers..."
    if out="$(python3 tools/lint/spdx_headers.py --check 2>&1 && python3 tools/lint/spdx_headers_selftest.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,6p | sed 's/^/      /'
    fi
fi

