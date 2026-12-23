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
# gate-slot: facade_bypass 155
# The CAPS.TOML format minors and the package refusal steps are two lists: no number repeated or skipped (tools/lint/format_registry_lint.py).
if lint "format registry lint"; then
    printf "  %-26s" "format registry lint..."
    if out="$(python3 tools/lint/format_registry_lint.py --self-test 2>&1 \
        && python3 tools/lint/format_registry_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1; printf '%s\n' "$out" | tail -n 12 | sed 's/^/      /'
    fi
fi
# gate-slot: facade_bypass 160
# The digest comparison and the gate-string reading of tools/lint/topo_golden.py; its --check builds topo_emit
# for every gate kernel and runs by hand through tools/build/build_slot.sh before a builder change.
if lint "topology golden self-test"; then
    printf "  %-26s" "topology golden self-test..."
    if out="$(python3 tools/lint/topo_golden.py --self-test 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1; printf '%s\n' "$out" | tail -n 12 | sed 's/^/      /'
    fi
fi
