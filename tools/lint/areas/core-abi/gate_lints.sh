# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 40
# The kernel's 9 service groups (tools/lint/areas/core-abi/services.tsv): from outside a group only its contract
# crate may be used; cross-group edges per pair and `dyn` or fn-pointer calls reachable from the 4 hot lanes are
# ratcheted in tools/lint/service_map.baseline and tools/lint/service_hot.baseline.
if lint "service map lint"; then
    printf "  %-26s" "service map lint..."
    if out="$(python3 tools/lint/service_map_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/service_map_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 50
if lint "service hot lint"; then
    printf "  %-26s" "service hot lint..."
    if out="$(python3 tools/lint/service_hot_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/service_hot_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,8p | sed 's/^/      /'
    fi
fi

# gate-slot: facade_bypass 250
# Every ABI surface against tools/lint/abi_snapshot.tsv: a frozen one changes only additively or with its version bump.
lint "abi snapshot lint" && { printf "  %-26s" "abi snapshot lint..."; if out="$(python3 tools/lint/abi_snapshot.py --self-test 2>&1 && python3 tools/lint/abi_snapshot.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 450
# The companion's constant mirror (tools/build/export_kernel_consts.py): every symbol it exports is still declared.
lint "kernel consts export" && { printf "  %-26s" "kernel consts export..."; if out="$(python3 tools/build/export_kernel_consts.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
