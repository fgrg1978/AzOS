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
# gate-slot: facade_bypass 255
# The version, size and layout numbers of Documentation/abi.md, capabilities.md and packages.md are the constants of the sources
# (tools/build/gen_abi_tables.py; `--write` rewrites them).
lint "abi doc tables" && { printf "  %-26s" "abi doc tables..."; if out="$(python3 tools/build/gen_abi_tables.py --self-test 2>&1 && python3 tools/build/gen_abi_tables.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 260
# A handle word is read and cut into fields only in crates/core/abi/src/cap.rs.
lint "handle cast lint" && { printf "  %-26s" "handle cast lint..."; if out="$(python3 tools/lint/handle_cast_lint.py --self-test 2>&1 && python3 tools/lint/handle_cast_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 261
# The size of an ABI struct is size_of, never a number.
lint "abi struct stride lint" && { printf "  %-26s" "abi struct stride lint..."; if out="$(python3 tools/lint/abi_stride_lint.py --self-test 2>&1 && python3 tools/lint/abi_stride_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 262
# A number two changes could both take has its row in tools/lint/areas/core-abi/numbers.tsv, and no other change has it.
lint "abi numbers lint" && { printf "  %-26s" "abi numbers lint..."; if out="$(python3 tools/lint/abi_numbers_lint.py --self-test 2>&1 && python3 tools/lint/abi_numbers_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 450
# The companion's constant mirror (tools/build/export_kernel_consts.py): every symbol it exports is still declared.
lint "kernel consts export" && { printf "  %-26s" "kernel consts export..."; if out="$(python3 tools/build/export_kernel_consts.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
