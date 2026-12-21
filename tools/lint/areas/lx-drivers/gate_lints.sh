# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 120
# The Linux leaf-driver limits lint (tools/lint/lx_limits.py), as the gate's rows do.
if lint "lx limits lint"; then
    printf "  %-26s" "lx limits lint..."
    if out="$(python3 tools/lint/lx_limits.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/lx_limits.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: facade_bypass 460
lint "zbc crc constants" && { printf "  %-26s" "zbc crc constants..."; if out="$(python3 tools/build/lx_kbuild/zbc_crc_constants.py --self-test 2>&1 && python3 tools/build/lx_kbuild/zbc_crc_constants.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -v '^ZBC_' | red_head; fi; }
