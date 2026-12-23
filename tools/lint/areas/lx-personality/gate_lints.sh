# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 130
# The Linux-off proof's own canaries (tools/lint/linux_off_proof.py --self-test): one injected
# leftover of each kind, the positive control and the exception rows; the kernels are read by the
# `linux off proof` gate rows, whose presets and failure lines the second test holds.
if lint "linux off proof self-test"; then
    printf "  %-26s" "linux off proof self-test..."
    if out="$(python3 tools/lint/linux_off_proof.py --self-test 2>&1 && python3 -BI tests/host/gate-tools-tests/test_linux_off_rows.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi
