# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 160
# The BTI landing-pad lint (tools/lint/bti_pads_lint.py): aarch64 assembly indirect-branch targets.
if lint "bti pads lint"; then
    printf "  %-26s" "bti pads lint..."
    if out="$(python3 tools/lint/bti_pads_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/bti_pads_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

