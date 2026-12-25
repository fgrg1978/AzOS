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
# gate-slot: api_surface_lint 162
# The checks of a linked image for Cortex-A53 errata 843419 and 835769 (tools/lint/a53_*.py); the builds run them on their images.
lint "a53 errata checks" && { printf "  %-26s" "a53 errata checks..."; if out="$(python3 tools/lint/a53_843419.py --self-test 2>&1 && python3 tools/lint/a53_835769.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

