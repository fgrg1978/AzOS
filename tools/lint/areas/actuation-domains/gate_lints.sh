# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 70
# The OS does not depend on the companion repo (tools/lint/companion_dep_lint.py): its canary first, then the tree.
# `make check0-nocompanion` runs this whole tier with the repo hidden.
if lint "companion dependency lint"; then
    printf "  %-26s" "companion dependency lint..."
    if out="$(python3 tools/lint/companion_dep_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/companion_dep_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 150
# The safety core's requirement trace (tools/lint/safety_core_trace.py): every requirement has tagged code and a tagged test.
if lint "safety core trace"; then
    printf "  %-26s" "safety core trace..."
    if out="$(python3 tools/lint/safety_core_trace.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/safety_core_trace.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

