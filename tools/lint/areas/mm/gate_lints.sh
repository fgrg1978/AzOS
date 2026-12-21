# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 140
# The page-table write lint (tools/lint/pt_writes_lint.py), as the gate's row does.
if lint "pt writes lint"; then
    printf "  %-26s" "pt writes lint..."
    if out="$(python3 tools/lint/pt_writes_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/pt_writes_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 10
# The unsafe budget (tools/lint/unsafe_budget.py): a crate may not carry more
# `unsafe` than tools/lint/areas/*/unsafe_budget.tsv says, lose its #![forbid(unsafe_code)],
# or (a kernel crate) raise its share of code lines in files with unsafe; the
# baseline moves in the same commit as the code.
if lint "unsafe budget"; then
    printf "  %-26s" "unsafe budget..."
    if out="$(python3 tools/lint/unsafe_budget.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/unsafe_budget.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi
# gate-slot: unsafe_budget 20
if lint "unsafe location"; then
    printf "  %-26s" "unsafe location..."
    if out="$(python3 tools/lint/unsafe_location.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/unsafe_location.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,10p | sed 's/^/      /'
    fi
fi

