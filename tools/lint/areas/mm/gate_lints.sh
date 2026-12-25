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

# gate-slot: api_surface_lint 150
# Nothing inside a user-copy section waits for another CPU (tools/lint/uaccess_wait_lint.py).
if lint "uaccess wait lint"; then
    printf "  %-26s" "uaccess wait lint..."
    if out="$(python3 tools/lint/uaccess_wait_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/uaccess_wait_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 155
# Every invalidation that waits for other CPUs goes through the wrapper lockdep hears (tools/lint/shootdown_lint.py).
if lint "shootdown lint"; then
    printf "  %-26s" "shootdown lint..."
    if out="$(python3 tools/lint/shootdown_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/shootdown_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 156
# A leaf table of a running space is read in a section, or in a function with its reason (tools/lint/leaf_reads_lint.py).
if lint "leaf reads lint"; then
    printf "  %-26s" "leaf reads lint..."
    if out="$(python3 tools/lint/leaf_reads_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/leaf_reads_lint.py 2>&1)"; then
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
# gate-slot: unsafe_budget 30
# The unsafe rule (tools/lint/unsafe_rule.py): per area, no new unsafe block without SAFETY and
# no new bare unsafe fn outside a checked crate; a member with no unsafe fn takes the workspace lints.
if lint "unsafe rule"; then
    printf "  %-26s" "unsafe rule..."
    if out="$(python3 tools/lint/unsafe_rule.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/unsafe_rule.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi
# gate-slot: unsafe_budget 35
# The unsafe address lint (tools/lint/unsafe_address.py): no new safe function that follows an address it is given.
if lint "unsafe address"; then
    printf "  %-26s" "unsafe address..."
    if out="$(python3 tools/lint/unsafe_address.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/unsafe_address.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi


# gate-slot: api_surface_lint 150
# A pub fn of the memory-object table that hands out a kernel address refuses file pages or marks them (tools/lint/memobj_addr_lint.py).
if lint "memobj addr lint"; then
    printf "  %-26s" "memobj addr lint..."
    if out="$(python3 tools/lint/memobj_addr_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/memobj_addr_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi
