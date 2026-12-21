# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 50
# The committed domain matrix is what the Kconfig tree yields
# (tools/build/gen_domain_matrix.py; regenerate with it when a symbol, a dependency or a preset changes).
# The scope lint (tools/lint/domain_scope_lint.py, data tools/lint/domain_scope.tsv) runs on the tree and its canaries.
if lint "domain matrix"; then
    printf "  %-26s" "domain matrix..."
    if out="$(python3 tools/build/gen_domain_matrix.py --self-test 2>&1 && python3 tools/lint/domain_scope_lint.py 2>&1 && python3 tools/lint/domain_scope_lint.py --self-test 2>&1 && python3 tools/build/gen_domain_matrix.py --check 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

