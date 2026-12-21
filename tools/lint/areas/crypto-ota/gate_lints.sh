# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 20
# One source per crypto primitive (tools/lint/crypto_source_lint.py): a RustCrypto or
# dalek crate named outside crates/core/crypto; ratchet in crypto_source_lint.baseline.
if lint "crypto source lint"; then
    printf "  %-26s" "crypto source lint..."
    if out="$(python3 tools/lint/crypto_source_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/crypto_source_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 190
# RustSec advisories for every registry crate any lockfile resolves, against the
# dated snapshot in third_party/advisory-db (tools/lint/advisories.sh; `make advisories-update`
# refreshes it by hand). A missing or old snapshot, or a lockfile that does not resolve, is a WARN line.
if lint "advisories"; then
    printf "  %-26s" "advisories..."
    out="$(bash tools/lint/advisories.sh check 2>&1)"; rc=$?
    if [ "$rc" = 0 ]; then
        if printf '%s\n' "$out" | grep -q '^WARN'; then
            echo WARN
            printf '%s\n' "$out" | sed -n 1,4p | sed 's/^/      /'
        else
            echo ok
        fi
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | sed -n 1,14p | sed 's/^/      /'
    fi
fi
