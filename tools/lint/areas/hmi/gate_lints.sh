# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 265
# A ring-3 program maps what another one lent it only as a loan: a plain map ends it when the lender takes the object back.
lint "lent map lint" && { printf "  %-26s" "lent map lint..."; if out="$(python3 tools/lint/lent_map_lint.py --self-test 2>&1 && python3 tools/lint/lent_map_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
