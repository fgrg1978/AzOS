# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 531
# The Domain of a TID is read and then confirmed (tools/lint/tid_domain_lint.py): a slot found by TID can be another task's.
lint "tid domain lint" && { printf "  %-26s" "tid domain lint..."; if out="$(python3 tools/lint/tid_domain_lint.py --self-test 2>&1 && python3 tools/lint/tid_domain_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
