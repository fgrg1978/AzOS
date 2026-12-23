# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 530
# Every table indexed by the task slot says what an exec by a thread does to its entry.
lint "slot tables lint" && { printf "  %-26s" "slot tables lint..."; if out="$(python3 tools/lint/slot_tables_lint.py --self-test 2>&1 && python3 tools/lint/slot_tables_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
