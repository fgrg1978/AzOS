# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 380
lint "req trace lint" && { printf "  %-26s" "req trace lint..."; if out="$(python3 tools/lint/req_trace.py --self-test 2>&1 && python3 tools/lint/req_trace.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 385
# Everything a user, a program or a kernel mechanism can do names its check, or its empty cell is on the list that only shrinks.
lint "test table lint" && { printf "  %-26s" "test table lint..."; if out="$(python3 tools/lint/test_table.py --self-test 2>&1 && python3 tools/lint/test_table.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
