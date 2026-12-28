# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: sup_row 30
gate_rows_golden_tools_test() {
host_job tools_test_row "topology: a golden table with no emission is refused" test_topo_golden.py
} # gate rows
