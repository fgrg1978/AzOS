# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 660
gate_rows_relibc_random_counts_flags_and_errno() {
host_job host_group_row "relibc: random counts flags and errno" relibc-azos-tests getrandom_tests::
} # gate rows

