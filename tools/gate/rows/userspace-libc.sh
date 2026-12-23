# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 660
gate_rows_relibc_random_counts_flags_and_errno() {
host_job host_group_row "relibc: random counts flags and errno" relibc-azos-tests getrandom_tests::
host_job host_group_row "relibc: access mode against rights" relibc-azos-tests access_tests::
} # gate rows

# gate-slot: domain_host_row 50
gate_rows_relibc_process_id_canaries() {
host_job mutant_row "relibc: a pid from the whole label canary" relibc-pid-may-be-negative
host_job mutant_row "relibc: a reaped child by its task id canary" relibc-reaps-by-task-id
} # gate rows
