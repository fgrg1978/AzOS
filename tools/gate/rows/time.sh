# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 250
gate_rows_time_deadline_rounds_up_canary() {
host_job host_canary_row "time: deadline rounds up canary" time-tests deadline-floor-canary a_deadline_is_never_reached_early
} # gate rows

