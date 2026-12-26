# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: lazy_host_row 250
gate_rows_port_timer_bind_step_canaries() {
host_job mutant_row "port: step during a timer bind lost canary" port-bind-step-lost
host_job mutant_row "port: bound wall deadline not kept canary" port-bind-target-lost
} # gate rows
