# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 210
gate_rows_flight_handoff_disarms_canary() {
host_job host_canary_row "flight: handoff disarms canary" flight-tests handoff-disarm-canary a_lost_link_holds_then_lands_and_never_disarms
host_job host_canary_row "flight: stale target keeps the hold canary" flight-tests handoff-poshold-canary a_stale_target_does_not_keep_the_handoff_from_landing
} # gate rows

