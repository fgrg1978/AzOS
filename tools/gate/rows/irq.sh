# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: pid_max_dt_row 360
gate_rows_irq_move_leaves_line_canary() {
host_job host_canary_row "irq move leaves line canary" irq-tests irq-move-leaves-line-canary move_racing_unbind_releases_line
} # gate rows

# gate-slot: domain_host_row 830
gate_rows_irq_throttle_masks_an_idle_line_canary() {
# The interrupt controller contract and the ring-3 line table (crates/core/irq) on
# its fake chip: the budget's mask, the ACK of a held line, the bind of a taken
# line, and the hotplug move each turn their row red.
host_job host_canary_row "irq: throttle masks an idle line canary" irq-tests irq-throttle-no-mask-canary \
    a_throttle_masks_an_idle_line_on_the_chip
host_job host_canary_row "irq: held line ACK canary" irq-tests irq-ack-ignores-budget-canary \
    a_held_line_stays_masked_at_its_ack
host_job host_canary_row "irq: bind of a taken line canary" irq-tests irq-store-takes-busy-canary \
    a_line_another_task_binds_is_busy
host_job host_canary_row "irq: move records the chip's CPU canary" irq-tests irq-move-records-asked-canary \
    a_moved_line_records_the_cpu_the_chip_chose
# An MSI dropped for a handler out of budget is counted in its binding's episode
# and recorded (msi-drop) at the replenishment; the canary keeps no episode count.
host_job host_canary_row "irq: msi drop unrecorded canary" irq-tests msi-drop-unrecorded-canary \
    msi_drop_episodes_are_recorded
} # gate rows

