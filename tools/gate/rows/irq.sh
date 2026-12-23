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
host_job host_canary_row "irq: throttle older than an unthrottle canary" irq-tests irq-throttle-ignores-stamp-canary \
    unthrottle_and_throttle_newest_wins
host_job host_canary_row "irq: held line ACK canary" irq-tests irq-ack-ignores-budget-canary \
    a_held_line_stays_masked_at_its_ack
host_job host_canary_row "irq: ACK of an idle line canary" irq-tests irq-ack-idle-line-canary \
    idle_line_ack_unmasks_nothing
host_job host_canary_row "irq: bind of a taken line canary" irq-tests irq-store-takes-busy-canary \
    a_line_another_task_binds_is_busy
# A shared legacy line is delivered only to the sharer whose function raised it, and an owner that answers without a delivery loses the line.
host_job host_canary_row "irq: shared line delivered to all canary" irq-tests intx-mediator-deliver-all-canary only_the_raiser_is_delivered
host_job host_canary_row "irq: false claim keeps the line canary" irq-tests intx-false-claim-keeps-line-canary false_claim_loses_the_line
host_job mutant_row "virtio-blk: boot enables a refused line canary" blk-boot-enables-refused-line
host_job host_canary_row "irq: stranger answer canary" irq-tests intx-ack-ignores-owner-canary stranger_answer_is_unknown
host_job host_canary_row "irq: undelivered acks canary" irq-tests intx-undeliver-acks-canary undelivered_is_not_a_claim
host_job host_canary_row "irq: old place frees the new one canary" irq-tests intx-ack-ignores-owner-canary old_place_cannot_free_new
host_job mutant_row "irq: late sharer on departing CPU" shared-route-skips-landing
host_job mutant_row "irq: spare test line past the table canary" irq-spare-line-past-table
host_job mutant_row "irq: refused shared line unnamed" shared-refusal-unnamed
host_job mutant_row "irq: sharer pins departing CPU" shared-budget-pins-cpu
host_job mutant_row "irq: offline refused move goes on canary" offline-refused-move-goes-on
host_job mutant_row "irq: offline refusal keeps moves canary" offline-refusal-keeps-moves
host_job mutant_row "irq: offline counts where asked canary" offline-counts-where-asked
host_job mutant_row "irq: bind lands on a gone cpu canary" bind-lands-on-a-gone-cpu
host_job mutant_row "irq: cpu back still away canary" cpu-back-still-away
host_job mutant_row "irq: offline skips budgeted canary" offline-skips-budgeted
host_job mutant_row "irq: bind budgeted moves canary" bind-budgeted-moves
host_job mutant_row "irq: bind gone cpu keeps charge canary" bind-gone-cpu-keeps-charge
host_job mutant_row "irq: offline stranded unnamed canary" offline-stranded-unnamed
host_job mutant_row "irq: offline ignores fixed vector canary" offline-ignores-fixed-vector
host_job mutant_row "irq: irq thread binds twice canary" irq-thread-binds-twice
host_job mutant_row "irq: irq thread claim kept canary" irq-thread-claim-kept
host_job host_canary_row "irq: move records the chip's CPU canary" irq-tests irq-move-records-asked-canary \
    a_moved_line_records_the_cpu_the_chip_chose
host_job host_canary_row "irq: ACK lock canary" irq-tests irq-ack-unmask-outside-hold-canary chip_write_holds_binding
host_job host_canary_row "irq: stale binding canary" irq-tests irq-ack-stale-binding-canary stale_binding_preserves_service
host_job host_canary_row "irq: seed ACK canary" irq-tests irq-ack-seed-cap-acks-canary seed_cannot_ack
host_job host_canary_row "irq: in-service move canary" irq-tests irq-move-in-service-canary ack_applies_move
host_job host_canary_row "irq: refused move masked canary" irq-tests irq-move-refused-masked-canary refused_move_unmasks_line
host_job host_canary_row "irq: unbind drops move canary" irq-tests irq-move-deferred-kept-on-unbind-canary unbind_discards_move
# An MSI dropped for a handler out of budget is counted in its binding's episode
# and recorded (msi-drop) at the replenishment; the canary keeps no episode count.
host_job host_canary_row "irq: msi drop unrecorded canary" irq-tests msi-drop-unrecorded-canary \
    msi_drop_episodes_are_recorded
# A remote IMSIC disable reaches the hart's file, and an identity freed behind a pending remote disable is not reissued before the
# hart applied it.
host_job host_canary_row "irq: msi remote disable lost canary" irq-tests msi-remote-disable-lost-canary \
    enable_then_disable_ends_off
host_job host_canary_row "irq: msi free reissue canary" irq-tests msi-free-reissue-pending-disable-canary \
    free_waits_for_remote_disable
# The ring-3 line tables and the MSI tables follow the build's ceilings, not 32 harts, 8-bit routes or 256 identities.
host_job host_canary_row "irq: ready set 32 harts canary" irq-tests ext-ready-u32-canary \
    ready_set_spans_all_harts
host_job host_canary_row "irq: route 8 bits canary" irq-tests irq-route-u8-canary \
    route_holds_hart_300
host_job host_canary_row "irq: msi settle unlocked canary" irq-tests msi-settle-unlocked-canary settle_excludes_second_bind
host_job host_canary_row "irq: msi pending ends early canary" irq-tests msi-pending-ends-early-canary pending_lasts_until_file_write
host_job host_canary_row "irq: msi own write unrecorded canary" irq-tests msi-own-write-unrecorded-canary \
    own_write_outlives_queued_request
host_job host_canary_row "irq: msi ids 256 canary" irq-tests msi-id-ceiling-canary \
    ids_past_256_reach_files
# A descriptor unbound is reused only after the grace period its unbind named.
host_job host_canary_row "irq: descriptor stale read canary" irq-tests irq-desc-stale-read-canary \
    rebind_waits_for_grace
host_job host_canary_row "irq: descriptor stale mark canary" irq-tests irq-desc-stale-mark-canary \
    mark_follows_the_binding
# An LPI has its descriptor after the wired ones, not at its INTID.
host_job host_canary_row "irq: LPI by INTID canary" irq-tests irq-desc-lpi-by-intid-canary \
    lpi_follows_wired_descs
# A new binding takes a charge under the table hold; a refused one stores nothing.
host_job host_canary_row "irq: binding store skips charge canary" irq-tests irq-store-skips-charge-canary \
    new_entry_takes_a_charge
# More bindings than a fixed count are held, each in its own Domain.
host_job host_canary_row "irq: binding global cap canary" irq-tests irq-binding-global-cap-canary \
    bindings_have_no_global_cap
# A line whose era comes round is swept before its binding is stored.
host_job host_canary_row "irq: era wrap unswept canary" irq-tests irq-era-wrap-unswept-canary \
    wrap_records_restart
# A delivery reads the descriptor and takes no table lock.
host_job host_canary_row "irq: dispatch locks table canary" irq-tests irq-dispatch-locks-table-canary \
    delivery_takes_no_table_lock
# A block of message identities is handed to one holder at a time.
host_job host_canary_row "irq: msi domain double alloc canary" irq-tests msi-domain-double-alloc-canary \
    blocks_do_not_overlap
# A returned block is not reissued before its identities are switched off.
host_job host_canary_row "irq: msi domain early reissue canary" irq-tests msi-domain-early-reissue-canary \
    free_retires_before_it_disables
# A route is given back only after its source is quiet.
host_job host_canary_row "irq: lease release unquiet canary" irq-tests lease-release-unquiet-canary \
    lease_returns_only_when_quiet
# A driver stops answering for a route before the route goes back.
host_job host_canary_row "irq: lease release armed canary" irq-tests lease-release-armed-canary \
    lease_disarms_before_release
# A message that comes between delivery and ACK is answered by the ACK.
host_job host_canary_row "irq: descriptor pending lost canary" irq-tests irq-desc-pending-lost-canary \
    edge_in_service_is_replayed
# An edge the controller would lose under a mask: the line stays open while it is served, a second edge masks it, the ACK raises it again.
host_job host_canary_row "irq: x86 edge line masked canary" irq-tests x86-edge-mask-canary edge_while_served_is_served
host_job host_canary_row "irq: edge repeat lost canary" irq-tests irq-edge-repeat-lost-canary edge_while_served_is_served
host_job host_canary_row "irq: answered edge masked canary" irq-tests irq-edge-mask-unchecked-canary answered_edge_is_not_masked
# A queue's vector never lands on an isolated CPU.
host_job host_canary_row "irq: managed vector on isolated CPU canary" irq-tests managed-irq-isolated-canary isolated_cpus_take_no_vector
# A busy device waits for more events per interrupt, and a quiet one for none.
host_job host_canary_row "irq: moderation stuck canary" irq-tests dim-stuck-profile-canary count_follows_the_rate
# A registered kernel handler runs when its line is dispatched, and an unregistered one never does.
host_job host_canary_row "irq: handler skip canary" irq-tests irq-desc-handler-skip-canary registered_handler_runs
host_job host_canary_row "irq: handler old era canary" irq-tests irq-desc-unregister-same-era-canary old_handler_never_runs
} # gate rows

