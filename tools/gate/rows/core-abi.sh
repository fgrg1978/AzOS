# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 360
gate_rows_abi_a_typed_handle_that_copies_canary() {
# The ring-3 typed handle (azos_abi::cap::Cap): the canary makes it Copy, so
# two holders close one slot; the abi-tests probe must go red.
host_job host_canary_row "abi: a typed handle that copies canary" abi-tests cap-is-copy-canary a_cap_is_not_copy_and_its_view_is
host_job host_canary_row "handles: wire word past the register canary" abi-tests cap-open-truncates-canary bit_63_is_no_handle
# A register or word no call names is refused unless zero: the table, the entry, the invoke.
host_job host_canary_row "abi: unnamed register ignored canary" abi-tests unused-args-ignored-canary unnamed_register_must_be_zero
host_job host_canary_row "abi: unnamed word ignored canary" abi-tests unused-words-ignored-canary unnamed_word_must_be_zero
host_job host_canary_row "abi: 32-bit pair high half first canary" abi-tests pair-high-first-canary pair_is_low_half_first
host_job mutant_row "libsys: accept leaves a register canary" libsys-accept-junk-register
host_job mutant_row "abi: directory size narrowed canary" readdir-size-narrow
host_job mutant_row "abi: directory reply words swapped canary" readdir-reply-swapped
# A spawn's page limit holds the child's Domain before it runs.
host_job mutant_row "abi: spawn limit not written canary" spawn-limit-not-encoded
host_job mutant_row "abi: spawn limit past 32 bits canary" spawn-limit-wide-taken
host_job mutant_row "spawn: limit not applied canary" spawn-limit-skipped
host_job mutant_row "spawn: limit narrows the spawner canary" spawn-limit-shared-domain
host_job mutant_row "libsys: spawn limit dropped canary" libsys-spawn-limit-dropped
# The seal's reader takes a later minor of a receipt and still refuses an unknown critical part.
host_job mutant_row "receipts: later minor refused canary" seclog-receipt-exact-version
host_job mutant_row "receipts: critical part skipped canary" seclog-receipt-critical-skipped
# A program's port keys leave the library's alone, and an unknown event type does not stop a server.
host_job mutant_row "libsys: library port key taken canary" libsys-port-library-key-taken
host_job mutant_row "srv: unknown event stops canary" srv-unknown-event-stops
host_job host_canary_row "trap: unnamed register runs canary" trap-tests unused-args-ignored-canary unnamed_register_refuses_the_call
host_job host_canary_row "invoke: unnamed word runs canary" syscall-tests unused-words-ignored-canary unnamed_word_refuses_the_op
host_job mutant_row "handles: kind sealed canary" cap-seal-kind
host_job mutant_row "handles: null sealed canary" cap-null-seals
host_job mutant_row "handles: negative return canary" cap-ret-negative
host_job mutant_row "az: exit records nothing canary" az-exit-forgets-starts
host_job mutant_row "az: exit keeps a start canary" az-exit-keeps-start
host_job mutant_row "config: lost read resets a number canary" config-lost-read-number
host_job mutant_row "config: lost read resets a flag canary" config-lost-read-flag
host_job mutant_row "build: board drone unasked canary" board-drone-builds
host_job mutant_row "power: interrupt refusal unnamed canary" hotplug-stays-unnamed
host_job mutant_row "power: hotplug reason unlisted canary" hotplug-reason-unlisted
host_job mutant_row "power: hotplug ABI count short canary" hotplug-abi-count-short
host_job mutant_row "power: hotplug reason lost canary" hotplug-reason-of-lossy
host_job mutant_row "limits: build range check skipped canary" build-ignores-limit-range
if ci_row_begin "ABI: service map canaries"; then
    printf "  %-26s" "ABI: service map canaries..."
    if abi_lint_out="$(python3 "${REPO_ROOT}/tools/lint/service_map_lint.py" --self-test 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$abi_lint_out" | sed 's/^/      /'
    fi
fi; ci_row_end
} # gate rows

# gate-slot: host_cfg_row 363
gate_rows_abi_handle_layout_canaries() {
# A handle word past 32 bits names no handle in any handler that takes one.
# The allocation table: a class of Null, a sealed object and a gap in a handle word.
host_job mutant_row "abi: Null with a class canary" abi-null-class
host_job mutant_row "abi: sealed class live canary" abi-sealed-live
host_job mutant_row "abi: handle fields overlap canary" abi-tiles-overlap
host_job mutant_row "abi: raw network right unnamed canary" abi-net-right-unnamed
host_job mutant_row "abi: network scope number cut canary" abi-net-scope-cut
host_job mutant_row "abi: created object keeps the op mask canary" abi-object-keeps-op-mask
host_job mutant_row "vdso: call entry at a fixed base canary" vdso-entry-fixed-base
host_job mutant_row "vdso: unmap pins the fixed base canary" munmap-pins-the-fixed-vdso
host_job mutant_row "abi: an earlier minor loses its tail canary" fixed-fields-take-the-tail
host_job mutant_row "vdso: clock rate word moved canary" vdso-clock-rate-moved
host_job mutant_row "vdso: base word writable canary" vdso-base-stays-writable
host_job mutant_row "vdso: base word folded canary" vdso-base-folded
# The exit note: a fault never reads as an exit, natively or in the Linux personality's wait4.
host_job host_canary_row "exit note: faulted reads as exited canary" abi-tests faulted-reads-as-exited-canary a_fault_never_reads_as_an_exit
} # gate rows

# gate-slot: host_cfg_row 370
gate_rows_abi_l2_reservation_canaries() {
host_job mutant_row "abi: unlisted capability canary" ring-names-cap-short
host_job host_canary_row "abi: ring restrict word canary" abi-tests ring-restrict-unused-bit-canary restrict_words_refuse_unused_bits
host_job host_canary_row "abi: handover flag canary" abi-tests msg-handover-known-canary handover_flag_is_not_sendable
host_job host_canary_row "abi: retain attribute canary" abi-tests memobj-retain-known-canary retain_attribute_is_not_known
host_job host_canary_row "abi: handover words canary" abi-tests handover-unused-word-canary handover_words_decode_strictly
host_job host_canary_row "abi: secret attribute canary" abi-tests memobj-secret-known-canary secret_attribute_is_not_known
host_job host_canary_row "abi: block class canary" abi-tests memobj-class-known-canary block_class_is_not_read
host_job mutant_row "abi: serve class live canary" abi-serve-class-live
host_job mutant_row "abi: op missing from the word table canary" abi-op-words-forgets-one
host_job mutant_row "invoke: unlisted op served with a word canary" invoke-unlisted-op-runs
host_job mutant_row "abi: join still reserved canary" abi-serve-join-reserved
host_job mutant_row "abi: join ignores its words canary" abi-serve-join-words
host_job mutant_row "nicq: slot stride read as the frame canary" libsys-nicq-stride-in-frame
host_job mutant_row "abi: screen role live canary" abi-screen-role-live
host_job mutant_row "abi: wide address note critical canary" abi-wide-note-critical
host_job mutant_row "abi: file class number canary" abi-node-class-swapped
host_job mutant_row "abi: origin sent without its flag canary" msg-origin-without-flag
host_job mutant_row "abi: message outcome sendable canary" msg-outcome-sendable
host_job mutant_row "ipc: message made for a call not held canary" made-for-any-call
host_job mutant_row "ipc: origin of the server between canary" origin-of-the-one-between
host_job mutant_row "ipc: origin told to every server canary" origin-told-to-all
host_job mutant_row "ipc: message outcome sent canary" msg-outcome-sent
host_job mutant_row "abi: message made for nobody canary" msg-for-nobody
host_job mutant_row "abi: stays-here label ignored canary" label-stays-ignored
host_job mutant_row "abi: closed launch ignored canary" spawn-closed-ignored
host_job mutant_row "abi: rehearsal ignored canary" spawn-rehearse-ignored
host_job mutant_row "abi: revoke deadline ignored canary" revoke-deadline-ignored
host_job mutant_row "abi: kept budget kind live canary" budget-kept-kind-live
host_job mutant_row "abi: undo class unnamed canary" abi-undo-class-unnamed
host_job mutant_row "decisions: record without its launch canary" record-launch-dropped
host_job mutant_row "decisions: receipt without its launch canary" receipt-launch-dropped
host_job mutant_row "topology: closed key unknown canary" topo-closed-key-unknown
host_job mutant_row "topology: place key dropped canary" topo-place-key-dropped
host_job mutant_row "topology: remote place unknown canary" topo-place-remote-unknown
host_job mutant_row "abi: remote place as a program canary" place-remote-as-ring3
host_job mutant_row "abi: remote revoke state canary" revoke-remote-as-pending
host_job mutant_row "abi: held outcome sendable canary" msg-outcome-held-sendable
host_job mutant_row "ipc: held outcome sent canary" msg-outcome-held-sent
host_job mutant_row "abi: guest place as another machine canary" place-guest-as-remote
host_job mutant_row "abi: budget rate read as a total canary" budget-rate-as-total
host_job mutant_row "abi: action record fields overlap canary" step-outcome-over-kind
host_job mutant_row "abi: action record accepted canary" permit-first-ids-served
host_job mutant_row "abi: standing rule read as a person canary" approver-rule-as-person
host_job mutant_row "logger: action record kind taken canary" action-record-kind-taken
host_job mutant_row "keys: secret op number taken canary" keys-secret-op-taken
host_job mutant_row "keys: secret op granted canary" keys-secret-op-granted
host_job mutant_row "topology: guest place unknown canary" topo-place-guest-unknown
host_job mutant_row "topology: exit mark unknown canary" topo-exit-mark-unknown
host_job mutant_row "topology: counter mark unknown canary" topo-counter-mark-unknown
host_job mutant_row "topology: guest Domain unknown canary" topo-guest-domain-unknown
host_job mutant_row "topology: guest label unknown canary" topo-guest-label-unknown
host_job mutant_row "hv: kept backend served canary" hv-kept-backend-served
host_job mutant_row "hv: kept backend number taken canary" hv-kept-backend-number-taken
host_job mutant_row "input: person slot ignored canary" input-person-ignored
host_job mutant_row "devhost: resume answered by no host canary" devhost-resume-answered
host_job mutant_row "azvol: origin of an extent ignored canary" azvol-origin-ignored
host_job mutant_row "azvol: sealed secret not told apart canary" azvol-secret-as-corrupt
host_job mutant_row "azvol: reserved inode word ignored canary" azvol-inode-word-ignored
host_job mutant_row "azvol: secret header fields overlap canary" azvol-secret-counter-moved
host_job mutant_row "mkazvol: origin of an extent ignored canary" azvol-tool-origin-ignored
host_job mutant_row "mkazvol: sealed secret ignored canary" azvol-tool-secret-ignored
host_job mutant_row "mkazvol: reserved inode word ignored canary" azvol-tool-word-ignored
host_job mutant_row "libsys: revoke owed read by one bit canary" libsys-revoke-owed-by-bit
host_job mutant_row "input: ring closed for a reason canary" input-closed-reason-open
host_job mutant_row "idl: rehearsal attribute passed on canary" idl-dry-passed-on
host_job mutant_row "errors: cross-volume rename reads as I/O canary" linux-abi-crossdevice-eio
host_job mutant_row "port: budget notice as an errno canary" port-code-budget-errno
host_job mutant_row "port: wait count ignored canary" port-wait-count-ignored
host_job mutant_row "msi: reset removes a replacement binding canary" msi-reset-ends-successor
host_job mutant_row "fork: missing child limit record canary" fork-limit-unrecorded
host_job mutant_row "msi: wrong route owner canary" msi-unroute-wrong-owner
host_job mutant_row "msi: failed retirement returns vector canary" msi-retire-reuses-failure
host_job mutant_row "msi: stale move retargets successor canary" msi-move-stale-generation
host_job mutant_row "msi: old ACK survives wrap canary" msi-wrap-keeps-handle
host_job mutant_row "msi: retired generation still delivers canary" msi-final-ack-still-delivers
host_job mutant_row "msi: final ACK keeps translation canary" msi-last-handle-kept
host_job mutant_row "msi: refreshing ACK ends binding canary" msi-ack-refresh-retires
host_job mutant_row "msi: table wipe leaves translation canary" msi-wipe-leaves-route
host_job mutant_row "riscv: wrong MSI requester canary" riscv-msi-wrong-requester
host_job mutant_row "its: unroute ignores device canary" its-unroute-any-device
host_job mutant_row "vtd: vector alone selects entry canary" irte-matches-vector-alone
host_job mutant_row "vtd: unroute clears neighbour canary" irte-unroute-neighbour
host_job mutant_row "port: moved vector read as an interrupt canary" irq-move-as-interrupt
host_job host_canary_row "abi: bind share flag canary" abi-tests port-bind-share-known-canary share_flag_is_not_known
host_job host_canary_row "abi: ring multishot flag canary" abi-tests ring-multishot-flag-known-canary multishot_flag_is_not_known
} # gate rows

# gate-slot: host_cfg_row 380
gate_rows_exit_note_unnamed_word_lost_canary() {
# A word or a record this ABI does not name is kept, not lost to the decoder.
host_job host_canary_row "exit note: unnamed word lost canary" abi-tests exit-note-unknown-none-canary a_word_this_abi_does_not_name_is_kept_whole
host_job host_canary_row "stat: unnamed kind or right canary" abi-tests stat-unknown-fails-canary a_stat_record_keeps_an_unnamed_kind_and_drops_an_unnamed_right
# The startup roles: a child finds a role by its word, never by the slot it sits in; the
# canary indexes the slot by the word, and the three readers (the ABI, libsys's table, the
# Linux personality's numbering) go red.
host_job host_canary_row "roles: slot index as the role canary" abi-tests role-index-as-fd-canary a_role_is_found_by_its_word_wherever_it_sits
host_job mutant_row "startup: unknown part refused canary" startup-unknown-refused
host_job mutant_row "startup: required role skipped canary" startup-required-role-skipped
host_job mutant_row "startup: required flag skipped canary" startup-required-flag-skipped
host_job mutant_row "startup: refused block runs on canary" startup-refusal-silent
} # gate rows

# gate-slot: host_cfg_row 400
gate_rows_version_another_major_taken_canary() {
# The version header (azos_abi::version) of SpawnReq, StartupBlock, MsgDesc and the io_ring
# page: one check, four rules; each canary breaks one and every reader applying it goes red
# (the ABI's own readers, libsys's ring page, the kernel's descriptor entry).
host_job host_canary_row "version: another major taken canary" abi-tests version-major-ignored-canary another_major_is_refused
host_job host_canary_row "version: an older minor taken canary" abi-tests version-minor-unchecked-canary an_older_minor_is_refused
host_job host_canary_row "version: a short struct taken canary" abi-tests version-size-unchecked-canary a_short_struct_is_refused
host_job host_canary_row "version: a newer minor refused canary" abi-tests version-exact-canary a_newer_minor_is_read
host_job host_canary_row "version: a newer consumer served canary" abi-tests version-newer-served-canary a_newer_consumer_is_refused
host_job host_canary_row "descriptor: write-back past the declared size canary" abi-tests msg-write-back-whole-canary write_back_stops_at_size
} # gate rows

# gate-slot: host_cfg_row 510
gate_rows_abi_a_named_status_decodes_to_other_canary() {
# The call families' typed errors (azos_abi::call_error): the canary decodes the
# first status each family names to Other, which the table must catch.
host_job host_canary_row "abi: a named status decodes to Other canary" abi-tests other-is-documented-canary every_status_decodes_to_its_documented_variant
host_job host_canary_row "abi: SYS_STOP a4 ignored canary" abi-tests stop-a4-ignored-canary stop_reserves_its_fifth_word
host_job host_canary_row "abi: socket kind reserved bit canary" abi-tests kind-reserved-bits-canary kind_words_name_a_transport_and_flags
host_job host_canary_row "abi: SockAddr v4 tail canary" abi-tests sockaddr-v4-tail-canary an_address_is_one_shape_for_both_families
host_job host_canary_row "abi: SockAddr v4 scope canary" abi-tests sockaddr-v4-scope-canary an_address_is_one_shape_for_both_families
} # gate rows

# gate-slot: host_cfg_row 790
gate_rows_rings_record_hook_region_canary() {
host_job host_canary_row "rings: record hook region canary" rings-tests canary-hook-any-region the_hook_waits_for_its_own_region
} # gate rows

# gate-slot: host_cfg_row 860
gate_rows_records_stale_seq_canary() {
# The record substrate's reader (azos_rings::region::record): a stale sequence
# is dropped, the merge is in time order, a lap is counted, a copy a producer
# overwrote is re-checked, a producer mid-store holds the merge, the boot's
# handover keeps sequence numbers (decision ids), a later minor of the layout
# opens and another major is refused by name. The model runs the slot's
# functions under every order of their steps, so a missing fence is red there.
host_job host_canary_row "records: slot fences canary" rings-tests canary-no-fence slot_holds_under_every_order
host_job host_canary_row "records: slot model steal canary" rings-tests canary-record-steal slot_holds_under_every_order
host_job host_canary_row "records: stale seq canary" rings-tests canary-record-stale a_record_with_a_stale_sequence_is_dropped_and_counted
host_job host_canary_row "records: stale replay canary" rings-tests canary-record-stale replay_keeps_a_stale_record_stale
host_job host_canary_row "records: cpu byte canary" rings-tests canary-record-cpu-byte envelope_keeps_every_field_whole
host_job host_canary_row "records: merge order canary" rings-tests canary-record-unordered records_of_three_sources_come_out_in_time_order_with_one_reader
host_job host_canary_row "records: overrun canary" rings-tests canary-no-overrun a_lapped_reader_is_told_how_many_records_it_lost
host_job host_canary_row "records: recheck canary" rings-tests canary-no-recheck a_record_overwritten_during_the_copy_is_not_handed_on
host_job host_canary_row "records: pending holds canary" rings-tests canary-record-pending-empty a_producer_mid_store_holds_the_merge_back
host_job host_canary_row "records: replay renumber canary" rings-tests canary-record-renumber replay_keeps_every_sequence_number
# One ordering or fence of the slot weakened at a time, and a payload offset that wraps.
host_job mutant_row "records: claim relaxed canary" record-claim-relaxed
host_job mutant_row "records: claim fence canary" record-claim-no-fence
host_job mutant_row "records: finish relaxed canary" record-finish-relaxed
host_job mutant_row "records: look relaxed canary" record-look-relaxed
host_job mutant_row "records: copy fence canary" record-copy-no-fence
host_job mutant_row "records: payload offset wraps canary" record-word-wraps
host_job mutant_row "records: a kept record counted lost canary" record-lost-one-more
host_job mutant_row "records: an empty loss canary" record-lost-none
host_job mutant_row "records: merge in one pass canary" record-merge-one-pass
host_job mutant_row "trace: one-entry overwrite ring canary" trace-one-entry-overwrite
host_job mutant_row "trace: cpu past the region canary" trace-consumer-any-cpu
# The same model over `Log` and the overwriting trace ring.
host_job host_canary_row "log: slot fence canary" rings-tests canary-no-fence log_holds_under_every_order
host_job host_canary_row "log: slot re-check canary" rings-tests canary-no-recheck latest_holds_under_every_order
host_job mutant_row "log: begin fence canary" log-begin-no-fence
host_job mutant_row "log: commit relaxed canary" log-commit-relaxed
host_job mutant_row "log: look relaxed canary" log-look-relaxed
host_job mutant_row "log: copy fence canary" log-copy-no-fence
host_job mutant_row "log: a kept item counted lost canary" log-oldest-past-one
host_job mutant_row "trace: begin fence canary" trace-begin-no-fence
host_job mutant_row "trace: publish relaxed canary" trace-publish-relaxed
host_job mutant_row "trace: look relaxed canary" trace-look-relaxed
host_job mutant_row "trace: copy fence canary" trace-copy-no-fence
host_job mutant_row "trace: copy re-check canary" trace-copy-no-recheck
host_job mutant_row "trace: mark read as an index canary" trace-mark-taken-plain
host_job mutant_row "log: next does not move canary" log-next-stays
host_job mutant_row "trace: tail relaxed canary" trace-tail-relaxed
host_job mutant_row "trace: release relaxed canary" trace-release-relaxed
# A slow producer: a newer record in its slot stays whole, one that finds the
# slot held is reported lost at once, and the handover keeps that report.
host_job host_canary_row "records: late producer canary" rings-tests canary-record-steal late_producer_keeps_newer_record
host_job host_canary_row "records: held slot canary" rings-tests canary-record-steal held_slot_is_not_shared
host_job host_canary_row "records: dropped index canary" rings-tests canary-record-void-unmarked held_slot_is_not_shared
host_job host_canary_row "records: dropped replay canary" rings-tests canary-record-void-unmarked replay_keeps_a_dropped_index
# A split record region (the security ring's segment, `klog.sec`): the segment
# starts on its boundary and has a header of its own, so it opens alone.
host_job host_canary_row "records: segment unaligned canary" rings-tests canary-record-segment-unaligned \
    a_split_regions_segment_opens_alone_and_shows_the_writers_records
host_job host_canary_row "records: segment unheaded canary" rings-tests canary-record-segment-unheaded \
    a_split_regions_segment_opens_alone_and_shows_the_writers_records
host_job host_canary_row "records: later minor canary" rings-tests canary-record-exact-version a_later_minor_of_the_region_opens_and_every_ring_reads
host_job host_canary_row "records: later major canary" rings-tests canary-record-any-version a_region_of_a_later_major_is_refused_by_name
} # gate rows

# gate-slot: pid_max_dt_row 150
gate_rows_idl_two_effect_classes_canary_macro() {
host_job mutant_row "idl: surplus request words canary" idl-surplus-words-ignored
host_job mutant_row "abi: a call hides the FP registers canary" syscall-asm-hides-fp
host_job mutant_row "abi: a call saves kept registers canary" syscall-asm-keeps-v8
host_job mutant_row "abi: a libsys stub hides FP canary" libsys-stub-hides-fp
host_job mutant_row "idl: an op reads unchecked canary" idl-arm-skips-expect
host_job mutant_row "idl: a longer reply is refused canary" idl-reply-growth-refused
host_job mutant_row "ipc: surplus words travel canary" ipc-surplus-words-travel
host_job mutant_row "ipc: surplus words judged canary" ipc-surplus-words-judged
host_job mutant_row "ipc: unknown send flag served canary" ipc-unknown-flag-served
host_job mutant_row "invoke: surplus words read canary" invoke-surplus-words-read
host_job host_canary_row "idl: two effect classes canary (macro)" crates/core/idl-macros effect-two-classes-canary two_effect_classes_are_refused
host_job host_canary_row "idl: parameter attribute canary (macro)" crates/core/idl-macros param-attr-ignored-canary a_parameter_attribute_is_refused
host_job mutant_row "idl: capability maximum of the last op canary" idl-caps-max-last-op
host_job mutant_row "idl: client declares no reply capability canary" client-declares-no-reply-caps
} # gate rows

# gate-slot: pid_max_dt_row 440
gate_rows_freshness_lapped_stamp_canary() {
host_job host_canary_row "freshness: lapped stamp canary" rings-tests canary-stamp-no-seq-check a_lapped_sample_has_no_stamp
host_job host_canary_row "freshness: dropped stamp canary" rings-tests canary-stamp-dropped a_dropped_sample_has_no_stamp
} # gate rows

# gate-slot: opt_s_canary_row 130
gate_rows_names_slash_in_a_name_canary() {
# names-slash-canary: the name server decides a name holding a `/` like any other,
# and the lookup is lent (the name is spliced into a path of the kernel's view).
host_job host_canary_row "names: slash in a name canary" names-tests names-slash-canary \
    a_name_with_a_slash_is_refused
} # gate rows

# gate-slot: opt_s_canary_row 340
gate_rows_vdso_only_entry_range_canary_host() {
# Kconfig SYSCALL_VDSO_ONLY: the call-site predicate binds the trap PC to its own
# number's entry (abi-tests vdso_entry_*); the canary checks only the range.
host_job host_canary_row "vdso-only: entry range canary (host)" abi-tests vdso-entry-range-canary \
    vdso_entry_wrong_site_refused
# A moved vDSO (Kconfig USER_ASLR): every draw takes the fixed slot; a device
# window is mapped over a slot a vDSO holds.
host_job host_canary_row "vdso: fixed slot canary (host)" abi-tests vdso-fixed-canary \
    processes_get_different_vdso_bases
host_job host_canary_row "vdso: device over a vDSO canary (host)" abi-tests vdso-slot-claim-canary \
    used_slot_refuses_device
} # gate rows

# gate-slot: opt_s_canary_row 380
gate_rows_audit_format_unchecked_canary() {
# The auditor contract's SDK (userspace/lib/audit): a reader that opens a ring
# of any records' major, one that drops an event of a class it does not know,
# and one that reads an unknown trust claim as if it were not there, each turn
# exactly their test red.
host_job host_canary_row "audit: format unchecked canary" audit-tests canary-audit-format-unchecked \
    a_ring_of_another_major_is_refused_by_name
host_job host_canary_row "audit: unknown class dropped canary" audit-tests canary-audit-unknown-class-drop \
    a_later_minor_is_read_and_its_additions_kept
host_job host_canary_row "audit: unknown trust claim canary" audit-tests canary-trust-claim-skipped \
    an_unknown_trust_claim_is_refused_not_skipped
# The reference auditor's sink (userspace/services/audref/src/sink.rs), its
# files read by the forensic verifier: into logd's files, a restart that
# reads the ring afresh, a lap the ring does not report, each turn exactly
# their test red.
host_job host_canary_row "audref: logd's files canary" audit-tests audref-shares-klog-files-canary \
    the_auditors_files_verify_whole_against_the_tpm
host_job host_canary_row "audref: resume afresh canary" audit-tests audref-resume-fresh-canary \
    a_restart_writes_no_record_twice_and_skips_none
host_job host_canary_row "audref: lap unreported canary" audit-tests canary-no-overrun \
    a_lapped_auditor_says_which_records_and_the_verifier_reports_them_missing
host_job mutant_row "seclog: loss counted by a seal before it canary" seclog-loss-counted-untold
host_job mutant_row "seclog: declaration past a seal forgotten canary" seclog-loss-uncovered-forgotten
host_job mutant_row "seclog: slow producer given up early canary" seclog-pending-by-read
host_job mutant_row "seclog: dropped declaration forgotten canary" seclog-dropped-claim-forgotten
host_job mutant_row "seclog: lapped declaration forgotten canary" seclog-lapped-claim-forgotten
host_job mutant_row "seclog: lapped declaration counted canary" seclog-lapped-declaration-counted
host_job mutant_row "seclog: dropped loss forgotten canary" seclog-dropped-loss-forgotten
host_job mutant_row "seclog: untold loss sealed canary" seclog-untold-loss-sealed
host_job mutant_row "seclog: lapped loss forgotten canary" seclog-lapped-loss-forgotten
host_job mutant_row "seclog: unread loss sealed canary" seclog-unread-loss-sealed
host_job mutant_row "seclog: seal ahead of a loss canary" seclog-seal-ahead-of-loss
host_job mutant_row "seclog: loss joined over a record canary" seclog-lost-joined-over-gap
host_job mutant_row "seclog: written batch claims nothing canary" seclog-batch-loss-unclaimed
host_job mutant_row "logd: loss of a refused batch kept canary" logd-refused-loss-kept
host_job mutant_row "logd: loss before the start told twice canary" logd-start-loss-told-twice
host_job mutant_row "logd: list of losses overflows canary" logd-lost-list-overflows
host_job mutant_row "seclog: cut line read as a record canary" seclog-verify-cut-line-read
host_job mutant_row "logstore: repeated write without a seam canary" logstore-repeat-without-seam
host_job mutant_row "logstore: cut line left open canary" logstore-cut-line-open
host_job mutant_row "logstore: resume after a cut record canary" logstore-cut-record-resumed
# POSIX pipe (azos_bytepipe): each canary breaks one of the four emulation
# points, the recovery of a lock a dying process owned, a wait's exit on stop,
# or the scatter page-size check, and requires exactly its test to fail.
host_job mutant_row "pipe: no EOF canary" bytepipe-no-eof
host_job mutant_row "pipe: no EPIPE canary" bytepipe-no-epipe
host_job mutant_row "pipe: split atomic canary" bytepipe-split-atomic
host_job mutant_row "pipe: blocking O_NONBLOCK canary" bytepipe-block-nonblock
host_job mutant_row "pipe: blocking O_NONBLOCK write canary" bytepipe-block-nonblock-write
host_job mutant_row "pipe: no lock recovery canary" bytepipe-no-lock-recovery
host_job mutant_row "pipe: lock ignores stop canary" bytepipe-lock-ignores-stop
host_job mutant_row "pipe: read ignores stop canary" bytepipe-read-ignores-stop
host_job mutant_row "pipe: write ignores stop canary" bytepipe-write-ignores-stop
host_job mutant_row "pipe: small scatter page canary" scatter-small-page
host_job mutant_row "hook: held slot set again canary" hook-ensure-ignores-held
host_job mutant_row "vdso: no scale read as one canary" vdso-scale-zero-is-identity
host_job mutant_row "vdso: old counter wraps the scale canary" vdso-scale-old-counter-wraps
host_job mutant_row "vdso: scale read outside its generation canary" vdso-scale-outside-generation
host_job mutant_row "port: ring event code read as a status canary" port-ring-code-is-status
} # gate rows

# gate-slot: usb_limits_row 200
gate_rows_abi_remote_label_bit_canary() {
# label-remote-unknown-canary / accel-kind-live-canary: the remote label bit and the accelerator kind tag.
host_job host_canary_row "abi: remote label bit canary" abi-tests label-remote-unknown-canary the_remote_label_is_known
host_job host_canary_row "abi: accelerator kind tag canary" abi-tests accel-kind-live-canary reserved_kind_tags_are_distinct
# The room reserved for the innovation lines: each reserved value is refused, and its canary serves it.
host_job host_canary_row "abi: spare domain class canary" abi-tests reserved-domain-class-live-canary reserved_kinds_and_the_spare_domain_class_are_refused
} # gate rows

# gate-slot: usb_limits_row 220
gate_rows_abi_mobility_class_canary() {
host_job host_canary_row "abi: mobility class canary" abi-tests mobility-class-served-canary only_the_pinned_mobility_class_is_served
} # gate rows

# gate-slot: usb_limits_row 230
gate_rows_abi_permit_canary() {
host_job host_canary_row "abi: effect permit canary" abi-tests permit-served-canary a_permit_id_is_refused
host_job host_canary_row "abi: effect permit tail canary" abi-tests permit-served-canary the_tail_reads_little_endian
} # gate rows

# gate-slot: usb_limits_row 240
gate_rows_abi_budget_kind_canary() {
host_job host_canary_row "abi: budget kind canary" abi-tests budget-kind-reserved-live-canary reserved_budget_kinds_are_refused
host_job host_canary_row "abi: descriptor tail canary" abi-tests msg-tail-ignored-canary a_descriptor_tail_must_be_zero
host_job host_canary_row "abi: descriptor header swap canary" abi-tests msg-header-reread-canary header_swap_changes_nothing
host_job host_canary_row "abi: descriptor read length canary" abi-tests msg-read-whole-canary header_swap_changes_nothing
} # gate rows

# gate-slot: usb_limits_row 260
gate_rows_abi_ring_tail_canary() {
host_job host_canary_row "abi: ring tail canary" abi-tests ring-tail-ignored-canary the_ring_tail_is_reserved_and_the_old_layout_is_unchanged
} # gate rows

# gate-slot: lazy_host_row 100
gate_rows_roles_dir_role_word_unknown_canary() {
host_job host_canary_row "roles: dir role word unknown canary" abi-tests role-dir-unknown-canary dir_role_carries_one_directory
} # gate rows

# gate-slot: seccomp_tests_az_modules 70
gate_rows_abi_snapshot_row() {
abi_snapshot_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/abi_snapshot.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,8p' | sed 's/^/      /'; fi
}
# tools/lint/abi_snapshot.tsv: every ABI surface as the tree has it, whatever its status; a frozen one (`FROZEN` there) only grows, with its minor raised.
ci_row "abi: snapshot lint" abi_snapshot_row "abi: snapshot lint" ""
ci_row "abi: snapshot lint canary" abi_snapshot_row "abi: snapshot lint canary" "--self-test"
ci_row "abi: snapshot stale canary" abi_snapshot_row "abi: snapshot stale canary" "--canary a_stale_table_is_refused --canary every_named_word_is_a_fact"
ci_row "abi: frozen surface canary" abi_snapshot_row "abi: frozen surface canary" "--canary a_frozen_surface_only_grows --canary a_frozen_surface_stays_frozen --canary a_change_in_both_files_is_refused --canary a_reopening_needs_its_own_line --canary the_kernels_own_packing_is_no_abi"
ci_row "abi: idl id unique canary" abi_snapshot_row "abi: idl id unique canary" "--canary duplicate_interface_id_is_refused --canary duplicate_id_across_crates_is_refused"
} # gate rows

# gate-slot: host_cfg_row 930
gate_rows_limits_sizing_sublinear_canary() {
host_job host_canary_row "limits: sizing sublinear canary" config-tests tcp-sizing-linear-canary fixed_values
} # gate rows

# gate-slot: seccomp_tests_az_modules 72
gate_rows_abi_stride() {
abi_stride_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/abi_stride_lint.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,8p' | sed 's/^/      /'; fi
}
ci_row "abi: struct stride lint" abi_stride_row "abi: struct stride lint" ""
ci_row "abi: struct stride lint canary" abi_stride_row "abi: struct stride lint canary" "--self-test"
} # gate rows

# gate-slot: seccomp_tests_az_modules 73
gate_rows_abi_numbers() {
abi_numbers_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/abi_numbers_lint.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,8p' | sed 's/^/      /'; fi
}
ci_row "abi: numbers lint" abi_numbers_row "abi: numbers lint" ""
ci_row "abi: numbers lint canary" abi_numbers_row "abi: numbers lint canary" "--self-test"
} # gate rows

# gate-slot: seccomp_tests_az_modules 71
gate_rows_handle_cast() {
handle_cast_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/handle_cast_lint.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,8p' | sed 's/^/      /'; fi
}
ci_row "abi: handle cast lint" handle_cast_row "abi: handle cast lint" ""
ci_row "abi: handle cast lint canary" handle_cast_row "abi: handle cast lint canary" "--self-test"
} # gate rows

# gate-slot: domain_host_row 50
gate_rows_pipe_owner_label_canary() {
host_job mutant_row "pipe: lock owner by the label's high half canary" pipe-owner-of-label-high
} # gate rows

# gate-slot: host_cfg_row 821
gate_rows_sensors_quantity_numbers_canary() {
host_job mutant_row "sensors: quantity numbers canary" sensor-quantity-dup
} # gate rows
