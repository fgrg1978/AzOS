# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 360
gate_rows_abi_a_typed_handle_that_copies_canary() {
# The ring-3 typed handle (azos_abi::cap::Cap): the canary makes it Copy, so
# two holders close one slot; the abi-tests probe must go red.
host_job host_canary_row "abi: a typed handle that copies canary" abi-tests cap-is-copy-canary a_cap_is_not_copy_and_its_view_is
# The exit note: a fault never reads as an exit, natively or in the Linux personality's wait4.
host_job host_canary_row "exit note: faulted reads as exited canary" abi-tests faulted-reads-as-exited-canary a_fault_never_reads_as_an_exit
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
# opens and another major is refused by name. `canary-no-fence` has no row:
# a missing fence shows only as a probabilistic tear in the stress test, the
# same as for `Log`.
host_job host_canary_row "records: stale seq canary" rings-tests canary-record-stale a_record_with_a_stale_sequence_is_dropped_and_counted
host_job host_canary_row "records: stale replay canary" rings-tests canary-record-stale replay_keeps_a_stale_record_stale
host_job host_canary_row "records: merge order canary" rings-tests canary-record-unordered records_of_three_sources_come_out_in_time_order_with_one_reader
host_job host_canary_row "records: overrun canary" rings-tests canary-no-overrun a_lapped_reader_is_told_how_many_records_it_lost
host_job host_canary_row "records: recheck canary" rings-tests canary-no-recheck a_record_overwritten_during_the_copy_is_not_handed_on
host_job host_canary_row "records: pending holds canary" rings-tests canary-record-pending-empty a_producer_mid_store_holds_the_merge_back
host_job host_canary_row "records: replay renumber canary" rings-tests canary-record-renumber replay_keeps_every_sequence_number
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
host_job host_canary_row "idl: two effect classes canary (macro)" crates/core/idl-macros effect-two-classes-canary two_effect_classes_are_refused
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

# gate-slot: usb_limits_row 240
gate_rows_abi_budget_kind_canary() {
host_job host_canary_row "abi: budget kind canary" abi-tests budget-kind-reserved-live-canary reserved_budget_kinds_are_refused
host_job host_canary_row "abi: descriptor tail canary" abi-tests msg-tail-ignored-canary a_descriptor_tail_must_be_zero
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
# tools/lint/abi_snapshot.tsv: every ABI surface; a frozen one (rpc) changes only additively or with its version bump.
ci_row "abi: snapshot lint" abi_snapshot_row "abi: snapshot lint" ""
ci_row "abi: snapshot lint canary" abi_snapshot_row "abi: snapshot lint canary" "--self-test"
} # gate rows

