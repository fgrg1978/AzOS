# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 910
gate_rows_rpc_boot_epoch_from_entropy_canary() {
# A seed that must differ from run to run (the RPC boot epoch, beep's stream
# badge): the canary seeds it with a constant, as a task id would.
host_job host_canary_row "rpc: boot epoch from entropy canary" rpc-tests badge-from-pid-canary a_reboot_draws_its_epoch_from_its_entropy
# The caveat kinds have one table (azos_abi::cap::caveat): a kind declared again in the wire's module.
host_job mutant_row "caveat: kind copied in rpc canary" caveat-kind-copy-rpc
host_job mutant_row "rpc: service by header canary" rpc-service-by-header
host_job mutant_row "rpc: peer duration overflows canary" rpc-peer-expiry-overflow
host_job mutant_row "rpc: origin dropped canary" rpc-origin-dropped
host_job mutant_row "rpc: wide label dropped canary" rpc-wide-label-dropped
host_job mutant_row "rpc: message flags dropped canary" rpc-flags-dropped
host_job mutant_row "rpc: label not sent canary" rpc-label-not-written
host_job mutant_row "rpc: label lost on arrival canary" rpc-far-label-dropped
host_job mutant_row "rpc: label lost in the answer canary" rpc-answer-label-dropped
host_job mutant_row "rpc: agent on a node without labels canary" rpc-agent-on-unlabelled-node
host_job mutant_row "rpc: unserved mark read canary" rpc-unserved-mark-read
host_job mutant_row "rpc: bytes past a request canary" rpc-leftover-request
host_job mutant_row "rpc: bytes in a ping canary" rpc-leftover-ping
host_job mutant_row "rpc: bytes past a reply canary" rpc-leftover-reply
} # gate rows

# gate-slot: opt_s_canary_row 170
gate_rows_rpc_hello_rate_canary() {
# rpc-hello-*-canary: `Rpc::on_hello` leaves out one of its checks before the key
# agreement (rate per peer, size, the nonce already answered) or one bound of its log.
host_job host_canary_row "rpc: hello rate canary" rpc-tests rpc-hello-rate-canary \
    a_stream_of_forged_hellos_costs_a_few_key_agreements_per_rto
host_job host_canary_row "rpc: hello size canary" rpc-tests rpc-hello-short-canary \
    a_hello_too_short_to_be_a_handshake_costs_no_key_agreement
host_job host_canary_row "rpc: hello log canary" rpc-tests rpc-hello-log-canary \
    refused_hellos_are_logged_once_per_window_with_a_count
} # gate rows

# gate-slot: opt_s_canary_row 190
gate_rows_rpc_hello_floor_canary() {
host_job host_canary_row "rpc: hello floor canary" rpc-tests rpc-hello-floor-canary \
    an_older_hello_of_the_same_boot_does_not_replace_a_pending_handshake
# rpc-epoch-floor-canary: the ordered bit is ignored; a Hello of an older counted boot is
# judged only within its own epoch.
host_job host_canary_row "rpc: boot epoch order canary" rpc-tests rpc-epoch-floor-canary \
    a_hello_of_an_older_boot_is_refused_by_comparison
# rpc-epoch-mixed-canary: a Hello is judged by order whenever the kept epoch is a boot
# count, whatever the Hello's own epoch says.
host_job host_canary_row "rpc: uncounted boot canary" rpc-tests rpc-epoch-mixed-canary \
    a_boot_that_kept_no_count_neither_blocks_nor_is_blocked_by_counted_boots
host_job host_canary_row "rpc: mixed fleet canary" rpc-tests rpc-epoch-mixed-canary \
    a_mixed_fleet_is_answered_on_every_boot
# rpc-epoch-bit-canary: the handshake prologue leaves the epoch's ordered bit out.
host_job host_canary_row "rpc: epoch bit bound canary" rpc-tests rpc-epoch-bit-canary \
    a_hello_whose_ordered_bit_was_flipped_fails_the_handshake
# rpc-hello-charge-early-canary: a forged frame closes the window of the listed peer it names.
host_job host_canary_row "rpc: forged hello window canary" rpc-tests rpc-hello-charge-early-canary \
    a_forged_hello_does_not_starve_the_peer_it_names
# rpc-hello-seen-canary: only the last boot epoch's nonce is remembered per peer.
host_job host_canary_row "rpc: two boots floor canary" rpc-tests rpc-hello-seen-canary \
    two_captured_boots_do_not_alternate_past_the_floor
# rpc-hello-floors-small-canary: four floor slots for every listed peer.
host_job host_canary_row "rpc: peer floors canary" rpc-tests rpc-hello-floors-small-canary \
    every_listed_peer_keeps_its_hello_floor
# rpc-quota-rerun-canary: a paid call number reruns unpaid without bound.
host_job host_canary_row "rpc: paid rerun bound canary" rpc-tests rpc-quota-rerun-canary \
    a_paid_call_number_reruns_only_as_the_dialers_resends
# rpc-quota-resend-canary: a resent call spends its QUOTA use again.
host_job host_canary_row "rpc: quota resend canary" rpc-tests rpc-quota-resend-canary \
    a_resent_call_does_not_spend_its_quota_twice
# rpc-warrant-seq-canary: the warrant's provenance record carries seq 0.
host_job host_canary_row "rpc: warrant record seq canary" rpc-tests rpc-warrant-seq-canary \
    the_warrant_record_names_the_call_that_minted_it
# rpc-cookie-*-canary: the cookie a node under load answers a Hello with (RPC_COOKIE) loses
# one property: a valid mac2 still gets a cookie; the address, the rotation period or the
# pair key is left out of it; the dialer skips the reply's tag; the node is always under
# load, or leaves the load when its window ends; the option is not read; a failure behind a
# valid mac2 is not charged to its peer.
host_job host_canary_row "rpc: cookie flood canary" rpc-tests rpc-cookie-starve-canary \
    a_flood_of_forged_hellos_does_not_starve_a_genuine_peer
host_job host_canary_row "rpc: no cookie budget canary" rpc-tests rpc-hello-rate-canary \
    without_the_cookie_a_flood_delays_every_peer_by_a_window
host_job host_canary_row "rpc: cookie address canary" rpc-tests rpc-cookie-addr-canary \
    a_cookie_from_another_address_is_refused
host_job host_canary_row "rpc: cookie rotation canary" rpc-tests rpc-cookie-rotate-canary \
    a_stale_cookie_after_rotation_is_refused
host_job host_canary_row "rpc: cookie idle canary" rpc-tests rpc-cookie-always-canary \
    nothing_changes_when_not_under_load
host_job host_canary_row "rpc: cookie pair key canary" rpc-tests rpc-cookie-key-canary \
    a_cookie_read_off_the_link_is_of_no_use_without_the_peers_key
host_job host_canary_row "rpc: cookie reply tag canary" rpc-tests rpc-cookie-tag-canary \
    a_dialer_takes_a_cookie_only_from_the_node_it_dials
host_job host_canary_row "rpc: cookie off canary" rpc-tests rpc-cookie-off-canary \
    without_the_cookie_none_is_sent_or_taken
host_job host_canary_row "rpc: cookie failure charge canary" rpc-tests rpc-cookie-charge-canary \
    a_failure_behind_a_valid_mac2_is_charged_to_its_peer
host_job host_canary_row "rpc: cookie hysteresis canary" rpc-tests rpc-cookie-hysteresis-canary \
    a_flood_of_forged_hellos_does_not_starve_a_genuine_peer
host_job host_canary_row "rpc: cookie over mac1 canary" rpc-tests rpc-cookie-starve-canary \
    with_mac1_a_dialer_under_load_gets_through_with_its_cookie
# rpc-hello-mac1-*-canary: the mac1 every Hello carries (RPC_HELLO_MAC1) is not checked, a
# refused one counts as load, or it is checked with the option off.
host_job host_canary_row "rpc: hello mac1 canary" rpc-tests rpc-hello-mac1-canary \
    a_hello_with_a_bad_mac1_costs_no_key_agreement
host_job host_canary_row "rpc: hello mac1 load canary" rpc-tests rpc-hello-mac1-load-canary \
    with_mac1_a_flood_never_enters_the_cookie_path
host_job host_canary_row "rpc: hello mac1 off canary" rpc-tests rpc-hello-mac1-off-canary \
    without_mac1_a_hello_is_judged_as_before
# rpc-ack-mac-*-canary: the ack mac a HelloAck ends in (RPC_HELLO_MAC1) is not checked, is not
# made, leaves the header out, or is checked with the option off.
host_job host_canary_row "rpc: ack mac canary" rpc-tests rpc-ack-mac-canary \
    a_forged_hello_ack_costs_the_dialer_no_key_agreement
host_job host_canary_row "rpc: ack mac unsent canary" rpc-tests rpc-ack-mac-unsent-canary \
    a_forged_hello_ack_costs_the_dialer_no_key_agreement
host_job host_canary_row "rpc: ack mac header canary" rpc-tests rpc-ack-mac-head-canary \
    an_answer_edited_on_the_way_costs_the_dialer_no_key_agreement
host_job host_canary_row "rpc: ack mac off canary" rpc-tests rpc-ack-mac-off-canary \
    without_mac1_a_hello_ack_is_judged_as_before
# mac1 leaves the header out; a pinned key with no shared secret is computed again for every
# Hello; a cookie'd Hello replayed within its period is not bounded by the peer's floor.
host_job host_canary_row "rpc: hello mac1 header canary" rpc-tests rpc-hello-mac1-head-canary \
    a_hello_whose_header_was_edited_costs_no_key_agreement
host_job host_canary_row "rpc: pair refusal canary" rpc-tests rpc-pair-refusal-canary \
    a_pinned_key_without_a_shared_secret_costs_one_key_agreement
host_job host_canary_row "rpc: cookied replay floor canary" rpc-tests rpc-hello-floor-canary \
    a_cookied_hello_replayed_in_the_period_is_bounded_by_the_floor
} # gate rows

