# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 30
gate_rows_mutant_row() {
# A mutant (tools/test/mutants.tsv) is a canary from outside the code: tools/test/mutate.py
# puts the bug back in a scratch copy of the tree, never in the checkout, and requires
# the named test to fail and every other test it ran to pass.
mutant_row() { # <label> <mutant id>
    local label="$1" id="$2" out f rc=0
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    [ "${KCONFIG_CONFIG:-}" = "$PRIMARY_CONFIG" ] && local -x KCONFIG_CONFIG="$ROBOT_PRIMARY_CONFIG"
    f="$(mktemp "${GATE_PGROUP_DIR}/../mutant.XXXXXX")" || return 1
    CARGO="$CARGO" gate_pgroup_run "$f" "$REPO_ROOT" python3 tools/test/mutate.py --id "$id" || rc=$?
    out="$(cat "$f")"
    rm -f "$f"
    if [ "$rc" = 0 ]; then
        ok; echo "$out" | sed -n 's/^mutate: [^ ]* caught: /      canary caught: /p' | cut -c1-200
    else
        bad; echo "$out" | grep -m6 -E "^mutate:|panicked at|^error" | sed 's/^/      /'
    fi
}
} # gate rows

# gate-slot: opt_s_canary_row 530
gate_rows_usb_hid_ring_3_no_admission_canary() {
# The HID driver's two ring-3 halves: the kernel's proxy admits nothing the
# policy refused, and an event word naming no interface is a strike.
host_job host_canary_row "usb-hid: ring-3 no admission canary" usb-hid-tests canary-ring3-no-admission \
    ring3::unadmitted_not_bound
host_job host_canary_row "usb-hid: ring-3 event device canary" usb-hid-tests canary-ring3-event-dev \
    forged_events_cut_the_driver_off
} # gate rows

# gate-slot: opt_s_canary_row 570
gate_rows_usb_hid_late_descriptor_into_a_freed_page_canary() {
host_job host_canary_row "usb-hid: late descriptor into a freed page canary" usb-hid-tests canary-ep0-close-no-abort \
    late_descriptor_writes_nothing_freed
host_job mutant_row "usb-hid: key array limits canary" usb-hid-array-range
host_job mutant_row "usb-hid: rollover canary" usb-hid-rollover
host_job mutant_row "usb-hid: report ID canary" usb-hid-report-id
host_job mutant_row "usb-hid: axis sign canary" usb-hid-sign
host_job mutant_row "usb-hid: modifier order canary" usb-hid-modifier-order
host_job mutant_row "usb-hid: hub tier canary" usb-hid-tier
host_job mutant_row "usb-hid: composite canary" usb-hid-composite
host_job mutant_row "usb-hid: no record canary" usb-hid-no-record
host_job mutant_row "usb-hid: late keyboard types canary" usb-hid-confirm-skipped
host_job mutant_row "usb-hid: late keyboard counts as boot canary" usb-hid-confirm-late-is-boot
host_job mutant_row "usb-hid: any code confirms canary" usb-hid-confirm-any-code
host_job mutant_row "usb-hid: no lock after wrong codes canary" usb-hid-confirm-no-lock
host_job mutant_row "usb-hid: replug resets attempts canary" usb-hid-confirm-replug-resets
host_job mutant_row "usb-hid: every boot keyboard trusted canary" usb-hid-confirm-boot-twice
host_job mutant_row "usb-hid: no screen lets keyboard in canary" usb-hid-confirm-no-screen-lets-in
host_job mutant_row "usb-hid: code never runs out canary" usb-hid-confirm-no-timeout
host_job mutant_row "usb-hid: code's Enter repeats canary" usb-hid-confirm-key-repeats
host_job mutant_row "usb-hid: plain digits let a device in canary" usb-hid-confirm-vouch-plain
host_job mutant_row "usb-hid: interface without a device canary" usb-hid-confirm-forged-interface
host_job mutant_row "usb-hid: device swapped after a reset canary" usb-hid-confirm-swapped-in-reset
host_job mutant_row "usb-hid: device swapped before a reset canary" usb-hid-confirm-moved-in-reset
host_job mutant_row "usb-hid: any row skips the code canary" usb-hid-confirm-row-by-class
host_job mutant_row "usb-hid: code on the wrong device canary" usb-hid-confirm-stray-ignored
host_job mutant_row "usb-hid: one lock for every port canary" usb-hid-confirm-one-lock
host_job mutant_row "usb-hid: another device spends the asked one's tries canary" usb-hid-confirm-stray-charged-to-asked
host_job mutant_row "usb-hid: device plugged again jumps the queue canary" usb-hid-confirm-table-order
host_job mutant_row "usb-hid: device plugged again jumps its hub canary" usb-hid-confirm-port-cuts-in
host_job mutant_row "usb-hid: many ports clear a lock canary" usb-hid-confirm-lock-forgotten
host_job mutant_row "usb-hid: prompt without the port canary" usb-hid-confirm-port-unnamed
host_job mutant_row "usb-hid: code a program saw stays canary" usb-hid-confirm-leak-kept
host_job mutant_row "input: chorded digit released to a program canary" input-vouch-stuck-release
host_job mutant_row "input: digits kept with no code canary" input-vouch-always-on
host_job mutant_row "input: a mouse button confirms canary" input-vouch-button-digit
host_job mutant_row "input: PS/2 digit reaches the console canary" input-ps2-digit-leaks
host_job mutant_row "input: virtio digit reaches the console canary" input-virtio-digit-leaks
} # gate rows

# gate-slot: opt_s_canary_row 680
gate_rows_usb_hid_admission_rows_canary() {
host_job host_canary_row "usb-hid: admission rows canary" usb-hid-tests canary-admit-all \
    unadmitted_keyboard_refused_recorded
} # gate rows

# gate-slot: opt_s_canary_row 700
gate_rows_usb_hid_given_up_interface_not_charged_canary() {
host_job mutant_row "usb-hid: given-up interface not charged canary" usb-hid-no-charge
} # gate rows

# gate-slot: opt_s_canary_row 740
gate_rows_usb_hid_setup_timeout_uncharged_canary() {
host_job mutant_row "usb-hid: setup timeout uncharged canary" usb-hid-no-stage-charge
host_job mutant_row "usb-hid: unreadable descriptor uncharged canary" usb-hid-no-stage-charge-stall
} # gate rows

# gate-slot: usb_limits_row 20
gate_rows_usb_hid_drop_counter_canary() {
host_job mutant_row "usb-hid: drop counter canary" usb-hid-counter-wrap
} # gate rows

