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

