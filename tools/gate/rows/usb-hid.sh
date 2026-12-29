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
host_job mutant_row "usb-hid: confirmation misses a preset canary" usb-confirm-use-only
host_job mutant_row "usb-hid: General asks on every preset canary" usb-confirm-all-general
host_job mutant_row "usb-hid: weaker keyboard policy goes unnamed canary" usb-confirm-weak-hidden
host_job mutant_row "usb-hid: a named device skips the code canary" usb-confirm-late-named
host_job mutant_row "usb-hid: a named device at boot is asked canary" usb-confirm-boot-named
host_job mutant_row "usb-hid: headless refusal goes unrecorded canary" usb-confirm-refusal-unrecorded
host_job mutant_row "usb-hid: a machine with no UART shows a code canary" usb-confirm-dummy-uart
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

# gate-slot: boot_x86_64_desktop_reaches_the_shell 33
gate_rows_usb_hid_ring3_without_a_controller() {
    # The HID driver placed in ring 3 on x86_64. On microvm there is no USB controller: the row is told unneeded once and
    # never started, so no hello waits for an answer. Canary `usb-hid-absent-starts` starts it anyway. On q35 with a
    # qemu-xhci whose slice of the window is refused (`usb-hid-window-refused`), the driver is told there is nothing to
    # serve and ends cleanly.
    usb_hid3_def() { # usb_hid3_def <file>
        mkdir -p "$CI_LOG_DIR"
        { python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci
          echo CONFIG_DRV_USB_HID_PLACEMENT_RING3=y; echo CONFIG_USERSPACE_HIDDRV=y; echo CONFIG_CANARY_RUNTIME=y; } >"$1"
    }
    usb_hid3_absent_row() { # usb_hid3_absent_row <label> <PASS|FAIL> [qemu extra]
        local def="$CI_LOG_DIR/ush-x86-hid3-absent.defconfig"
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|HIDDRV\\]|CAP-SEED\\] REFUSED kind=MemObj target=usb\\.hid"
        usb_hid3_def "$def"
        USH_X86_DEFCONFIG="$def" USH_QEMU_EXTRA="-nic none ${3:-}" USH_FORBID="$forbid" \
            ushell_row "$1" x86 "" "$2" "echo no-usb-ok" 150 "[USB-HID] HIDDRV.ELF not needed: no USB controller is up" "no-usb-ok"
    }
    usb_hid3_unarmed_row() { # usb_hid3_unarmed_row <label>
        local def="$CI_LOG_DIR/ush-x86-hid3-unarmed.defconfig"
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|HIDDRV\\] the kernel did not answer|HIDDRV\\] serving"
        usb_hid3_def "$def"
        USH_X86_MACHINE=q35 USH_X86_DEFCONFIG="$def" USH_QEMU_EXTRA="-nic none -device qemu-xhci,id=xhci -append canary=usb-hid-window-refused" \
            USH_FORBID="$forbid" ushell_row "$1" x86 "" PASS "#wait HIDDRV\\] no USB controller window
echo unarmed-ok" 180 "[USB-HID] no USB controller has a window for the ring-3 HID driver" \
            "[HIDDRV] no USB controller window: nothing to serve" "unarmed-ok"
    }
    par_row usb_hid3_absent_row "x86_64: no USB controller, the HID driver is not needed" PASS
    par_row usb_hid3_absent_row "x86_64: no USB controller, HID driver started canary" FAIL "-append canary=usb-hid-absent-starts"
    par_row usb_hid3_unarmed_row "x86_64: no HID window, nothing to serve"
} # gate rows
