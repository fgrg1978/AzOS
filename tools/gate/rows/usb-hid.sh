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

# gate-slot: net_reset_row 35
gate_rows_usb_contained_row() {
    # A keyboard plugged into a contained machine, on a kernel whose USB_HID_CONFIRM is off: the serial line shows a code,
    # and the keyboard is let in when that code is typed on it and not before. The boot is contained by
    # `canary=usb-contained-run`. The canary, `usb-contained-unsaid`, keeps it from the USB core: the keyboard reports with
    # no code asked. Written for the test phase; not run yet.
    usb_contained_row() { # usb_contained_row <label> <riscv64|aarch64> <PASS|CANARY>
        local label="$1" isa="$2" want="$3" cfg dsrc table base disk pid code digit why="" append="canary=usb-contained-run" QEMU_MON_DIR=""
        local log="$ROW_DIR/usb-contained-$isa-$want.log" kcopy="$ROW_DIR/kernel-usb-contained-$isa-$want"
        local let_in='\[USB\] an input device was let in'
        printf "  %-26s" "${label}..."
        [ "$want" = CANARY ] && append="$append,usb-contained-unsaid"
        cfg="$ROW_DIR/usb-contained-$isa-$want.config"
        disk="$ROW_DIR/disk-usb-contained-$isa-$want.img"
        if [ "$isa" = riscv64 ]; then
            base="$PRIMARY_CONFIG"; dsrc="$AZOS_OUT/build/disk.img"; table="$AZOS_OUT/build/image_hashes.rs"
        else
            base="$AARCH64_CONFIG"; dsrc="$AZOS_OUT/build/disk-aarch64.img"; table="$AZOS_OUT/build/image_hashes_aarch64.rs"
        fi
        python3 tools/build/kconfig_to_cargo.py --select qemu,pci,usb-xhci,CONFIG_USB_HID_CONFIRM=n,CONFIG_USB_HID_ADMIT=y,CONFIG_CANARY_RUNTIME=y --out "$cfg" "$base" >/dev/null \
            && ! grep -qxF CONFIG_USB_HID_CONFIRM=y "$cfg" && grep -qxF CONFIG_USB_HID_ADMIT=y "$cfg" \
            && grep -qxF CONFIG_CANARY_RUNTIME=y "$cfg" || { bad; echo "      the configuration with no USB_HID_CONFIRM did not expand"; return; }
        KCONFIG_CONFIG="$cfg" make_disk "$dsrc" "$table" || return
        KCONFIG_CONFIG="$cfg" row_disk "$dsrc" "$disk" || { bad; return; }
        if [ "$isa" = riscv64 ]; then
            KCONFIG_CONFIG="$cfg" kbuild "qemu,pci,usb-xhci" || return; ci_kernel_check || return; cp "$KERNEL" "$kcopy"
        else
            AARCH64_CONFIG="$cfg" a64_kbuild "qemu,pci,usb-xhci" || return; a64_kernel_check || return; cp "$A64_IMG" "$kcopy"
        fi
        KCONFIG_CONFIG="$base" make_disk "$table" || return
        qemu_mon_open || { bad; echo "      no directory for the monitor's socket"; return; }
        : >"$log"
        par_ready
        local dev=(-m 256M -append "$append" -global virtio-mmio.force-legacy=false -drive "file=$disk,if=none,format=raw,id=hd0"
            -device virtio-blk-device,drive=hd0 -device qemu-xhci,id=xhci "${QEMU_MON_ARGS[@]}")
        if [ "$isa" = riscv64 ]; then
            "$QEMU_RV" -machine virt -nographic -bios default -smp 2 -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        else
            "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -smp 2 -nographic -kernel "$kcopy" "${dev[@]}" </dev/null >"$log" 2>&1 &
        fi
        pid=$!
        qemu_mon --log "$log" --after '\[USB\] contained, for the gate' --limit 90 device_add driver=usb-kbd bus=xhci.0 id=kbd0 >"$log.mon" 2>&1 \
            || why="no keyboard was plugged into a contained machine: $(sed -n 1p "$log.mon")"
        if [ -z "$why" ] && [ "$want" = CANARY ]; then
            qemu_mon --log "$log" --after '\[USB-HID\] 1 interface\(s\) delivering reports' --limit 30 query-status >"$log.mon" 2>&1 \
                || why="canary did not bite: the keyboard was not heard"
            # As long as the prompt could take to come.
            sleep 5
            [ -z "$why" ] && grep -aqF '[TRUSTED]' "$log" && why="canary did not bite: a code was asked"
        elif [ -z "$why" ]; then
            qemu_mon --log "$log" --after '\[TRUSTED\] .* Type [0-9]{6} on it' --limit 30 query-status >"$log.mon" 2>&1 \
                || why="the serial line showed no code"
            code="$(grep -aoE 'Type [0-9]{6} on it' "$log" | sed -n '1s/[^0-9]//gp')"
            [ -z "$why" ] && grep -aqE "$let_in" "$log" && why="the keyboard was let in before its code"
            if [ -z "$why" ]; then
                for digit in $(printf '%s' "$code" | sed 's/./& /g') ret; do
                    qemu_mon human-monitor-command "command-line=sendkey $digit" >"$log.mon" 2>&1 || why="the key $digit was not sent"
                    sleep 0.3
                done
                qemu_mon --log "$log" --after "$let_in" --limit 20 query-status >"$log.mon" 2>&1 \
                    || why="${why:-its code did not let the keyboard in}"
            fi
        fi
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        rm -rf "${QEMU_MON_DIR:?}"; rm -f "${kcopy:?}" "${disk:?}" "${cfg:?}"
        grep -aqE 'KERNEL PANIC|\[FATAL\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[FATAL\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "${log:?}" "${log:?}.mon"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    par "usb-hid: contained machine asks a late keyboard (riscv64)" usb_contained_row "usb-hid: contained machine asks a late keyboard (riscv64)" riscv64 PASS
    par "usb-hid: contained machine asks a late keyboard canary (riscv64)" usb_contained_row "usb-hid: contained machine asks a late keyboard canary (riscv64)" riscv64 CANARY
    par "usb-hid: contained machine asks a late keyboard (aarch64)" usb_contained_row "usb-hid: contained machine asks a late keyboard (aarch64)" aarch64 PASS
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

# gate-slot: preset_boot_generic_aarch64_hvf_canary 60
gate_rows_usb_hid_late_keyboard_code_on_the_screen() {
    # A USB keyboard plugged into the desktop preset as it is. With a screen the kernel shows the code there and not on the
    # serial line; `usb_contained_row` has the machine that has none.
    par -s "usb-hid: late keyboard, its code read off the screen (riscv64)" screen_row "usb-hid: late keyboard, its code read off the screen (riscv64)" keyboard desktop riscv64
    par -s "usb-hid: late keyboard, its code read off the screen (aarch64)" screen_row "usb-hid: late keyboard, its code read off the screen (aarch64)" keyboard desktop aarch64
    par -s "usb-hid: late keyboard, its code read off the screen (x86_64)" screen_row "usb-hid: late keyboard, its code read off the screen (x86_64)" keyboard desktop x86_64
    par -s "usb-hid: late keyboard with another code canary (riscv64)" screen_row "usb-hid: late keyboard with another code canary (riscv64)" keyboard-wrong desktop riscv64
    par -s "usb-hid: late keyboard with another code canary (aarch64)" screen_row "usb-hid: late keyboard with another code canary (aarch64)" keyboard-wrong desktop aarch64
    par -s "usb-hid: late keyboard with another code canary (x86_64)" screen_row "usb-hid: late keyboard with another code canary (x86_64)" keyboard-wrong desktop x86_64
} # gate rows
