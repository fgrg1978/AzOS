# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: boot_x86_64_desktop_reaches_the_shell 30
gate_rows_x86_power_button_row() {
    # The ACPI power button (Kconfig X86_POWER_KEY), pressed by QEMU's monitor on q35. The power service
    # started at boot (POWER_SERVICE_START, on a kernel without ENERGY) syncs and turns the machine off
    # through ACPI S5: QEMU names the guest as the reason. The canary's kernel leaves the button to the
    # firmware: the same press changes nothing.
    x86_power_button_row() { # x86_power_button_row <label> <PASS|CANARY>
        local def="$CI_LOG_DIR/ush-x86-power-$2.defconfig" press='#mon --until SHUTDOWN:guest-shutdown system_powerdown'
        local -a want=("[POWER] power button on GSI" "[power] power key: powering off" "[ORDERLY] filesystems: " "[POWER] shutdown by tid")
        local forbid="$RECOVERY_PROMPT_RE|KERNEL PANIC|\[AUTHORITY\]|the power-off was refused"
        mkdir -p "$CI_LOG_DIR"
        python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci >"$def"
        if [ "$2" = CANARY ]; then
            printf '# CONFIG_X86_POWER_KEY is not set\nCONFIG_POWER_SERVICE_START=y\n' >>"$def"
            press='#mon --until POWERDOWN system_powerdown
#sleep 8
echo after-press $?'
            want=("[power] profile performance" "after-press 0")
            forbid="$forbid|power button on GSI|power key: powering off|shutdown by tid"
        fi
        USH_X86_MACHINE=q35 USH_X86_DEFCONFIG="$def" USH_MON=1 USH_QEMU_EXTRA="-nic none" USH_FORBID="$forbid" \
            ushell_row "$1" x86 "" PASS "#wait \[power\] profile performance
#sleep 3
$press" 240 "${want[@]}"
    }
    # A press with no power service to answer it, as soon as the button is armed: it is one interrupt,
    # the boot goes on to the shell and the machine stays up.
    x86_power_unanswered_row() { # x86_power_unanswered_row <label>
        local def="$CI_LOG_DIR/x86-power-unanswered.defconfig" log="$CI_LOG_DIR/x86-power-unanswered.log" pid why=""
        local kimg="$CI_LOG_DIR/kernel-x86-power-unanswered" X86_MACHINE=q35 X86_LINGER=5 QEMU_MON_DIR=""
        local out="$AZOS_OUT/build/kernel-x86_64-power-unanswered.elf"
        printf "  %-26s" "${1}..."
        mkdir -p "$CI_LOG_DIR"
        python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci >"$def"
        X86_KBUILD_OUT="$out" X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-power-unanswered.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-ush-x86-power-PASS X86_64_IMG=$out" \
            x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 ($def) did not build"; return; }
        qemu_mon_open || { bad; echo "      no directory for the monitor's socket"; return; }
        : >"$log"
        qemu_mon --log "$log" --after '\[POWER\] power button on GSI' --limit 90 --until POWERDOWN system_powerdown >"$log.mon" 2>&1 &
        pid=$!
        par_ready
        x86_qemu "$kimg" "$log" 90 "AzOS shell|KERNEL PANIC" -smp 2 -nic none "${QEMU_MON_ARGS[@]}" \
            || { kill "$pid"; wait "$pid"; rm -rf "${QEMU_MON_DIR:?}"; rm -f "${kimg:?}" "${kimg:?}.features"; return; }
        wait "$pid" || why="$(sed -n 1p "$log.mon")"
        rm -rf "${QEMU_MON_DIR:?}"; rm -f "${kimg:?}" "${kimg:?}.features"
        [ -z "$why" ] && ! grep -aqF "$X86_SHELL" "$log" && why="the boot did not reach the shell after the press"
        [ -z "$why" ] && [ "$X86_QRC" != stopped ] && why="the machine did not stay up: QEMU ended with $X86_QRC"
        grep -aqE 'KERNEL PANIC|\[X86-TRAP\]' "$log" && why="$(grep -aE 'KERNEL PANIC|\[X86-TRAP\]' "$log" | sed -n 1p)"
        if [ -z "$why" ]; then ok; rm -f "${log:?}" "${log:?}.mon"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # covers: CONFIG_X86_POWER_KEY boot
    # covers: CONFIG_X86_POWER_KEY test
    par_row x86_power_button_row "x86_64: power button powers the machine off (q35)" PASS
    # covers: CONFIG_X86_POWER_KEY red
    par_row x86_power_button_row "x86_64: power button off canary (q35)" CANARY
    par "x86_64: power button with no power service (q35)" x86_power_unanswered_row "x86_64: power button with no power service (q35)"
} # gate rows
