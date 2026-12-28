# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: ktest_hold_bound_icount_x86 45
gate_rows_x86_machine_check_ktests() {
    # The ktest `mca_consumed_error_ends_its_task` fills a bank itself (TCG lets it) and hands the #MC entry a
    # ring-3 frame. The canary lets the task go on with the data it was about to use.
    X86_TCG="the test fills a machine check bank, which only QEMU's TCG lets a guest do" par "ktest mca consumed canary (x86)" x86_ktest_row "ktest mca consumed canary (x86)" "" \
        "mca_consumed_error_ends_its_task" "canary=mca-consumed-ignored"
    # The same boot's `mca_nested_check_spares_the_first`: the canary leaves the next check on the stack in use.
    X86_TCG="the test fills a machine check bank, which only QEMU's TCG lets a guest do" par "ktest mca nested canary (x86)" x86_ktest_row "ktest mca nested canary (x86)" "" \
        "mca_nested_check_spares_the_first" "canary=mca-stack-not-switched"
} # gate rows

# gate-slot: boot_x86_64_desktop_reaches_the_shell 31
gate_rows_x86_corrected_error_row() {
    # QEMU's monitor puts a corrected memory error in a bank of CPU 0. TCG has no corrected-error interrupt, so
    # the sweep finds it. The canary kernel never sweeps: the same error is never told.
    x86_corrected_error_row() { # x86_corrected_error_row <label> <PASS|CANARY: no sweep|OFF: no X86_MCA>
        local -x X86_TCG="KVM raises the interrupt of a corrected error, so the sweep would not be what finds it"
        local def="$CI_LOG_DIR/x86-mca-$2.defconfig" log="$CI_LOG_DIR/x86-mca-$2.log" pid why="" poll=1000
        local kimg="$CI_LOG_DIR/kernel-x86-mca-$2" X86_MACHINE=q35 X86_LINGER=5 QEMU_MON_DIR=""
        local status=0x9c00000000000090 out="$AZOS_OUT/build/kernel-x86_64-mca-$2.elf"
        local told="[RAS] cause 18 syndrome $status Corrected"
        local mca="CONFIG_X86_MCA=y" from='\[MCE\] [0-9]+ banks'
        case "$2" in CANARY) poll=0 ;; OFF) mca='# CONFIG_X86_MCA is not set' from="$X86_SHELL" ;; esac
        printf "  %-26s" "${1}..."
        mkdir -p "$CI_LOG_DIR"
        python3 tools/build/gen_defconfigs.py --print generic-sbc-x86_64-dev+qemu+linux+gui+pci >"$def"
        printf '%s\n' "$mca" >>"$def"
        [ "$2" = OFF ] || echo "CONFIG_X86_MCA_POLL_MS=$poll" >>"$def"
        X86_KBUILD_OUT="$out" X86_KBUILD_ARGS="X86_64_DEFCONFIG=$def X86_64_KCONFIG=$AZOS_OUT/build/x86_64-mca-$2.config X86_64_TARGET_DIR=$AZOS_OUT/target/x86_64-ush-x86-power-PASS X86_64_IMG=$out" \
            x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 ($def) did not build"; return; }
        grep -qxF "$mca" "$AZOS_OUT/build/x86_64-mca-$2.config" || { bad; echo "      the x86_64 Kconfig lost: $mca"; return; }
        qemu_mon_open || { bad; echo "      no directory for the monitor's socket"; return; }
        : >"$log"
        qemu_mon --log "$log" --after "$from" --limit 90 human-monitor-command \
            "command-line=mce 0 5 $status 0 0x8000000 0x8c" >"$log.mon" 2>&1 &
        pid=$!
        par_ready
        x86_qemu "$kimg" "$log" 90 "AzOS shell|KERNEL PANIC" -smp 2 -nic none "${QEMU_MON_ARGS[@]}" \
            || { kill "$pid"; wait "$pid"; rm -rf "${QEMU_MON_DIR:?}"; rm -f "${kimg:?}" "${kimg:?}.features"; return; }
        wait "$pid" || why="$(sed -n 1p "$log.mon")"
        rm -rf "${QEMU_MON_DIR:?}"; rm -f "${kimg:?}" "${kimg:?}.features"
        [ -z "$why" ] && ! grep -aqF "$X86_SHELL" "$log" && why="the boot did not reach the shell after the error"
        if [ "$2" = PASS ]; then
            [ -z "$why" ] && ! grep -aqF "$told" "$log" && why="nobody told of the corrected error"
        elif [ -z "$why" ] && grep -aqF "$told" "$log"; then
            why="told of the error with nothing to hear it ($2): the row does not discriminate"
        fi
        if [ -z "$why" ]; then ok; rm -f "${log:?}" "${log:?}.mon"; return; fi
        bad; echo "      $why"; echo "      log kept: $log"
    }
    # covers: CONFIG_X86_MCA boot
    par_row x86_corrected_error_row "x86_64: a corrected memory error is told (q35)" PASS
    # covers: CONFIG_X86_MCA red
    par_row x86_corrected_error_row "x86_64: corrected error, option off canary (q35)" OFF
    par_row x86_corrected_error_row "x86_64: corrected error sweep off canary (q35)" CANARY
} # gate rows
