# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: aarch64_ipctest_row 21
gate_rows_ntest_cut_arm() {
# ntest: power cut: what a program was told is durable outlives the machine. The disk is the row's own writable copy, and
# NTFILES.ELF its autorun. Boot 1 finds no log, appends numbered records to one on the FAT32 volume and prints
# `cut: synced record <n>` after each fsync; the row kills its QEMU once the third line is out. Boot 2 finds the log and
# counts the whole records at its start: at least as many as boot 1 announced, and nothing after them but the one the cut
# tore. QEMU dies, the host does not: the row proves that a sync takes the bytes out of the guest, and the flush itself is
# `storage: journal power cuts`' and the drivers' own rows'. Canary `fsync-answers-first` (runtime, boot 1 alone): the
# sync answers and writes nothing, so announced records, or the log itself, are gone.
ntest_cut_row() { # ntest_cut_row <label> <isa: rv|arm|x86> [runtime canary: the records must be lost]
    local label="$1" isa="$2" canary="${3:-}" kimg="$ROW_DIR/kernel.img" disk="$ROW_DIR/disk.img" made=no
    local log1="$ROW_DIR/boot1.log" log2="$ROW_DIR/boot2.log"
    printf "  %-26s" "${label}..."
    case "$isa" in
    rv)
        row_disk "$AZOS_OUT/build/disk-ntcut.img" "$disk" && made=yes
        kbuild qemu || { bad; echo "      riscv64 kernel did not build"; return; }
        cp "$KERNEL" "$kimg" ;;
    arm)
        row_disk "$AZOS_OUT/build/disk-aarch64-ntcut.img" "$disk" && made=yes
        a64_kbuild qemu || { bad; echo "      aarch64 kernel did not build"; return; }
        cp "$A64_IMG" "$kimg" ;;
    x86)
        row_disk "$AZOS_OUT/build/disk-x86_64-ntcut.img" "$disk" && made=yes
        x86_kbuild "" "$kimg" || { bad; echo "      make x86_64 did not build"; return; }
        x86_kernel_check "$kimg" || return ;;
    esac
    [ "$made" = yes ] || { bad; echo "      the disk image could not be built or copied"; return; }
    par_ready
    cut_boot "$log1" 'NTEST\] cut: synced record 3$|NTEST\]  FAIL  |KERNEL PANIC' ${canary:+-append "canary=$canary"}
    cut_boot "$log2" 'NTEST\] done: |NTEST\] cut: synced record 1$|KERNEL PANIC'
    rm -f "${kimg:?}" "${kimg:?}.features" "${disk:?}"
    local told whole verdict
    told="$(tr -d '\r' <"$log1" | sed -n 's/^\[NTEST\] cut: synced record \([0-9][0-9]*\)$/\1/p' | sed -n '$p')"
    whole="$(tr -d '\r' <"$log2" | sed -n 's/^\[NTEST\] cut: whole records \([0-9][0-9]*\)$/\1/p' | sed -n '$p')"
    if grep -aq "KERNEL PANIC" "$log1" "$log2"; then
        verdict="a boot panicked"
    elif [ "${told:-0}" -lt 3 ]; then
        verdict="boot 1 announced ${told:-no} records, want 3"
    elif [ -z "$whole" ] && ! tr -d '\r' <"$log2" | grep -aqE '^\[NTEST\] cut: synced record 1$'; then
        verdict="boot 2 neither judged the log nor missed it"
    elif [ "${whole:-0}" -lt "$told" ]; then
        verdict="lost: boot 1 announced $told records, boot 2 found ${whole:-no log}"
    elif ! tr -d '\r' <"$log2" | grep -aqxF "[NTEST] done: 1 ok, 0 failed"; then
        verdict="boot 2 found $whole whole records and refused what follows them"
    else
        verdict="kept"
    fi
    case "$canary:$verdict" in
    :kept|?*:lost:*) ok; rm -f "${log1:?}" "${log2:?}"; return ;;
    ?*:kept) bad; echo "      the canary lost nothing: boot 1 announced $told records, boot 2 found $whole" ;;
    *) bad; echo "      $verdict" ;;
    esac
    echo "      logs kept: $log1 $log2"
}
cut_boot() { # cut_boot <log> <stop ERE> [qemu args...]: ntest_cut_row's disk and kernel, killed at the first line that matches
    local log="$1" stop="$2" i=0 pid; shift 2
    : >"$log"
    while [ $(qemu_count) -ge 4 ]; do sleep 2; done
    set -- -smp 4 -drive "file=$disk,if=none,format=raw,id=d0" -device virtio-blk-device,drive=d0 "$@"
    case "$isa" in
    rv) "$QEMU_RV" -machine virt -nographic -bios default -kernel "$kimg" -global virtio-mmio.force-legacy=false "$@" \
            </dev/null >"$log" 2>&1 & ;;
    arm) "$QEMU_A64" -M virt,gic-version=3 -cpu max,pauth=on -nographic -kernel "$kimg" \
            -global virtio-mmio.force-legacy=false "$@" </dev/null >"$log" 2>&1 & ;;
    x86) "$QEMU_X86" --tcg -M "${X86_MACHINE:-microvm}" -cpu "${X86_CPU:-max}" -m 256M -nographic -no-reboot \
            -kernel "$kimg" "$@" </dev/null >"$log" 2>&1 & ;;
    esac
    pid=$!
    while [ "$i" -lt 900 ]; do
        tr -d '\r' <"$log" | grep -aqE "$stop" && break
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.2
    done
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
}
par "ntest: power cut (arm)" ntest_cut_row "ntest: power cut (arm)" arm
par "ntest: power cut canary (arm)" ntest_cut_row "ntest: power cut canary (arm)" arm fsync-answers-first
} # gate rows

# gate-slot: userspace_abi_conformance 31
gate_rows_ntest_cut_rv() {
par "ntest: power cut (rv)" ntest_cut_row "ntest: power cut (rv)" rv
} # gate rows

# gate-slot: x86_user_shell_row 65
gate_rows_ntest_cut_x86() {
par "ntest: power cut (x86)" ntest_cut_row "ntest: power cut (x86)" x86
} # gate rows
